"""Taint analysis using LSP for reference tracking."""

import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

from vulnminer.lsp.client import LSPClient
from vulnminer.lsp.symbols import SymbolResolver

logger = logging.getLogger(__name__)


@dataclass
class TaintStep:
    """A single step in a taint path."""

    location: dict[str, Any]
    operation: str
    variable: str
    sanitized: bool = False
    sanitizer: str | None = None


@dataclass
class TaintPath:
    """Complete taint path from source to sink."""

    source: dict[str, Any] | None = None
    sink: dict[str, Any] | None = None
    path: list[TaintStep] = field(default_factory=list)
    is_tainted: bool = False
    sanitized: bool = False
    confidence: float = 0.0


class LSPTaintAnalyzer:
    """Taint analyzer using LSP for reference tracking."""

    # Common sanitizer patterns
    SANITIZERS = {
        "java": [
            "PreparedStatement",
            "escapeHtml",
            "encodeForHTML",
            "ESAPI",
            "Pattern.compile",
            "Matcher.quoteReplacement",
        ],
        "python": [
            "escape",
            "bleach.clean",
            "html.escape",
            "re.escape",
            "shlex.quote",
            "paramiko",
        ],
        "go": [
            "html.EscapeString",
            "url.QueryEscape",
            "sql.Stmt",
            "regexp.QuoteMeta",
        ],
        "javascript": [
            "escapeHtml",
            "DOMPurify.sanitize",
            "he.encode",
            "xss",
        ],
    }

    def __init__(self, lsp_client: LSPClient, language: str = "java"):
        self.lsp = lsp_client
        self.language = language
        self.resolver = SymbolResolver(lsp_client)
        self._sanitizers = self.SANITIZERS.get(language, [])

    def _uri_to_path(self, uri: str) -> str:
        """Convert URI to file path."""
        if uri.startswith("file://"):
            return uri[7:]
        return uri

    def _path_to_uri(self, path: str) -> str:
        """Convert file path to URI."""
        return Path(path).as_uri()

    async def analyze_flow(
        self,
        sink_location: dict[str, Any],
        sink_param_index: int = 0,
        max_depth: int = 5,
    ) -> TaintPath:
        """Analyze taint flow to a sink.

        Args:
            sink_location: Location of the sink (file, line, column)
            sink_param_index: Index of the parameter to analyze
            max_depth: Maximum depth for taint tracking

        Returns:
            TaintPath with analysis results
        """
        logger.info(f"Analyzing taint flow to {sink_location}")

        path = TaintPath(sink=sink_location)

        # Get the sink file content
        file_path = sink_location.get("file_path") or self._uri_to_path(
            sink_location.get("uri", "")
        )
        line = sink_location.get("line", 0)
        column = sink_location.get("column", 0)

        if not file_path:
            logger.warning("No file path in sink location")
            return path

        # Open the document in LSP
        uri = self._path_to_uri(file_path)
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                await self.lsp.text_document_did_open(
                    uri, self.language, 1, content
                )
        except Exception as e:
            logger.error(f"Error opening document: {e}")
            return path

        try:
            # Find references to the parameter
            references = await self.resolver.find_references(uri, line - 1, column)

            if not references:
                logger.info("No references found for sink parameter")
                return path

            # Track taint backwards
            taint_path = await self._track_taint_backward(
                references, max_depth=max_depth
            )

            path.path = taint_path
            path.is_tainted = len(taint_path) > 0
            path.confidence = self._calculate_confidence(taint_path)

        finally:
            # Close the document
            await self.lsp.text_document_did_close(uri)

        return path

    async def _track_taint_backward(
        self,
        references: list[dict[str, Any]],
        max_depth: int,
        current_depth: int = 0,
        visited: set | None = None,
    ) -> list[TaintStep]:
        """Track taint backwards through references.

        Args:
            references: List of reference locations
            max_depth: Maximum tracking depth
            current_depth: Current depth in recursion
            visited: Set of visited locations

        Returns:
            List of taint steps
        """
        if visited is None:
            visited = set()

        if current_depth >= max_depth:
            return []

        steps = []

        for ref in references:
            uri = ref.get("uri", "")
            range_info = ref.get("range", {})
            start = range_info.get("start", {})
            line = start.get("line", 0)
            character = start.get("character", 0)

            # Avoid cycles
            location_key = f"{uri}:{line}:{character}"
            if location_key in visited:
                continue
            visited.add(location_key)

            # Check for sanitization
            sanitized, sanitizer = await self._check_sanitization(
                uri, line, character
            )

            step = TaintStep(
                location={"uri": uri, "line": line, "character": character},
                operation="assignment",
                variable="",
                sanitized=sanitized,
                sanitizer=sanitizer,
            )
            steps.append(step)

            if sanitized:
                # Stop tracking if sanitized
                continue

            # Find more references
            more_refs = await self.resolver.find_references(uri, line, character)
            if more_refs:
                sub_steps = await self._track_taint_backward(
                    more_refs, max_depth, current_depth + 1, visited
                )
                steps.extend(sub_steps)

        return steps

    async def _check_sanitization(
        self,
        uri: str,
        line: int,
        character: int,
    ) -> tuple[bool, str | None]:
        """Check if there's sanitization at a location.

        Args:
            uri: Document URI
            line: Line number
            character: Character position

        Returns:
            Tuple of (is_sanitized, sanitizer_name)
        """
        # Get document content
        file_path = self._uri_to_path(uri)
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
                if line >= len(lines):
                    return False, None

                # Get context around the line
                context_lines = lines[max(0, line - 3):line + 4]
                context = "".join(context_lines)

                # Check for sanitizer patterns
                for sanitizer in self._sanitizers:
                    if sanitizer in context:
                        return True, sanitizer

        except Exception as e:
            logger.error(f"Error checking sanitization: {e}")

        return False, None

    def _calculate_confidence(self, taint_path: list[TaintStep]) -> float:
        """Calculate confidence score for the taint analysis.

        Args:
            taint_path: List of taint steps

        Returns:
            Confidence score between 0 and 1
        """
        if not taint_path:
            return 0.0

        # Check if any step is sanitized
        if any(step.sanitized for step in taint_path):
            return 0.0

        # Longer paths have lower confidence
        base_confidence = 1.0
        depth_penalty = min(0.1 * len(taint_path), 0.5)

        return base_confidence - depth_penalty

    async def find_sources(
        self,
        file_path: str,
    ) -> list[dict[str, Any]]:
        """Find potential taint sources in a file.

        Args:
            file_path: Path to the file

        Returns:
            List of source locations
        """
        # Common source patterns by language
        source_patterns = {
            "java": [
                "request.getParameter",
                "request.getHeader",
                "request.getInputStream",
                "@RequestParam",
                "@PathVariable",
            ],
            "python": [
                "request.args",
                "request.form",
                "request.json",
                "sys.argv",
                "input(",
            ],
            "go": [
                "r.URL.Query()",
                "r.FormValue",
                "r.PostFormValue",
                "os.Args",
            ],
            "javascript": [
                "req.query",
                "req.params",
                "req.body",
                "process.argv",
            ],
        }

        patterns = source_patterns.get(self.language, [])
        sources = []

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                lines = content.split("\n")

                for i, line in enumerate(lines, 1):
                    for pattern in patterns:
                        if pattern in line:
                            sources.append({
                                "file_path": file_path,
                                "line": i,
                                "column": line.find(pattern),
                                "pattern": pattern,
                            })

        except Exception as e:
            logger.error(f"Error finding sources: {e}")

        return sources
