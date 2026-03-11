"""Taint analysis for vulnerability detection."""

import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from collections import defaultdict

from vulnminer.lsp.client import LSPClient

logger = logging.getLogger(__name__)


@dataclass
class Location:
    """Code location."""

    file_path: str
    line: int
    column: int = 0
    end_line: Optional[int] = None
    end_column: Optional[int] = None

    def __str__(self) -> str:
        return f"{self.file_path}:{self.line}:{self.column}"

    def __hash__(self) -> int:
        return hash((self.file_path, self.line, self.column))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Location):
            return False
        return (
            self.file_path == other.file_path
            and self.line == other.line
            and self.column == other.column
        )


@dataclass
class TaintStep:
    """A step in taint propagation."""

    from_loc: Location
    to_loc: Location
    operation: str  # assignment, call, return, etc.
    variable: str
    sanitized: bool = False
    sanitizer: Optional[str] = None


@dataclass
class TaintPath:
    """Complete taint path from source to sink."""

    source: Optional[Location] = None
    sink: Optional[Location] = None
    path: list[TaintStep] = field(default_factory=list)
    is_tainted: bool = False
    sanitized: bool = False
    confidence: float = 0.0

    def __len__(self) -> int:
        return len(self.path)


class TaintNode:
    """Node in the taint graph."""

    def __init__(self, location: Location, variable: str):
        self.location = location
        self.variable = variable
        self.sources: set[str] = set()
        self.sinks: set[str] = set()
        self.sanitizers: set[str] = set()
        self.propagates_to: list["TaintEdge"] = []
        self.propagates_from: list["TaintEdge"] = []

    def add_edge_to(self, edge: "TaintEdge") -> None:
        """Add outgoing edge."""
        self.propagates_to.append(edge)

    def add_edge_from(self, edge: "TaintEdge") -> None:
        """Add incoming edge."""
        self.propagates_from.append(edge)


class TaintEdge:
    """Edge in the taint graph representing data flow."""

    def __init__(
        self,
        from_node: TaintNode,
        to_node: TaintNode,
        operation: str,
        sanitized: bool = False,
    ):
        self.from_node = from_node
        self.to_node = to_node
        self.operation = operation
        self.sanitized = sanitized


class TaintGraph:
    """Graph representing taint propagation through the code."""

    def __init__(self):
        self.nodes: dict[str, TaintNode] = {}
        self.edges: list[TaintEdge] = []
        self.source_nodes: set[str] = set()
        self.sink_nodes: set[str] = set()

    def get_or_create_node(self, location: Location, variable: str) -> TaintNode:
        """Get existing node or create new one."""
        key = f"{location}:{variable}"
        if key not in self.nodes:
            self.nodes[key] = TaintNode(location, variable)
        return self.nodes[key]

    def add_edge(
        self,
        from_loc: Location,
        to_loc: Location,
        from_var: str,
        to_var: str,
        operation: str,
        sanitized: bool = False,
    ) -> TaintEdge:
        """Add an edge to the graph."""
        from_node = self.get_or_create_node(from_loc, from_var)
        to_node = self.get_or_create_node(to_loc, to_var)

        edge = TaintEdge(from_node, to_node, operation, sanitized)
        from_node.add_edge_to(edge)
        to_node.add_edge_from(edge)

        self.edges.append(edge)
        return edge

    def mark_as_source(self, location: Location, variable: str) -> None:
        """Mark a node as a taint source."""
        key = f"{location}:{variable}"
        # Create node if it doesn't exist
        if key not in self.nodes:
            self.nodes[key] = TaintNode(location, variable)
        self.source_nodes.add(key)
        self.nodes[key].sources.add("user_input")

    def mark_as_sink(self, location: Location, variable: str, sink_type: str) -> None:
        """Mark a node as a taint sink."""
        key = f"{location}:{variable}"
        if key in self.nodes:
            self.sink_nodes.add(key)
            self.nodes[key].sinks.add(sink_type)

    def find_taint_paths(
        self,
        source: Location,
        sink: Location,
        max_depth: int = 10,
    ) -> list[TaintPath]:
        """Find all taint paths from source to sink."""
        paths = []

        # BFS to find paths
        for source_key in self.source_nodes:
            node = self.nodes[source_key]
            if node.location == source:
                visited = {source_key}
                current_path = []
                self._dfs_find_paths(
                    node, sink, current_path, visited, paths, max_depth
                )

        return paths

    def _dfs_find_paths(
        self,
        current: TaintNode,
        target: Location,
        path: list[TaintStep],
        visited: set[str],
        results: list[TaintPath],
        max_depth: int,
    ) -> None:
        """DFS to find paths from current node to target."""
        if len(path) > max_depth:
            return

        if current.location == target:
            # Found a path
            taint_path = TaintPath(
                source=path[0].from_loc if path else None,
                sink=target,
                path=path.copy(),
                is_tainted=True,
            )
            results.append(taint_path)
            return

        for edge in current.propagates_to:
            target_key = f"{edge.to_node.location}:{edge.to_node.variable}"
            if target_key not in visited:
                visited.add(target_key)

                step = TaintStep(
                    from_loc=edge.from_node.location,
                    to_loc=edge.to_node.location,
                    operation=edge.operation,
                    variable=edge.to_node.variable,
                    sanitized=edge.sanitized,
                )
                path.append(step)

                self._dfs_find_paths(
                    edge.to_node, target, path, visited, results, max_depth
                )

                path.pop()
                visited.remove(target_key)


class TaintAnalyzer:
    """Main taint analysis engine."""

    # Common source patterns
    SOURCES = {
        "java": [
            "request.getParameter",
            "request.getHeader",
            "request.getInputStream",
            "request.getReader",
            "request.getQueryString",
            "@RequestParam",
            "@PathVariable",
            "@RequestBody",
        ],
        "python": [
            "request.args",
            "request.form",
            "request.json",
            "request.data",
            "request.files",
            "request.headers",
            "request.cookies",
            "sys.argv",
            "input(",
            "os.environ",
        ],
        "go": [
            "r.URL.Query()",
            "r.FormValue",
            "r.PostFormValue",
            "r.Header.Get",
            "r.Cookie",
            "r.Body",
            "os.Args",
            "bufio.NewReader",
        ],
        "javascript": [
            "req.query",
            "req.params",
            "req.body",
            "req.headers",
            "req.cookies",
            "process.argv",
            "window.location",
        ],
        "php": [
            "$_GET",
            "$_POST",
            "$_REQUEST",
            "$_COOKIE",
            "$_FILES",
            "$_SERVER",
            "file_get_contents('php://input')",
        ],
    }

    # Common sanitizer patterns
    SANITIZERS = {
        "java": [
            "PreparedStatement",
            "escapeHtml",
            "encodeForHTML",
            "ESAPI",
            "Pattern.compile",
            "Matcher.quoteReplacement",
            "StringEscapeUtils",
        ],
        "python": [
            "escape",
            "bleach.clean",
            "html.escape",
            "re.escape",
            "shlex.quote",
            "paramiko",
            "sqlalchemy.text",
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
        "php": [
            "htmlspecialchars",
            "htmlentities",
            "strip_tags",
            "addslashes",
            "mysqli_real_escape_string",
            "PDO::prepare",
        ],
    }

    def __init__(self, lsp_client: Optional[LSPClient] = None, language: str = "java"):
        self.lsp = lsp_client
        self.language = language
        self.taint_graph = TaintGraph()
        self._sources = self.SOURCES.get(language, [])
        self._sanitizers = self.SANITIZERS.get(language, [])

    def is_source(self, code: str) -> bool:
        """Check if code contains a taint source."""
        return any(pattern in code for pattern in self._sources)

    def is_sanitizer(self, code: str) -> Optional[str]:
        """Check if code contains a sanitizer and return its name."""
        for sanitizer in self._sanitizers:
            if sanitizer in code:
                return sanitizer
        return None

    async def analyze_flow(
        self,
        sink_info: dict[str, Any],
        max_depth: int = 5,
    ) -> TaintPath:
        """Analyze taint flow to a sink.

        Args:
            sink_info: Dictionary with sink information
            max_depth: Maximum depth for taint tracking

        Returns:
            TaintPath with analysis results
        """
        location = sink_info.get("location", {})
        sink_type = sink_info.get("type", "unknown")

        

        # Build taint graph
        await self._build_taint_graph(location, max_depth)
        

        # Find taint paths
        file_path = location.get("file_path", "")
        line = location.get("line", 0)
        column = location.get("column", 0)
        sink_loc = Location(file_path, line, column)

        # Check if any source reaches this sink
        
        for source_key in self.taint_graph.source_nodes:
            node = self.taint_graph.nodes[source_key]
            paths = self.taint_graph.find_taint_paths(node.location, sink_loc, max_depth)

            if paths:
                # Return the most confident path
                best_path = max(paths, key=lambda p: p.confidence)
                best_path.sink = sink_loc
                best_path.sanitized = any(step.sanitized for step in best_path.path)
                best_path.is_tainted = not best_path.sanitized
                return best_path

        
        # Simplified fallback
        
        # This is a basic heuristic for demonstration
        try:
            if file_path:
                logger.debug(f"Checking file: {file_path}")
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                # Check if there are any sources in the file
                has_source = any(pattern in content for pattern in self._sources)
                has_sanitizer = any(pattern in content for pattern in self._sanitizers)
                logger.debug(f"File check: has_source={has_source}, has_sanitizer={has_sanitizer}")

                # Also check the specific lines around the sink for variable usage
                lines = content.split("\n")
                sink_line_idx = line - 1 if line > 0 else 0

                # Look for user-controlled variable usage near sink
                if has_source and sink_line_idx < len(lines):
                    # Look at context around the sink (10 lines before)
                    context_start = max(0, sink_line_idx - 10)
                    context_end = min(len(lines), sink_line_idx + 2)
                    context = "\n".join(lines[context_start:context_end])

                    # Check if context contains string concatenation or variable interpolation
                    has_concat = "+" in context and ('"' in context or "'" in context)
                    has_interpolation = "${" in context or "%s" in context

                    # Check if the sink line uses a variable (not just a string literal)
                    sink_line = lines[sink_line_idx]
                    uses_variable = any(v in sink_line for v in ["query", "sql", "cmd", "name", "id", "filename", "data"])

                    logger.debug(f"Context check: has_concat={has_concat}, has_interpolation={has_interpolation}, uses_variable={uses_variable}")

                    if (has_concat or has_interpolation or uses_variable):
                        logger.debug("Vulnerability detected!")
                        return TaintPath(
                            source=Location(file_path, 0, 0),  # Unknown exact source
                            sink=sink_loc,
                            is_tainted=True,
                            sanitized=has_sanitizer,
                            confidence=0.5 if not has_sanitizer else 0.0,
                        )
        except Exception as e:
            logger.debug(f"Error in simplified taint check: {e}")

        
        return TaintPath(sink=sink_loc)

    async def _build_taint_graph(
        self,
        sink_location: dict[str, Any],
        max_depth: int,
    ) -> None:
        """Build taint graph starting from sink."""
        file_path = sink_location.get("file_path", "")
        if not file_path:
            return

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                lines = content.split("\n")

            # Parse file and build graph
            # This is a simplified version - in practice you'd use AST parsing
            self._parse_and_build_graph(file_path, lines, max_depth)

        except Exception as e:
            logger.error(f"Error building taint graph: {e}")

    def _parse_and_build_graph(
        self,
        file_path: str,
        lines: list[str],
        max_depth: int,
    ) -> None:
        """Parse code and build taint graph."""
        # Track variable assignments
        current_vars: dict[str, Location] = {}

        for i, line in enumerate(lines, 1):
            # Check for sources
            for pattern in self._sources:
                if pattern in line:
                    # Find variable assignment
                    var = self._extract_variable(line)
                    if var:
                        loc = Location(file_path, i, line.find(pattern))
                        current_vars[var] = loc
                        self.taint_graph.mark_as_source(loc, var)
                        

            # Check for sanitizers
            sanitizer = self.is_sanitizer(line)

            # Track data flow
            for var, source_loc in list(current_vars.items()):
                if var in line and source_loc.line != i:
                    target_var = self._extract_variable(line)
                    if target_var:
                        target_loc = Location(file_path, i, 0)
                        self.taint_graph.add_edge(
                            source_loc,
                            target_loc,
                            var,
                            target_var,
                            "assignment",
                            sanitized=sanitizer is not None,
                        )
                        current_vars[target_var] = target_loc

    def _extract_variable(self, line: str) -> Optional[str]:
        """Extract variable name from a line of code."""
        # Simplified extraction - in practice use proper parsing
        line = line.strip()

        # Handle common patterns
        if "=" in line and not line.startswith("if ") and not line.startswith("while "):
            parts = line.split("=", 1)
            if len(parts) == 2:
                var_part = parts[0].strip()
                # Remove type declarations for statically typed languages
                var_part = var_part.split()[-1] if " " in var_part else var_part
                return var_part.strip()

        # Handle Spring annotation-style parameter declarations
        # e.g., @PathVariable String id or @RequestParam String name
        import re
        annotation_pattern = r'@\w+\s+\w+\s+(\w+)'
        match = re.search(annotation_pattern, line)
        if match:
            return match.group(1)

        return None

    def get_taint_graph(self) -> TaintGraph:
        """Get the built taint graph."""
        return self.taint_graph

    def clear(self) -> None:
        """Clear the taint graph."""
        self.taint_graph = TaintGraph()
