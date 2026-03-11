"""Call graph construction for inter-procedural analysis."""

import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from collections import defaultdict

import networkx as nx

from vulnminer.lsp.client import LSPClient
from vulnminer.lsp.symbols import SymbolResolver, SymbolInfo

logger = logging.getLogger(__name__)


@dataclass
class FunctionNode:
    """Node representing a function/method in the call graph."""

    name: str
    signature: str
    location: dict[str, Any]
    language: str
    is_entry_point: bool = False
    is_sink: bool = False
    parameters: list[str] = field(default_factory=list)
    return_type: Optional[str] = None

    def __hash__(self) -> int:
        return hash(self.name + str(self.location))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FunctionNode):
            return False
        return self.name == other.name and self.location == other.location


@dataclass
class CallEdge:
    """Edge representing a call relationship."""

    caller: FunctionNode
    callee: FunctionNode
    call_site: dict[str, Any]
    arguments: list[str] = field(default_factory=list)
    is_dynamic: bool = False  # For virtual/dynamic calls


class CallGraph:
    """Call graph for inter-procedural analysis."""

    def __init__(self):
        self.graph = nx.DiGraph()
        self.entry_points: set[str] = set()
        self.sinks: set[str] = set()
        self._node_map: dict[str, FunctionNode] = {}

    def add_function(self, func: FunctionNode) -> None:
        """Add a function node to the graph."""
        node_id = self._get_node_id(func)
        self.graph.add_node(node_id, data=func)
        self._node_map[node_id] = func

        if func.is_entry_point:
            self.entry_points.add(node_id)
        if func.is_sink:
            self.sinks.add(node_id)

    def add_call(self, edge: CallEdge) -> None:
        """Add a call edge to the graph."""
        caller_id = self._get_node_id(edge.caller)
        callee_id = self._get_node_id(edge.callee)

        # Add nodes if they don't exist
        if caller_id not in self.graph:
            self.add_function(edge.caller)
        if callee_id not in self.graph:
            self.add_function(edge.callee)

        # Add edge with call information
        self.graph.add_edge(caller_id, callee_id, data=edge)

    def _get_node_id(self, func: FunctionNode) -> str:
        """Get unique identifier for a function."""
        loc = func.location
        return f"{func.name}@{loc.get('uri', loc.get('file_path', 'unknown'))}:{loc.get('line', 0)}"

    def get_callers(self, func: FunctionNode) -> list[FunctionNode]:
        """Get all functions that call this function."""
        node_id = self._get_node_id(func)
        if node_id not in self.graph:
            return []
        return [self._node_map[pred] for pred in self.graph.predecessors(node_id)]

    def get_callees(self, func: FunctionNode) -> list[FunctionNode]:
        """Get all functions called by this function."""
        node_id = self._get_node_id(func)
        if node_id not in self.graph:
            return []
        return [self._node_map[succ] for succ in self.graph.successors(node_id)]

    def find_paths(
        self,
        source: FunctionNode,
        target: FunctionNode,
        max_depth: int = 10,
    ) -> list[list[FunctionNode]]:
        """Find all paths from source to target function."""
        source_id = self._get_node_id(source)
        target_id = self._get_node_id(target)

        try:
            paths = list(
                nx.all_simple_paths(
                    self.graph, source_id, target_id, cutoff=max_depth
                )
            )
            return [
                [self._node_map[node_id] for node_id in path] for path in paths
            ]
        except nx.NetworkXNoPath:
            return []

    def get_entry_points(self) -> list[FunctionNode]:
        """Get all entry point functions."""
        return [self._node_map[node_id] for node_id in self.entry_points]

    def get_sinks(self) -> list[FunctionNode]:
        """Get all sink functions."""
        return [self._node_map[node_id] for node_id in self.sinks]

    def get_all_functions(self) -> list[FunctionNode]:
        """Get all functions in the graph."""
        return list(self._node_map.values())

    def analyze_reachability(self, entry: FunctionNode) -> set[str]:
        """Analyze which functions are reachable from an entry point."""
        entry_id = self._get_node_id(entry)
        if entry_id not in self.graph:
            return set()
        return nx.descendants(self.graph, entry_id)

    def to_dict(self) -> dict[str, Any]:
        """Convert graph to dictionary representation."""
        return {
            "nodes": [
                {
                    "name": func.name,
                    "location": func.location,
                    "is_entry_point": func.is_entry_point,
                    "is_sink": func.is_sink,
                }
                for func in self._node_map.values()
            ],
            "edges": [
                {
                    "caller": edge.caller.name,
                    "callee": edge.callee.name,
                    "call_site": edge.call_site,
                }
                for _, _, edge_data in self.graph.edges(data=True)
                if (edge := edge_data.get("data"))
            ],
        }


class CallGraphBuilder:
    """Builder for constructing call graphs."""

    # Entry point patterns by framework/language
    ENTRY_PATTERNS = {
        "java": [
            "@RequestMapping",
            "@GetMapping",
            "@PostMapping",
            "@PutMapping",
            "@DeleteMapping",
            "@Controller",
            "@RestController",
            "public static void main",
            "doGet(",
            "doPost(",
        ],
        "python": [
            "@app.route",
            "@router.",
            "def handle_",
            "def on_",
            "if __name__ ==",
        ],
        "go": [
            "func main(",
            "http.HandleFunc",
            "gin.HandlerFunc",
            "echo.HandlerFunc",
        ],
        "javascript": [
            "app.get(",
            "app.post(",
            "app.put(",
            "app.delete(",
            "router.",
            "exports.handler",
            "module.exports",
        ],
        "php": [
            "public function __construct",
            "public function handle",
            "function handleRequest",
        ],
    }

    def __init__(self, lsp_client: Optional[LSPClient] = None, language: str = "java"):
        self.lsp = lsp_client
        self.language = language
        self.resolver = SymbolResolver(lsp_client) if lsp_client else None
        self.call_graph = CallGraph()
        self._entry_patterns = self.ENTRY_PATTERNS.get(language, [])

    async def build_from_project(self, project_path: str) -> CallGraph:
        """Build call graph from a project.

        Args:
            project_path: Path to the project

        Returns:
            Constructed CallGraph
        """
        logger.info(f"Building call graph for {project_path}")

        # Find all source files
        import os
        source_files = []
        for root, _, files in os.walk(project_path):
            for file in files:
                if self._is_source_file(file):
                    source_files.append(os.path.join(root, file))

        logger.info(f"Found {len(source_files)} source files")

        # Process each file
        for file_path in source_files:
            await self._process_file(file_path)

        # Build call relationships
        await self._resolve_calls()

        logger.info(
            f"Call graph built: {len(self.call_graph.get_all_functions())} functions, "
            f"{self.call_graph.graph.number_of_edges()} calls"
        )

        return self.call_graph

    def _is_source_file(self, filename: str) -> bool:
        """Check if file is a source file for the target language."""
        extensions = {
            "java": ".java",
            "python": ".py",
            "go": ".go",
            "javascript": ".js",
            "typescript": ".ts",
            "rust": ".rs",
            "php": ".php",
            "csharp": ".cs",
        }
        ext = extensions.get(self.language)
        return ext is not None and filename.endswith(ext)

    async def _process_file(self, file_path: str) -> None:
        """Process a single source file."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                lines = content.split("\n")

            # Parse file for function definitions
            functions = self._parse_functions(file_path, lines)

            for func in functions:
                self.call_graph.add_function(func)

        except Exception as e:
            logger.error(f"Error processing {file_path}: {e}")

    def _parse_functions(
        self,
        file_path: str,
        lines: list[str],
    ) -> list[FunctionNode]:
        """Parse function definitions from file."""
        functions = []

        for i, line in enumerate(lines, 1):
            func = self._parse_function_line(file_path, line, i)
            if func:
                # Check if it's an entry point
                for pattern in self._entry_patterns:
                    if pattern in line or pattern in lines[max(0, i-5):i]:
                        func.is_entry_point = True
                        break

                functions.append(func)

        return functions

    def _parse_function_line(
        self,
        file_path: str,
        line: str,
        line_number: int,
    ) -> Optional[FunctionNode]:
        """Parse a single line for function definition."""
        line = line.strip()

        # Language-specific parsing
        if self.language == "java":
            return self._parse_java_function(file_path, line, line_number)
        elif self.language == "python":
            return self._parse_python_function(file_path, line, line_number)
        elif self.language == "go":
            return self._parse_go_function(file_path, line, line_number)
        elif self.language == "javascript":
            return self._parse_javascript_function(file_path, line, line_number)

        return None

    def _parse_java_function(
        self,
        file_path: str,
        line: str,
        line_number: int,
    ) -> Optional[FunctionNode]:
        """Parse Java method definition."""
        import re
        pattern = r"(public|private|protected|static|\s)+[\w\<\>\[\]]+\s+(\w+)\s*\([^)]*\)"
        match = re.search(pattern, line)

        if match:
            return FunctionNode(
                name=match.group(2),
                signature=match.group(0),
                location={"file_path": file_path, "line": line_number, "uri": f"file://{file_path}"},
                language="java",
            )
        return None

    def _parse_python_function(
        self,
        file_path: str,
        line: str,
        line_number: int,
    ) -> Optional[FunctionNode]:
        """Parse Python function definition."""
        import re
        pattern = r"^def\s+(\w+)\s*\([^)]*\)"
        match = re.match(pattern, line)

        if match:
            return FunctionNode(
                name=match.group(1),
                signature=match.group(0),
                location={"file_path": file_path, "line": line_number, "uri": f"file://{file_path}"},
                language="python",
            )
        return None

    def _parse_go_function(
        self,
        file_path: str,
        line: str,
        line_number: int,
    ) -> Optional[FunctionNode]:
        """Parse Go function definition."""
        import re
        pattern = r"^func\s+(?:\([^)]+\)\s+)?(\w+)\s*\([^)]*\)"
        match = re.match(pattern, line)

        if match:
            return FunctionNode(
                name=match.group(1),
                signature=match.group(0),
                location={"file_path": file_path, "line": line_number, "uri": f"file://{file_path}"},
                language="go",
            )
        return None

    def _parse_javascript_function(
        self,
        file_path: str,
        line: str,
        line_number: int,
    ) -> Optional[FunctionNode]:
        """Parse JavaScript function definition."""
        import re
        patterns = [
            r"(?:async\s+)?function\s+(\w+)\s*\([^)]*\)",
            r"(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>",
            r"(\w+)\s*:\s*(?:async\s+)?\([^)]*\)\s*=>",
        ]

        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                return FunctionNode(
                    name=match.group(1),
                    signature=match.group(0),
                    location={"file_path": file_path, "line": line_number, "uri": f"file://{file_path}"},
                    language="javascript",
                )
        return None

    async def _resolve_calls(self) -> None:
        """Resolve call relationships using LSP."""
        if not self.resolver:
            return

        # For each function, find where it's called
        for func in self.call_graph.get_all_functions():
            loc = func.location
            uri = loc.get("uri", f"file://{loc.get('file_path', '')}")

            try:
                references = await self.resolver.find_references(
                    uri, loc.get("line", 1) - 1, 0
                )

                for ref in references:
                    # Create call edge
                    call_site = {
                        "uri": ref.get("uri"),
                        "range": ref.get("range"),
                    }

                    # Find caller function
                    caller = await self._find_containing_function(ref)
                    if caller:
                        edge = CallEdge(
                            caller=caller,
                            callee=func,
                            call_site=call_site,
                        )
                        self.call_graph.add_call(edge)

            except Exception as e:
                logger.error(f"Error resolving calls for {func.name}: {e}")

    async def _find_containing_function(
        self,
        location: dict[str, Any],
    ) -> Optional[FunctionNode]:
        """Find the function containing a location."""
        # This would use LSP document symbols to find the containing function
        # For now, return None (simplified implementation)
        return None

    def get_call_graph(self) -> CallGraph:
        """Get the built call graph."""
        return self.call_graph
