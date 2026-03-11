"""Control Flow Graph (CFG) builder for path-sensitive analysis."""

import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from enum import Enum, auto
from collections import defaultdict

import networkx as nx

logger = logging.getLogger(__name__)


class NodeType(Enum):
    """Types of CFG nodes."""

    ENTRY = auto()
    EXIT = auto()
    BASIC_BLOCK = auto()
    CONDITION = auto()
    LOOP = auto()
    RETURN = auto()
    CALL = auto()


class EdgeType(Enum):
    """Types of CFG edges."""

    NORMAL = auto()
    TRUE_BRANCH = auto()
    FALSE_BRANCH = auto()
    EXCEPTION = auto()


@dataclass
class CFGNode:
    """Node in a Control Flow Graph."""

    id: str
    node_type: NodeType
    line_start: int
    line_end: int
    code: str = ""
    statements: list[str] = field(default_factory=list)
    is_sanitized: bool = False

    def __hash__(self) -> int:
        return hash(self.id)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CFGNode):
            return False
        return self.id == other.id


@dataclass
class CFGEdge:
    """Edge in a Control Flow Graph."""

    source: CFGNode
    target: CFGNode
    edge_type: EdgeType = EdgeType.NORMAL
    condition: Optional[str] = None


class ControlFlowGraph:
    """Control Flow Graph for a function or method."""

    def __init__(self, function_name: str = ""):
        self.function_name = function_name
        self.graph = nx.DiGraph()
        self.entry: Optional[CFGNode] = None
        self.exit: Optional[CFGNode] = None
        self._node_map: dict[str, CFGNode] = {}

    def add_node(self, node: CFGNode) -> None:
        """Add a node to the graph."""
        self.graph.add_node(node.id, data=node)
        self._node_map[node.id] = node

        if node.node_type == NodeType.ENTRY:
            self.entry = node
        elif node.node_type == NodeType.EXIT:
            self.exit = node

    def add_edge(self, edge: CFGEdge) -> None:
        """Add an edge to the graph."""
        if edge.source.id not in self._node_map:
            self.add_node(edge.source)
        if edge.target.id not in self._node_map:
            self.add_node(edge.target)

        self.graph.add_edge(
            edge.source.id,
            edge.target.id,
            type=edge.edge_type,
            condition=edge.condition,
        )

    def get_successors(self, node: CFGNode) -> list[CFGNode]:
        """Get successor nodes."""
        if node.id not in self.graph:
            return []
        return [self._node_map[succ] for succ in self.graph.successors(node.id)]

    def get_predecessors(self, node: CFGNode) -> list[CFGNode]:
        """Get predecessor nodes."""
        if node.id not in self.graph:
            return []
        return [self._node_map[pred] for pred in self.graph.predecessors(node.id)]

    def find_all_paths(
        self,
        start: Optional[CFGNode] = None,
        end: Optional[CFGNode] = None,
        max_depth: int = 50,
    ) -> list[list[CFGNode]]:
        """Find all paths from start to end."""
        start_id = (start or self.entry).id if (start or self.entry) else None
        end_id = (end or self.exit).id if (end or self.exit) else None

        if not start_id or not end_id:
            return []

        try:
            paths = list(
                nx.all_simple_paths(self.graph, start_id, end_id, cutoff=max_depth)
            )
            return [[self._node_map[node_id] for node_id in path] for path in paths]
        except nx.NetworkXNoPath:
            return []

    def analyze_path_conditions(self, path: list[CFGNode]) -> list[str]:
        """Extract conditions along a path."""
        conditions = []

        for i in range(len(path) - 1):
            current = path[i]
            next_node = path[i + 1]

            edge_data = self.graph.get_edge_data(current.id, next_node.id)
            if edge_data and edge_data.get("condition"):
                conditions.append(edge_data["condition"])

        return conditions

    def find_sanitization_points(self) -> list[CFGNode]:
        """Find nodes where sanitization occurs."""
        sanitized = []

        for node in self._node_map.values():
            if node.is_sanitized:
                sanitized.append(node)

        return sanitized

    def get_dominators(self) -> dict[str, set[str]]:
        """Compute immediate dominators for each node."""
        if not self.entry:
            return {}

        try:
            dom = nx.immediate_dominators(self.graph, self.entry.id)
            return {k: {v} if v else set() for k, v in dom.items()}
        except nx.NetworkXError:
            return {}

    def to_dict(self) -> dict[str, Any]:
        """Convert CFG to dictionary."""
        return {
            "function_name": self.function_name,
            "nodes": [
                {
                    "id": node.id,
                    "type": node.node_type.name,
                    "line_start": node.line_start,
                    "line_end": node.line_end,
                    "code": node.code,
                    "is_sanitized": node.is_sanitized,
                }
                for node in self._node_map.values()
            ],
            "edges": [
                {
                    "source": src,
                    "target": dst,
                    "type": data.get("type", EdgeType.NORMAL).name,
                    "condition": data.get("condition"),
                }
                for src, dst, data in self.graph.edges(data=True)
            ],
        }


class CFGBuilder:
    """Builder for constructing Control Flow Graphs."""

    # Patterns for detecting control flow structures
    CONDITION_PATTERNS = {
        "java": ["if (", "while (", "for (", "switch ("],
        "python": ["if ", "while ", "for ", "elif ", "match ", "with "],
        "go": ["if ", "for ", "switch ", "select "],
        "javascript": ["if (", "while (", "for (", "switch ("],
        "php": ["if (", "while (", "for (", "foreach (", "switch ("],
    }

    RETURN_PATTERNS = {
        "java": ["return ", "throw "],
        "python": ["return ", "raise ", "yield "],
        "go": ["return ", "panic("],
        "javascript": ["return ", "throw "],
        "php": ["return ", "throw "],
    }

    def __init__(self, language: str = "java"):
        self.language = language
        self._condition_patterns = self.CONDITION_PATTERNS.get(language, [])
        self._return_patterns = self.RETURN_PATTERNS.get(language, [])
        self._node_counter = 0

    def _get_next_id(self) -> str:
        """Generate unique node ID."""
        self._node_counter += 1
        return f"node_{self._node_counter}"

    def build_from_function(
        self,
        function_code: str,
        function_name: str = "",
    ) -> ControlFlowGraph:
        """Build CFG from function code.

        Args:
            function_code: Source code of the function
            function_name: Name of the function

        Returns:
            ControlFlowGraph
        """
        cfg = ControlFlowGraph(function_name)
        lines = function_code.split("\n")

        # Create entry node
        entry = CFGNode(
            id=self._get_next_id(),
            node_type=NodeType.ENTRY,
            line_start=1,
            line_end=1,
            code="// entry",
        )
        cfg.add_node(entry)

        # Parse and build CFG
        current_block: list[str] = []
        current_start = 1
        last_node = entry

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            # Check for control flow structures
            if self._is_condition(stripped):
                # Finish current block
                if current_block:
                    block_node = CFGNode(
                        id=self._get_next_id(),
                        node_type=NodeType.BASIC_BLOCK,
                        line_start=current_start,
                        line_end=i - 1,
                        code="\n".join(current_block),
                        statements=current_block,
                    )
                    cfg.add_node(block_node)
                    cfg.add_edge(CFGEdge(last_node, block_node))
                    last_node = block_node
                    current_block = []

                # Create condition node
                condition_node = CFGNode(
                    id=self._get_next_id(),
                    node_type=NodeType.CONDITION,
                    line_start=i,
                    line_end=i,
                    code=stripped,
                )
                cfg.add_node(condition_node)
                cfg.add_edge(
                    CFGEdge(
                        last_node,
                        condition_node,
                        edge_type=EdgeType.NORMAL,
                    )
                )
                last_node = condition_node
                current_start = i + 1

            # Check for return statements
            elif self._is_return(stripped):
                current_block.append(stripped)

                block_node = CFGNode(
                    id=self._get_next_id(),
                    node_type=NodeType.BASIC_BLOCK,
                    line_start=current_start,
                    line_end=i,
                    code="\n".join(current_block),
                    statements=current_block,
                )
                cfg.add_node(block_node)
                cfg.add_edge(CFGEdge(last_node, block_node))

                return_node = CFGNode(
                    id=self._get_next_id(),
                    node_type=NodeType.RETURN,
                    line_start=i,
                    line_end=i,
                    code=stripped,
                )
                cfg.add_node(return_node)
                cfg.add_edge(CFGEdge(block_node, return_node))

                current_block = []
                current_start = i + 1

            else:
                current_block.append(stripped)

        # Add final block
        if current_block:
            block_node = CFGNode(
                id=self._get_next_id(),
                node_type=NodeType.BASIC_BLOCK,
                line_start=current_start,
                line_end=len(lines),
                code="\n".join(current_block),
                statements=current_block,
            )
            cfg.add_node(block_node)
            cfg.add_edge(CFGEdge(last_node, block_node))
            last_node = block_node

        # Create exit node
        exit_node = CFGNode(
            id=self._get_next_id(),
            node_type=NodeType.EXIT,
            line_start=len(lines),
            line_end=len(lines),
            code="// exit",
        )
        cfg.add_node(exit_node)
        cfg.add_edge(CFGEdge(last_node, exit_node))

        return cfg

    def _is_condition(self, line: str) -> bool:
        """Check if line is a condition statement."""
        for pattern in self._condition_patterns:
            if pattern in line:
                return True
        return False

    def _is_return(self, line: str) -> bool:
        """Check if line is a return statement."""
        for pattern in self._return_patterns:
            if pattern in line:
                return True
        return False

    def find_taint_paths_with_sanitization(
        self,
        cfg: ControlFlowGraph,
        source_line: int,
        sink_line: int,
    ) -> list[list[CFGNode]]:
        """Find paths from source to sink, noting sanitization points.

        Args:
            cfg: ControlFlowGraph
            source_line: Line number of taint source
            sink_line: Line number of taint sink

        Returns:
            List of paths (each path is a list of nodes)
        """
        # Find nodes containing source and sink
        source_nodes = [
            node for node in cfg._node_map.values()
            if node.line_start <= source_line <= node.line_end
        ]
        sink_nodes = [
            node for node in cfg._node_map.values()
            if node.line_start <= sink_line <= node.line_end
        ]

        paths = []
        for source in source_nodes:
            for sink in sink_nodes:
                node_paths = cfg.find_all_paths(source, sink)
                paths.extend(node_paths)

        return paths

    def check_path_sanitization(
        self,
        cfg: ControlFlowGraph,
        path: list[CFGNode],
        sanitizer_patterns: list[str],
    ) -> tuple[bool, list[CFGNode]]:
        """Check if a path contains sanitization.

        Args:
            cfg: ControlFlowGraph
            path: List of nodes to check
            sanitizer_patterns: List of sanitizer function names

        Returns:
            Tuple of (is_sanitized, sanitization_nodes)
        """
        sanitized_nodes = []

        for node in path:
            for pattern in sanitizer_patterns:
                if pattern in node.code:
                    node.is_sanitized = True
                    sanitized_nodes.append(node)

        return len(sanitized_nodes) > 0, sanitized_nodes
