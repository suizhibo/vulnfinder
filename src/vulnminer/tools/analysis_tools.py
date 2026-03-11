"""Analysis tools for VulnMiner agent."""

from typing import Type, Optional, Any
from pydantic import BaseModel, Field

from langchain.tools import BaseTool

from vulnminer.analysis.taint import TaintAnalyzer
from vulnminer.analysis.callgraph import CallGraphBuilder
from vulnminer.analysis.patterns import PatternMatcher
from vulnminer.lsp.client import LSPClient


class TaintAnalysisInput(BaseModel):
    """Input for taint analysis."""

    file_path: str = Field(description="Path to the sink file")
    line: int = Field(description="Line number of the sink")
    variable: str = Field(description="Variable to track")


class TaintAnalysisTool(BaseTool):
    """Tool for performing taint analysis."""

    name: str = "taint_analysis"
    description: str = "Analyze data flow from sources to sinks for taint vulnerabilities"
    args_schema: Type[BaseModel] = TaintAnalysisInput

    def __init__(self, lsp_client: Optional[LSPClient] = None, language: str = "java"):
        super().__init__()
        self._lsp = lsp_client
        self._language = language

    def _run(
        self,
        file_path: str,
        line: int,
        variable: str,
    ) -> str:
        """Execute the tool."""
        try:
            import asyncio

            analyzer = TaintAnalyzer(self._lsp, self._language)
            sink_info = {
                "location": {"file_path": file_path, "line": line, "column": 0},
                "variable": variable,
            }

            result = asyncio.run(analyzer.analyze_flow(sink_info))

            if not result.is_tainted:
                return "No taint path found to this sink"

            output = [f"Taint path found (confidence: {result.confidence:.2f}):"]
            output.append(f"  Source: {result.source}")
            output.append(f"  Sink: {result.sink}")

            if result.sanitized:
                output.append("  Status: SANITIZED (vulnerability mitigated)")
            else:
                output.append("  Status: VULNERABLE")

            if result.path:
                output.append("  Path:")
                for step in result.path:
                    output.append(f"    -> {step.operation}: {step.variable}")

            return "\n".join(output)

        except Exception as e:
            return f"Error in taint analysis: {e}"

    async def _arun(self, *args, **kwargs) -> str:
        """Async execution not implemented."""
        return self._run(*args, **kwargs)


class CallGraphInput(BaseModel):
    """Input for call graph analysis."""

    project_path: str = Field(description="Path to the project")


class CallGraphTool(BaseTool):
    """Tool for building call graphs."""

    name: str = "call_graph"
    description: str = "Build a call graph for inter-procedural analysis"
    args_schema: Type[BaseModel] = CallGraphInput

    def __init__(self, lsp_client: Optional[LSPClient] = None, language: str = "java"):
        super().__init__()
        self._lsp = lsp_client
        self._language = language

    def _run(self, project_path: str) -> str:
        """Execute the tool."""
        try:
            import asyncio

            builder = CallGraphBuilder(self._lsp, self._language)
            graph = asyncio.run(builder.build_from_project(project_path))

            functions = graph.get_all_functions()
            entry_points = graph.get_entry_points()
            sinks = graph.get_sinks()

            output = [
                f"Call Graph Summary:",
                f"  Total functions: {len(functions)}",
                f"  Entry points: {len(entry_points)}",
                f"  Sinks: {len(sinks)}",
                f"  Call relationships: {graph.graph.number_of_edges()}",
                "",
                "Entry Points:",
            ]

            for ep in entry_points[:10]:
                output.append(f"  - {ep.name} at {ep.location.get('file_path', 'unknown')}:{ep.location.get('line', 0)}")

            return "\n".join(output)

        except Exception as e:
            return f"Error building call graph: {e}"

    async def _arun(self, *args, **kwargs) -> str:
        """Async execution not implemented."""
        return self._run(*args, **kwargs)


class PatternMatchInput(BaseModel):
    """Input for pattern matching."""

    code: str = Field(description="Code snippet to analyze")
    language: str = Field(description="Programming language")


class PatternMatchTool(BaseTool):
    """Tool for matching vulnerability patterns."""

    name: str = "pattern_match"
    description: str = "Match code against known vulnerability patterns"
    args_schema: Type[BaseModel] = PatternMatchInput

    def __init__(self):
        super().__init__()
        self._matcher = PatternMatcher()

    def _run(self, code: str, language: str) -> str:
        """Execute the tool."""
        try:
            patterns = self._matcher.match_code(code, language)

            if not patterns:
                return "No vulnerability patterns matched"

            output = ["Matched patterns:"]
            for pattern in patterns:
                output.append(f"  - {pattern.name} ({pattern.severity})")
                output.append(f"    Description: {pattern.description}")
                output.append(f"    CWE: {pattern.cwe_id or 'N/A'}")
                output.append("")

            return "\n".join(output)

        except Exception as e:
            return f"Error matching patterns: {e}"

    async def _arun(self, *args, **kwargs) -> str:
        """Async execution not implemented."""
        return self._run(*args, **kwargs)
