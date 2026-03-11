"""VulnMiner - Intelligent Vulnerability Mining Agent."""

from vulnminer.agent.core import VulnMinerAgent
from vulnminer.analysis.taint import TaintAnalyzer, TaintPath, TaintGraph
from vulnminer.knowledge.sinks import Sink, SinkDatabase
from vulnminer.knowledge.sources import Source, SourceDatabase
from vulnminer.reporting.formatter import VulnerabilityReport

__version__ = "0.1.0"
__all__ = [
    "VulnMinerAgent",
    "VulnMiner",
    "TaintAnalyzer",
    "TaintPath",
    "TaintGraph",
    "Sink",
    "SinkDatabase",
    "Source",
    "SourceDatabase",
    "VulnerabilityReport",
]


class VulnMiner:
    """Main entry point for VulnMiner vulnerability scanner."""

    def __init__(
        self,
        language: str,
        lsp_server: str | None = None,
        model: str = "claude-3-opus-20240229",
        config: dict | None = None,
    ):
        """Initialize VulnMiner.

        Args:
            language: Target programming language (java, python, go, etc.)
            lsp_server: LSP server command or name
            model: LLM model name for LangChain agent
            config: Additional configuration options
        """
        self.language = language
        self.lsp_server = lsp_server
        self.model = model
        self.config = config or {}
        self._agent: VulnMinerAgent | None = None
        self._last_project_path: str = ""

    async def initialize(self) -> None:
        """Initialize the agent and LSP connections."""
        self._agent = VulnMinerAgent(
            language=self.language,
            lsp_server=self.lsp_server,
            model=self.model,
            config=self.config,
        )
        await self._agent.initialize()

    async def audit(
        self,
        project_path: str,
        target_vulns: list[str] | None = None,
    ) -> list:
        """Audit a project for vulnerabilities.

        Args:
            project_path: Path to the project directory
            target_vulns: Specific vulnerability types to check

        Returns:
            List of vulnerability findings
        """
        if self._agent is None:
            await self.initialize()
        self._last_project_path = project_path
        return await self._agent.audit(project_path, target_vulns=target_vulns)

    def generate_report(
        self,
        findings: list,
        format: str = "markdown",
        project_path: str = "",
    ) -> str:
        """Generate a vulnerability report.

        Args:
            findings: List of vulnerability findings
            format: Report format (markdown, json, html)
            project_path: Path to the audited project

        Returns:
            Formatted report string
        """
        from vulnminer.reporting.formatter import ReportFormatter

        formatter = ReportFormatter(format_type=format)
        return formatter.format(findings, project_path or self._last_project_path, self.language)

    async def close(self) -> None:
        """Clean up resources."""
        if self._agent:
            await self._agent.close()
