"""Core VulnMiner Agent using LangChain and LangGraph."""

import asyncio
import logging
from typing import Any, Optional

from langgraph.graph import StateGraph, END

from vulnminer.agent.state import AgentState, WorkflowState, Finding
from vulnminer.agent.nodes import (
    DiscoverNode,
    AnalyzeNode,
    ValidateNode,
    ReportNode,
)
from vulnminer.lsp.client import LSPClientManager
from vulnminer.knowledge.sinks import SinkDatabase

logger = logging.getLogger(__name__)


class VulnMinerAgent:
    """Main VulnMiner agent orchestrating vulnerability detection."""

    def __init__(
        self,
        language: str,
        lsp_server: str | None = None,
        model: str = "claude-3-opus-20240229",
        config: dict | None = None,
    ):
        """Initialize the VulnMiner agent.

        Args:
            language: Target programming language
            lsp_server: LSP server command or name
            model: LLM model name
            config: Additional configuration
        """
        self.language = language
        self.lsp_server = lsp_server
        self.model = model
        self.config = config or {}

        # Initialize components
        self.lsp_manager: Optional[LSPClientManager] = None
        self.lsp_client = None
        self.sink_db = SinkDatabase()
        self.workflow = None

        # State
        self._initialized = False
        self._findings: list[Finding] = []

    async def initialize(self) -> None:
        """Initialize the agent and its components."""
        if self._initialized:
            return

        logger.info(f"Initializing VulnMiner agent for {self.language}")

        # Initialize LSP client if server is specified
        if self.lsp_server:
            self.lsp_manager = LSPClientManager()
            self.lsp_client = await self.lsp_manager.start_server(
                self.language,
                self.lsp_server,
            )

        # Build the workflow
        self._build_workflow()

        self._initialized = True
        logger.info("VulnMiner agent initialized")

    def _build_workflow(self) -> None:
        """Build the LangGraph workflow."""
        # Define the workflow graph
        workflow = StateGraph(AgentState)

        # Add nodes
        workflow.add_node("discover", self._discover_wrapper)
        workflow.add_node("analyze", self._analyze_wrapper)
        workflow.add_node("validate", self._validate_wrapper)
        workflow.add_node("report", self._report_wrapper)

        # Define edges
        workflow.set_entry_point("discover")

        workflow.add_conditional_edges(
            "discover",
            self._should_analyze,
            {
                "analyze": "analyze",
                "report": "report",
            }
        )

        workflow.add_edge("analyze", "validate")

        workflow.add_conditional_edges(
            "validate",
            self._should_report,
            {
                "validate": "validate",
                "report": "report",
            }
        )

        workflow.add_edge("report", END)

        # Compile workflow (without checkpointing for simpler execution)
        self.workflow = workflow.compile()

    async def _discover_wrapper(self, state: AgentState) -> AgentState:
        """Async wrapper for discover node."""
        executor = DiscoverNode(
            lsp_client=self.lsp_client,
            llm=None,
        )
        return await executor.execute(state)

    async def _analyze_wrapper(self, state: AgentState) -> AgentState:
        """Async wrapper for analyze node."""
        executor = AnalyzeNode(
            lsp_client=self.lsp_client,
            llm=None,
        )
        return await executor.execute(state)

    async def _validate_wrapper(self, state: AgentState) -> AgentState:
        """Async wrapper for validate node."""
        executor = ValidateNode(
            lsp_client=self.lsp_client,
            llm=None,
        )
        return await executor.execute(state)

    async def _report_wrapper(self, state: AgentState) -> AgentState:
        """Async wrapper for report node."""
        executor = ReportNode(
            lsp_client=self.lsp_client,
            llm=None,
        )
        return await executor.execute(state)

    def _should_analyze(self, state: AgentState) -> str:
        """Determine if analysis should proceed."""
        if state.iteration >= state.max_iterations:
            return "report"
        if not state.discovered_sinks:
            return "report"
        return "analyze"

    def _should_report(self, state: AgentState) -> str:
        """Determine if we should proceed to report."""
        if state.iteration >= state.max_iterations:
            return "report"
        return "report"

    async def audit(
        self,
        project_path: str,
        target_vulns: list[str] | None = None,
    ) -> list[Finding]:
        """Run the vulnerability audit workflow.

        Args:
            project_path: Path to the project directory
            target_vulns: Specific vulnerability types to check

        Returns:
            List of vulnerability findings
        """
        if not self._initialized:
            await self.initialize()

        logger.info(f"Starting audit of {project_path}")

        # Initialize state
        initial_state = AgentState(
            project_path=project_path,
            language=self.language,
            target_vulns=target_vulns or [],
            current_state=WorkflowState.DISCOVER,
        )

        # Run the workflow (using sequential execution for async compatibility)
        self._findings = await self._run_sequential(initial_state)

        logger.info(f"Audit complete. Found {len(self._findings)} vulnerabilities")
        return self._findings

    async def _run_sequential(self, state: AgentState) -> list[Finding]:
        """Run workflow nodes sequentially without LangGraph."""
        # Discover
        discover = DiscoverNode(self.lsp_client)
        state = await discover.execute(state)

        # Analyze
        if state.discovered_sinks:
            analyze = AnalyzeNode(self.lsp_client)
            state = await analyze.execute(state)

        # Validate
        if state.findings:
            validate = ValidateNode(self.lsp_client)
            state = await validate.execute(state)

        # Report
        report = ReportNode(self.lsp_client)
        state = await report.execute(state)

        return state.findings

    async def audit_sink_driven(
        self,
        project_path: str,
    ) -> list[Finding]:
        """Run sink-driven vulnerability audit.

        This method focuses on finding injection-type vulnerabilities
        by searching for dangerous sinks and performing taint analysis.

        Args:
            project_path: Path to the project directory

        Returns:
            List of vulnerability findings
        """
        logger.info("Starting sink-driven audit")

        # Run the main audit (which is sink-driven by default)
        return await self.audit(project_path)

    async def audit_control_driven(
        self,
        project_path: str,
    ) -> list[Finding]:
        """Run control-driven vulnerability audit.

        This method focuses on finding authorization and business logic
        vulnerabilities by analyzing controllers and security controls.

        Args:
            project_path: Path to the project directory

        Returns:
            List of vulnerability findings
        """
        logger.info("Starting control-driven audit")

        findings = []

        # Find controllers/entry points
        controllers = await self._find_controllers(project_path)

        for controller in controllers:
            # Check authentication
            if not await self._has_authentication(controller):
                findings.append(Finding(
                    id=f"CTRL-{len(findings)+1:04d}",
                    type="missing_authentication",
                    severity="high",
                    location=controller,
                    description=f"Controller {controller} lacks authentication",
                ))

            # Check authorization
            if not await self._has_authorization(controller):
                findings.append(Finding(
                    id=f"CTRL-{len(findings)+1:04d}",
                    type="missing_authorization",
                    severity="high",
                    location=controller,
                    description=f"Controller {controller} lacks authorization",
                ))

        return findings

    async def audit_config_driven(
        self,
        project_path: str,
    ) -> list[Finding]:
        """Run config-driven vulnerability audit.

        This method focuses on finding configuration vulnerabilities
        including hardcoded secrets, insecure configs, and vulnerable dependencies.

        Args:
            project_path: Path to the project directory

        Returns:
            List of vulnerability findings
        """
        logger.info("Starting config-driven audit")

        findings = []

        # Scan for hardcoded secrets
        secrets = await self._scan_secrets(project_path)
        findings.extend(secrets)

        # Check insecure configurations
        configs = await self._scan_configs(project_path)
        findings.extend(configs)

        # Check dependencies
        deps = await self._scan_dependencies(project_path)
        findings.extend(deps)

        return findings

    async def _find_controllers(self, project_path: str) -> list[str]:
        """Find controller/entry point files."""
        # TODO: Implement controller detection
        return []

    async def _has_authentication(self, controller: str) -> bool:
        """Check if controller has authentication."""
        # TODO: Implement authentication check
        return False

    async def _has_authorization(self, controller: str) -> bool:
        """Check if controller has authorization."""
        # TODO: Implement authorization check
        return False

    async def _scan_secrets(self, project_path: str) -> list[Finding]:
        """Scan for hardcoded secrets."""
        # TODO: Implement secret scanning
        return []

    async def _scan_configs(self, project_path: str) -> list[Finding]:
        """Scan for insecure configurations."""
        # TODO: Implement config scanning
        return []

    async def _scan_dependencies(self, project_path: str) -> list[Finding]:
        """Scan for vulnerable dependencies."""
        # TODO: Implement dependency scanning
        return []

    async def close(self) -> None:
        """Clean up resources."""
        if self.lsp_manager:
            await self.lsp_manager.shutdown()
            self.lsp_manager = None
            self.lsp_client = None

        self._initialized = False
        logger.info("VulnMiner agent closed")
