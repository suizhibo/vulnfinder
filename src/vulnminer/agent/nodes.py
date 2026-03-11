"""Workflow nodes for the VulnMiner agent."""

import asyncio
import logging
from typing import Any

from vulnminer.agent.state import (
    AgentState,
    WorkflowState,
    Finding,
    TaintFinding,
    ControlFinding,
    ConfigFinding,
)
from vulnminer.analysis.taint import TaintAnalyzer
from vulnminer.knowledge.sinks import SinkDatabase
from vulnminer.knowledge.sources import SourceDatabase

logger = logging.getLogger(__name__)


class NodeExecutor:
    """Base class for workflow node executors."""

    def __init__(self, lsp_client=None, llm=None):
        self.lsp_client = lsp_client
        self.llm = llm
        self.sink_db = SinkDatabase()
        self.source_db = SourceDatabase()

    async def execute(self, state: AgentState) -> AgentState:
        """Execute the node logic."""
        raise NotImplementedError


class DiscoverNode(NodeExecutor):
    """Discovery node - finds potential vulnerability sinks."""

    async def execute(self, state: AgentState) -> AgentState:
        """Discover sinks in the codebase."""
        logger.info(f"Starting discovery phase for {state.language} project")

        # Load sinks for the target language
        sinks = self.sink_db.get_sinks_for_language(state.language)

        discovered = []
        for sink in sinks:
            # Search for sink patterns in the codebase
            if self.lsp_client:
                locations = await self._search_sink_pattern(sink)
                for loc in locations:
                    discovered.append({
                        "sink": sink,
                        "location": loc,
                        "type": sink.vuln_type,
                    })
            else:
                # Fallback: use simple pattern matching
                locations = await self._pattern_search(sink, state.project_path)
                discovered.extend(locations)

        state.discovered_sinks = discovered
        state.current_state = WorkflowState.ANALYZE

        logger.info(f"Discovered {len(discovered)} potential sinks")
        return state

    async def _search_sink_pattern(self, sink) -> list[dict]:
        """Search for sink pattern using LSP."""
        # TODO: Implement LSP-based symbol search
        return []

    async def _pattern_search(self, sink, project_path: str) -> list[dict]:
        """Fallback pattern-based search."""
        import os
        import re

        results = []

        # Build search pattern from sink
        if sink.pattern:
            search_pattern = re.compile(sink.pattern)
        else:
            # Use method name for matching
            search_pattern = re.compile(re.escape(sink.method))

        for root, _, files in os.walk(project_path):
            for file in files:
                if file.endswith(f".{sink.language}"):
                    filepath = os.path.join(root, file)
                    try:
                        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                            for match in search_pattern.finditer(content):
                                line = content[:match.start()].count("\n") + 1
                                results.append({
                                    "sink": sink,
                                    "location": {
                                        "file_path": filepath,
                                        "line": line,
                                        "column": match.start(),
                                    },
                                    "type": sink.vuln_type,
                                })
                    except Exception as e:
                        logger.warning(f"Error reading {filepath}: {e}")

        return results


class AnalyzeNode(NodeExecutor):
    """Analysis node - performs taint analysis."""

    async def execute(self, state: AgentState) -> AgentState:
        """Analyze discovered sinks for taint vulnerabilities."""
        logger.info("Starting analysis phase")

        if not state.discovered_sinks:
            logger.info("No sinks to analyze")
            state.current_state = WorkflowState.REPORT
            return state

        findings = []

        for sink_info in state.discovered_sinks:
            try:
                # Create a new analyzer for each sink to avoid state issues
                analyzer = TaintAnalyzer(self.lsp_client, language=state.language)

                # Perform taint analysis
                try:
                    taint_path = await analyzer.analyze_flow(sink_info)
                except Exception as e:
                    logger.debug(f"Error in analyze_flow: {e}")
                    taint_path = None

                if taint_path and taint_path.is_tainted:
                    finding = TaintFinding(
                        id=f"VULN-{len(findings)+1:04d}",
                        type=sink_info["type"],
                        severity=sink_info["sink"].severity,
                        location=sink_info["location"],
                        source=taint_path.source,
                        sink=sink_info["location"],
                        taint_path=taint_path.path,
                        sanitized=taint_path.sanitized,
                        description=f"Potential {sink_info['type']} vulnerability detected",
                        confidence=taint_path.confidence,
                    )
                    findings.append(finding)
                    logger.info(f"Found {finding.type} at {finding.location}")
                else:
                    logger.debug(f"Skipping finding - is_tainted={taint_path.is_tainted if taint_path else 'None'}")

            except Exception as e:
                import traceback
                logger.error(f"Error analyzing sink: {e}")
                logger.error(traceback.format_exc())

        state.findings.extend(findings)
        state.current_state = WorkflowState.VALIDATE

        logger.info(f"Analysis complete: {len(findings)} potential findings")
        return state


class ValidateNode(NodeExecutor):
    """Validation node - verifies vulnerability findings."""

    async def execute(self, state: AgentState) -> AgentState:
        """Validate findings to reduce false positives."""
        logger.info("Starting validation phase")

        validated = []

        for finding in state.findings:
            try:
                # Validate the finding
                is_valid = await self._validate_finding(finding, state)

                if is_valid:
                    validated.append(finding)
                    logger.info(f"Validated {finding.type} at {finding.location}")
                else:
                    logger.info(f"Filtered out false positive: {finding.type}")

            except Exception as e:
                logger.error(f"Error validating finding: {e}")
                # Keep finding if validation fails
                validated.append(finding)

        state.findings = validated
        state.current_state = WorkflowState.REPORT

        logger.info(f"Validation complete: {len(validated)} confirmed findings")
        return state

    async def _validate_finding(self, finding: Finding, state: AgentState) -> bool:
        """Validate a single finding."""
        # Check if tainted path exists
        if isinstance(finding, TaintFinding):
            # If marked as sanitized, it's likely a false positive
            if finding.sanitized:
                return False

            # Check for validation/sanitization in code
            if self.lsp_client and finding.taint_path:
                sanitized = await self._check_sanitization(finding)
                if sanitized:
                    return False

        return True

    async def _check_sanitization(self, finding: TaintFinding) -> bool:
        """Check if there's sanitization along the taint path."""
        # TODO: Implement detailed sanitization check
        # Look for validation functions, encoding, etc.
        return False


class ReportNode(NodeExecutor):
    """Report node - generates final vulnerability report."""

    async def execute(self, state: AgentState) -> AgentState:
        """Generate the final report."""
        logger.info("Generating final report")

        # Count by severity
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in state.findings:
            severity = finding.severity.lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        logger.info(f"Findings by severity: {severity_counts}")

        state.current_state = WorkflowState.END
        return state


# Node function wrappers for LangGraph

async def discover_node(state: AgentState, **kwargs) -> dict[str, Any]:
    """Discovery node wrapper."""
    executor = DiscoverNode(
        lsp_client=kwargs.get("lsp_client"),
        llm=kwargs.get("llm"),
    )
    new_state = await executor.execute(state)
    return new_state.to_dict()


async def analyze_node(state: AgentState, **kwargs) -> dict[str, Any]:
    """Analysis node wrapper."""
    executor = AnalyzeNode(
        lsp_client=kwargs.get("lsp_client"),
        llm=kwargs.get("llm"),
    )
    new_state = await executor.execute(state)
    return new_state.to_dict()


async def validate_node(state: AgentState, **kwargs) -> dict[str, Any]:
    """Validation node wrapper."""
    executor = ValidateNode(
        lsp_client=kwargs.get("lsp_client"),
        llm=kwargs.get("llm"),
    )
    new_state = await executor.execute(state)
    return new_state.to_dict()


async def report_node(state: AgentState, **kwargs) -> dict[str, Any]:
    """Report node wrapper."""
    executor = ReportNode(
        lsp_client=kwargs.get("lsp_client"),
        llm=kwargs.get("llm"),
    )
    new_state = await executor.execute(state)
    return new_state.to_dict()
