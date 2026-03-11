"""State definitions for the VulnMiner agent workflow."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class WorkflowState(Enum):
    """Workflow execution states."""

    DISCOVER = "discover"
    ANALYZE = "analyze"
    VALIDATE = "validate"
    REPORT = "report"
    END = "end"


@dataclass
class Location:
    """Code location reference."""

    file_path: str
    line: int
    column: int = 0
    end_line: int | None = None
    end_column: int | None = None

    def __str__(self) -> str:
        return f"{self.file_path}:{self.line}:{self.column}"


@dataclass
class Finding:
    """Base vulnerability finding."""

    id: str
    type: str
    severity: str
    location: Location
    description: str = ""
    confidence: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class TaintFinding(Finding):
    """Taint analysis vulnerability finding."""

    source: Location | None = None
    sink: Location | None = None
    taint_path: list[Location] = field(default_factory=list)
    sanitized: bool = False


@dataclass
class ControlFinding(Finding):
    """Control flow vulnerability finding."""

    controller: str = ""
    missing_controls: list[str] = field(default_factory=list)


@dataclass
class ConfigFinding(Finding):
    """Configuration vulnerability finding."""

    config_file: str = ""
    config_key: str = ""
    insecure_value: str = ""


@dataclass
class AgentState:
    """Agent workflow state."""

    # Input
    project_path: str = ""
    language: str = ""
    target_vulns: list[str] = field(default_factory=list)

    # Workflow state
    current_state: WorkflowState = WorkflowState.DISCOVER
    iteration: int = 0
    max_iterations: int = 10

    # Results
    findings: list[Finding] = field(default_factory=list)
    current_finding: Finding | None = None

    # Analysis context
    discovered_sinks: list[dict] = field(default_factory=list)
    analyzed_paths: list[list[Location]] = field(default_factory=list)

    # LSP context
    lsp_initialized: bool = False
    symbol_cache: dict[str, Any] = field(default_factory=dict)

    # Memory
    memory: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert state to dictionary."""
        return {
            "project_path": self.project_path,
            "language": self.language,
            "target_vulns": self.target_vulns,
            "current_state": self.current_state.value,
            "iteration": self.iteration,
            "findings_count": len(self.findings),
            "discovered_sinks_count": len(self.discovered_sinks),
        }
