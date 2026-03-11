"""Report formatting for vulnerability findings."""

import json
import logging
from typing import Any, Optional
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

from vulnminer.agent.state import Finding, TaintFinding, ControlFinding, ConfigFinding

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityReport:
    """Structured vulnerability report."""

    title: str
    generated_at: str
    project_path: str
    language: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_findings(
        cls,
        findings: list[Finding],
        project_path: str,
        language: str,
    ) -> "VulnerabilityReport":
        """Create a report from findings."""
        # Calculate summary
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        type_counts: dict[str, int] = {}

        for finding in findings:
            severity = finding.severity.lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

            vuln_type = finding.type
            type_counts[vuln_type] = type_counts.get(vuln_type, 0) + 1

        # Convert findings to dicts
        finding_dicts = []
        for f in findings:
            fd = {
                "id": f.id,
                "type": f.type,
                "severity": f.severity,
                "location": str(f.location),
                "description": f.description,
                "confidence": f.confidence,
            }

            if isinstance(f, TaintFinding):
                fd["taint_analysis"] = {
                    "source": str(f.source) if f.source else None,
                    "sink": str(f.sink) if f.sink else None,
                    "taint_path_length": len(f.taint_path),
                    "sanitized": f.sanitized,
                }
            elif isinstance(f, ControlFinding):
                fd["control_analysis"] = {
                    "controller": f.controller,
                    "missing_controls": f.missing_controls,
                }
            elif isinstance(f, ConfigFinding):
                fd["config_analysis"] = {
                    "config_file": f.config_file,
                    "config_key": f.config_key,
                    "insecure_value": f.insecure_value,
                }

            finding_dicts.append(fd)

        return cls(
            title="Vulnerability Scan Report",
            generated_at=datetime.now().isoformat(),
            project_path=project_path,
            language=language,
            findings=finding_dicts,
            summary={
                "total_findings": len(findings),
                "severity_breakdown": severity_counts,
                "type_breakdown": type_counts,
            },
            metadata={
                "scanner": "VulnMiner",
                "version": "0.1.0",
            },
        )


class ReportFormatter:
    """Formatter for vulnerability reports."""

    def __init__(self, format_type: str = "markdown"):
        self.format_type = format_type.lower()

    def format(self, findings: list[Finding], project_path: str = "", language: str = "") -> str:
        """Format findings into a report."""
        if self.format_type == "json":
            return self._format_json(findings, project_path, language)
        elif self.format_type == "html":
            return self._format_html(findings, project_path, language)
        else:
            return self._format_markdown(findings, project_path, language)

    def _format_json(
        self,
        findings: list[Finding],
        project_path: str,
        language: str,
    ) -> str:
        """Format as JSON."""
        report = VulnerabilityReport.from_findings(findings, project_path, language)
        return json.dumps(asdict(report), indent=2)

    def _format_markdown(
        self,
        findings: list[Finding],
        project_path: str,
        language: str,
    ) -> str:
        """Format as Markdown."""
        lines = []

        # Header
        lines.append("# Vulnerability Scan Report")
        lines.append("")
        lines.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"**Project:** {project_path}")
        lines.append(f"**Language:** {language}")
        lines.append("")

        # Summary
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in findings:
            severity = finding.severity.lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        lines.append("## Summary")
        lines.append("")
        lines.append(f"- **Total Findings:** {len(findings)}")
        lines.append(f"- **Critical:** {severity_counts['critical']}")
        lines.append(f"- **High:** {severity_counts['high']}")
        lines.append(f"- **Medium:** {severity_counts['medium']}")
        lines.append(f"- **Low:** {severity_counts['low']}")
        lines.append("")

        # Findings
        if findings:
            lines.append("## Findings")
            lines.append("")

            for i, finding in enumerate(findings, 1):
                lines.append(f"### {i}. {finding.type.upper()}")
                lines.append("")
                lines.append(f"**Severity:** {finding.severity.upper()}")
                lines.append("")
                lines.append(f"**Location:** `{finding.location}`")
                lines.append("")
                lines.append(f"**Description:** {finding.description}")
                lines.append("")
                lines.append(f"**Confidence:** {finding.confidence:.0%}")
                lines.append("")

                # Taint-specific details
                if isinstance(finding, TaintFinding):
                    lines.append("**Taint Analysis:**")
                    lines.append("")
                    if finding.source:
                        lines.append(f"- Source: `{finding.source}`")
                    if finding.sink:
                        lines.append(f"- Sink: `{finding.sink}`")
                    lines.append(f"- Path Length: {len(finding.taint_path)}")
                    lines.append(f"- Sanitized: {'Yes' if finding.sanitized else 'No'}")
                    lines.append("")

                # Control-specific details
                elif isinstance(finding, ControlFinding):
                    lines.append("**Missing Controls:**")
                    for control in finding.missing_controls:
                        lines.append(f"- {control}")
                    lines.append("")

                # Config-specific details
                elif isinstance(finding, ConfigFinding):
                    lines.append("**Configuration Issue:**")
                    lines.append(f"- File: `{finding.config_file}`")
                    lines.append(f"- Key: `{finding.config_key}`")
                    lines.append("")

                lines.append("---")
                lines.append("")
        else:
            lines.append("## Findings")
            lines.append("")
            lines.append("No vulnerabilities found.")
            lines.append("")

        return "\n".join(lines)

    def _format_html(
        self,
        findings: list[Finding],
        project_path: str,
        language: str,
    ) -> str:
        """Format as HTML."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in findings:
            severity = finding.severity.lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerability Scan Report</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            margin: 0 0 10px 0;
        }}
        .header p {{
            margin: 5px 0;
            opacity: 0.9;
        }}
        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
        }}
        .summary-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
        }}
        .summary-card.critical {{ border-top: 4px solid #dc3545; }}
        .summary-card.high {{ border-top: 4px solid #fd7e14; }}
        .summary-card.medium {{ border-top: 4px solid #ffc107; }}
        .summary-card.low {{ border-top: 4px solid #28a745; }}
        .summary-card h3 {{
            margin: 0 0 10px 0;
            font-size: 2em;
        }}
        .summary-card p {{
            margin: 0;
            color: #666;
        }}
        .finding {{
            background: white;
            padding: 20px;
            margin-bottom: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }}
        .finding-title {{
            font-size: 1.3em;
            font-weight: bold;
            margin: 0;
        }}
        .severity {{
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: bold;
            text-transform: uppercase;
        }}
        .severity-critical {{ background: #dc3545; color: white; }}
        .severity-high {{ background: #fd7e14; color: white; }}
        .severity-medium {{ background: #ffc107; color: black; }}
        .severity-low {{ background: #28a745; color: white; }}
        .finding-details {{
            color: #555;
        }}
        .finding-details p {{
            margin: 8px 0;
        }}
        .location {{
            font-family: monospace;
            background: #f8f9fa;
            padding: 3px 8px;
            border-radius: 4px;
        }}
        .no-findings {{
            text-align: center;
            padding: 60px 20px;
            color: #28a745;
        }}
        .no-findings h2 {{
            margin: 0 0 10px 0;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Vulnerability Scan Report</h1>
        <p>Project: {project_path}</p>
        <p>Language: {language}</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>

    <div class="summary">
        <div class="summary-card">
            <h3>{len(findings)}</h3>
            <p>Total Findings</p>
        </div>
        <div class="summary-card critical">
            <h3>{severity_counts['critical']}</h3>
            <p>Critical</p>
        </div>
        <div class="summary-card high">
            <h3>{severity_counts['high']}</h3>
            <p>High</p>
        </div>
        <div class="summary-card medium">
            <h3>{severity_counts['medium']}</h3>
            <p>Medium</p>
        </div>
        <div class="summary-card low">
            <h3>{severity_counts['low']}</h3>
            <p>Low</p>
        </div>
    </div>
"""

        if findings:
            html += "    <h2>Detailed Findings</h2>\n"

            for finding in findings:
                severity_class = finding.severity.lower()
                html += f"""
    <div class="finding">
        <div class="finding-header">
            <h3 class="finding-title">{finding.type.replace('_', ' ').title()}</h3>
            <span class="severity severity-{severity_class}">{finding.severity.upper()}</span>
        </div>
        <div class="finding-details">
            <p><strong>ID:</strong> {finding.id}</p>
            <p><strong>Location:</strong> <span class="location">{finding.location}</span></p>
            <p><strong>Description:</strong> {finding.description}</p>
            <p><strong>Confidence:</strong> {finding.confidence:.0%}</p>
        </div>
    </div>
"""
        else:
            html += """
    <div class="no-findings">
        <h2>No Vulnerabilities Found</h2>
        <p>The scan did not detect any security issues in the analyzed code.</p>
    </div>
"""

        html += """
</body>
</html>
"""

        return html
