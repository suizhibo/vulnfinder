"""Command-line interface for VulnMiner."""

import asyncio
import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from vulnminer import VulnMiner
from vulnminer.lsp.servers import list_supported_languages

console = Console()


def setup_logging(verbose: bool = False) -> None:
    """Setup logging configuration."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        handlers=[
            logging.StreamHandler(sys.stderr),
        ],
    )


@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose output")
@click.pass_context
def cli(ctx: click.Context, verbose: bool) -> None:
    """VulnMiner - Intelligent Vulnerability Mining Agent."""
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose
    setup_logging(verbose)


@cli.command()
@click.option(
    "--language",
    "-l",
    required=True,
    type=click.Choice(list_supported_languages()),
    help="Programming language of the target project",
)
@click.option(
    "--path",
    "-p",
    required=True,
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    help="Path to the project directory",
)
@click.option(
    "--lsp-server",
    "-s",
    default=None,
    help="LSP server command (optional)",
)
@click.option(
    "--model",
    "-m",
    default="claude-3-opus-20240229",
    help="LLM model to use for analysis",
)
@click.option(
    "--format",
    "-f",
    "output_format",
    default="markdown",
    type=click.Choice(["markdown", "json", "html"]),
    help="Output format for the report",
)
@click.option(
    "--output",
    "-o",
    default=None,
    type=click.Path(),
    help="Output file path (default: stdout)",
)
@click.option(
    "--vulns",
    default=None,
    help="Comma-separated list of vulnerability types to check",
)
@click.option(
    "--audit-mode",
    "-a",
    default="sink",
    type=click.Choice(["sink", "control", "config", "all"]),
    help="Audit mode: sink-driven, control-driven, config-driven, or all",
)
@click.pass_context
def audit(
    ctx: click.Context,
    language: str,
    path: str,
    lsp_server: str | None,
    model: str,
    output_format: str,
    output: str | None,
    vulns: str | None,
    audit_mode: str,
) -> None:
    """Audit a project for vulnerabilities."""
    verbose = ctx.obj.get("verbose", False)

    target_vulns = vulns.split(",") if vulns else []

    async def run_audit() -> None:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            # Initialize
            task = progress.add_task("Initializing VulnMiner...", total=None)

            miner = VulnMiner(
                language=language,
                lsp_server=lsp_server,
                model=model,
            )

            await miner.initialize()
            progress.update(task, description=f"Auditing {path}...")

            # Run audit based on mode
            if audit_mode == "sink" or audit_mode == "all":
                findings = await miner.audit(path, target_vulns=target_vulns)
            elif audit_mode == "control":
                findings = await miner._agent.audit_control_driven(path) if miner._agent else []
            elif audit_mode == "config":
                findings = await miner._agent.audit_config_driven(path) if miner._agent else []
            else:
                findings = await miner.audit(path, target_vulns=target_vulns)

            progress.update(task, description="Generating report...")

            # Generate report
            report = miner.generate_report(findings, format=output_format)

            # Output results
            if output:
                with open(output, "w") as f:
                    f.write(report)
                console.print(f"[green]Report saved to: {output}[/green]")
            else:
                if output_format == "markdown":
                    console.print(report)
                else:
                    print(report)

            # Summary table
            console.print()
            table = Table(title="Audit Summary")
            table.add_column("Metric", style="cyan")
            table.add_column("Value", style="magenta")

            severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for finding in findings:
                severity = finding.severity.lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1

            table.add_row("Total Findings", str(len(findings)))
            table.add_row("Critical", str(severity_counts["critical"]))
            table.add_row("High", str(severity_counts["high"]))
            table.add_row("Medium", str(severity_counts["medium"]))
            table.add_row("Low", str(severity_counts["low"]))

            console.print(table)

            # Cleanup
            await miner.close()

    try:
        asyncio.run(run_audit())
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        if verbose:
            raise
        sys.exit(1)


@cli.command()
def languages() -> None:
    """List supported programming languages."""
    table = Table(title="Supported Languages")
    table.add_column("Language", style="cyan")
    table.add_column("Default LSP Server", style="green")

    from vulnminer.lsp.servers import LANGUAGE_SERVERS

    for lang in sorted(list_supported_languages()):
        servers = LANGUAGE_SERVERS.get(lang, [])
        default = servers[0].name if servers else "N/A"
        table.add_row(lang, default)

    console.print(table)


@cli.command()
@click.option(
    "--language",
    "-l",
    required=True,
    help="Programming language",
)
def vuln_types(language: str) -> None:
    """List supported vulnerability types for a language."""
    from vulnminer.knowledge.sinks import SinkDatabase

    db = SinkDatabase()
    types = db.list_vulnerability_types(language)

    table = Table(title=f"Vulnerability Types - {language}")
    table.add_column("Type", style="cyan")
    table.add_column("Count", style="magenta")

    for vuln_type in types:
        sinks = db.get_sinks_by_type(language, vuln_type)
        table.add_row(vuln_type, str(len(sinks)))

    console.print(table)


def main() -> None:
    """Entry point for CLI."""
    cli()


if __name__ == "__main__":
    main()
