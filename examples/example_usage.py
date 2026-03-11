"""Example usage of VulnMiner."""

import asyncio
from vulnminer import VulnMiner


async def basic_audit_example():
    """Basic vulnerability audit example."""
    # Initialize VulnMiner
    miner = VulnMiner(
        language="java",
        lsp_server="jdtls",  # Optional: specify LSP server
        model="claude-3-opus-20240229",
    )

    try:
        # Initialize the agent
        await miner.initialize()

        # Run the audit
        results = await miner.audit("/path/to/your/java/project")

        # Print summary
        print(f"Found {len(results)} vulnerabilities")

        for finding in results:
            print(f"\n{finding.type.upper()} - {finding.severity}")
            print(f"  Location: {finding.location}")
            print(f"  Description: {finding.description}")
            print(f"  Confidence: {finding.confidence:.0%}")

        # Generate report
        report = miner.generate_report(results, format="markdown")
        print("\n\n--- REPORT ---\n")
        print(report)

    finally:
        # Clean up
        await miner.close()


async def sink_driven_audit_example():
    """Sink-driven audit focusing on specific sinks."""
    miner = VulnMiner(
        language="python",
        lsp_server="pylsp",
    )

    try:
        await miner.initialize()

        # Run sink-driven audit
        findings = await miner._agent.audit_sink_driven(
            "/path/to/python/project"
        )

        print(f"Sink-driven audit found {len(findings)} issues")

    finally:
        await miner.close()


async def control_driven_audit_example():
    """Control-driven audit for authorization issues."""
    miner = VulnMiner(
        language="java",
    )

    try:
        await miner.initialize()

        # Run control-driven audit
        findings = await miner._agent.audit_control_driven(
            "/path/to/java/project"
        )

        print(f"Control-driven audit found {len(findings)} issues")

        for finding in findings:
            if hasattr(finding, 'missing_controls'):
                print(f"\nController: {finding.controller}")
                print(f"Missing: {finding.missing_controls}")

    finally:
        await miner.close()


async def config_driven_audit_example():
    """Config-driven audit for secrets and insecure configs."""
    miner = VulnMiner(
        language="python",
    )

    try:
        await miner.initialize()

        # Run config-driven audit
        findings = await miner._agent.audit_config_driven(
            "/path/to/python/project"
        )

        print(f"Config-driven audit found {len(findings)} issues")

    finally:
        await miner.close()


async def custom_pattern_example():
    """Example of using custom vulnerability patterns."""
    from vulnminer.analysis.patterns import PatternMatcher, VulnerabilityPattern

    # Create pattern matcher
    matcher = PatternMatcher()

    # Add custom pattern
    custom_pattern = VulnerabilityPattern(
        name="custom_vulnerability",
        description="A custom vulnerability pattern",
        severity="high",
        language="java",
        sink_patterns=["dangerousMethod("],
        source_patterns=["userInput"],
        sanitizer_patterns=["sanitize("],
        cwe_id="CWE-999",
    )
    matcher.add_pattern(custom_pattern)

    # Match against code
    code = """
    String data = request.getParameter("input");
    dangerousMethod(data);
    """

    matches = matcher.match_code(code, "java")
    print(f"Found {len(matches)} matching patterns")


async def taint_analysis_example():
    """Direct taint analysis example."""
    from vulnminer.analysis.taint import TaintAnalyzer

    # Create analyzer
    analyzer = TaintAnalyzer(language="java")

    # Define sink
    sink_info = {
        "location": {
            "file_path": "Example.java",
            "line": 25,
            "column": 10,
        },
        "variable": "userInput",
    }

    # Analyze taint flow
    result = await analyzer.analyze_flow(sink_info, max_depth=5)

    print(f"Is tainted: {result.is_tainted}")
    print(f"Confidence: {result.confidence:.2f}")
    print(f"Path length: {len(result.path)}")

    if result.sanitized:
        print("Path is sanitized - not vulnerable")


if __name__ == "__main__":
    # Run example
    print("VulnMiner Example Usage\n")
    print("=" * 50)

    # Uncomment the example you want to run:
    # asyncio.run(basic_audit_example())
    # asyncio.run(sink_driven_audit_example())
    # asyncio.run(control_driven_audit_example())
    # asyncio.run(config_driven_audit_example())
    # asyncio.run(custom_pattern_example())
    # asyncio.run(taint_analysis_example())

    print("\nExamples defined. Uncomment the one you want to run.")
