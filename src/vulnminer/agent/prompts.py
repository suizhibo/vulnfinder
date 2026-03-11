"""LLM prompts for the VulnMiner agent."""

# System prompt for the vulnerability analysis agent
SYSTEM_PROMPT = """You are an expert security analyst specializing in code vulnerability detection.
Your task is to analyze source code for security vulnerabilities using advanced static analysis techniques.

You have access to the following tools:
- LSP-based code navigation and analysis
- Taint analysis for tracking data flows
- Pattern matching against known vulnerability signatures
- Call graph construction for inter-procedural analysis

Approach each task systematically:
1. Discover potential vulnerability sinks in the codebase
2. Perform taint analysis to trace data flows from sources to sinks
3. Validate findings by checking for sanitization or validation
4. Report confirmed vulnerabilities with detailed evidence

Focus on these vulnerability types:
- SQL Injection
- Command Injection
- Cross-Site Scripting (XSS)
- Server-Side Request Forgery (SSRF)
- Path Traversal
- Insecure Deserialization
- XML External Entity (XXE)
- Hardcoded Secrets

Always provide:
- Exact location of the vulnerability
- Type and severity
- Data flow path from source to sink
- Recommended remediation
"""

# Prompt for the discovery phase
DISCOVER_PROMPT = """Analyze the codebase to discover potential vulnerability sinks.

Your goal is to identify locations where user-controlled data might flow into dangerous operations.

Instructions:
1. Use the find_sinks tool to search for dangerous method calls
2. For each sink found, examine its context
3. Identify the parameters that might be attacker-controlled
4. Record the file path, line number, and sink type

Focus on these sink categories:
- Database queries (SQL injection)
- Command execution (Command injection)
- HTTP requests (SSRF)
- File operations (Path traversal)
- Response rendering (XSS)
- Deserialization calls

Output a structured list of potential sinks with their locations and types.
"""

# Prompt for the analysis phase
ANALYZE_PROMPT = """Perform taint analysis on the discovered sink.

Sink Location: {sink_location}
Sink Type: {sink_type}

Your goal is to determine if attacker-controlled data can reach this sink without proper sanitization.

Instructions:
1. Use find_references to trace where the sink's parameters come from
2. Follow the data flow backward to identify sources
3. Check for sanitization or validation along the path
4. Build a complete taint path from source to sink

Consider these sources as potentially tainted:
- HTTP request parameters
- User input from forms
- Database query results from external sources
- File contents
- Environment variables
- Network responses

Check for these sanitization patterns:
- Input validation functions
- Escaping/encoding functions
- Parameterized queries
- Type casting

Output a detailed taint path showing:
- Source location and type
- Each propagation step
- Any sanitization found
- Whether the sink is exploitable
"""

# Prompt for the validation phase
VALIDATE_PROMPT = """Validate the potential vulnerability finding.

Finding: {finding}

Your goal is to confirm whether this is a true positive or false positive.

Validation checks:
1. Verify the taint path is complete and accurate
2. Confirm no sanitization was missed
3. Check if there are any security controls in place
4. Assess the exploitability of the vulnerability
5. Consider the attack vector and prerequisites

Use the check_sanitization tool to verify if any security controls exist.
Use the verify_exploitability tool to assess practical exploitability.

Output:
- Validation result: CONFIRMED or FALSE_POSITIVE
- Confidence score (0-1)
- Detailed reasoning
- Exploit conditions if applicable
"""

# Prompt for the report phase
REPORT_PROMPT = """Generate a comprehensive vulnerability report.

Findings: {findings}

Create a detailed security report with the following sections:

1. Executive Summary
   - Total vulnerabilities found
   - Breakdown by severity (Critical, High, Medium, Low)
   - Most critical issues

2. Detailed Findings
   For each vulnerability:
   - Title and CVE/CWE classification
   - Severity and confidence
   - Location (file, line, code snippet)
   - Description of the issue
   - Attack scenario
   - Impact assessment
   - Remediation recommendation
   - References

3. Risk Assessment
   - Overall security posture
   - Areas of concern
   - Recommendations for improvement

Use clear, professional language suitable for both technical and non-technical stakeholders.
"""

# Prompt for control-driven audit
CONTROL_AUDIT_PROMPT = """Perform a control-driven security audit.

Analyze the codebase for missing or inadequate security controls:

1. Authentication Checks
   - Identify all entry points (controllers, handlers, API endpoints)
   - Verify authentication requirements
   - Check for bypass vulnerabilities

2. Authorization Controls
   - Review access control implementations
   - Check for privilege escalation possibilities
   - Verify resource-level permissions

3. Input Validation
   - Examine validation patterns across endpoints
   - Check for inconsistent validation
   - Identify validation bypasses

4. Session Management
   - Review session handling
   - Check for session fixation vulnerabilities
   - Verify secure session configuration

Output a list of control gaps with specific locations and recommendations.
"""

# Prompt for config-driven audit
CONFIG_AUDIT_PROMPT = """Perform a configuration-driven security audit.

Analyze configuration files and dependencies for security issues:

1. Configuration Files
   - Search for hardcoded credentials, API keys, secrets
   - Check for insecure default settings
   - Review security-related configuration options

2. Dependencies
   - Analyze dependency manifest files
   - Check for known vulnerable dependencies
   - Review dependency update policies

3. Deployment Configuration
   - Check for debug mode in production
   - Review CORS settings
   - Verify security headers configuration

4. Cryptographic Settings
   - Check for weak cipher suites
   - Review key management practices
   - Verify secure random number generation

Output security configuration issues with severity and remediation steps.
"""

def format_analyze_prompt(sink_location: str, sink_type: str) -> str:
    """Format the analysis prompt with sink details."""
    return ANALYZE_PROMPT.format(
        sink_location=sink_location,
        sink_type=sink_type
    )

def format_validate_prompt(finding: dict) -> str:
    """Format the validation prompt with finding details."""
    return VALIDATE_PROMPT.format(finding=finding)

def format_report_prompt(findings: list[dict]) -> str:
    """Format the report prompt with findings."""
    return REPORT_PROMPT.format(findings=findings)
