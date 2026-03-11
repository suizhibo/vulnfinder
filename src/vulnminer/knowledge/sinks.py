"""Sink definitions for vulnerability detection."""

import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)


@dataclass
class Sink:
    """Definition of a vulnerability sink."""

    method: str
    vuln_type: str
    severity: str
    language: str
    param_index: int = 0
    param_name: Optional[str] = None
    class_name: Optional[str] = None
    description: str = ""
    pattern: str = ""
    remediation: str = ""
    cwe_id: Optional[str] = None
    requires_taint: bool = True

    def matches(self, code: str) -> bool:
        """Check if code contains this sink."""
        if self.pattern:
            import re
            return bool(re.search(self.pattern, code))
        return self.method in code


class SinkDatabase:
    """Database of vulnerability sinks."""

    def __init__(self, data_dir: Optional[str] = None):
        self.sinks: dict[str, list[Sink]] = {}
        self._data_dir = data_dir
        self._load_default_sinks()

    def _load_default_sinks(self) -> None:
        """Load default sink definitions."""
        # Java sinks
        self._add_java_sinks()
        # Python sinks
        self._add_python_sinks()
        # Go sinks
        self._add_go_sinks()
        # JavaScript sinks
        self._add_javascript_sinks()
        # PHP sinks
        self._add_php_sinks()

    def _add_java_sinks(self) -> None:
        """Add Java vulnerability sinks."""
        java_sinks = [
            # SQL Injection
            Sink(
                method="executeQuery",
                vuln_type="sql_injection",
                severity="critical",
                language="java",
                param_index=0,
                class_name="Statement",
                description="Unsanitized user input in SQL query",
                remediation="Use PreparedStatement with parameterized queries",
                cwe_id="CWE-89",
            ),
            Sink(
                method="executeUpdate",
                vuln_type="sql_injection",
                severity="critical",
                language="java",
                param_index=0,
                class_name="Statement",
                description="Unsanitized user input in SQL update",
                remediation="Use PreparedStatement with parameterized queries",
                cwe_id="CWE-89",
            ),
            Sink(
                method="execute",
                vuln_type="sql_injection",
                severity="critical",
                language="java",
                param_index=0,
                class_name="Statement",
                description="Unsanitized user input in SQL execution",
                remediation="Use PreparedStatement with parameterized queries",
                cwe_id="CWE-89",
            ),
            Sink(
                method="query",
                vuln_type="sql_injection",
                severity="critical",
                language="java",
                param_index=0,
                class_name="JdbcTemplate",
                description="Unsanitized user input in JdbcTemplate query",
                remediation="Use parameterized queries with JdbcTemplate",
                cwe_id="CWE-89",
            ),
            # Command Injection
            Sink(
                method="exec",
                vuln_type="command_injection",
                severity="critical",
                language="java",
                param_index=0,
                class_name="Runtime",
                description="User input in command execution",
                remediation="Avoid executing commands with user input; use allowlists",
                cwe_id="CWE-78",
            ),
            Sink(
                method="ProcessBuilder",
                vuln_type="command_injection",
                severity="critical",
                language="java",
                param_index=0,
                description="User input in process creation",
                remediation="Validate and sanitize command arguments",
                cwe_id="CWE-78",
            ),
            # XSS
            Sink(
                method="print",
                vuln_type="xss",
                severity="high",
                language="java",
                param_index=0,
                class_name="JspWriter",
                description="Unescaped output to response",
                remediation="Use output encoding appropriate for the context",
                cwe_id="CWE-79",
            ),
            Sink(
                method="write",
                vuln_type="xss",
                severity="high",
                language="java",
                param_index=0,
                class_name="PrintWriter",
                description="Unescaped output to response writer",
                remediation="Use output encoding appropriate for the context",
                cwe_id="CWE-79",
            ),
            # Path Traversal
            Sink(
                method="FileInputStream",
                vuln_type="path_traversal",
                severity="high",
                language="java",
                param_index=0,
                description="User input in file path",
                remediation="Validate and sanitize file paths; use allowlists",
                cwe_id="CWE-22",
            ),
            Sink(
                method="FileReader",
                vuln_type="path_traversal",
                severity="high",
                language="java",
                param_index=0,
                description="User input in file path",
                remediation="Validate and sanitize file paths; use allowlists",
                cwe_id="CWE-22",
            ),
            Sink(
                method="File",
                vuln_type="path_traversal",
                severity="high",
                language="java",
                param_index=0,
                description="User input in file path",
                remediation="Validate and sanitize file paths; use allowlists",
                cwe_id="CWE-22",
            ),
            # SSRF
            Sink(
                method="URL",
                vuln_type="ssrf",
                severity="high",
                language="java",
                param_index=0,
                description="User input in URL construction",
                remediation="Use allowlists for allowed URLs",
                cwe_id="CWE-918",
            ),
            Sink(
                method="openConnection",
                vuln_type="ssrf",
                severity="high",
                language="java",
                param_index=0,
                class_name="URL",
                description="User input in HTTP connection",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
            # XXE
            Sink(
                method="parse",
                vuln_type="xxe",
                severity="critical",
                language="java",
                param_index=0,
                class_name="DocumentBuilder",
                description="XML parsing without disabling external entities",
                remediation="Disable DTDs and external entities",
                cwe_id="CWE-611",
            ),
            # Deserialization
            Sink(
                method="readObject",
                vuln_type="deserialization",
                severity="critical",
                language="java",
                param_index=0,
                class_name="ObjectInputStream",
                description="Unsafe deserialization of user data",
                remediation="Use JSON or validate with allowlists",
                cwe_id="CWE-502",
            ),
            Sink(
                method="readValue",
                vuln_type="deserialization",
                severity="high",
                language="java",
                param_index=0,
                class_name="ObjectMapper",
                description="Unsafe JSON deserialization",
                remediation="Configure ObjectMapper to prevent default typing",
                cwe_id="CWE-502",
            ),
        ]

        self.sinks["java"] = java_sinks

    def _add_python_sinks(self) -> None:
        """Add Python vulnerability sinks."""
        python_sinks = [
            # SQL Injection
            Sink(
                method="execute",
                vuln_type="sql_injection",
                severity="critical",
                language="python",
                param_index=0,
                description="Unsanitized user input in SQL query",
                remediation="Use parameterized queries",
                cwe_id="CWE-89",
            ),
            Sink(
                method="executemany",
                vuln_type="sql_injection",
                severity="critical",
                language="python",
                param_index=0,
                description="Unsanitized user input in SQL query",
                remediation="Use parameterized queries",
                cwe_id="CWE-89",
            ),
            Sink(
                method="raw",
                vuln_type="sql_injection",
                severity="critical",
                language="python",
                param_index=0,
                description="Raw SQL query with user input",
                remediation="Use ORM query methods instead of raw SQL",
                cwe_id="CWE-89",
            ),
            # Command Injection
            Sink(
                method="system",
                vuln_type="command_injection",
                severity="critical",
                language="python",
                param_index=0,
                class_name="os",
                description="User input in system command",
                remediation="Use subprocess with shell=False",
                cwe_id="CWE-78",
            ),
            Sink(
                method="popen",
                vuln_type="command_injection",
                severity="critical",
                language="python",
                param_index=0,
                class_name="os",
                description="User input in popen command",
                remediation="Use subprocess with shell=False",
                cwe_id="CWE-78",
            ),
            Sink(
                method="call",
                vuln_type="command_injection",
                severity="critical",
                language="python",
                param_index=0,
                class_name="subprocess",
                description="User input in subprocess call",
                remediation="Use shell=False and pass arguments as list",
                cwe_id="CWE-78",
            ),
            Sink(
                method="run",
                vuln_type="command_injection",
                severity="critical",
                language="python",
                param_index=0,
                class_name="subprocess",
                description="User input in subprocess run",
                remediation="Use shell=False and pass arguments as list",
                cwe_id="CWE-78",
            ),
            Sink(
                method="Popen",
                vuln_type="command_injection",
                severity="critical",
                language="python",
                param_index=0,
                class_name="subprocess",
                description="User input in Popen",
                remediation="Use shell=False and pass arguments as list",
                cwe_id="CWE-78",
            ),
            # XSS
            Sink(
                method="render_template_string",
                vuln_type="xss",
                severity="high",
                language="python",
                param_index=0,
                description="Unescaped template rendering",
                remediation="Use render_template with proper escaping",
                cwe_id="CWE-79",
            ),
            Sink(
                method="mark_safe",
                vuln_type="xss",
                severity="high",
                language="python",
                param_index=0,
                class_name="django.utils.safestring",
                description="Marking user input as safe",
                remediation="Only mark truly safe content as safe",
                cwe_id="CWE-79",
            ),
            # Path Traversal
            Sink(
                method="open",
                vuln_type="path_traversal",
                severity="high",
                language="python",
                param_index=0,
                description="User input in file open",
                remediation="Validate and sanitize file paths",
                cwe_id="CWE-22",
            ),
            # SSRF
            Sink(
                method="get",
                vuln_type="ssrf",
                severity="high",
                language="python",
                param_index=0,
                class_name="requests",
                description="User input in HTTP request",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
            Sink(
                method="post",
                vuln_type="ssrf",
                severity="high",
                language="python",
                param_index=0,
                class_name="requests",
                description="User input in HTTP request",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
            # Deserialization
            Sink(
                method="loads",
                vuln_type="deserialization",
                severity="critical",
                language="python",
                param_index=0,
                class_name="pickle",
                description="Unsafe pickle deserialization",
                remediation="Use JSON instead of pickle for untrusted data",
                cwe_id="CWE-502",
            ),
            Sink(
                method="load",
                vuln_type="deserialization",
                severity="critical",
                language="python",
                param_index=0,
                class_name="yaml",
                description="Unsafe YAML loading",
                remediation="Use yaml.safe_load instead of yaml.load",
                cwe_id="CWE-502",
            ),
        ]

        self.sinks["python"] = python_sinks

    def _add_go_sinks(self) -> None:
        """Add Go vulnerability sinks."""
        go_sinks = [
            # SQL Injection
            Sink(
                method="Query",
                vuln_type="sql_injection",
                severity="critical",
                language="go",
                param_index=0,
                class_name="sql.DB",
                description="Unsanitized user input in SQL query",
                remediation="Use parameterized queries",
                cwe_id="CWE-89",
            ),
            Sink(
                method="QueryRow",
                vuln_type="sql_injection",
                severity="critical",
                language="go",
                param_index=0,
                class_name="sql.DB",
                description="Unsanitized user input in SQL query",
                remediation="Use parameterized queries",
                cwe_id="CWE-89",
            ),
            Sink(
                method="Exec",
                vuln_type="sql_injection",
                severity="critical",
                language="go",
                param_index=0,
                class_name="sql.DB",
                description="Unsanitized user input in SQL execution",
                remediation="Use parameterized queries",
                cwe_id="CWE-89",
            ),
            # Command Injection
            Sink(
                method="Command",
                vuln_type="command_injection",
                severity="critical",
                language="go",
                param_index=0,
                class_name="os/exec",
                description="User input in command execution",
                remediation="Avoid shell execution; validate arguments",
                cwe_id="CWE-78",
            ),
            Sink(
                method="CommandContext",
                vuln_type="command_injection",
                severity="critical",
                language="go",
                param_index=1,
                class_name="os/exec",
                description="User input in command execution",
                remediation="Avoid shell execution; validate arguments",
                cwe_id="CWE-78",
            ),
            # Path Traversal
            Sink(
                method="Open",
                vuln_type="path_traversal",
                severity="high",
                language="go",
                param_index=0,
                class_name="os",
                description="User input in file open",
                remediation="Validate and sanitize file paths",
                cwe_id="CWE-22",
            ),
            Sink(
                method="OpenFile",
                vuln_type="path_traversal",
                severity="high",
                language="go",
                param_index=0,
                class_name="os",
                description="User input in file open",
                remediation="Validate and sanitize file paths",
                cwe_id="CWE-22",
            ),
            # SSRF
            Sink(
                method="Get",
                vuln_type="ssrf",
                severity="high",
                language="go",
                param_index=0,
                class_name="http",
                description="User input in HTTP request",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
            Sink(
                method="Post",
                vuln_type="ssrf",
                severity="high",
                language="go",
                param_index=0,
                class_name="http",
                description="User input in HTTP request",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
        ]

        self.sinks["go"] = go_sinks

    def _add_javascript_sinks(self) -> None:
        """Add JavaScript vulnerability sinks."""
        js_sinks = [
            # SQL Injection
            Sink(
                method="query",
                vuln_type="sql_injection",
                severity="critical",
                language="javascript",
                param_index=0,
                description="Unsanitized user input in SQL query",
                remediation="Use parameterized queries",
                cwe_id="CWE-89",
            ),
            # Command Injection
            Sink(
                method="exec",
                vuln_type="command_injection",
                severity="critical",
                language="javascript",
                param_index=0,
                class_name="child_process",
                description="User input in command execution",
                remediation="Use execFile instead with array arguments",
                cwe_id="CWE-78",
            ),
            Sink(
                method="execSync",
                vuln_type="command_injection",
                severity="critical",
                language="javascript",
                param_index=0,
                class_name="child_process",
                description="User input in command execution",
                remediation="Use execFileSync instead with array arguments",
                cwe_id="CWE-78",
            ),
            # XSS
            Sink(
                method="innerHTML",
                vuln_type="xss",
                severity="high",
                language="javascript",
                param_index=0,
                description="Direct HTML insertion",
                remediation="Use textContent or sanitize HTML",
                cwe_id="CWE-79",
            ),
            Sink(
                method="outerHTML",
                vuln_type="xss",
                severity="high",
                language="javascript",
                param_index=0,
                description="Direct HTML replacement",
                remediation="Use textContent or sanitize HTML",
                cwe_id="CWE-79",
            ),
            Sink(
                method="write",
                vuln_type="xss",
                severity="high",
                language="javascript",
                param_index=0,
                class_name="document",
                description="Direct document write",
                remediation="Use DOM manipulation methods instead",
                cwe_id="CWE-79",
            ),
            Sink(
                method="eval",
                vuln_type="code_injection",
                severity="critical",
                language="javascript",
                param_index=0,
                description="Evaluating user input as code",
                remediation="Avoid eval; use JSON.parse for JSON data",
                cwe_id="CWE-94",
            ),
            # Path Traversal
            Sink(
                method="readFile",
                vuln_type="path_traversal",
                severity="high",
                language="javascript",
                param_index=0,
                class_name="fs",
                description="User input in file read",
                remediation="Validate and sanitize file paths",
                cwe_id="CWE-22",
            ),
            Sink(
                method="readFileSync",
                vuln_type="path_traversal",
                severity="high",
                language="javascript",
                param_index=0,
                class_name="fs",
                description="User input in file read",
                remediation="Validate and sanitize file paths",
                cwe_id="CWE-22",
            ),
            # SSRF
            Sink(
                method="get",
                vuln_type="ssrf",
                severity="high",
                language="javascript",
                param_index=0,
                class_name="http",
                description="User input in HTTP request",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
            Sink(
                method="request",
                vuln_type="ssrf",
                severity="high",
                language="javascript",
                param_index=0,
                description="User input in HTTP request",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
        ]

        self.sinks["javascript"] = js_sinks

    def _add_php_sinks(self) -> None:
        """Add PHP vulnerability sinks."""
        php_sinks = [
            # SQL Injection
            Sink(
                method="mysql_query",
                vuln_type="sql_injection",
                severity="critical",
                language="php",
                param_index=0,
                description="Unsanitized user input in SQL query",
                remediation="Use PDO with prepared statements",
                cwe_id="CWE-89",
            ),
            Sink(
                method="mysqli_query",
                vuln_type="sql_injection",
                severity="critical",
                language="php",
                param_index=0,
                description="Unsanitized user input in SQL query",
                remediation="Use prepared statements",
                cwe_id="CWE-89",
            ),
            # Command Injection
            Sink(
                method="exec",
                vuln_type="command_injection",
                severity="critical",
                language="php",
                param_index=0,
                description="User input in command execution",
                remediation="Use escapeshellarg or avoid shell execution",
                cwe_id="CWE-78",
            ),
            Sink(
                method="system",
                vuln_type="command_injection",
                severity="critical",
                language="php",
                param_index=0,
                description="User input in command execution",
                remediation="Use escapeshellarg or avoid shell execution",
                cwe_id="CWE-78",
            ),
            Sink(
                method="passthru",
                vuln_type="command_injection",
                severity="critical",
                language="php",
                param_index=0,
                description="User input in command execution",
                remediation="Use escapeshellarg or avoid shell execution",
                cwe_id="CWE-78",
            ),
            Sink(
                method="shell_exec",
                vuln_type="command_injection",
                severity="critical",
                language="php",
                param_index=0,
                description="User input in shell execution",
                remediation="Use escapeshellarg or avoid shell execution",
                cwe_id="CWE-78",
            ),
            # XSS
            Sink(
                method="echo",
                vuln_type="xss",
                severity="high",
                language="php",
                param_index=0,
                description="Direct output without escaping",
                remediation="Use htmlspecialchars for output encoding",
                cwe_id="CWE-79",
            ),
            Sink(
                method="print",
                vuln_type="xss",
                severity="high",
                language="php",
                param_index=0,
                description="Direct output without escaping",
                remediation="Use htmlspecialchars for output encoding",
                cwe_id="CWE-79",
            ),
            # Path Traversal
            Sink(
                method="file_get_contents",
                vuln_type="path_traversal",
                severity="high",
                language="php",
                param_index=0,
                description="User input in file path",
                remediation="Validate and sanitize file paths",
                cwe_id="CWE-22",
            ),
            Sink(
                method="fopen",
                vuln_type="path_traversal",
                severity="high",
                language="php",
                param_index=0,
                description="User input in file path",
                remediation="Validate and sanitize file paths",
                cwe_id="CWE-22",
            ),
            Sink(
                method="include",
                vuln_type="lfi",
                severity="critical",
                language="php",
                param_index=0,
                description="User input in file inclusion",
                remediation="Use allowlists for included files",
                cwe_id="CWE-98",
            ),
            Sink(
                method="require",
                vuln_type="lfi",
                severity="critical",
                language="php",
                param_index=0,
                description="User input in file inclusion",
                remediation="Use allowlists for included files",
                cwe_id="CWE-98",
            ),
            # SSRF
            Sink(
                method="file_get_contents",
                vuln_type="ssrf",
                severity="high",
                language="php",
                param_index=0,
                description="User input in URL",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
            Sink(
                method="curl_exec",
                vuln_type="ssrf",
                severity="high",
                language="php",
                param_index=0,
                description="User input in HTTP request",
                remediation="Validate URLs against allowlist",
                cwe_id="CWE-918",
            ),
        ]

        self.sinks["php"] = php_sinks

    def load_from_yaml(self, filepath: str) -> None:
        """Load sinks from a YAML file."""
        try:
            with open(filepath, "r") as f:
                data = yaml.safe_load(f)

            for sink_data in data.get("sinks", []):
                sink = Sink(**sink_data)
                lang = sink.language
                if lang not in self.sinks:
                    self.sinks[lang] = []
                self.sinks[lang].append(sink)

            logger.info(f"Loaded sinks from {filepath}")

        except Exception as e:
            logger.error(f"Error loading sinks from {filepath}: {e}")

    def load_from_directory(self, directory: str) -> None:
        """Load all sink files from a directory."""
        import os

        for filename in os.listdir(directory):
            if filename.endswith((".yaml", ".yml")):
                filepath = os.path.join(directory, filename)
                self.load_from_yaml(filepath)

    def get_sinks_for_language(self, language: str) -> list[Sink]:
        """Get all sinks for a specific language."""
        return self.sinks.get(language.lower(), [])

    def get_sinks_by_type(self, language: str, vuln_type: str) -> list[Sink]:
        """Get sinks for a specific vulnerability type."""
        sinks = self.sinks.get(language.lower(), [])
        return [s for s in sinks if s.vuln_type == vuln_type]

    def find_matching_sinks(self, code: str, language: str) -> list[Sink]:
        """Find sinks that match the given code."""
        sinks = self.sinks.get(language.lower(), [])
        return [s for s in sinks if s.matches(code)]

    def add_sink(self, sink: Sink) -> None:
        """Add a custom sink."""
        lang = sink.language
        if lang not in self.sinks:
            self.sinks[lang] = []
        self.sinks[lang].append(sink)

    def list_vulnerability_types(self, language: str | None = None) -> list[str]:
        """List all vulnerability types."""
        types = set()

        if language:
            sinks = self.sinks.get(language.lower(), [])
        else:
            sinks = []
            for s in self.sinks.values():
                sinks.extend(s)

        for sink in sinks:
            types.add(sink.vuln_type)

        return sorted(list(types))
