"""Pattern matching for vulnerability detection."""

import logging
import re
from typing import Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityPattern:
    """Pattern definition for a vulnerability type."""

    name: str
    description: str
    severity: str
    language: str
    sink_patterns: list[str] = field(default_factory=list)
    source_patterns: list[str] = field(default_factory=list)
    sanitizer_patterns: list[str] = field(default_factory=list)
    ast_patterns: list[dict] = field(default_factory=list)
    regex_patterns: list[str] = field(default_factory=list)
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    remediation: str = ""
    references: list[str] = field(default_factory=list)

    def matches(self, code: str) -> bool:
        """Check if code matches this vulnerability pattern."""
        # Check regex patterns
        for pattern in self.regex_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                return True

        # Check sink patterns
        for pattern in self.sink_patterns:
            if pattern in code:
                return True

        return False

    def has_source(self, code: str) -> bool:
        """Check if code contains a source pattern."""
        return any(pattern in code for pattern in self.source_patterns)

    def has_sanitizer(self, code: str) -> Optional[str]:
        """Check if code contains a sanitizer pattern."""
        for pattern in self.sanitizer_patterns:
            if pattern in code:
                return pattern
        return None


class PatternMatcher:
    """Matcher for vulnerability patterns in code."""

    def __init__(self, patterns_dir: Optional[str] = None):
        self.patterns: dict[str, list[VulnerabilityPattern]] = {}
        self._patterns_dir = patterns_dir
        self._load_default_patterns()

    def _load_default_patterns(self) -> None:
        """Load default vulnerability patterns."""
        # SQL Injection patterns
        self.add_pattern(
            VulnerabilityPattern(
                name="sql_injection",
                description="SQL Injection vulnerability",
                severity="critical",
                language="java",
                cwe_id="CWE-89",
                owasp_category="A03:2021-Injection",
                sink_patterns=[
                    "executeQuery(",
                    "executeUpdate(",
                    "execute(",
                    "prepareStatement(",
                    "createStatement(",
                ],
                source_patterns=[
                    "request.getParameter",
                    "request.getHeader",
                    "@RequestParam",
                ],
                sanitizer_patterns=[
                    "PreparedStatement",
                    "escapeSql",
                ],
                regex_patterns=[
                    r"Statement\.(execute|executeQuery|executeUpdate)\s*\(\s*[^\"]+",
                ],
                remediation="Use parameterized queries (PreparedStatement) instead of string concatenation",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                ],
            )
        )

        self.add_pattern(
            VulnerabilityPattern(
                name="sql_injection",
                description="SQL Injection vulnerability",
                severity="critical",
                language="python",
                cwe_id="CWE-89",
                owasp_category="A03:2021-Injection",
                sink_patterns=[
                    "cursor.execute(",
                    "execute(",
                    "executemany(",
                    "raw(",
                ],
                source_patterns=[
                    "request.args",
                    "request.form",
                    "request.json",
                ],
                sanitizer_patterns=[
                    "paramstyle",
                    "sqlalchemy.text",
                    "escape",
                ],
                regex_patterns=[
                    r"(execute|executemany)\s*\(\s*['\"].*%s.*['\"]",
                    r"\.raw\s*\(\s*['\"].*%s.*['\"]",
                ],
                remediation="Use parameterized queries with placeholders",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                ],
            )
        )

        # Command Injection patterns
        self.add_pattern(
            VulnerabilityPattern(
                name="command_injection",
                description="Command Injection vulnerability",
                severity="critical",
                language="java",
                cwe_id="CWE-78",
                owasp_category="A03:2021-Injection",
                sink_patterns=[
                    "Runtime.getRuntime().exec(",
                    "ProcessBuilder(",
                    "System.exec(",
                ],
                source_patterns=[
                    "request.getParameter",
                    "request.getHeader",
                ],
                sanitizer_patterns=[
                    "escapeCommand",
                    "validateCommand",
                ],
                remediation="Avoid executing system commands with user input; use allowlists if necessary",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
                ],
            )
        )

        self.add_pattern(
            VulnerabilityPattern(
                name="command_injection",
                description="Command Injection vulnerability",
                severity="critical",
                language="python",
                cwe_id="CWE-78",
                owasp_category="A03:2021-Injection",
                sink_patterns=[
                    "os.system(",
                    "os.popen(",
                    "subprocess.call(",
                    "subprocess.Popen(",
                    "subprocess.run(",
                    "commands.getoutput(",
                ],
                source_patterns=[
                    "request.args",
                    "request.form",
                    "sys.argv",
                ],
                sanitizer_patterns=[
                    "shlex.quote",
                    "pipes.quote",
                ],
                remediation="Use subprocess with shell=False and pass arguments as list",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
                ],
            )
        )

        # XSS patterns
        self.add_pattern(
            VulnerabilityPattern(
                name="xss",
                description="Cross-Site Scripting (XSS) vulnerability",
                severity="high",
                language="java",
                cwe_id="CWE-79",
                owasp_category="A03:2021-Injection",
                sink_patterns=[
                    "out.print(",
                    "response.getWriter().print(",
                    "response.getOutputStream().print(",
                    "<%=",
                ],
                source_patterns=[
                    "request.getParameter",
                    "request.getHeader",
                ],
                sanitizer_patterns=[
                    "escapeHtml",
                    "encodeForHTML",
                    "ESAPI.encoder",
                    "StringEscapeUtils",
                ],
                remediation="Use context-aware output encoding",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                ],
            )
        )

        self.add_pattern(
            VulnerabilityPattern(
                name="xss",
                description="Cross-Site Scripting (XSS) vulnerability",
                severity="high",
                language="javascript",
                cwe_id="CWE-79",
                owasp_category="A03:2021-Injection",
                sink_patterns=[
                    "innerHTML =",
                    "outerHTML =",
                    "document.write(",
                    "document.writeln(",
                    "eval(",
                ],
                source_patterns=[
                    "req.query",
                    "req.params",
                    "req.body",
                    "location.href",
                ],
                sanitizer_patterns=[
                    "DOMPurify",
                    "he.encode",
                    "escapeHtml",
                ],
                remediation="Use textContent instead of innerHTML; sanitize HTML if needed",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                ],
            )
        )

        # Path Traversal patterns
        self.add_pattern(
            VulnerabilityPattern(
                name="path_traversal",
                description="Path Traversal vulnerability",
                severity="high",
                language="java",
                cwe_id="CWE-22",
                owasp_category="A01:2021-Broken Access Control",
                sink_patterns=[
                    "new FileInputStream(",
                    "new FileReader(",
                    "new File(",
                    "FileUtils.readFileToString(",
                ],
                source_patterns=[
                    "request.getParameter",
                    "request.getPathInfo",
                ],
                sanitizer_patterns=[
                    "getCanonicalPath",
                    "normalize",
                    "FilenameUtils.normalize",
                ],
                remediation="Validate and sanitize file paths; use allowlists",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html",
                ],
            )
        )

        # SSRF patterns
        self.add_pattern(
            VulnerabilityPattern(
                name="ssrf",
                description="Server-Side Request Forgery (SSRF)",
                severity="high",
                language="java",
                cwe_id="CWE-918",
                owasp_category="A10:2021-Server-Side Request Forgery",
                sink_patterns=[
                    "new URL(",
                    "HttpURLConnection",
                    "HttpClient",
                    "RestTemplate",
                ],
                source_patterns=[
                    "request.getParameter",
                    "request.getHeader",
                ],
                sanitizer_patterns=[
                    "validateURL",
                    "URLDenyList",
                ],
                remediation="Use allowlists for allowed URLs; validate and sanitize user input",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
                ],
            )
        )

        # XXE patterns
        self.add_pattern(
            VulnerabilityPattern(
                name="xxe",
                description="XML External Entity (XXE) vulnerability",
                severity="critical",
                language="java",
                cwe_id="CWE-611",
                owasp_category="A05:2021-Security Misconfiguration",
                sink_patterns=[
                    "DocumentBuilderFactory",
                    "SAXParserFactory",
                    "XMLReader",
                    "TransformerFactory",
                ],
                source_patterns=[
                    "request.getInputStream",
                    "request.getReader",
                ],
                sanitizer_patterns=[
                    'setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)',
                ],
                remediation="Disable DTDs and external entities in XML parsers",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
                ],
            )
        )

        # Hardcoded Secrets
        self.add_pattern(
            VulnerabilityPattern(
                name="hardcoded_secrets",
                description="Hardcoded credentials or secrets",
                severity="critical",
                language="*",
                cwe_id="CWE-798",
                owasp_category="A07:2021-Identification and Authentication Failures",
                regex_patterns=[
                    r'password\s*=\s*["\'][^"\']+["\']',
                    r'api_key\s*=\s*["\'][^"\']+["\']',
                    r'secret\s*=\s*["\'][^"\']+["\']',
                    r'token\s*=\s*["\'][^"\']{20,}["\']',
                    r'AWS_ACCESS_KEY_ID\s*=\s*["\'][^"\']+["\']',
                    r'PRIVATE_KEY\s*=\s*["\'][^"\']+["\']',
                ],
                sink_patterns=[
                    "password = ",
                    "secret_key",
                    "api_key",
                    "private_key",
                ],
                remediation="Use environment variables or secure secret management systems",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
                ],
            )
        )

    def add_pattern(self, pattern: VulnerabilityPattern) -> None:
        """Add a vulnerability pattern."""
        lang = pattern.language
        if lang not in self.patterns:
            self.patterns[lang] = []
        self.patterns[lang].append(pattern)

    def load_from_file(self, filepath: str) -> None:
        """Load patterns from a YAML file."""
        try:
            with open(filepath, "r") as f:
                data = yaml.safe_load(f)

            for pattern_data in data.get("patterns", []):
                pattern = VulnerabilityPattern(**pattern_data)
                self.add_pattern(pattern)

            logger.info(f"Loaded patterns from {filepath}")

        except Exception as e:
            logger.error(f"Error loading patterns from {filepath}: {e}")

    def load_from_directory(self, directory: str) -> None:
        """Load all pattern files from a directory."""
        import os

        for filename in os.listdir(directory):
            if filename.endswith((".yaml", ".yml")):
                filepath = os.path.join(directory, filename)
                self.load_from_file(filepath)

    def match_file(
        self,
        file_path: str,
        language: str,
    ) -> list[dict[str, Any]]:
        """Match patterns against a file.

        Args:
            file_path: Path to the source file
            language: Programming language

        Returns:
            List of match results
        """
        matches = []

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                lines = content.split("\n")

            patterns = self.patterns.get(language, [])

            for i, line in enumerate(lines, 1):
                for pattern in patterns:
                    if pattern.matches(line):
                        matches.append({
                            "pattern": pattern.name,
                            "severity": pattern.severity,
                            "line": i,
                            "code": line.strip(),
                            "description": pattern.description,
                            "cwe_id": pattern.cwe_id,
                            "remediation": pattern.remediation,
                        })

        except Exception as e:
            logger.error(f"Error matching file {file_path}: {e}")

        return matches

    def match_code(
        self,
        code: str,
        language: str,
    ) -> list[VulnerabilityPattern]:
        """Match patterns against code snippet.

        Args:
            code: Source code
            language: Programming language

        Returns:
            List of matching patterns
        """
        matches = []
        patterns = self.patterns.get(language, [])

        for pattern in patterns:
            if pattern.matches(code):
                matches.append(pattern)

        return matches

    def get_pattern(self, name: str, language: str) -> Optional[VulnerabilityPattern]:
        """Get a specific pattern by name and language."""
        patterns = self.patterns.get(language, [])
        for pattern in patterns:
            if pattern.name == name:
                return pattern
        return None

    def list_patterns(self, language: Optional[str] = None) -> list[str]:
        """List available pattern names."""
        if language:
            return [p.name for p in self.patterns.get(language, [])]

        names = set()
        for patterns in self.patterns.values():
            for pattern in patterns:
                names.add(pattern.name)
        return sorted(list(names))
