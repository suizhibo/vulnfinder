"""Vulnerability pattern database."""

import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class VulnEntry:
    """Entry in the vulnerability database."""

    id: str
    name: str
    description: str
    cwe_id: str
    severity: str
    language: str
    vulnerable_code: str = ""
    patched_code: str = ""
    detection_patterns: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    added_date: Optional[datetime] = None
    tags: list[str] = field(default_factory=list)

    def __post_init__(self):
        if self.added_date is None:
            self.added_date = datetime.now()


class VulnDatabase:
    """Database of known vulnerability patterns."""

    def __init__(self):
        self.entries: dict[str, list[VulnEntry]] = {}
        self._load_default_entries()

    def _load_default_entries(self) -> None:
        """Load default vulnerability entries."""
        # SQL Injection entries
        sql_injection = [
            VulnEntry(
                id="SQLI-001",
                name="Dynamic SQL Query Construction",
                description="User input is concatenated directly into SQL queries without parameterization",
                cwe_id="CWE-89",
                severity="critical",
                language="java",
                vulnerable_code="String query = \"SELECT * FROM users WHERE id = '\" + userId + \"'\";",
                patched_code="String query = \"SELECT * FROM users WHERE id = ?\"; PreparedStatement stmt = conn.prepareStatement(query); stmt.setString(1, userId);",
                detection_patterns=["+.*executeQuery", "+.*executeUpdate", "String.*+.*SELECT"],
                references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                tags=["sql_injection", "injection", "database"],
            ),
            VulnEntry(
                id="SQLI-002",
                name="Raw SQL in ORM Query",
                description="User input used in ORM raw query methods",
                cwe_id="CWE-89",
                severity="critical",
                language="python",
                vulnerable_code="User.objects.raw('SELECT * FROM users WHERE id = %s' % user_id)",
                patched_code="User.objects.filter(id=user_id)",
                detection_patterns=[".raw(.*%", ".raw(.*f\"", ".raw(.*+"],
                references=["https://docs.djangoproject.com/en/stable/topics/db/sql/"],
                tags=["sql_injection", "orm", "django"],
            ),
        ]
        self.entries["sql_injection"] = sql_injection

        # Command Injection entries
        cmd_injection = [
            VulnEntry(
                id="CMDI-001",
                name="Runtime Command Execution",
                description="User input passed directly to command execution functions",
                cwe_id="CWE-78",
                severity="critical",
                language="java",
                vulnerable_code="Runtime.getRuntime().exec(\"ls \" + userInput);",
                patched_code="Use ProcessBuilder with validated arguments list",
                detection_patterns=["Runtime.*exec", "ProcessBuilder"],
                references=["https://owasp.org/www-community/attacks/Command_Injection"],
                tags=["command_injection", "injection", "rce"],
            ),
        ]
        self.entries["command_injection"] = cmd_injection

        # XSS entries
        xss = [
            VulnEntry(
                id="XSS-001",
                name="Reflected XSS",
                description="User input output directly without encoding",
                cwe_id="CWE-79",
                severity="high",
                language="java",
                vulnerable_code="out.println(request.getParameter(\"name\"));",
                patched_code="out.println(ESAPI.encoder().encodeForHTML(request.getParameter(\"name\")));",
                detection_patterns=["out.print(.*request", "response.getWriter().print(.*request"],
                references=["https://owasp.org/www-community/attacks/xss/"],
                tags=["xss", "injection", "web"],
            ),
        ]
        self.entries["xss"] = xss

        # Path Traversal entries
        path_traversal = [
            VulnEntry(
                id="PT-001",
                name="File Path Construction",
                description="User input used in file path construction",
                cwe_id="CWE-22",
                severity="high",
                language="java",
                vulnerable_code="new FileInputStream(\"uploads/\" + filename);",
                patched_code="Use getCanonicalPath() and validate against base directory",
                detection_patterns=["new FileInputStream", "new FileReader", "FileUtils"],
                references=["https://owasp.org/www-community/attacks/Path_Traversal"],
                tags=["path_traversal", "file", "lfi"],
            ),
        ]
        self.entries["path_traversal"] = path_traversal

    def get_entries_by_type(self, vuln_type: str) -> list[VulnEntry]:
        """Get entries by vulnerability type."""
        return self.entries.get(vuln_type, [])

    def get_entries_by_language(self, language: str) -> list[VulnEntry]:
        """Get entries by programming language."""
        results = []
        for entries in self.entries.values():
            for entry in entries:
                if entry.language == language:
                    results.append(entry)
        return results

    def search_entries(self, query: str) -> list[VulnEntry]:
        """Search entries by keyword."""
        results = []
        query = query.lower()

        for entries in self.entries.values():
            for entry in entries:
                if (query in entry.name.lower() or
                    query in entry.description.lower() or
                    query in entry.cwe_id.lower() or
                    any(query in tag.lower() for tag in entry.tags)):
                    results.append(entry)

        return results

    def add_entry(self, entry: VulnEntry) -> None:
        """Add a new vulnerability entry."""
        for tag in entry.tags:
            if tag not in self.entries:
                self.entries[tag] = []
            self.entries[tag].append(entry)

    def get_entry_by_id(self, entry_id: str) -> Optional[VulnEntry]:
        """Get entry by ID."""
        for entries in self.entries.values():
            for entry in entries:
                if entry.id == entry_id:
                    return entry
        return None
