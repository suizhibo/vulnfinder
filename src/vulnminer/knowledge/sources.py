"""Source definitions for taint analysis."""

import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)


@dataclass
class Source:
    """Definition of a taint source."""

    name: str
    pattern: str
    language: str
    source_type: str = "user_input"
    description: str = ""
    trusted: bool = False

    def matches(self, code: str) -> bool:
        """Check if code contains this source."""
        return self.pattern in code


class SourceDatabase:
    """Database of taint sources."""

    def __init__(self):
        self.sources: dict[str, list[Source]] = {}
        self._load_default_sources()

    def _load_default_sources(self) -> None:
        """Load default source definitions."""
        # Java sources
        java_sources = [
            Source(
                name="request_parameter",
                pattern="request.getParameter",
                language="java",
                source_type="user_input",
                description="HTTP request parameter",
            ),
            Source(
                name="request_header",
                pattern="request.getHeader",
                language="java",
                source_type="user_input",
                description="HTTP request header",
            ),
            Source(
                name="request_body",
                pattern="request.getReader",
                language="java",
                source_type="user_input",
                description="HTTP request body",
            ),
            Source(
                name="request_input_stream",
                pattern="request.getInputStream",
                language="java",
                source_type="user_input",
                description="HTTP request input stream",
            ),
            Source(
                name="path_variable",
                pattern="@PathVariable",
                language="java",
                source_type="user_input",
                description="Spring path variable",
            ),
            Source(
                name="request_param",
                pattern="@RequestParam",
                language="java",
                source_type="user_input",
                description="Spring request parameter",
            ),
            Source(
                name="request_body_annotation",
                pattern="@RequestBody",
                language="java",
                source_type="user_input",
                description="Spring request body",
            ),
            Source(
                name="query_string",
                pattern="request.getQueryString",
                language="java",
                source_type="user_input",
                description="HTTP query string",
            ),
            Source(
                name="cookie",
                pattern="request.getCookies",
                language="java",
                source_type="user_input",
                description="HTTP cookie",
            ),
        ]
        self.sources["java"] = java_sources

        # Python sources
        python_sources = [
            Source(
                name="flask_args",
                pattern="request.args",
                language="python",
                source_type="user_input",
                description="Flask query parameters",
            ),
            Source(
                name="flask_form",
                pattern="request.form",
                language="python",
                source_type="user_input",
                description="Flask form data",
            ),
            Source(
                name="flask_json",
                pattern="request.json",
                language="python",
                source_type="user_input",
                description="Flask JSON data",
            ),
            Source(
                name="flask_data",
                pattern="request.data",
                language="python",
                source_type="user_input",
                description="Flask request data",
            ),
            Source(
                name="flask_headers",
                pattern="request.headers",
                language="python",
                source_type="user_input",
                description="Flask request headers",
            ),
            Source(
                name="flask_cookies",
                pattern="request.cookies",
                language="python",
                source_type="user_input",
                description="Flask request cookies",
            ),
            Source(
                name="flask_files",
                pattern="request.files",
                language="python",
                source_type="user_input",
                description="Flask uploaded files",
            ),
            Source(
                name="sys_argv",
                pattern="sys.argv",
                language="python",
                source_type="cli_input",
                description="Command line arguments",
            ),
            Source(
                name="input_func",
                pattern="input(",
                language="python",
                source_type="user_input",
                description="User input function",
            ),
            Source(
                name="os_environ",
                pattern="os.environ",
                language="python",
                source_type="environment",
                description="Environment variables",
            ),
        ]
        self.sources["python"] = python_sources

        # Go sources
        go_sources = [
            Source(
                name="url_query",
                pattern="r.URL.Query()",
                language="go",
                source_type="user_input",
                description="URL query parameters",
            ),
            Source(
                name="form_value",
                pattern="r.FormValue",
                language="go",
                source_type="user_input",
                description="Form value",
            ),
            Source(
                name="post_form_value",
                pattern="r.PostFormValue",
                language="go",
                source_type="user_input",
                description="POST form value",
            ),
            Source(
                name="header_get",
                pattern="r.Header.Get",
                language="go",
                source_type="user_input",
                description="HTTP header",
            ),
            Source(
                name="request_body",
                pattern="r.Body",
                language="go",
                source_type="user_input",
                description="HTTP request body",
            ),
            Source(
                name="cookie",
                pattern="r.Cookie",
                language="go",
                source_type="user_input",
                description="HTTP cookie",
            ),
            Source(
                name="os_args",
                pattern="os.Args",
                language="go",
                source_type="cli_input",
                description="Command line arguments",
            ),
        ]
        self.sources["go"] = go_sources

        # JavaScript sources
        js_sources = [
            Source(
                name="express_query",
                pattern="req.query",
                language="javascript",
                source_type="user_input",
                description="Express query parameters",
            ),
            Source(
                name="express_params",
                pattern="req.params",
                language="javascript",
                source_type="user_input",
                description="Express route parameters",
            ),
            Source(
                name="express_body",
                pattern="req.body",
                language="javascript",
                source_type="user_input",
                description="Express request body",
            ),
            Source(
                name="express_headers",
                pattern="req.headers",
                language="javascript",
                source_type="user_input",
                description="Express request headers",
            ),
            Source(
                name="express_cookies",
                pattern="req.cookies",
                language="javascript",
                source_type="user_input",
                description="Express request cookies",
            ),
            Source(
                name="process_argv",
                pattern="process.argv",
                language="javascript",
                source_type="cli_input",
                description="Command line arguments",
            ),
            Source(
                name="window_location",
                pattern="window.location",
                language="javascript",
                source_type="user_input",
                description="Browser location",
            ),
            Source(
                name="document_url",
                pattern="document.URL",
                language="javascript",
                source_type="user_input",
                description="Document URL",
            ),
            Source(
                name="document_cookie",
                pattern="document.cookie",
                language="javascript",
                source_type="user_input",
                description="Document cookie",
            ),
        ]
        self.sources["javascript"] = js_sources

        # PHP sources
        php_sources = [
            Source(
                name="get",
                pattern="$_GET",
                language="php",
                source_type="user_input",
                description="HTTP GET parameters",
            ),
            Source(
                name="post",
                pattern="$_POST",
                language="php",
                source_type="user_input",
                description="HTTP POST parameters",
            ),
            Source(
                name="request",
                pattern="$_REQUEST",
                language="php",
                source_type="user_input",
                description="HTTP request parameters",
            ),
            Source(
                name="cookie",
                pattern="$_COOKIE",
                language="php",
                source_type="user_input",
                description="HTTP cookies",
            ),
            Source(
                name="files",
                pattern="$_FILES",
                language="php",
                source_type="user_input",
                description="Uploaded files",
            ),
            Source(
                name="server",
                pattern="$_SERVER",
                language="php",
                source_type="user_input",
                description="Server variables",
            ),
            Source(
                name="input_php",
                pattern="file_get_contents('php://input')",
                language="php",
                source_type="user_input",
                description="Raw input stream",
            ),
        ]
        self.sources["php"] = php_sources

    def get_sources_for_language(self, language: str) -> list[Source]:
        """Get all sources for a specific language."""
        return self.sources.get(language.lower(), [])

    def find_matching_sources(self, code: str, language: str) -> list[Source]:
        """Find sources that match the given code."""
        sources = self.sources.get(language.lower(), [])
        return [s for s in sources if s.matches(code)]

    def add_source(self, source: Source) -> None:
        """Add a custom source."""
        lang = source.language
        if lang not in self.sources:
            self.sources[lang] = []
        self.sources[lang].append(source)
