"""Language server configurations for different languages."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class LanguageServerConfig:
    """Configuration for a language server."""

    name: str
    language: str
    command: list[str]
    file_extensions: list[str]
    initialization_options: dict[str, Any] = field(default_factory=dict)
    environment_variables: dict[str, str] = field(default_factory=dict)


# Default configurations for common language servers
LANGUAGE_SERVERS: dict[str, list[LanguageServerConfig]] = {
    "java": [
        LanguageServerConfig(
            name="jdtls",
            language="java",
            command=["jdtls"],
            file_extensions=[".java"],
            initialization_options={
                "bundles": [],
                "workspaceFolders": ["src"],
            },
        ),
    ],
    "python": [
        LanguageServerConfig(
            name="pylsp",
            language="python",
            command=["python-lsp-server"],
            file_extensions=[".py"],
            initialization_options={
                "pylsp": {
                    "plugins": {
                        "pycodestyle": {"enabled": False},
                        "pyflakes": {"enabled": False},
                        "jedi_completion": {"enabled": True},
                        "jedi_definition": {"enabled": True},
                        "jedi_hover": {"enabled": True},
                        "jedi_references": {"enabled": True},
                    }
                }
            },
        ),
        LanguageServerConfig(
            name="pyright",
            language="python",
            command=["pyright-langserver", "--stdio"],
            file_extensions=[".py"],
            initialization_options={
                "python": {
                    "analysis": {
                        "typeCheckingMode": "basic",
                        "autoSearchPaths": True,
                        "useLibraryCodeForTypes": True,
                    }
                }
            },
        ),
    ],
    "go": [
        LanguageServerConfig(
            name="gopls",
            language="go",
            command=["gopls"],
            file_extensions=[".go"],
            initialization_options={
                "usePlaceholders": True,
                "ui.diagnostic.annotations": {
                    "bounds": True,
                    "escape": True,
                    "inline": True,
                    "nil": True,
                },
            },
        ),
    ],
    "rust": [
        LanguageServerConfig(
            name="rust-analyzer",
            language="rust",
            command=["rust-analyzer"],
            file_extensions=[".rs"],
            initialization_options={
                "cargo": {"loadOutDirsFromCheck": True},
                "procMacro": {"enable": True},
                "checkOnSave": {"command": "clippy"},
            },
        ),
    ],
    "javascript": [
        LanguageServerConfig(
            name="typescript-language-server",
            language="javascript",
            command=["typescript-language-server", "--stdio"],
            file_extensions=[".js", ".jsx", ".ts", ".tsx"],
            initialization_options={
                "preferences": {
                    "includeCompletionsForModuleExports": True,
                    "includeCompletionsWithInsertText": True,
                }
            },
        ),
    ],
    "typescript": [
        LanguageServerConfig(
            name="typescript-language-server",
            language="typescript",
            command=["typescript-language-server", "--stdio"],
            file_extensions=[".ts", ".tsx", ".js", ".jsx"],
            initialization_options={
                "preferences": {
                    "includeCompletionsForModuleExports": True,
                    "includeCompletionsWithInsertText": True,
                }
            },
        ),
    ],
    "php": [
        LanguageServerConfig(
            name="intelephense",
            language="php",
            command=["intelephense", "--stdio"],
            file_extensions=[".php"],
            initialization_options={
                "storagePath": "/tmp/intelephense",
            },
        ),
    ],
    "csharp": [
        LanguageServerConfig(
            name="csharp-ls",
            language="csharp",
            command=["csharp-ls"],
            file_extensions=[".cs"],
            initialization_options={},
        ),
    ],
}


def get_server_config(language: str, name: str | None = None) -> LanguageServerConfig | None:
    """Get configuration for a language server.

    Args:
        language: Programming language
        name: Specific server name (if None, returns first available)

    Returns:
        LanguageServerConfig or None if not found
    """
    configs = LANGUAGE_SERVERS.get(language.lower())
    if not configs:
        return None

    if name:
        for config in configs:
            if config.name == name:
                return config
        return None

    return configs[0]


def list_supported_languages() -> list[str]:
    """List all supported languages."""
    return list(LANGUAGE_SERVERS.keys())


def list_servers_for_language(language: str) -> list[str]:
    """List available servers for a language."""
    configs = LANGUAGE_SERVERS.get(language.lower(), [])
    return [config.name for config in configs]
