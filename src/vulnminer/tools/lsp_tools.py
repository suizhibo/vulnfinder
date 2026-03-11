"""LSP-related tools for LangChain agent."""

from typing import Type, Optional, Any
from pydantic import BaseModel, Field

from langchain.tools import BaseTool

from vulnminer.lsp.client import LSPClient
from vulnminer.lsp.symbols import SymbolResolver


class FindReferencesInput(BaseModel):
    """Input for finding references."""

    file_path: str = Field(description="Path to the file")
    line: int = Field(description="Line number (1-indexed)")
    character: int = Field(description="Character position (0-indexed)")


class FindReferencesTool(BaseTool):
    """Tool for finding symbol references using LSP."""

    name: str = "find_references"
    description: str = "Find all references to a symbol in the codebase"
    args_schema: Type[BaseModel] = FindReferencesInput

    def __init__(self, lsp_client: Optional[LSPClient] = None):
        super().__init__()
        self._lsp = lsp_client

    def _run(
        self,
        file_path: str,
        line: int,
        character: int,
    ) -> str:
        """Execute the tool."""
        if not self._lsp:
            return "LSP client not available"

        try:
            import asyncio

            resolver = SymbolResolver(self._lsp)
            result = asyncio.run(
                resolver.find_references(
                    f"file://{file_path}", line - 1, character
                )
            )

            if not result:
                return "No references found"

            references = []
            for ref in result:
                uri = ref.get("uri", "").replace("file://", "")
                rng = ref.get("range", {})
                start = rng.get("start", {})
                references.append(
                    f"{uri}:{start.get('line', 0) + 1}:{start.get('character', 0)}"
                )

            return "\n".join(references)

        except Exception as e:
            return f"Error finding references: {e}"

    async def _arun(self, *args, **kwargs) -> str:
        """Async execution not implemented."""
        return self._run(*args, **kwargs)


class GoToDefinitionInput(BaseModel):
    """Input for go to definition."""

    file_path: str = Field(description="Path to the file")
    line: int = Field(description="Line number (1-indexed)")
    character: int = Field(description="Character position (0-indexed)")


class GoToDefinitionTool(BaseTool):
    """Tool for finding symbol definitions using LSP."""

    name: str = "goto_definition"
    description: str = "Go to the definition of a symbol"
    args_schema: Type[BaseModel] = GoToDefinitionInput

    def __init__(self, lsp_client: Optional[LSPClient] = None):
        super().__init__()
        self._lsp = lsp_client

    def _run(
        self,
        file_path: str,
        line: int,
        character: int,
    ) -> str:
        """Execute the tool."""
        if not self._lsp:
            return "LSP client not available"

        try:
            import asyncio

            resolver = SymbolResolver(self._lsp)
            result = asyncio.run(
                resolver.goto_definition(
                    f"file://{file_path}", line - 1, character
                )
            )

            if not result:
                return "No definition found"

            definitions = []
            for defn in result:
                uri = defn.get("uri", "").replace("file://", "")
                rng = defn.get("range", {})
                start = rng.get("start", {})
                definitions.append(
                    f"{uri}:{start.get('line', 0) + 1}:{start.get('character', 0)}"
                )

            return "\n".join(definitions)

        except Exception as e:
            return f"Error finding definition: {e}"

    async def _arun(self, *args, **kwargs) -> str:
        """Async execution not implemented."""
        return self._run(*args, **kwargs)


class GetDocumentSymbolsInput(BaseModel):
    """Input for getting document symbols."""

    file_path: str = Field(description="Path to the file")


class GetDocumentSymbolsTool(BaseTool):
    """Tool for getting document symbols using LSP."""

    name: str = "get_document_symbols"
    description: str = "Get all symbols (classes, methods, functions) in a file"
    args_schema: Type[BaseModel] = GetDocumentSymbolsInput

    def __init__(self, lsp_client: Optional[LSPClient] = None):
        super().__init__()
        self._lsp = lsp_client

    def _run(self, file_path: str) -> str:
        """Execute the tool."""
        if not self._lsp:
            return "LSP client not available"

        try:
            import asyncio

            resolver = SymbolResolver(self._lsp)
            result = asyncio.run(
                resolver.get_document_symbols(f"file://{file_path}")
            )

            if not result:
                return "No symbols found"

            symbols = []
            for sym in result:
                symbols.append(f"{sym.kind}: {sym.name} at line {sym.location.get('range', {}).get('start', {}).get('line', 0) + 1}")

            return "\n".join(symbols)

        except Exception as e:
            return f"Error getting symbols: {e}"

    async def _arun(self, *args, **kwargs) -> str:
        """Async execution not implemented."""
        return self._run(*args, **kwargs)


class SearchWorkspaceSymbolsInput(BaseModel):
    """Input for searching workspace symbols."""

    query: str = Field(description="Search query")


class SearchWorkspaceSymbolsTool(BaseTool):
    """Tool for searching workspace symbols using LSP."""

    name: str = "search_workspace_symbols"
    description: str = "Search for symbols across the entire workspace"
    args_schema: Type[BaseModel] = SearchWorkspaceSymbolsInput

    def __init__(self, lsp_client: Optional[LSPClient] = None):
        super().__init__()
        self._lsp = lsp_client

    def _run(self, query: str) -> str:
        """Execute the tool."""
        if not self._lsp:
            return "LSP client not available"

        try:
            import asyncio

            resolver = SymbolResolver(self._lsp)
            result = asyncio.run(resolver.workspace_search(query))

            if not result:
                return "No symbols found"

            symbols = []
            for sym in result:
                uri = sym.location.get("uri", "").replace("file://", "")
                rng = sym.location.get("range", {})
                start = rng.get("start", {}) if rng else {}
                symbols.append(
                    f"{sym.kind}: {sym.name} at {uri}:{start.get('line', 0) + 1}"
                )

            return "\n".join(symbols[:20])  # Limit results

        except Exception as e:
            return f"Error searching symbols: {e}"

    async def _arun(self, *args, **kwargs) -> str:
        """Async execution not implemented."""
        return self._run(*args, **kwargs)
