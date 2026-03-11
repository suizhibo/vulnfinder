"""Symbol resolution using LSP."""

import logging
from typing import Any, Optional

from vulnminer.lsp.client import LSPClient

logger = logging.getLogger(__name__)


class SymbolInfo:
    """Information about a code symbol."""

    def __init__(
        self,
        name: str,
        kind: str,
        location: dict[str, Any],
        container: str | None = None,
        detail: str | None = None,
    ):
        self.name = name
        self.kind = kind
        self.location = location
        self.container = container
        self.detail = detail

    def __repr__(self) -> str:
        return f"SymbolInfo({self.name}, {self.kind})"


class SymbolResolver:
    """Resolver for code symbols using LSP."""

    # Symbol kinds from LSP specification
    SYMBOL_KINDS = {
        1: "File",
        2: "Module",
        3: "Namespace",
        4: "Package",
        5: "Class",
        6: "Method",
        7: "Property",
        8: "Field",
        9: "Constructor",
        10: "Enum",
        11: "Interface",
        12: "Function",
        13: "Variable",
        14: "Constant",
        15: "String",
        16: "Number",
        17: "Boolean",
        18: "Array",
        19: "Object",
        20: "Key",
        21: "Null",
        22: "EnumMember",
        23: "Struct",
        24: "Event",
        25: "Operator",
        26: "TypeParameter",
    }

    def __init__(self, lsp_client: LSPClient):
        self.lsp = lsp_client
        self._cache: dict[str, list[SymbolInfo]] = {}

    def _get_symbol_kind(self, kind_num: int) -> str:
        """Convert symbol kind number to string."""
        return self.SYMBOL_KINDS.get(kind_num, "Unknown")

    def _parse_symbol(self, symbol_data: dict[str, Any]) -> SymbolInfo:
        """Parse symbol data from LSP response."""
        name = symbol_data.get("name", "unknown")
        kind = self._get_symbol_kind(symbol_data.get("kind", 0))
        location = symbol_data.get("location", {})
        container = symbol_data.get("containerName")
        detail = symbol_data.get("detail")

        return SymbolInfo(name, kind, location, container, detail)

    async def get_document_symbols(self, uri: str) -> list[SymbolInfo]:
        """Get all symbols in a document.

        Args:
            uri: Document URI

        Returns:
            List of SymbolInfo
        """
        if uri in self._cache:
            return self._cache[uri]

        try:
            result = await self.lsp.text_document_document_symbol(uri)
            if not result:
                return []

            symbols = []
            for item in result:
                if "location" in item:
                    # DocumentSymbol
                    symbols.append(self._parse_symbol(item))
                elif "children" in item:
                    # Hierarchical symbol, flatten it
                    symbols.extend(self._flatten_symbols(item))

            self._cache[uri] = symbols
            return symbols

        except Exception as e:
            logger.error(f"Error getting document symbols: {e}")
            return []

    def _flatten_symbols(self, symbol: dict[str, Any], parent: str | None = None) -> list[SymbolInfo]:
        """Flatten hierarchical symbol structure."""
        symbols = []

        symbol_info = self._parse_symbol(symbol)
        if parent:
            symbol_info.container = parent
        symbols.append(symbol_info)

        for child in symbol.get("children", []):
            symbols.extend(self._flatten_symbols(child, symbol.get("name")))

        return symbols

    async def find_references(
        self,
        uri: str,
        line: int,
        character: int,
        include_declaration: bool = False,
    ) -> list[dict[str, Any]]:
        """Find all references to a symbol.

        Args:
            uri: Document URI
            line: Line number (0-indexed)
            character: Character position (0-indexed)
            include_declaration: Include declaration in results

        Returns:
            List of reference locations
        """
        try:
            result = await self.lsp.text_document_references(
                uri, line, character, include_declaration
            )
            return result or []

        except Exception as e:
            logger.error(f"Error finding references: {e}")
            return []

    async def goto_definition(
        self,
        uri: str,
        line: int,
        character: int,
    ) -> list[dict[str, Any]]:
        """Go to definition of a symbol.

        Args:
            uri: Document URI
            line: Line number (0-indexed)
            character: Character position (0-indexed)

        Returns:
            List of definition locations
        """
        try:
            result = await self.lsp.text_document_definition(uri, line, character)
            return result or []

        except Exception as e:
            logger.error(f"Error finding definition: {e}")
            return []

    async def find_symbol_by_name(
        self,
        uri: str,
        name: str,
        kind: str | None = None,
    ) -> list[SymbolInfo]:
        """Find symbols by name in a document.

        Args:
            uri: Document URI
            name: Symbol name to search for
            kind: Optional symbol kind filter

        Returns:
            List of matching symbols
        """
        symbols = await self.get_document_symbols(uri)
        results = []

        for symbol in symbols:
            if symbol.name == name:
                if kind is None or symbol.kind == kind:
                    results.append(symbol)

        return results

    async def get_symbol_at_position(
        self,
        uri: str,
        line: int,
        character: int,
    ) -> Optional[SymbolInfo]:
        """Get symbol information at a specific position.

        Args:
            uri: Document URI
            line: Line number
            character: Character position

        Returns:
            SymbolInfo if found, None otherwise
        """
        symbols = await self.get_document_symbols(uri)

        for symbol in symbols:
            loc = symbol.location
            if "range" in loc:
                rng = loc["range"]
                start = rng.get("start", {})
                end = rng.get("end", {})

                # Check if position is within symbol range
                if (start.get("line", 0) <= line <= end.get("line", 0)):
                    if start.get("line") == end.get("line"):
                        if start.get("character", 0) <= character <= end.get("character", 0):
                            return symbol
                    else:
                        return symbol

        return None

    async def workspace_search(self, query: str) -> list[SymbolInfo]:
        """Search for symbols across the workspace.

        Args:
            query: Search query

        Returns:
            List of matching symbols
        """
        try:
            result = await self.lsp.workspace_symbol(query)
            if not result:
                return []

            return [self._parse_symbol(item) for item in result]

        except Exception as e:
            logger.error(f"Error searching workspace symbols: {e}")
            return []

    def clear_cache(self) -> None:
        """Clear the symbol cache."""
        self._cache.clear()
