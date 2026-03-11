"""LSP client implementation for VulnMiner."""

import asyncio
import json
import logging
import subprocess
from typing import Any, Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class LSPError(Exception):
    """LSP-related error."""
    pass


class LSPClient:
    """Base LSP client for communicating with language servers."""

    def __init__(
        self,
        server_cmd: list[str],
        root_path: str,
        initialization_options: dict | None = None,
    ):
        """Initialize LSP client.

        Args:
            server_cmd: Command to start the language server
            root_path: Root path of the project
            initialization_options: Additional initialization options
        """
        self.server_cmd = server_cmd
        self.root_path = root_path
        self.initialization_options = initialization_options or {}

        self.process: Optional[subprocess.Popen] = None
        self._message_id = 0
        self._pending_requests: dict[int, asyncio.Future] = {}
        self._initialized = False
        self._capabilities: dict[str, Any] = {}

    async def initialize(self) -> None:
        """Initialize the LSP connection."""
        logger.info(f"Starting LSP server: {' '.join(self.server_cmd)}")

        try:
            self.process = subprocess.Popen(
                self.server_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except Exception as e:
            raise LSPError(f"Failed to start LSP server: {e}")

        # Send initialize request
        init_params = {
            "processId": None,
            "rootPath": self.root_path,
            "rootUri": Path(self.root_path).as_uri(),
            "capabilities": {
                "textDocument": {
                    "synchronization": {
                        "dynamicRegistration": False,
                        "willSave": True,
                        "willSaveWaitUntil": True,
                        "didSave": True,
                    },
                    "completion": {
                        "dynamicRegistration": False,
                        "completionItem": {
                            "snippetSupport": True,
                            "commitCharactersSupport": True,
                            "documentationFormat": ["markdown", "plaintext"],
                            "deprecatedSupport": True,
                            "preselectSupport": True,
                        },
                    },
                    "hover": {
                        "dynamicRegistration": False,
                        "contentFormat": ["markdown", "plaintext"],
                    },
                    "definition": {"dynamicRegistration": False, "linkSupport": True},
                    "references": {"dynamicRegistration": False},
                    "documentSymbol": {"dynamicRegistration": False},
                    "codeAction": {"dynamicRegistration": False},
                    "formatting": {"dynamicRegistration": False},
                    "rename": {"dynamicRegistration": False},
                },
                "workspace": {
                    "applyEdit": True,
                    "workspaceEdit": {"documentChanges": True},
                    "didChangeConfiguration": {"dynamicRegistration": False},
                    "executeCommand": {"dynamicRegistration": False},
                    "workspaceFolders": True,
                    "configuration": True,
                },
            },
            "workspaceFolders": [
                {"uri": Path(self.root_path).as_uri(), "name": Path(self.root_path).name}
            ],
        }

        if self.initialization_options:
            init_params["initializationOptions"] = self.initialization_options

        response = await self._request("initialize", init_params)
        self._capabilities = response.get("capabilities", {})

        # Send initialized notification
        await self._notify("initialized", {})
        self._initialized = True

        logger.info("LSP client initialized successfully")

    async def shutdown(self) -> None:
        """Shutdown the LSP connection."""
        if not self._initialized or not self.process:
            return

        logger.info("Shutting down LSP client")

        try:
            # Send shutdown request
            await self._request("shutdown", None)
            # Send exit notification
            await self._notify("exit", None)

            # Terminate process
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

        except Exception as e:
            logger.error(f"Error during LSP shutdown: {e}")

        finally:
            self._initialized = False
            self.process = None

    def _get_next_id(self) -> int:
        """Get next message ID."""
        self._message_id += 1
        return self._message_id

    def _build_message(self, method: str, params: Any, msg_id: int | None = None) -> str:
        """Build LSP JSON-RPC message."""
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if msg_id is not None:
            message["id"] = msg_id

        content = json.dumps(message)
        header = f"Content-Length: {len(content)}\r\n\r\n"
        return header + content

    async def _request(self, method: str, params: Any) -> Any:
        """Send a request and wait for response."""
        if not self.process:
            raise LSPError("LSP client not initialized")

        msg_id = self._get_next_id()
        message = self._build_message(method, params, msg_id)

        # Create future for response
        future = asyncio.get_event_loop().create_future()
        self._pending_requests[msg_id] = future

        # Send message
        self.process.stdin.write(message)
        self.process.stdin.flush()

        # Wait for response
        try:
            # Start reading responses
            asyncio.create_task(self._read_responses())
            response = await asyncio.wait_for(future, timeout=30)
            return response
        except asyncio.TimeoutError:
            del self._pending_requests[msg_id]
            raise LSPError(f"Request timeout for method {method}")

    async def _notify(self, method: str, params: Any) -> None:
        """Send a notification (no response expected)."""
        if not self.process:
            raise LSPError("LSP client not initialized")

        message = self._build_message(method, params)
        self.process.stdin.write(message)
        self.process.stdin.flush()

    async def _read_responses(self) -> None:
        """Read responses from the language server."""
        if not self.process or not self.process.stdout:
            return

        try:
            while self.process.poll() is None:
                # Read header
                header = ""
                while True:
                    char = self.process.stdout.read(1)
                    if not char:
                        return
                    header += char
                    if header.endswith("\r\n\r\n"):
                        break

                # Parse Content-Length
                content_length = 0
                for line in header.strip().split("\r\n"):
                    if line.startswith("Content-Length:"):
                        content_length = int(line.split(":")[1].strip())
                        break

                # Read content
                content = self.process.stdout.read(content_length)
                message = json.loads(content)

                # Handle response
                if "id" in message:
                    msg_id = message["id"]
                    if msg_id in self._pending_requests:
                        future = self._pending_requests.pop(msg_id)
                        if "error" in message:
                            future.set_exception(LSPError(message["error"]))
                        else:
                            future.set_result(message.get("result"))

        except Exception as e:
            logger.error(f"Error reading LSP responses: {e}")

    # LSP Methods

    async def text_document_did_open(
        self,
        uri: str,
        language_id: str,
        version: int,
        text: str,
    ) -> None:
        """Notify server that document was opened."""
        await self._notify(
            "textDocument/didOpen",
            {
                "textDocument": {
                    "uri": uri,
                    "languageId": language_id,
                    "version": version,
                    "text": text,
                }
            },
        )

    async def text_document_did_close(self, uri: str) -> None:
        """Notify server that document was closed."""
        await self._notify(
            "textDocument/didClose",
            {"textDocument": {"uri": uri}},
        )

    async def text_document_definition(
        self,
        uri: str,
        line: int,
        character: int,
    ) -> list[dict] | None:
        """Get definition location."""
        result = await self._request(
            "textDocument/definition",
            {
                "textDocument": {"uri": uri},
                "position": {"line": line, "character": character},
            },
        )
        return result if isinstance(result, list) else [result] if result else None

    async def text_document_references(
        self,
        uri: str,
        line: int,
        character: int,
        include_declaration: bool = False,
    ) -> list[dict] | None:
        """Find all references to a symbol."""
        result = await self._request(
            "textDocument/references",
            {
                "textDocument": {"uri": uri},
                "position": {"line": line, "character": character},
                "context": {"includeDeclaration": include_declaration},
            },
        )
        return result

    async def text_document_document_symbol(self, uri: str) -> list[dict] | None:
        """Get all symbols in a document."""
        result = await self._request(
            "textDocument/documentSymbol",
            {"textDocument": {"uri": uri}},
        )
        return result

    async def workspace_symbol(self, query: str) -> list[dict] | None:
        """Search for symbols across the workspace."""
        result = await self._request("workspace/symbol", {"query": query})
        return result

    async def text_document_hover(
        self,
        uri: str,
        line: int,
        character: int,
    ) -> dict | None:
        """Get hover information."""
        result = await self._request(
            "textDocument/hover",
            {
                "textDocument": {"uri": uri},
                "position": {"line": line, "character": character},
            },
        )
        return result


class LSPClientManager:
    """Manager for LSP clients."""

    def __init__(self):
        self._clients: dict[str, LSPClient] = {}

    async def start_server(
        self,
        language: str,
        command: str | list[str],
        root_path: str = ".",
    ) -> LSPClient:
        """Start an LSP server for the given language.

        Args:
            language: Programming language
            command: Server command or predefined server name
            root_path: Project root path

        Returns:
            LSPClient instance
        """
        from vulnminer.lsp.servers import get_server_config

        # Resolve command if it's a server name
        if isinstance(command, str) and " " not in command:
            config = get_server_config(language, command)
            if config:
                cmd = config.command
            else:
                cmd = [command]
        else:
            cmd = command if isinstance(command, list) else command.split()

        client = LSPClient(cmd, root_path)
        await client.initialize()

        self._clients[language] = client
        return client

    def get_client(self, language: str) -> Optional[LSPClient]:
        """Get client for a language."""
        return self._clients.get(language)

    async def shutdown(self) -> None:
        """Shutdown all clients."""
        for client in self._clients.values():
            await client.shutdown()
        self._clients.clear()
