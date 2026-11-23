import asyncio
import time
from typing import AsyncGenerator, Dict, Any, Optional
import paramiko
from .config import settings
from .sanitizer import CommandSanitizer, SecurityValidationError

class SSHExecutor:
    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        username: Optional[str] = None,
        password: Optional[str] = None
    ):
        self.host = host or settings.SSH_HOST
        self.port = port or settings.SSH_PORT
        self.username = username or settings.SSH_USER
        self.password = password or settings.SSH_PASSWORD

    def _get_client(self) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            timeout=10
        )
        return client

    async def execute_stream(
        self,
        command: str,
        authorized_targets: Optional[list] = None,
        timeout: int = 300
    ) -> AsyncGenerator[Dict[str, Any], None]:
        """
        Validates and executes a command on the Kali VM, streaming output lines.
        Yields dictionaries with type: 'stdout', 'stderr', 'status', 'error', 'done'.
        """
        # Step 1: Validate & Sanitize
        try:
            binary, tokens = CommandSanitizer.sanitize_and_validate(command, authorized_targets)
            safe_command = " ".join(tokens)
        except SecurityValidationError as e:
            yield {
                "type": "error",
                "message": f"Security Validation Blocked: {str(e)}"
            }
            return

        yield {
            "type": "status",
            "message": f"Executing authorized command on Kali VM ({self.host}:{self.port}): `{safe_command}`"
        }

        # Step 2: Establish SSH and run command in a thread
        loop = asyncio.get_event_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def _run_ssh():
            start_time = time.time()
            client = None
            try:
                client = self._get_client()
                # Run the command with line-buffered stdout
                stdin, stdout, stderr = client.exec_command(safe_command, get_pty=True)
                
                for line in iter(stdout.readline, ""):
                    if not line:
                        break
                    loop.call_soon_threadsafe(queue.put_nowait, {"type": "stdout", "text": line})

                exit_status = stdout.channel.recv_exit_status()
                err_content = stderr.read().decode(errors="replace")
                if err_content:
                    loop.call_soon_threadsafe(queue.put_nowait, {"type": "stderr", "text": err_content})

                duration = round(time.time() - start_time, 2)
                loop.call_soon_threadsafe(
                    queue.put_nowait,
                    {
                        "type": "done",
                        "exit_code": exit_status,
                        "duration": duration,
                        "command": safe_command,
                        "binary": binary
                    }
                )
            except Exception as e:
                loop.call_soon_threadsafe(
                    queue.put_nowait,
                    {"type": "error", "message": f"Execution error: {str(e)}"}
                )
            finally:
                if client:
                    client.close()
                loop.call_soon_threadsafe(queue.put_nowait, None) # sentinel

        # Run thread
        runner_future = loop.run_in_executor(None, _run_ssh)

        # Yield items from queue
        while True:
            item = await queue.get()
            if item is None:
                break
            yield item

        await runner_future

    async def execute_sync(
        self,
        command: str,
        authorized_targets: Optional[list] = None
    ) -> Dict[str, Any]:
        """Runs command to completion and returns the aggregated output."""
        stdout_lines = []
        stderr_lines = []
        exit_code = 1
        duration = 0.0
        error_msg = None
        binary = ""

        async for event in self.execute_stream(command, authorized_targets):
            if event["type"] == "stdout":
                stdout_lines.append(event["text"])
            elif event["type"] == "stderr":
                stderr_lines.append(event["text"])
            elif event["type"] == "error":
                error_msg = event["message"]
            elif event["type"] == "done":
                exit_code = event["exit_code"]
                duration = event["duration"]
                binary = event.get("binary", "")

        return {
            "success": error_msg is None and exit_code == 0,
            "error": error_msg,
            "stdout": "".join(stdout_lines),
            "stderr": "".join(stderr_lines),
            "exit_code": exit_code,
            "duration": duration,
            "binary": binary,
            "command": command
        }
