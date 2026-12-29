"""One isolated GitHub Copilot turn, readiness check, or device sign-in. Output is NDJSON."""

import asyncio
import json
import os
import re
import shutil
import signal
import sys
import tempfile
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from copilot import CopilotClient


def emit(**fields: str | bool | None) -> None:
    print(json.dumps(fields), flush=True)


def report_failure(**fields: str) -> None:
    emit(**fields)
    if sys.argv[1:] == ["--check"]:
        raise SystemExit(1)


async def sign_in() -> bool:
    gh = shutil.which("gh")
    if not gh:
        emit(status="missingGh")
        return False
    process = await asyncio.create_subprocess_exec(
        gh,
        "auth",
        "login",
        "--hostname",
        "github.com",
        "--web",
        "--skip-ssh-key",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=dict(
            os.environ,
            GH_PROMPT_DISABLED="1",
            NO_COLOR="1",
            GH_BROWSER=os.devnull,
            BROWSER=os.devnull,
            GH_NO_UPDATE_NOTIFIER="1",
        ),
    )
    issued = False
    failure = "loginFailed"
    try:
        async with asyncio.timeout(20) as deadline:
            assert process.stdin is not None and process.stdout is not None
            process.stdin.write(b"\n")
            process.stdin.close()
            while line := await process.stdout.readline():
                match = re.search(rb"\bcode:\s*([A-Z0-9]{4}-[A-Z0-9]{4})\s*$", line)
                if match and not issued:
                    issued = True
                    deadline.reschedule(asyncio.get_running_loop().time() + 900)
                    emit(userCode=match[1].decode("ascii"))
                elif b"expired" in line.lower():
                    failure = "expired"
                elif b"denied" in line.lower():
                    failure = "denied"
            if await process.wait() == 0 and issued:
                return True
    except TimeoutError:
        failure = "expired" if issued else "loginFailed"
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    emit(status=failure)
    return False


async def check_access(client: "CopilotClient", *, list_models: bool) -> bool:
    auth = await client.get_auth_status()
    if not auth.isAuthenticated:
        emit(status="signedOut" if shutil.which("gh") else "missingGh")
        return False
    if not list_models:
        return True
    login = (
        auth.login if re.fullmatch(r"[A-Za-z0-9_-]{1,100}", auth.login or "") else None
    )
    try:
        models = await client.list_models()
    except PermissionError:
        emit(status="noAccess", login=login)
        return False
    except Exception:
        emit(status="modelsUnavailable", login=login)
        return False
    available = any(
        model.id and (model.policy is None or model.policy.state == "enabled")
        for model in models
    )
    emit(status="ready" if available else "noAccess", login=login)
    return available


async def respond(session, prompt):
    from copilot import SessionEventType

    streamed = False

    def event_received(event):
        nonlocal streamed
        if event.type != SessionEventType.ASSISTANT_MESSAGE_DELTA:
            return
        if event.data.delta_content and not event.data.parent_tool_call_id:
            streamed = True
            emit(text=event.data.delta_content)

    unsubscribe = session.on(event_received)
    try:
        reply = await session.send_and_wait(prompt, timeout=100)
        if not streamed and reply and reply.data.content:
            emit(text=reply.data.content)
    except (asyncio.CancelledError, TimeoutError):
        await session.abort()
        raise
    finally:
        unsubscribe()
        await session.disconnect()


def find_runtime() -> str | None:
    if override := os.environ.get("TMFORGE_COPILOT_RUNTIME"):
        return shutil.which(override)

    from copilot._cli_download import ensure_runtime_wrapper

    os.environ["COPILOT_SKIP_CLI_DOWNLOAD"] = "1"
    try:
        return ensure_runtime_wrapper()
    except (RuntimeError, OSError):
        return shutil.which("copilot")


async def run(prompt: str | None, *, check: bool = False) -> None:
    from copilot import CopilotClient, RuntimeConnection
    from copilot.generated.rpc import PermissionDecisionReject

    executable = find_runtime()
    if not executable:
        report_failure(status="missingRuntime")
        return

    def reject(request, invocation):
        return PermissionDecisionReject(feedback="Studio does not grant tool access.")

    with tempfile.TemporaryDirectory(prefix="tmforge-chat-") as folder:
        client = CopilotClient(
            mode="empty",
            working_directory=folder,
            base_directory=folder,
            connection=RuntimeConnection.for_stdio(path=executable),
        )
        async with client:
            if check:
                return
            if (
                not await check_access(client, list_models=prompt is None)
                or prompt is None
            ):
                return
            session = await client.create_session(
                on_permission_request=reject,
                streaming=True,
                working_directory=folder,
                available_tools=[],
                excluded_tools=["builtin:*", "mcp:*", "custom:*"],
                enable_config_discovery=False,
                skip_custom_instructions=True,
                enable_skills=False,
                enable_file_hooks=False,
                enable_host_git_operations=False,
                enable_session_store=False,
                enable_session_telemetry=False,
            )
            await respond(session, prompt)
    emit(done=True)


async def main():
    if sys.platform != "win32":
        asyncio.get_running_loop().add_signal_handler(
            signal.SIGTERM, asyncio.current_task().cancel
        )
    if sys.argv[1:] == ["--check"]:
        async with asyncio.timeout(30):
            await run(None, check=True)
        return
    if sys.argv[1:] in (["--status"], ["--login"]):
        if sys.argv[1:] == ["--login"] and not await sign_in():
            return
        async with asyncio.timeout(30):
            await run(None)
        return
    body = sys.stdin.buffer.read(65537)
    if not body.strip() or len(body) > 65536:
        emit(error="Invalid prompt length.")
        return
    async with asyncio.timeout(115):
        await run(body.decode("utf-8"))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except asyncio.CancelledError:
        pass
    except ImportError:
        report_failure(status="missingSdk")
    except TimeoutError:
        report_failure(error="Copilot timed out. Try again.")
    except Exception as failure:
        if str(failure).startswith("SDK protocol version mismatch:"):
            report_failure(
                error="The Copilot runtime is incompatible with the Studio SDK. Run python -m copilot download-runtime in Studio's Python environment and check any TMFORGE_COPILOT_RUNTIME override."
            )
        else:
            report_failure(
                error="Copilot request failed. Check the SDK, CLI version, GitHub sign-in and Copilot access."
            )
