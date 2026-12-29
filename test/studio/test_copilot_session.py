import asyncio
import importlib.util
import os
import sys
import unittest
from asyncio import create_subprocess_exec
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, call, patch

spec = importlib.util.spec_from_file_location(
    "copilot_session",
    Path(__file__).resolve().parents[2]
    / "src/ThreatModelForge.Studio/scripts/copilot_session.py",
)
assert spec and spec.loader
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


class CopilotAccessTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.emit = self.enterContext(patch.object(worker, "emit"))
        self.which = self.enterContext(
            patch.object(worker.shutil, "which", return_value="/test/gh")
        )
        self.launch = self.enterContext(patch.object(asyncio, "create_subprocess_exec"))

    def test_runtime_prefers_explicit_override_then_offline_sdk_cache_then_path(self):
        def cached_runtime() -> str:
            self.assertEqual(os.environ.get("COPILOT_SKIP_CLI_DOWNLOAD"), "1")
            return "/sdk/copilot-runtime"

        cache = SimpleNamespace(ensure_runtime_wrapper=Mock(side_effect=cached_runtime))
        self.enterContext(patch.dict(sys.modules, {"copilot._cli_download": cache}))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        os.environ["TMFORGE_COPILOT_RUNTIME"] = "/custom/runtime"
        self.which.return_value = "/custom/runtime"
        self.assertEqual(worker.find_runtime(), "/custom/runtime")
        self.which.assert_called_once_with("/custom/runtime")
        cache.ensure_runtime_wrapper.assert_not_called()

        del os.environ["TMFORGE_COPILOT_RUNTIME"]
        self.which.return_value = "/bin/copilot"
        self.assertEqual(worker.find_runtime(), "/sdk/copilot-runtime")
        cache.ensure_runtime_wrapper.side_effect = RuntimeError("not cached")
        self.assertEqual(worker.find_runtime(), "/bin/copilot")
        self.which.assert_called_with("copilot")

    async def test_check_negotiates_protocol_without_account_or_chat(self):
        client = AsyncMock()
        sdk = Mock()
        sdk.CopilotClient.return_value = client
        self.enterContext(
            patch.dict(sys.modules, {"copilot": sdk, "copilot.generated.rpc": Mock()})
        )
        self.enterContext(
            patch.object(worker, "find_runtime", return_value="/sdk/copilot-runtime")
        )
        await worker.run(None, check=True)
        sdk.RuntimeConnection.for_stdio.assert_called_once_with(
            path="/sdk/copilot-runtime"
        )
        client.__aenter__.assert_awaited_once()
        client.__aexit__.assert_awaited_once()
        client.get_auth_status.assert_not_called()
        client.create_session.assert_not_called()

    async def test_readiness_checks_policy_without_a_chat_session(self):
        auth = SimpleNamespace(isAuthenticated=False, login="studio-test")
        model = SimpleNamespace(id="chat", policy=SimpleNamespace(state="disabled"))
        client = SimpleNamespace(
            get_auth_status=AsyncMock(return_value=auth),
            list_models=AsyncMock(return_value=[model]),
        )
        await worker.check_access(client, list_models=True)
        self.emit.assert_called_with(status="signedOut")
        client.list_models.assert_not_called()
        auth.isAuthenticated = True
        await worker.check_access(client, list_models=True)
        self.emit.assert_called_with(status="noAccess", login="studio-test")
        model.policy.state = "enabled"
        await worker.check_access(client, list_models=True)
        self.emit.assert_called_with(status="ready", login="studio-test")
        client.list_models.side_effect = PermissionError("private details")
        await worker.check_access(client, list_models=True)
        self.emit.assert_called_with(status="noAccess", login="studio-test")
        client.list_models.side_effect = ConnectionError("private details")
        await worker.check_access(client, list_models=True)
        self.emit.assert_called_with(status="modelsUnavailable", login="studio-test")
        self.launch.assert_not_called()

    async def test_missing_gh_does_not_launch_login(self):
        self.which.return_value = None
        self.assertFalse(await worker.sign_in())
        self.emit.assert_called_once_with(status="missingGh")
        self.launch.assert_not_called()

    async def test_login_only_emits_user_code_then_checks_actual_sdk_access(self):
        source = (
            'import sys; sys.stdin.readline(); print("! First copy your one-time code: ABCD-1234", file=sys.stderr); '
            'print("https://other.invalid/login/device"); print("private diagnostics")'
        )
        self.launch.return_value = await create_subprocess_exec(
            sys.executable,
            "-I",
            "-c",
            source,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        with patch.object(sys, "argv", ["worker", "--login"]), patch.object(
            worker, "run"
        ) as run:
            await worker.main()
        self.assertEqual(
            self.launch.call_args.args,
            (
                "/test/gh",
                "auth",
                "login",
                "--hostname",
                "github.com",
                "--web",
                "--skip-ssh-key",
            ),
        )
        self.emit.assert_called_once_with(userCode="ABCD-1234")
        run.assert_awaited_once_with(None)

    async def test_cli_failures_do_not_leak_output_or_report_success(self):
        for reason, status in [
            (b"expired_token", "expired"),
            (b"access_denied", "denied"),
            (b"other", "loginFailed"),
        ]:
            output = asyncio.StreamReader()
            output.feed_data(b"private diagnostics: " + reason + b"\n")
            output.feed_eof()
            self.launch.return_value = Mock(
                stdout=output, wait=AsyncMock(return_value=1), returncode=1
            )
            self.assertFalse(await worker.sign_in())
            self.emit.assert_called_once_with(status=status)
            self.emit.reset_mock()

    async def test_cancel_during_authorization_reaps_cli(self):
        issued = asyncio.Event()

        def observe_code(**fields: str) -> None:
            if "userCode" in fields:
                issued.set()

        self.emit.side_effect = observe_code
        output = asyncio.StreamReader()
        output.feed_data(b"First copy your one-time code: ABCD-1234\n")
        process = Mock(stdout=output, wait=AsyncMock(), returncode=None)
        self.launch.return_value = process
        task = asyncio.create_task(worker.sign_in())
        await asyncio.wait_for(issued.wait(), 2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        process.kill.assert_called_once()
        process.wait.assert_awaited_once()
        self.assertEqual(self.emit.call_args_list, [call(userCode="ABCD-1234")])


if __name__ == "__main__":
    unittest.main()
