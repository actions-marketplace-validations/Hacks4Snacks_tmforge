"""Dependency-free packaging and bundled-validator checks for the public plugin."""

from __future__ import annotations

import ast
import copy
import importlib.util
import io
import json
import os
import random
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from urllib.parse import SplitResult, unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "plugins" / "tmforge"
SKILL = PLUGIN / "skills" / "strider-threat-modeling"
SCRIPTS = SKILL / "scripts"

layout_spec = importlib.util.spec_from_file_location(
    "plugin_layout_checks", SCRIPTS / "check_layout.py"
)
assert layout_spec is not None and layout_spec.loader is not None
check_layout = importlib.util.module_from_spec(layout_spec)
with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    layout_spec.loader.exec_module(check_layout)


class PluginTests(unittest.TestCase):
    def test_managed_cli_version_matches_plugin_manifest(self):
        manifest = json.loads((PLUGIN / "plugin.json").read_text(encoding="utf-8"))
        launcher = PLUGIN / "skills/threat-modeling-tmforge/scripts/tmforge.py"
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory).resolve() / "cache"
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(launcher),
                    "--cache-dir",
                    str(cache),
                    "--status",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout)["version"], manifest["version"])
            self.assertFalse(cache.exists())

    def test_manifest_matches_agent_plugins_and_product_version(self):
        manifest = json.loads((PLUGIN / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(
            manifest["$schema"],
            "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
        )
        self.assertEqual(manifest["name"], PLUGIN.name)
        self.assertTrue(
            set(manifest)
            <= {
                "$schema",
                "name",
                "version",
                "description",
                "author",
                "homepage",
                "repository",
                "license",
                "keywords",
                "extensions",
            }
        )
        self.assertTrue(manifest["description"])
        self.assertTrue(manifest["author"]["name"])
        self.assertEqual(manifest["license"], "MIT")
        self.assertEqual(
            manifest["repository"], "https://github.com/Hacks4Snacks/tmforge"
        )
        self.assertRegex(manifest["version"], r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
        for keyword in manifest["keywords"]:
            self.assertRegex(keyword, r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
        version = ET.parse(ROOT / "Directory.Build.props").findtext(".//VersionPrefix")
        self.assertEqual(manifest["version"], version)
        release = json.loads((ROOT / "release-please-config.json").read_text())
        self.assertIn(
            {
                "type": "json",
                "path": "plugins/tmforge/plugin.json",
                "jsonpath": "$.version",
            },
            release["packages"]["."]["extra-files"],
        )

    def test_repository_marketplace_matches_plugin_and_release_updater(self):
        catalog = json.loads(
            (ROOT / ".github/plugin/marketplace.json").read_text(encoding="utf-8")
        )
        manifest = json.loads((PLUGIN / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(catalog["name"], "tmforge")
        self.assertEqual(catalog["owner"]["name"], manifest["author"]["name"])
        self.assertEqual(len(catalog["plugins"]), 1)
        entry = catalog["plugins"][0]
        for field in ("name", "description", "version"):
            self.assertEqual(entry[field], manifest[field])
        self.assertEqual(entry["source"], "./plugins/tmforge")
        self.assertEqual((ROOT / entry["source"]).resolve(), PLUGIN.resolve())
        release = json.loads(
            (ROOT / "release-please-config.json").read_text(encoding="utf-8")
        )
        self.assertIn(
            {
                "type": "json",
                "path": ".github/plugin/marketplace.json",
                "jsonpath": "$.plugins[0].version",
            },
            release["packages"]["."]["extra-files"],
        )

    def test_plugin_license_matches_repository(self):
        self.assertEqual(
            (PLUGIN / "LICENSE.md").read_bytes(), (ROOT / "LICENSE.md").read_bytes()
        )

    def test_agent_and_skills_are_discoverable(self):
        agents = {
            path.name: path
            for path in (PLUGIN / "com.github.copilot" / "agents").glob("*.agent.md")
        }
        self.assertEqual(
            agents.keys(), {"strider.agent.md", "strider-reviewer.agent.md"}
        )
        agent = agents["strider.agent.md"].read_text(encoding="utf-8")
        frontmatter = agent.split("---", 2)[1]
        self.assertIn("name: Strider\n", frontmatter)
        self.assertNotRegex(frontmatter, r"(?m)^(target|id|skills):")
        self.assertIn(
            "tools: [read, search, execute, edit, todo, skill, ask_user, agent]",
            frontmatter,
        )
        reviewer = agents["strider-reviewer.agent.md"].read_text(encoding="utf-8")
        self.assertIn("tools: [read, search]\n", reviewer.split("---", 2)[1])
        skills = sorted((PLUGIN / "skills").glob("*/SKILL.md"))
        self.assertEqual(
            [path.parent.name for path in skills],
            ["strider-threat-modeling", "threat-modeling-tmforge"],
        )
        for path in [*agents.values(), *skills]:
            with self.subTest(path=path.relative_to(PLUGIN)):
                text = path.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("---\n"))
                header = text.split("---", 2)[1]
                description = re.search(r"(?m)^description: '([^\n]+)'$", header)
                self.assertIsNotNone(description)
                if description is not None:
                    self.assertGreaterEqual(len(description[1]), 10)
                    self.assertLessEqual(len(description[1]), 1024)
                if path.name == "SKILL.md":
                    self.assertIn(f"name: {path.parent.name}\n", header)
                    self.assertLess(len(text.splitlines()), 500)

    def test_local_links_stay_inside_plugin_or_owning_skill(self):
        skill_roots = [
            path.parent.resolve() for path in (PLUGIN / "skills").glob("*/SKILL.md")
        ]
        unlisted = {
            guide
            for root in skill_roots
            for guide in (root / "references").rglob("*.md")
        }
        for path in PLUGIN.rglob("*.md"):
            # A skill's assets must be self-contained, not merely inside the plugin.
            link_root = next(
                (root for root in skill_roots if path.resolve().is_relative_to(root)),
                PLUGIN.resolve(),
            )
            text = path.read_text(encoding="utf-8")
            # Examples are not resource declarations.
            text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
            for link in re.findall(r"\[[^\]]+\]\(([^\s)]+)\)", text):
                parsed: SplitResult = urlsplit(link)
                if parsed.scheme or not parsed.path:
                    continue
                with self.subTest(path=path.relative_to(PLUGIN), link=link):
                    target = (path.parent / unquote(parsed.path)).resolve()
                    self.assertTrue(
                        target.is_relative_to(link_root),
                        f"{link} leaves its resource root: {link_root}",
                    )
                    self.assertTrue(target.exists(), str(target))
                    if path.name == "SKILL.md":
                        unlisted.discard(target)
        self.assertFalse(unlisted, f"Guides missing from SKILL.md: {unlisted}")

    def test_payload_has_no_binaries_caches_or_symlinks(self):
        forbidden = {
            "__pycache__",
            ".mypy_cache",
            ".pytest_cache",
            ".ruff_cache",
            ".venv",
        }
        for path in PLUGIN.rglob("*"):
            with self.subTest(path=path.relative_to(PLUGIN)):
                self.assertFalse(path.is_symlink())
                self.assertNotIn(path.name, forbidden)
                if path.is_file():
                    self.assertIn(path.suffix, {".md", ".json", ".py"})
                    self.assertLess(path.stat().st_size, 5 * 1024 * 1024)
        self.assertTrue((SCRIPTS / "validate_changed_packages.py").is_file())
        self.assertFalse((SCRIPTS / "validate_change_packages.py").exists())
        self.assertFalse((PLUGIN / "mcp.json").exists())
        self.assertFalse((PLUGIN / "com.github.copilot" / "hooks").exists())

    def test_scripts_use_stdlib_and_python310_syntax(self):
        for path in PLUGIN.rglob("*.py"):
            siblings = {sibling.stem for sibling in path.parent.glob("*.py")}
            with self.subTest(path=path.relative_to(PLUGIN)):
                tree = ast.parse(
                    path.read_text(encoding="utf-8"), feature_version=(3, 10)
                )
                for node in ast.walk(tree):
                    modules: list[str] = []
                    if isinstance(node, ast.Import):
                        modules = [alias.name.split(".")[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        modules = [node.module.split(".")[0]]
                    for module in modules:
                        self.assertIn(module, sys.stdlib_module_names | siblings)

    def test_bundled_self_tests(self):
        cases = [
            ("validate_analysis.py", "--self-test"),
            ("render_analysis.py", "--self-test"),
            ("validate_package.py", "--self-test"),
            ("generate_suppressions.py", "--self-test"),
            ("validate_changed_packages.py", "self-test"),
        ]
        with tempfile.TemporaryDirectory(prefix="tmforge-self-tests-") as directory:
            for script, option in cases:
                with self.subTest(script=script):
                    result = subprocess.run(
                        [sys.executable, "-B", str(SCRIPTS / script), option],
                        cwd=directory,
                        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    self.assertEqual(
                        result.returncode, 0, result.stdout + result.stderr
                    )

    def test_standalone_report_has_no_companion_dependency(self):
        with tempfile.TemporaryDirectory(prefix="tmforge-markdown-") as directory:
            report = Path(directory).resolve() / "report.md"
            command = [
                sys.executable,
                "-B",
                str(SCRIPTS / "render_analysis.py"),
                str(SKILL / "assets" / "analysis.example.json"),
                "--standalone-report",
                str(report),
            ]
            for options in ([], ["--check"]):
                result = subprocess.run(
                    [*command, *options],
                    cwd=directory,
                    env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PATH=""),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                [path.name for path in Path(directory).iterdir()], ["report.md"]
            )
            content = report.read_text(encoding="utf-8")
            self.assertNotIn("analysis.example.json", content)
            self.assertNotIn("data-flow.md", content)
            self.assertNotIn("```mermaid", content)
            self.assertIn("Enter Service boundary (TB1) [authority]", content)
            self.assertIn("## Architecture and Data Flows", content)
            self.assertIn("### Architecture Reconciliation", content)
            self.assertIn("## Security Guarantees", content)
            self.assertIn("**Guarantee at stake:**", content)
            self.assertIn(
                "**Unresolved cells: 4 of 12, held by 2 evidence questions.**", content
            )
            self.assertIn("[Submit request (F1)](#flow-f1)", content)


class AccuracyBenchmarkTests(unittest.TestCase):
    def benchmark(self, *args: str, error: str | None = None):
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "test/plugin/score_accuracy.py"), *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def setUp(self):
        with patch.object(sys, "path", [str(Path(__file__).parent), *sys.path]):
            import score_accuracy

        self.scorer = score_accuracy
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "key.json").write_text(
            '{"G1":"Integrity of the request","G2":"Retention of the response"}',
            encoding="utf-8",
        )
        for name in ("A", "B"):
            run = self.root / name
            run.mkdir()
            (run / "analysis.json").write_bytes(
                (SKILL / "assets/analysis.example.json").read_bytes()
            )
            (run / "run.json").write_text(
                '{"model":"same","prompt":"same","sources":"rev1","tools":"same","budget":100}',
                encoding="utf-8",
            )
            (run / "model.tm7").write_bytes(b"mock native model")
            _, review = self.scorer.read_run(run)
            review["native"]["model.tm7"].update(
                viewer="Test viewer at 100%",
                labels="pass",
                routes="pass",
                boundaries="pass",
                notes="Traced the request to the handler.",
            )
            review["architecture"] = dict.fromkeys(review["architecture"], "supported")
            review["findings"]["EXAMPLEREQUE-T-001"] = (
                "G1" if name == "A" else "unmatched"
            )
            review["controls"]["EXAMPLEREQUE-T-001:1"] = "not-credited"
            if name == "B":
                review["architecture"]["F1"] = "unsupported"
                review["controls"]["EXAMPLEREQUE-T-001:1"] = "unsupported"
            (run / "review.json").write_text(json.dumps(review), encoding="utf-8")
        self.compare = ("compare", "key.json", "--inline", "A", "--references", "B")

    def test_ballot_requires_native_readback_and_geometry(self):
        for name, status in (
            ("models.parity", "fail"),
            ("layout.model.tm7", "skipped"),
        ):
            check = {"name": name, "status": status, "detail": "not checked"}
            with (
                self.subTest(name=name),
                patch.object(
                    self.scorer, "verify_package", return_value={"checks": [check]}
                ) as verify,
                self.assertRaisesRegex(ValueError, "package verification failed"),
            ):
                self.scorer.ballot(self.root / "A", 'python "local launcher" --')
            verify.assert_called_once_with(
                self.root / "A", tmforge_invocation=["python", "local launcher", "--"]
            )
        (self.root / "A/model.tm7").unlink()
        self.benchmark(
            "ballot", "A", "--tmforge", "unused", error="requires a retained .tm7"
        )
        self.benchmark(*self.compare, error="requires a retained .tm7")

    def test_native_review_is_bound_to_the_artifact_and_scored_separately(self):
        path = self.root / "A/review.json"
        review = json.loads(path.read_bytes())
        model = review["native"]["model.tm7"]
        model.update(
            routes="fail", notes="The request arrow disappears behind a store."
        )
        path.write_text(json.dumps(review), encoding="utf-8")
        result = self.benchmark(*self.compare)
        a, b = result["inline"]["pooled"], result["references"]["pooled"]
        self.assertEqual((a["nativeModels"], a["unreadableModels"]), (1, 1))
        self.assertEqual(b["unreadableModels"], 0)
        self.assertEqual((a["precision"], a["recall"]), (1, 0.5))
        for field in ("viewer", "notes", "labels", "routes", "boundaries"):
            with self.subTest(field=field):
                previous = model.pop(field)
                path.write_text(json.dumps(review), encoding="utf-8")
                self.benchmark(*self.compare, error=field)
                model[field] = previous
        path.write_text(json.dumps(review), encoding="utf-8")
        (self.root / "A/second.tm7").write_bytes(b"another model")
        self.benchmark(*self.compare, error="exactly the retained .tm7")
        (self.root / "A/second.tm7").unlink()
        (self.root / "A/model.tm7").write_bytes(b"new layout, same ledger")
        self.benchmark(*self.compare, error="not for this revision of model.tm7")

    def test_scores_evidence_separately_from_finding_matches(self):
        result = self.benchmark(*self.compare)
        a, b = result["inline"]["pooled"], result["references"]["pooled"]
        self.assertEqual((a["precision"], a["recall"]), (1, 0.5))
        self.assertEqual(a["creditedControls"], 0)
        self.assertEqual((b["precision"], b["recall"]), (0, 0))
        self.assertEqual(
            (b["unsupportedArchitecture"], b["incorrectControlCredits"]), (1, 1)
        )
        self.assertNotIn("architectureRecall", a)

    def test_architecture_recall_counts_omissions_and_checks_flow_direction(self):
        key_path = self.root / "key.json"
        architecture = {
            "caller": {"kind": "actor", "description": "Person submitting data"},
            "api": {"kind": "component", "description": "Request handler"},
            "service": {"kind": "boundary", "description": "Service authority"},
            "submit": {
                "kind": "flow",
                "description": "Submitted data",
                "source": "caller",
                "target": "api",
            },
        }
        key = {
            "findings": json.loads(key_path.read_bytes()),
            "architecture": architecture,
        }
        key_path.write_text(json.dumps(key), encoding="utf-8")
        path = self.root / "A/review.json"
        review = json.loads(path.read_bytes())
        review["architecture"].update(A1="caller", P1="api", TB1="service", F1="submit")
        path.write_text(json.dumps(review), encoding="utf-8")
        result = self.benchmark(*self.compare)
        self.assertEqual(result["inline"]["pooled"]["architectureRecall"], 1)
        trial = result["references"]["trials"][0]
        self.assertEqual(trial["missingArchitectureIds"], sorted(architecture))
        for kind in ("Actors", "Components", "Boundaries", "Flows"):
            self.assertEqual(trial[f"missing{kind}"], 1)
        self.assertEqual(trial["unsupportedArchitecture"], 1)
        architecture["submit"].update(source="api", target="caller")
        key_path.write_text(json.dumps(key), encoding="utf-8")
        self.benchmark(*self.compare, error="directed endpoints do not match")
        review["architecture"]["F1"] = "service"
        path.write_text(json.dumps(review), encoding="utf-8")
        self.benchmark(*self.compare, error="wrong architecture kind")

    def test_rejects_ungraded_and_stale_reviews(self):
        path = self.root / "B/review.json"
        review = json.loads(path.read_text(encoding="utf-8"))
        review["architecture"]["P1"] = None
        path.write_text(json.dumps(review), encoding="utf-8")
        self.benchmark(*self.compare, error="invalid grade for architecture.P1")
        ledger = self.root / "B/analysis.json"
        ledger.write_bytes(
            ledger.read_bytes().replace(b"Request handler", b"Other handler")
        )
        self.benchmark(*self.compare, error="not for this ledger revision")

    def test_rejects_different_experimental_conditions(self):
        path = self.root / "B/run.json"
        settings = json.loads(path.read_text(encoding="utf-8"))
        settings["sources"] = "rev2"
        path.write_text(json.dumps(settings), encoding="utf-8")
        self.benchmark(*self.compare, error="run settings differ")


class SidecarWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "suppression_writer", SCRIPTS / "generate_suppressions.py"
        )
        assert spec is not None and spec.loader is not None
        self.writer = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
            spec.loader.exec_module(self.writer)
            render_spec = importlib.util.spec_from_file_location(
                "output_renderer", SCRIPTS / "render_analysis.py"
            )
            assert render_spec is not None and render_spec.loader is not None
            self.renderer = importlib.util.module_from_spec(render_spec)
            render_spec.loader.exec_module(self.renderer)
        temporary = tempfile.TemporaryDirectory(prefix="tmforge-sidecar-write-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.package = self.root / "package"
        self.package.mkdir()
        self.sidecar = self.package / "model.tm.suppressions.json"
        self.target = self.root / "outside.txt"
        self.target.write_text("preserve", encoding="utf-8")
        self.document: dict[str, object] = {"files": []}

    def link(self, path: Path, target: Path, directory: bool = False) -> None:
        try:
            path.symlink_to(target, target_is_directory=directory)
        except OSError as exc:
            self.skipTest(f"symlinks are unavailable: {exc}")

    def test_windows_output_handles_span_reads_writes_and_failure_cleanup(self) -> None:
        active: list[Path] = []
        expected = [*reversed(self.package.parents), self.package]
        windows_os = SimpleNamespace(**{**vars(os), "name": "nt"})
        replace = os.replace

        @contextmanager
        def hold(path: Path):
            self.assertEqual(active, [*reversed(path.parents)])
            active.append(path)
            try:
                yield
            finally:
                self.assertEqual(active.pop(), path)

        def publish(*args, **kwargs):
            self.assertEqual(active, expected)
            return replace(*args, **kwargs)

        def reject(path: Path) -> int:
            self.assertEqual(active, expected)
            raise OSError("verification failed")

        with (
            patch.object(self.writer, "os", windows_os),
            patch.object(self.writer, "windows_directory_handle", side_effect=hold),
            patch.object(windows_os, "replace", side_effect=publish),
        ):
            self.writer.write_sidecar(self.sidecar, self.document)
            self.assertEqual(active, [])
            with self.writer.artifact_stream(self.sidecar) as stream:
                self.assertEqual(active, expected)
                self.assertEqual(json.load(stream), self.document)
            self.assertEqual(active, [])
            with self.assertRaisesRegex(OSError, "verification failed"):
                self.writer.write_sidecar(self.sidecar, self.document, verify=reject)
            self.assertEqual(active, [])
            with self.writer.output_directory(self.package / "nested", create=True):
                self.assertEqual(active, [*expected, self.package / "nested"])
            self.assertEqual(active, [])
        self.assertEqual(json.loads(self.sidecar.read_text()), self.document)
        self.assertEqual(list(self.package.glob("*.tmp.json")), [])

    @unittest.skipUnless(sys.platform == "win32", "native Windows directory handles")
    def test_windows_artifact_operations_block_directory_replacement(self) -> None:
        def assert_pinned() -> None:
            for path in (self.package, self.root):
                with self.assertRaises(OSError):
                    path.rename(path.with_name(path.name + "-replacement"))

        def verify(path: Path) -> int:
            assert_pinned()
            return 0

        self.writer.write_sidecar(self.sidecar, self.document, verify=verify)
        with self.writer.artifact_stream(self.sidecar) as stream:
            assert_pinned()
            self.assertEqual(json.load(stream), self.document)
        replacement = self.package.with_name("released-package")
        self.package.rename(replacement)
        replacement.rename(self.package)

    def test_output_writers_reject_linked_parent_components(self) -> None:
        linked = self.root / "linked"
        self.link(linked, self.package, directory=True)
        for parent in (linked, linked / "nested", linked / ".." / "sibling"):
            for writer in (self.writer.write_sidecar, self.renderer.atomic_write):
                with self.subTest(parent=parent, writer=writer.__name__):
                    content = (
                        self.document
                        if writer == self.writer.write_sidecar
                        else "rendered"
                    )
                    with self.assertRaisesRegex(ValueError, "symlink"):
                        writer(parent / "output.json", content)
                    self.assertEqual(list(self.package.iterdir()), [])
                    self.assertFalse((self.root / "sibling").exists())

    def test_renderer_rejects_linked_file_even_when_contents_match(self) -> None:
        self.link(self.sidecar, self.target)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.renderer.atomic_write(self.sidecar, "preserve")
        self.assertEqual(self.target.read_text(), "preserve")

    def test_renderer_creates_parents_and_preserves_unchanged_file(self) -> None:
        output = self.package / "nested" / "documents" / "threat-model.md"
        self.assertTrue(self.renderer.atomic_write(output, "rendered"))
        before = output.stat()
        self.assertFalse(self.renderer.atomic_write(output, "rendered"))
        self.assertEqual(output.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(list(output.parent.iterdir()), [output])

    @unittest.skipUnless(os.name == "posix", "POSIX directory descriptors")
    def test_renderer_parent_swap_cannot_redirect_publication(self) -> None:
        original = self.root / "original-package"
        outside = self.root / "outside-directory"
        outside.mkdir()
        replace = os.replace

        def swap(source: str | Path, destination: str | Path, **kwargs: Any) -> None:
            self.package.rename(original)
            self.package.symlink_to(outside, target_is_directory=True)
            replace(source, destination, **kwargs)

        with patch.object(self.renderer.os, "replace", side_effect=swap):
            self.renderer.atomic_write(self.sidecar, "rendered")
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual((original / self.sidecar.name).read_text(), "rendered")
        self.assertEqual(len(list(original.iterdir())), 1)

    def test_regular_sidecar_is_replaced(self) -> None:
        self.sidecar.write_text("old", encoding="utf-8")
        self.writer.write_sidecar(self.sidecar, self.document)
        self.assertEqual(json.loads(self.sidecar.read_text()), self.document)
        self.assertEqual(list(self.package.iterdir()), [self.sidecar])

    def test_findings_preserve_spaces_and_drive_letters_in_filenames(self) -> None:
        target = "DS1: Snapshot volume (Generic Data Store) ID=ba30dd09-8f8f-5d2e-aa29-fb85377fb829"
        for filename in (
            "model.tm7",
            "checkout model.tm7",
            r"C:\model files\checkout model.tm7",
        ):
            for description in (
                f"Data store [{target}] stores sensitive data.",
                f"The {target} declares encryption.",
            ):
                with self.subTest(filename=filename, description=description):
                    text = f"{filename}: Warning TM1014: Diagram 1: {description}\n"
                    self.assertEqual(
                        self.writer.parse_findings(text),
                        [{"rule": "TM1014", "model": "Diagram 1", "target": target}],
                    )

    def test_unparsed_diagnostics_are_not_dropped_from_mixed_output(self) -> None:
        known = (
            "model.tm7: Warning TM1014: Diagram 1: Data store "
            "[DS1: Snapshot volume (Generic Data Store) "
            "ID=ba30dd09-8f8f-5d2e-aa29-fb85377fb829] stores sensitive data.\n"
        )
        unknown = (
            "model.tm7: Warning TM1014: Diagram 1: Unsupported target descriptor.\n"
        )
        self.assertEqual(
            self.writer.parse_findings("model.tm7: note: unrelated output\n"), []
        )
        for output in (unknown, known + unknown, unknown + known):
            with self.subTest(output=output):
                with self.assertRaisesRegex(
                    ValueError, "unparsed analyzer diagnostic.*TM1014"
                ):
                    self.writer.parse_findings(output)

    def test_suppressions_preserve_named_pages_and_stencils(self) -> None:
        for page in ("Diagram 1", "Storage", "Storage: private plane"):
            for stencil in ("Generic Data Store", "Azure Key Vault"):
                with self.subTest(page=page, stencil=stencil):
                    target = f"DS1: Snapshot volume ({stencil}) ID=ba30dd09-8f8f-5d2e-aa29-fb85377fb829"
                    for description in (
                        f"Data store [{target}] stores data.",
                        f"The {target} declares encryption.",
                    ):
                        findings = self.writer.parse_findings(
                            f"model.tm7: Warning TM1014: {page}: {description}"
                        )
                        self.assertEqual(len(findings), 1)
                        document, missing = self.writer.build_document(
                            findings,
                            {"TM1014": {"Snapshot volume": "Evidenced posture."}},
                            "model.tm7",
                        )
                        self.assertEqual(missing, [])
                        suppression = document["files"][0]["suppressions"][0]
                        self.assertEqual(suppression["target"], target)
                        self.assertEqual(suppression["model"], page)

    def test_suppression_naming_error_explains_the_expected_diagram_id(self) -> None:
        findings = [
            {
                "rule": "TM1014",
                "model": "Storage",
                "target": "Snapshot volume (Generic Data Store) ID=ba30dd09-8f8f-5d2e-aa29-fb85377fb829",
            }
        ]
        document, missing = self.writer.build_document(findings, {}, "model.tm7")
        self.assertEqual(document["files"][0]["suppressions"], [])
        self.assertEqual(len(missing), 1)
        self.assertIn("diagram ID", missing[0])
        self.assertIn("ID: Name", missing[0])
        self.assertNotIn("unparsed", missing[0])

    def test_name_labelled_suppression_targets_keep_the_whole_name(self) -> None:
        name = "F5 load balancer (edge)"
        files = {
            "model.tm7": "fixture",
            "justifications.json": json.dumps(
                {
                    "TM1014": {
                        name: "Evidenced posture.",
                        "load balancer (edge)": "Other target.",
                    }
                }
            ),
            "analyzer.txt": "model.tm7: Warning TM1014: Diagram 1: Data store "
            f"[{name} (Generic Data Store) ID=ba30dd09-8f8f-5d2e-aa29-fb85377fb829] "
            "stores data.\n",
        }
        for filename, content in files.items():
            (self.package / filename).write_text(content, encoding="utf-8")
        arguments = [
            "generate_suppressions.py",
            str(self.package / "model.tm7"),
            str(self.package / "justifications.json"),
            "--analyzer-output",
            str(self.package / "analyzer.txt"),
        ]
        for style, code in ((["--label-style", "name"], 0), ([], 1)):
            output, errors = io.StringIO(), io.StringIO()
            with (
                self.subTest(style=style),
                patch.object(sys, "argv", arguments + style),
                redirect_stdout(output),
                redirect_stderr(errors),
            ):
                self.assertEqual(self.writer.main(), code, errors.getvalue())
                if code:
                    self.assertIn("ID: Name", errors.getvalue())
                    self.assertFalse(self.sidecar.exists())
                else:
                    written = json.loads(self.sidecar.read_text(encoding="utf-8"))
                    entries = written["files"][0]["suppressions"]
                    self.assertEqual(len(entries), 1)
                    self.assertEqual(entries[0]["justification"], "Evidenced posture.")
                    self.sidecar.unlink()

    def test_unparsed_diagnostics_never_publish_a_sidecar(self) -> None:
        diagnostic = (
            "model.tm7: Warning TM1014: Diagram 1: Unsupported target descriptor.\n"
        )
        saved_arguments = self.verification_arguments()
        analyzer = Path(saved_arguments[saved_arguments.index("--analyzer-output") + 1])
        for phase in ("analysis", "saved", "verification"):
            for existing in (False, True):
                for channel in ("stdout", "stderr"):
                    with self.subTest(phase=phase, existing=existing, channel=channel):
                        self.sidecar.unlink(missing_ok=True)
                        if existing:
                            self.sidecar.write_bytes(b"previous verified sidecar\n")
                        analyzer.write_text(
                            diagnostic if phase == "saved" else "", encoding="utf-8"
                        )
                        arguments = saved_arguments[:3] + ["--tmforge", "mock-tmforge"]
                        if phase != "analysis":
                            arguments += ["--analyzer-output", str(analyzer)]
                        if phase != "saved":
                            arguments.append("--verify")
                        output, errors = io.StringIO(), io.StringIO()
                        response = subprocess.CompletedProcess(
                            [],
                            2,
                            diagnostic if channel == "stdout" else "",
                            diagnostic if channel == "stderr" else "",
                        )
                        with (
                            patch.object(sys, "argv", arguments),
                            patch.object(
                                self.writer.subprocess, "run", return_value=response
                            ) as run,
                            redirect_stdout(output),
                            redirect_stderr(errors),
                        ):
                            self.assertEqual(self.writer.main(), 2)
                        self.assertEqual(run.call_count, 0 if phase == "saved" else 1)
                        self.assertIn(diagnostic.strip(), errors.getvalue())
                        self.assertEqual(output.getvalue(), "")
                        if existing:
                            self.assertEqual(
                                self.sidecar.read_bytes(),
                                b"previous verified sidecar\n",
                            )
                        else:
                            self.assertFalse(self.sidecar.exists())
                        self.assertEqual(list(self.package.glob(".*.tmp.json")), [])

    def test_symlink_and_dangling_symlink_are_rejected(self) -> None:
        for target in (self.target, self.root / "missing.txt"):
            with self.subTest(target=target.name):
                self.link(self.sidecar, target)
                with self.assertRaisesRegex(ValueError, "symlink"):
                    self.writer.write_sidecar(self.sidecar, self.document)
                self.assertEqual(self.target.read_text(), "preserve")
                self.assertFalse((self.root / "missing.txt").exists())
                self.sidecar.unlink()

    def test_destination_swap_does_not_follow_symlink(self) -> None:
        replace = os.replace

        def swap(
            source: str | Path, destination: str | Path, **kwargs: int | None
        ) -> None:
            self.link(self.sidecar, self.target)
            replace(source, destination, **kwargs)

        with patch.object(self.writer.os, "replace", side_effect=swap):
            self.writer.write_sidecar(self.sidecar, self.document)
        self.assertFalse(self.sidecar.is_symlink())
        self.assertEqual(self.target.read_text(), "preserve")
        self.assertEqual(json.loads(self.sidecar.read_text()), self.document)

    @unittest.skipUnless(os.name == "posix", "POSIX directory descriptors")
    def test_parent_swap_does_not_redirect_sidecar_write(self) -> None:
        original = self.root / "original-package"
        outside = self.root / "outside-directory"
        outside.mkdir()
        replace = os.replace

        def swap(
            source: str | Path, destination: str | Path, **kwargs: int | None
        ) -> None:
            self.package.rename(original)
            self.package.symlink_to(outside, target_is_directory=True)
            replace(source, destination, **kwargs)

        with patch.object(self.writer.os, "replace", side_effect=swap):
            self.writer.write_sidecar(self.sidecar, self.document)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(
            json.loads((original / self.sidecar.name).read_text()), self.document
        )
        self.assertEqual(len(list(original.iterdir())), 1)

    def test_failed_replace_preserves_original_and_cleans_temporary(self) -> None:
        self.sidecar.write_text("old", encoding="utf-8")
        with patch.object(self.writer.os, "replace", side_effect=OSError("blocked")):
            with self.assertRaises(OSError):
                self.writer.write_sidecar(self.sidecar, self.document)
        self.assertEqual(self.sidecar.read_text(), "old")
        self.assertEqual(list(self.package.iterdir()), [self.sidecar])

    def test_verify_rejects_link_without_overwriting_target(self) -> None:
        model = self.package / "model.tm7"
        model.write_text("fixture", encoding="utf-8")
        justifications = self.package / "justifications.json"
        justifications.write_text("{}", encoding="utf-8")
        analyzer = self.root / "analyzer.txt"
        analyzer.write_text("", encoding="utf-8")
        self.link(self.sidecar, self.target)
        arguments = [
            "generate_suppressions.py",
            str(model),
            str(justifications),
            "--analyzer-output",
            str(analyzer),
            "--tmforge",
            "mock-tmforge",
            "--verify",
        ]
        with (
            patch.object(sys, "argv", arguments),
            patch.object(self.writer, "run_analyze") as analyze,
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(self.writer.main(), 2)
        analyze.assert_not_called()
        self.assertEqual(self.target.read_text(), "preserve")

    def verification_arguments(self) -> list[str]:
        model = self.package / "model.tm7"
        model.write_text("fixture", encoding="utf-8")
        justifications = self.package / "justifications.json"
        justifications.write_text("{}", encoding="utf-8")
        analyzer = self.root / "analyzer.txt"
        analyzer.write_text("", encoding="utf-8")
        return [
            "generate_suppressions.py",
            str(model),
            str(justifications),
            "--analyzer-output",
            str(analyzer),
            "--verify",
        ]

    def test_suppression_outputs_never_replace_inputs(self) -> None:
        contents = {
            "model.tm7": b"original model",
            "justifications.json": b"{}\n",
            "analyzer.txt": b"",
        }
        for name, content in contents.items():
            (self.package / name).write_bytes(content)
        for name in contents:
            for verify in (False, True):
                for output in (
                    self.package / name,
                    self.package / ".." / self.package.name / name,
                ):
                    with self.subTest(name=name, verify=verify, output=output):
                        arguments = [
                            "generate_suppressions.py",
                            str(self.package / "model.tm7"),
                            str(self.package / "justifications.json"),
                            "--analyzer-output",
                            str(self.package / "analyzer.txt"),
                            "--out",
                            str(output),
                            "--tmforge",
                            "mock-tmforge",
                        ]
                        if verify:
                            arguments.append("--verify")
                        errors = io.StringIO()
                        with (
                            patch.object(sys, "argv", arguments),
                            patch.object(self.writer, "run_analyze") as analyze,
                            patch.object(self.writer, "write_sidecar") as write,
                            redirect_stderr(errors),
                        ):
                            self.assertEqual(self.writer.main(), 2)
                        self.assertIn("must be distinct", errors.getvalue())
                        analyze.assert_not_called()
                        write.assert_not_called()
                        self.assertEqual(
                            {
                                name: (self.package / name).read_bytes()
                                for name in contents
                            },
                            contents,
                        )

    def test_output_file_aliases_are_rejected(self) -> None:
        alias = self.package / "alias.json"
        for kind in ("hardlink", "symlink"):
            with self.subTest(kind=kind):
                if kind == "hardlink":
                    os.link(self.target, alias)
                else:
                    self.link(alias, self.target)
                try:
                    for output, source in ((alias, self.target), (self.target, alias)):
                        with self.assertRaisesRegex(ValueError, "must be distinct"):
                            self.writer.require_distinct_output(output, (source, None))
                    self.assertEqual(self.target.read_text(), "preserve")
                finally:
                    alias.unlink()

    def test_renderer_outputs_never_replace_the_ledger(self) -> None:
        fixture = (SCRIPTS.parent / "assets/analysis.example.json").read_bytes()
        for name in ("analysis.json", "threat-model.md"):
            ledger = self.package / name
            ledger.write_bytes(fixture)
            options = [
                ["--standalone-report", str(ledger)],
                [
                    "--standalone-report",
                    str(self.package / ".." / self.package.name / name),
                ],
            ]
            if name == self.renderer.REPORT_NAME:
                options.append([])
            for extra in options:
                with self.subTest(name=name, options=extra):
                    errors = io.StringIO()
                    with (
                        patch.object(
                            sys, "argv", ["render_analysis.py", str(ledger), *extra]
                        ),
                        patch.object(self.renderer, "atomic_write") as write,
                        redirect_stderr(errors),
                    ):
                        self.assertEqual(self.renderer.main(), 1)
                    self.assertIn("must be distinct", errors.getvalue())
                    write.assert_not_called()
                    self.assertEqual(ledger.read_bytes(), fixture)
            ledger.unlink()

    def test_distinct_standalone_report_preserves_ledger(self) -> None:
        ledger = self.package / "analysis.json"
        fixture = (SCRIPTS.parent / "assets/analysis.example.json").read_bytes()
        ledger.write_bytes(fixture)
        report = self.package / "report.md"
        with (
            patch.object(
                sys,
                "argv",
                ["render_analysis.py", str(ledger), "--standalone-report", str(report)],
            ),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(self.renderer.main(), 0)
        self.assertEqual(ledger.read_bytes(), fixture)
        self.assertIn("## Threat Register", report.read_text())

    def test_verification_failures_never_publish_a_sidecar(self) -> None:
        finding = (
            "model.tm7: Warning TM1014: Diagram 1: Data store "
            "[DS1: Snapshot volume (Generic Data Store) "
            "ID=ba30dd09-8f8f-5d2e-aa29-fb85377fb829] stores sensitive data.\n"
        )
        cases = (
            ("missing tool", None, ("", None), 2),
            ("failed analyzer", ["mock-tmforge"], ("", "fixture failure"), 2),
            ("remaining finding", ["mock-tmforge"], (finding, None), 1),
            (
                "spaced filename",
                ["mock-tmforge"],
                (finding.replace("model.tm7", "checkout model.tm7"), None),
                1,
            ),
            (
                "Windows path",
                ["mock-tmforge"],
                (
                    finding.replace("model.tm7", r"C:\model files\checkout model.tm7"),
                    None,
                ),
                1,
            ),
            ("skipped suppression", ["mock-tmforge"], ("TM0001: skipped", None), 1),
        )
        arguments = self.verification_arguments()
        for existing in (False, True):
            for label, invocation, analysis, expected in cases:
                self.sidecar.unlink(missing_ok=True)
                if existing:
                    self.sidecar.write_bytes(b"previous verified sidecar\n")
                output = io.StringIO()
                with (
                    self.subTest(existing=existing, failure=label),
                    patch.object(sys, "argv", arguments),
                    patch.object(
                        self.writer, "resolve_invocation", return_value=invocation
                    ),
                    patch.object(
                        self.writer, "run_analyze", return_value=analysis
                    ) as analyze,
                    redirect_stdout(output),
                    redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(self.writer.main(), expected)
                    self.assertEqual(output.getvalue(), "")
                    if invocation is None:
                        analyze.assert_not_called()
                    else:
                        analyze.assert_called_once()
                    if existing:
                        self.assertEqual(
                            self.sidecar.read_bytes(), b"previous verified sidecar\n"
                        )
                    else:
                        self.assertFalse(self.sidecar.exists())
                    self.assertEqual(list(self.package.glob(".*.tmp.json")), [])

    def test_verified_candidate_is_published_only_after_success(self) -> None:
        arguments = self.verification_arguments()
        self.sidecar.write_text("previous", encoding="utf-8")
        candidates: list[Path] = []

        def analyze(
            invocation: list[str], model: Path, candidate: Path
        ) -> tuple[str, None]:
            self.assertEqual(invocation, ["mock-tmforge"])
            self.assertEqual(model.parent, self.package)
            self.assertEqual(candidate.parent, self.package)
            self.assertNotEqual(candidate, self.sidecar)
            self.assertEqual(self.sidecar.read_text(), "previous")
            self.assertEqual(
                json.loads(candidate.read_text())["files"][0]["file"], model.name
            )
            candidates.append(candidate)
            return "", None

        output = io.StringIO()
        with (
            patch.object(sys, "argv", arguments),
            patch.object(
                self.writer, "resolve_invocation", return_value=["mock-tmforge"]
            ),
            patch.object(self.writer, "run_analyze", side_effect=analyze),
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(self.writer.main(), 0)
        self.assertEqual(len(candidates), 1)
        self.assertFalse(candidates[0].exists())
        report = json.loads(output.getvalue())
        self.assertTrue(report["verified"])
        self.assertEqual(report["sidecar"], str(self.sidecar))
        self.assertEqual(
            json.loads(self.sidecar.read_text())["files"][0]["file"], "model.tm7"
        )


class NestedBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.geometry: dict[str, Any] = {
            "boundaries": {
                "outer": {"left": 0, "top": 0, "width": 600, "height": 600},
                "middle": {"left": 60, "top": 60, "width": 480, "height": 480},
                "inner": {"left": 120, "top": 120, "width": 360, "height": 360},
            },
            "elements": {
                "worker": {"left": 180, "top": 180, "width": 120, "height": 60},
            },
            "connectors": [],
        }
        self.ledger: dict[str, Any] = {
            "boundaries": [
                {"id": "outer", "axis": "network"},
                {"id": "middle", "axis": "network", "parentId": "outer"},
                {"id": "inner", "axis": "network", "parentId": "middle"},
            ],
            "elements": [
                {"id": "worker", "boundaryIds": ["inner", "middle", "outer"]},
            ],
        }

    def check(self):
        with (
            patch.object(check_layout, "read_geometry", return_value=self.geometry),
            patch.object(
                check_layout,
                "artifact_stream",
                return_value=io.BytesIO(json.dumps(self.ledger).encode()),
            ),
        ):
            return check_layout.check(Path("model.tm7"), Path("analysis.json"))

    def test_three_level_nesting_is_valid(self) -> None:
        report = self.check()
        self.assertTrue(report["ok"], report["failures"])

    def test_buried_label_warns_on_drafts_but_invalid_containment_still_fails(self):
        self.geometry["connectors"].append(
            {
                "name": "Read",
                "sourceX": 100,
                "sourceY": 210,
                "targetX": 380,
                "targetY": 210,
            }
        )
        self.assertFalse(self.check()["ok"])
        self.ledger["scope"] = {"lifecycle": "draft"}
        draft = self.check()
        self.assertTrue(draft["ok"])
        self.assertEqual(draft["obstructedLabels"], 1)
        self.assertIn("completely hidden behind worker", "; ".join(draft["warnings"]))
        self.geometry["elements"]["worker"]["left"] = 110
        self.assertIn("outside its boundary", "; ".join(self.check()["failures"]))

    def test_native_label_exit_must_have_a_consistent_collision_report(self):
        invocation = ["selected", "launcher", "--"]
        response = {
            "schemaVersion": 1,
            "command": "layout",
            "data": {
                "labelOverlaps": 1,
                "overlaps": [{"flow": "Read"}],
                "obstructedRoutes": 2,
            },
        }
        with (
            patch.object(check_layout, "read_geometry", return_value=self.geometry),
            patch.object(
                check_layout,
                "artifact_stream",
                return_value=io.BytesIO(json.dumps(self.ledger).encode()),
            ),
            patch.object(
                check_layout.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    [], 1, json.dumps(response), ""
                ),
            ) as run,
        ):
            report = check_layout.check(
                Path("model.tm7"), Path("analysis.json"), tmforge=invocation
            )
        self.assertEqual(
            run.call_args.args[0],
            [*invocation, "layout", "model.tm7", "--check", "--json"],
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["labelOverlaps"], 1)
        self.assertEqual(report["obstructedRoutes"], 2)
        self.assertIn("label overlap", "; ".join(report["warnings"]))
        for code, output in (
            (1, ""),
            (1, "{}"),
            (1, json.dumps({**response, "data": {"labelOverlaps": 0, "overlaps": []}})),
            (2, json.dumps(response)),
        ):
            with (
                self.subTest(code=code, output=output),
                patch.object(
                    check_layout.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(
                        [], code, output, "failed"
                    ),
                ),
                self.assertRaises(ValueError),
            ):
                check_layout.native_layout_counts(Path("model.tm7"), invocation, 30)

    def test_unbounded_actor_cannot_be_drawn_inside_a_boundary(self) -> None:
        self.ledger["elements"].append({"id": "caller", "boundaryIds": []})
        caller = {"left": 20, "top": 20, "width": 30, "height": 30}
        self.geometry["elements"]["caller"] = caller
        self.assertIn(
            "element caller overlaps boundary outer it does not belong to",
            self.check()["failures"],
        )
        caller["left"] = 650
        self.assertTrue(self.check()["ok"])

    def test_native_page_must_show_the_declared_containment_chain(self) -> None:
        del self.geometry["boundaries"]["middle"]
        self.assertIn(
            "boundary inner has no ancestor middle on this page",
            self.check()["failures"],
        )
        del self.geometry["boundaries"]["inner"]
        self.assertIn(
            "element worker has no boundary inner on this page",
            self.check()["failures"],
        )

    def test_skinny_boundary_warns_even_when_the_canvas_is_balanced(self) -> None:
        self.geometry = {
            "boundaries": {
                "skinny": {"left": 0, "top": 0, "width": 250, "height": 1500},
                "wide": {"left": 400, "top": 0, "width": 800, "height": 500},
            },
            "elements": {},
            "connectors": [],
        }
        self.ledger = {}
        report = self.check()
        self.assertTrue(report["ok"], report["failures"])
        self.assertLess(report["canvas"]["aspect"], check_layout.MAX_ASPECT)
        self.assertEqual(report["boundaryAspects"]["skinny"], 6.0)
        self.assertEqual(report["maxBoundaryAspect"], 6.0)
        self.assertTrue(
            any(
                "boundary skinny aspect ratio 6.00" in item
                for item in report["warnings"]
            ),
            report["warnings"],
        )

    def test_boundary_proportions_are_reported_per_native_page(self) -> None:
        self.geometry["pages"] = [
            {**copy.deepcopy(self.geometry), "id": "page-one", "name": "Page 1"},
            {**copy.deepcopy(self.geometry), "id": "page-two", "name": "Page 2"},
        ]
        self.geometry["pages"][1]["boundaries"] = {
            "skinny": {"left": 0, "top": 0, "width": 250, "height": 1500}
        }
        self.geometry["pages"][1]["elements"] = {}
        report = self.check()
        self.assertTrue(report["ok"], report["failures"])
        self.assertEqual(report["maxBoundaryAspect"], 6.0)
        self.assertEqual(
            [page["maxBoundaryAspect"] for page in report["pages"]], [1.0, 6.0]
        )
        self.assertTrue(
            any(
                item.startswith("Page 2: boundary skinny")
                for item in report["warnings"]
            )
        )

    def test_native_pages_have_independent_coordinate_systems(self) -> None:
        root = ET.Element(check_layout.MODEL + "ThreatModel")
        surfaces = ET.SubElement(root, check_layout.MODEL + "DrawingSurfaceList")
        for index in (1, 2):
            surface = ET.SubElement(
                surfaces, check_layout.MODEL + "DrawingSurfaceModel"
            )
            ET.SubElement(surface, check_layout.MODEL + "Header").text = f"Page {index}"
            borders = ET.SubElement(surface, check_layout.MODEL + "Borders")
            entry = ET.SubElement(
                borders, check_layout.ARRAYS + "KeyValueOfguidanyType"
            )
            shape = ET.SubElement(
                entry,
                check_layout.ARRAYS + "Value",
                {check_layout.XSI_TYPE: "StencilRectangle"},
            )
            for name, value in {
                "Guid": f"element-{index}",
                "Left": 40,
                "Top": 40,
                "Width": 190,
                "Height": 70,
            }.items():
                ET.SubElement(shape, check_layout.ABSTRACTS + name).text = str(value)
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory).resolve() / "model.tm7"
            ET.ElementTree(root).write(model, encoding="utf-8")
            geometry = check_layout.read_geometry(model)
            self.assertEqual(len(geometry["pages"]), 2)
            report = check_layout.check(model, None)
            self.assertTrue(report["ok"], report["failures"])
            self.assertEqual(report["elements"], 2)
            self.assertEqual(
                [page["page"] for page in report["pages"]], ["Page 1", "Page 2"]
            )
            first = geometry["pages"][0]["elements"]
            first["overlapping"] = dict(first["element-1"])
            with patch.object(check_layout, "read_geometry", return_value=geometry):
                report = check_layout.check(model, None)
            self.assertFalse(report["ok"])
            self.assertTrue(
                any(
                    message.startswith("Page 1:") and "overlap" in message
                    for message in report["failures"]
                )
            )

    def test_unrelated_boundary_overlap_is_rejected(self) -> None:
        self.geometry["boundaries"]["unrelated"] = {
            "left": 160,
            "top": 160,
            "width": 200,
            "height": 200,
        }
        failures = self.check()["failures"]
        self.assertIn("boundaries inner and unrelated overlap", failures)
        self.assertIn(
            "element worker overlaps boundary unrelated it does not belong to",
            failures,
        )

    def test_sibling_boundary_overlap_is_rejected(self) -> None:
        self.geometry["boundaries"]["sibling"] = {
            "left": 160,
            "top": 160,
            "width": 200,
            "height": 200,
        }
        self.ledger["boundaries"].append(
            {"id": "sibling", "axis": "network", "parentId": "middle"}
        )
        self.assertIn("boundaries inner and sibling overlap", self.check()["failures"])

    def test_element_outside_home_boundary_is_rejected(self) -> None:
        self.geometry["elements"]["worker"]["left"] = 80
        self.assertTrue(
            any(
                "drawn outside its boundary inner" in failure
                for failure in self.check()["failures"]
            )
        )

    def test_child_outside_ancestor_is_rejected(self) -> None:
        self.geometry["boundaries"]["inner"]["width"] = 500
        failures = self.check()["failures"]
        self.assertIn("boundary inner is drawn outside its ancestor middle", failures)
        self.assertIn("boundary inner is drawn outside its ancestor outer", failures)

    def test_indirect_parent_cycle_is_rejected(self) -> None:
        self.ledger["boundaries"][0]["parentId"] = "inner"
        self.assertIn(
            "boundary inner has a cyclic parent hierarchy", self.check()["failures"]
        )

    def test_connector_coordinate_limits_are_separate_from_shape_limits(self) -> None:
        connector = {
            "name": "F1: request",
            "sourceX": 800.0,
            "sourceY": 800.0,
            "targetX": 1000.0,
            "targetY": 1000.0,
            "handleX": 900.0,
            "handleY": 900.0,
        }
        for point in ("source", "target", "handle"):
            for axis, limit in (("X", 1990.0), ("Y", 2190.0)):
                coordinate = f"{point}{axis}"
                for value in (limit, limit + 1, float("inf"), float("nan")):
                    with self.subTest(coordinate=coordinate, value=value):
                        self.geometry["connectors"] = [{**connector, coordinate: value}]
                        report = self.check()
                        self.assertEqual(
                            report["ok"], value == limit, report["failures"]
                        )
                        if value != limit:
                            self.assertTrue(
                                any(
                                    coordinate in failure
                                    for failure in report["failures"]
                                )
                            )
        for handle_value in (None, 0):
            self.geometry["connectors"] = [
                {**connector, "handleX": handle_value, "handleY": handle_value}
            ]
            self.assertTrue(self.check()["ok"])

    def test_connector_limits_fail_cli_in_text_and_json_modes(self) -> None:
        self.geometry["connectors"] = [
            {
                "name": "F1",
                "sourceX": 800,
                "sourceY": 800,
                "targetX": 1000,
                "targetY": 1000,
                "handleX": 1991,
                "handleY": 900,
            }
        ]
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.tm7"
            model.write_text("mock geometry, not a serialized model", encoding="utf-8")
            for options in ([], ["--json"]):
                with self.subTest(options=options):
                    output, errors = io.StringIO(), io.StringIO()
                    with (
                        patch.object(
                            sys, "argv", ["check_layout.py", str(model), *options]
                        ),
                        patch.object(
                            check_layout, "read_geometry", return_value=self.geometry
                        ),
                        redirect_stdout(output),
                        redirect_stderr(errors),
                    ):
                        self.assertEqual(check_layout.main(), 1)
                    if options:
                        self.assertFalse(json.loads(output.getvalue())["ok"])
                    self.assertIn("handleX", output.getvalue() + errors.getvalue())

    def test_direct_parent_cycle_is_rejected(self) -> None:
        self.ledger["boundaries"][2]["parentId"] = "inner"
        self.assertIn(
            "boundary inner has a cyclic parent hierarchy", self.check()["failures"]
        )

    def use_secondary_membership(self) -> None:
        """A process boundary on its own axis, held entirely within a cluster."""
        self.geometry = {
            "boundaries": {
                "cluster": {"left": 0, "top": 0, "width": 600, "height": 400},
                "manager": {"left": 300, "top": 60, "width": 240, "height": 280},
            },
            "elements": {
                "api": {"left": 40, "top": 100, "width": 120, "height": 60},
                "worker": {"left": 360, "top": 120, "width": 120, "height": 60},
            },
            "connectors": [],
        }
        self.ledger = {
            "boundaries": [
                {"id": "cluster", "axis": "authority"},
                {"id": "manager", "axis": "process-isolation"},
            ],
            "elements": [
                {"id": "api", "boundaryIds": ["cluster"]},
                {"id": "worker", "boundaryIds": ["cluster", "manager"]},
            ],
        }

    def test_secondary_membership_is_drawn_by_nesting_not_an_empty_region(self) -> None:
        self.use_secondary_membership()
        report = self.check()
        self.assertTrue(report["ok"], report["failures"])
        self.assertEqual(report["warnings"], [])
        manager = self.geometry["boundaries"]["manager"]
        manager.update(left=420, width=160)
        self.assertIn(
            "element worker straddles the edge of its boundary manager",
            self.check()["failures"],
        )
        # Projecting only the first membership left this boundary beside the cluster.
        manager["left"] = 700
        self.assertIn(
            "boundary manager is drawn empty: none of its 1 member(s) on this page "
            "is inside it",
            self.check()["failures"],
        )

    def test_member_drawn_outside_a_secondary_boundary_is_reported(self) -> None:
        self.use_secondary_membership()
        self.ledger["elements"][1]["boundaryIds"] = ["manager", "cluster"]
        self.geometry["boundaries"]["manager"]["left"] = 700
        self.geometry["elements"]["worker"]["left"] = 760
        report = self.check()
        self.assertTrue(report["ok"], report["failures"])
        self.assertTrue(
            any(
                item.startswith(
                    "boundary cluster is drawn without 1 of its 2 members (worker)"
                )
                for item in report["warnings"]
            ),
            report["warnings"],
        )

    def test_ledger_ids_match_native_aliases_without_regard_to_case(self) -> None:
        self.use_secondary_membership()
        for kind in ("boundaries", "elements"):
            self.geometry[kind] = {
                key.upper(): box for key, box in self.geometry[kind].items()
            }
        self.assertTrue(self.check()["ok"])
        self.geometry["elements"]["WORKER"]["left"] = 700
        self.assertTrue(
            any(
                "element WORKER is drawn outside its boundary CLUSTER" in failure
                for failure in self.check()["failures"]
            )
        )


class PackageContractTests(unittest.TestCase):
    def setUp(self) -> None:
        with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
            spec = importlib.util.spec_from_file_location(
                "package_contract", SCRIPTS / "validate_package.py"
            )
            assert spec is not None and spec.loader is not None
            self.verifier = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.verifier)
        self.document = json.loads(
            (SCRIPTS.parent / "assets/analysis.example.json").read_text(
                encoding="utf-8"
            )
        )
        self.document["labelStyle"] = "id-and-name"
        self.outputs: dict[str, Any] = {}
        for kind, ledger_kind in (
            ("boundaries", "boundaries"),
            ("components", "elements"),
            ("flows", "flows"),
        ):
            items = [
                {
                    "ID": item["id"].lower(),
                    "Name": f"{item['id']}: {item['name']}",
                    "DiagramHeader": "Diagram 1",
                    "SourceComponentID": str(item.get("sourceId", "")).lower(),
                    "TargetComponentID": str(item.get("targetId", "")).lower(),
                }
                for item in self.document[ledger_kind]
            ]
            self.outputs[kind] = {"items": items, "count": len(items)}
        self.outputs["diagrams"] = {
            "items": [
                {
                    "id": "diagram-id",
                    "header": "Diagram 1",
                    "componentCount": 2,
                    "connectorCount": 1,
                    "trustBoundaryCount": 1,
                }
            ],
            "count": 1,
        }

    def check(self) -> dict[str, Any]:
        return self.verifier.model_inventory_check(
            self.document, {"model.tm7": self.outputs}
        )

    def write_report(self, package: Path) -> None:
        self.verifier.atomic_write(
            package / "threat-model.md",
            self.verifier.render_threat_model(self.document),
        )

    def resolve_open_cells(self) -> None:
        """Decide the example's unresolved cells, as a reviewer with the evidence would."""
        for cell in self.document["coverage"]:
            if cell.pop("unknownId", None):
                cell.update(
                    disposition="not-applicable",
                    rationale="The revised scope excludes caller attribution.",
                    evidenceIds=["E001"],
                )
        for unknown in self.document["assumptions"]:
            del unknown["decides"]

    def run_ledger(
        self, source: Path, *options: str | Path
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPTS / "validate_analysis.py"),
                source,
                *options,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_progress_reports_unfinished_work_without_publishing_a_ledger(self) -> None:
        del self.document["threats"], self.document["summary"]
        del self.document["flows"][0]["crossesTrustBoundary"]
        del self.document["inventory"][0]["targetIds"]
        del self.document["guarantees"][0]["threatIds"]
        self.document["coverage"] = [
            {
                "targetIds": ["P1", "F1"],
                "category": "S",
                "disposition": "unresolved",
                "unknownId": "U001",
            }
        ]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve() / "work.json"
            original = json.dumps(self.document)
            work.write_text(original, encoding="utf-8")
            result = self.run_ledger(work, "--progress")
            self.assertEqual(result.returncode, 0, result.stderr)
            progress = json.loads(result.stdout)
            self.assertNotIn("valid", progress)
            self.assertIn("threats", progress["missingSections"])
            self.assertEqual(
                progress["unmappedInventory"], [self.document["inventory"][0]["name"]]
            )
            self.assertEqual(progress["unassessedGuarantees"], ["G001"])
            self.assertEqual(
                progress["missingCoverage"], {"F1": "TRIDE", "P1": "TRIDE"}
            )
            self.assertEqual(progress["unresolvedCoverageCount"], 2)
            self.assertEqual(work.read_text(encoding="utf-8"), original)
            self.assertEqual(list(work.parent.iterdir()), [work])

    def test_progress_distinguishes_recorded_and_supported_cells(self) -> None:
        work = self.document
        for cell in work["coverage"]:
            del cell["threatIds"]
        work["threats"][0]["targetIds"] = ["P1"]
        work["threats"].append(
            {
                **work["threats"][0],
                "id": "EXAMPLEREQUE-I-001",
                "category": "I",
                "targetIds": ["F1", "P1"],
            }
        )
        work["coverage"][0]["unknownId"] = "U999"
        del work["coverage"][5]["rationale"]
        work["coverage"].append(work["coverage"][2])
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory).resolve() / "work.json"
            source.write_text(json.dumps(work), encoding="utf-8")
            result = self.run_ledger(source, "--progress")
            self.assertEqual(result.returncode, 0, result.stderr)
            progress = json.loads(result.stdout)
            self.assertEqual(progress["missingCoverage"], {})
            self.assertEqual(progress["coverageCounts"]["recorded"], 12)
            self.assertEqual(progress["missingFindings"], {"F1": "T"})
            self.assertEqual(progress["conflictingCoverage"], {"F1": "RI", "P1": "I"})
            self.assertEqual(progress["incompleteCoverage"], {"F1": "SE"})

    def test_progress_reports_unfinished_and_invalid_guarantee_links(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        guarantee = self.document["guarantees"][0]
        self.document["guarantees"].extend(
            [
                {**guarantee, "id": "G002", "threatIds": [], "rationale": "  "},
                {**guarantee, "id": "G003", "threatIds": ["EXAMPLEREQUE-T-099"]},
                {**guarantee, "id": "G004", "targetIds": ["A1"]},
                {
                    **guarantee,
                    "id": "G005",
                    "threatIds": [],
                    "rationale": "Only applies to the excluded response path.",
                },
            ]
        )
        progress = validator.authoring_progress(self.document)
        self.assertEqual(progress["unassessedGuarantees"], ["G002", "G003", "G004"])
        issues = progress["guaranteeIssues"]
        self.assertIn("rationale", issues["G002"][0])
        self.assertIn("EXAMPLEREQUE-T-099", issues["G003"][0])
        self.assertIn("no target in common", issues["G004"][0])

    def test_assemble_expands_work_to_the_same_canonical_ledger(self) -> None:
        work = copy.deepcopy(self.document)
        del work["summary"], work["flows"][0]["crossesTrustBoundary"]
        del work["workflowPaths"][0]["flowIds"]
        for field in ("area", "score", "level"):
            del work["threats"][0][field]
        work["elements"].reverse()
        work["scope"]["inputs"].reverse()
        for cell in work["coverage"]:
            del cell["threatIds"]
        shared = work["coverage"][0]
        del shared["targetId"]
        shared["targetIds"] = ["P1", "F1"]
        del work["coverage"][6]
        work["coverage"].reverse()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, output = root / "work.json", root / "analysis.json"
            original = json.dumps(work)
            source.write_text(original, encoding="utf-8")
            self.assertNotEqual(self.run_ledger(source).returncode, 0)
            result = self.run_ledger(source, "--assemble", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(output.read_bytes()), self.document)
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertEqual(self.run_ledger(output).returncode, 0)

    def test_grouped_decisions_link_each_target_to_its_own_findings(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        work = self.document
        del work["summary"]
        first = work["threats"][0]
        other = {
            **first,
            "id": "EXAMPLEREQUE-T-002",
            "targetIds": ["P1"],
            "title": "A second assessment of the handler",
            "impact": 5,
        }
        del other["score"], other["level"]
        work["threats"].insert(0, other)
        work["coverage"] = [c for c in work["coverage"] if c["category"] != "T"]
        work["coverage"].append(
            {
                "category": "T",
                "targetIds": ["P1", "F1"],
                "disposition": "applicable",
                "rationale": "The handler consumes the same unvalidated request.",
                "evidenceIds": ["E001"],
            }
        )
        ledger = validator.assemble_document(work)
        self.assertEqual(validator.validate_document(ledger), [])
        self.assertEqual(ledger["summary"]["riskCounts"]["high"], 1)
        self.assertEqual(
            {
                c["targetId"]: c["threatIds"]
                for c in ledger["coverage"]
                if c["category"] == "T"
            },
            {"F1": [first["id"]], "P1": [first["id"], other["id"]]},
        )
        inline = copy.deepcopy(work)
        shared = inline["coverage"].pop()
        inline["threats"][1]["coverage"] = [
            {"rationale": shared["rationale"], "evidenceIds": shared["evidenceIds"]}
        ]
        self.assertEqual(validator.assemble_document(inline), ledger)
        self.assertIn("coverage", inline["threats"][1])

        work["coverage"].append(ledger["coverage"][1])
        errors = validator.validate_document(validator.assemble_document(work))
        self.assertIn("duplicate coverage cell", "; ".join(errors))

    def test_finding_can_record_different_rationales_for_its_targets(self) -> None:
        work = copy.deepcopy(self.document)
        cells = work["coverage"]
        work["coverage"] = [c for c in cells if c["category"] != "T"]
        work["threats"][0]["coverage"] = [
            {
                "targetIds": [c["targetId"]],
                "rationale": c["rationale"],
                "evidenceIds": c["evidenceIds"],
            }
            for c in cells
            if c["category"] == "T"
        ]
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory).resolve() / "work.json"
            output = source.with_name("analysis.json")
            source.write_text(json.dumps(work), encoding="utf-8")
            self.assertIn(
                "unknown fields: ['coverage']", self.run_ledger(source).stderr
            )
            result = self.run_ledger(source, "--assemble", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(output.read_bytes()), self.document)

            # A second owner for the same cell must not override the first.
            work["coverage"].append(cells[1])
            source.write_text(json.dumps(work), encoding="utf-8")
            progress = json.loads(self.run_ledger(source, "--progress").stdout)
            self.assertEqual(progress["conflictingCoverage"], {"F1": "T"})
            result = self.run_ledger(source, "--assemble", output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("duplicate coverage cell", result.stderr)
            self.assertEqual(json.loads(output.read_bytes()), self.document)

    def test_inline_coverage_never_invents_evidence_or_expands_a_finding(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        work = self.document
        work["coverage"] = [c for c in work["coverage"] if c["category"] != "T"]
        finding = work["threats"][0]
        self.assertIn(
            "missing required coverage cells",
            "; ".join(validator.validate_document(validator.assemble_document(work))),
        )
        finding["coverage"] = [{"rationale": "The handler consumes the input."}]
        assembled = validator.assemble_document(work)
        self.assertEqual(
            validator.authoring_progress(assembled)["incompleteCoverage"],
            {"F1": "T", "P1": "T"},
        )
        self.assertIn("evidenceIds", "; ".join(validator.validate_document(assembled)))
        for change in (
            {"targetIds": ["A1"]},
            {"targetIds": []},
            {"disposition": "not-applicable"},
            {"category": "S"},
            {"threatIds": []},
        ):
            with self.subTest(change=change):
                finding["coverage"] = [change]
                with self.assertRaisesRegex(
                    ValueError, r"EXAMPLEREQUE-T-001\.coverage"
                ):
                    validator.assemble_document(work)

    def test_assembly_preserves_conflicts_and_never_writes_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, output = root / "work.json", root / "analysis.json"
            output.write_bytes(b"prior ledger")
            work = copy.deepcopy(self.document)
            work["coverage"] = [c for c in work["coverage"] if c["category"] != "T"]
            work["threats"][0]["score"] = 25
            work["flows"][0]["crossesTrustBoundary"] = False
            source.write_text(json.dumps(work), encoding="utf-8")
            result = self.run_ledger(source, "--assemble", output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("score must equal", result.stderr)
            self.assertIn("crossesTrustBoundary", result.stderr)
            self.assertIn("missing required coverage cells", result.stderr)
            source.write_text(json.dumps(self.document), encoding="utf-8")
            result = self.run_ledger(source, "--assemble", output, "--root", root)
            self.assertIn("source reference", result.stderr)
            baseline = root / "previous.json"
            self.document["flows"][0]["name"] = "Different operation"
            baseline.write_text(json.dumps(self.document), encoding="utf-8")
            result = self.run_ledger(
                source, "--assemble", output, "--baseline", baseline
            )
            self.assertIn("reassigned", result.stderr)
            self.assertEqual(output.read_bytes(), b"prior ledger")
            result = self.run_ledger(source, "--assemble", source)
            self.assertIn("distinct from input", result.stderr)

    def test_inventory_requires_a_single_disposition_and_material_mappings(
        self,
    ) -> None:
        for change, expected in (
            ({"excluded": "Already represented"}, "exactly one alternative"),
            ({"targetIds": ["F99"]}, "unknown architecture targets"),
            ({"targetIds": ["P1", "F1"]}, "missing mappings for material architecture"),
            ({"evidenceIds": ["E999"]}, "unknown evidence ids"),
        ):
            with self.subTest(change=change):
                document = copy.deepcopy(self.document)
                document["inventory"][0].update(change)
                errors = self.verifier.validate_document(document)
                self.assertIn(expected, "; ".join(errors))
        del self.document["inventory"][1]["unknownId"]
        self.assertIn(
            "exactly one alternative",
            "; ".join(self.verifier.validate_document(self.document)),
        )

    def test_guarantee_must_have_support_and_a_related_assessment(self) -> None:
        guarantee = self.document["guarantees"][0]
        for change, expected in (
            ({"threatIds": ["EXAMPLEREQUE-T-099"]}, "unknown threat id"),
            ({"targetIds": ["A1"]}, "no target in common"),
            ({"threatIds": []}, "missing required fields: ['rationale']"),
        ):
            with self.subTest(change=change):
                document = copy.deepcopy(self.document)
                document["guarantees"][0].update(change)
                self.assertIn(
                    expected, "; ".join(self.verifier.validate_document(document))
                )
        guarantee.update(
            threatIds=[], rationale="The guarantee concerns an excluded response."
        )
        self.assertEqual(self.verifier.validate_document(self.document), [])
        self.document["evidence"][2]["type"] = "assumption"
        self.assertIn(
            "guarantees.G001: assumptions alone",
            "; ".join(self.verifier.validate_document(self.document)),
        )

    def test_unresolved_coverage_requires_a_real_unknown_and_no_finding(self) -> None:
        for change, expected in (
            ({"unknownId": "U999"}, "must reference an unknown"),
            ({"threatIds": ["EXAMPLEREQUE-T-001"]}, "threatIds: must equal []"),
            (
                {
                    "disposition": "not-applicable",
                    "rationale": "Excluded.",
                    "evidenceIds": ["E001"],
                },
                "only unresolved coverage",
            ),
        ):
            with self.subTest(change=change):
                document = copy.deepcopy(self.document)
                document["coverage"][0].update(change)
                self.assertIn(
                    expected, "; ".join(self.verifier.validate_document(document))
                )
        missing = copy.deepcopy(self.document)
        del missing["coverage"][0]["unknownId"]
        self.assertIn(
            "coverage[0]: missing required fields: ['unknownId']",
            self.verifier.validate_document(missing),
        )
        self.document["assumptions"][0]["kind"] = "assumption"
        errors = "; ".join(self.verifier.validate_document(self.document))
        for owner in ("scope.inputs.SI003", "inventory[1]", "coverage[0](F1,S)"):
            self.assertIn(f"{owner}: unknownId U001 must reference an unknown", errors)
        self.document["assumptions"][0]["kind"] = "unknown"
        self.document["coverage"][1].update(
            disposition="unresolved", threatIds=[], unknownId="U001"
        )
        self.assertIn(
            "contradicted by threats",
            "; ".join(self.verifier.validate_document(self.document)),
        )

    def test_an_evidence_question_is_stated_once_for_the_cells_it_decides(self) -> None:
        def restate(document: dict[str, Any]) -> None:
            document["coverage"][0]["rationale"] = "Depends on the ingress policy."

        def drop_decision(document: dict[str, Any]) -> None:
            del document["assumptions"][0]["decides"]

        def stale_decision(document: dict[str, Any]) -> None:
            document["assumptions"][0]["decides"]["T"] = "Nothing references this."

        def drop_source(document: dict[str, Any]) -> None:
            del document["assumptions"][0]["evidenceIds"]

        def unknown_source(document: dict[str, Any]) -> None:
            document["assumptions"][0]["evidenceIds"] = ["E999"]

        for change, expected in (
            (restate, "coverage[0](F1,S): remove ['rationale']"),
            (
                drop_decision,
                "assumptions.U001: decides must say what the answer settles for ['S']",
            ),
            (stale_decision, "assumptions.U001: decides names ['T']"),
            (
                drop_source,
                "assumptions.U001: cite in evidenceIds what raised this question",
            ),
            (unknown_source, "assumptions.U001: unknown evidence ids ['E999']"),
        ):
            with self.subTest(change=change.__name__):
                document = copy.deepcopy(self.document)
                change(document)
                self.assertIn(
                    expected, "; ".join(self.verifier.validate_document(document))
                )

        # A third cell makes U002 the question whose answer settles the most.
        availability = self.document["coverage"][10]
        self.assertEqual(
            (availability["targetId"], availability["category"]), ("P1", "D")
        )
        del availability["rationale"], availability["evidenceIds"]
        availability.update(disposition="unresolved", unknownId="U002")
        self.document["assumptions"][1]["decides"]["D"] = (
            "If submissions are recorded, a flood can be traced to its caller."
        )
        self.assertEqual(self.verifier.validate_document(self.document), [])
        counts = self.verifier.inventory(self.document)
        self.assertEqual(
            (counts["unresolvedCoverage"], counts["unresolvedQuestions"]), (5, 2)
        )
        report = self.verifier.render_threat_model(self.document)
        self.assertIn(
            "**Unresolved cells: 5 of 12, held by 2 evidence questions.**", report
        )
        questions, decided = report.split("### Open Evidence Questions\n")[1].split(
            "### Decided Cells\n"
        )
        decided = decided.split("\n## ")[0]
        self.assertLess(questions.index("#### U002:"), questions.index("#### U001:"))
        self.assertIn(
            "- Open cells: 2. Also holds: unavailable input SI003; "
            "unmapped source item 'Ingress identity check'",
            questions,
        )
        self.assertRegex(
            questions, r"\| Spoofing +\| If the ingress policy [^|]+\| F1, P1 +\|"
        )
        self.assertRegex(questions, r"\| Repudiation +\| [^|]+\| F1, P1 +\|")
        self.assertRegex(questions, r"\| Denial of Service +\| [^|]+\| P1 +\|")
        self.assertNotIn("unresolved", decided)
        self.assertEqual(len(re.findall(r"(?m)^\| (?:F1|P1) ", decided)), 7)

    def test_parallel_flows_prompt_review_without_forcing_a_merge(self) -> None:
        submit = self.document["flows"][0]
        self.document["flows"].append({**submit, "id": "F2", "name": "Correct request"})
        self.document["inventory"][0]["targetIds"].append("F2")
        self.document["threats"][0]["targetIds"].append("F2")
        cells = self.document["coverage"]
        cells[6:6] = [{**cell, "targetId": "F2"} for cell in cells[:6]]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            ledger = package / "analysis.json"
            self.document["scope"]["ownershipDecision"]["action"] = "analysis-only"
            ledger.write_text(json.dumps(self.document), encoding="utf-8")
            validation = json.loads(
                subprocess.check_output(
                    [
                        sys.executable,
                        "-B",
                        str(SCRIPTS / "validate_analysis.py"),
                        str(ledger),
                    ]
                )
            )
            self.assertIn("F1, F2 (A1 -> P1)", validation["warnings"][0])
            self.write_report(package)
            verdict = self.verifier.verify_package(package)
            self.assertTrue(verdict["valid"], verdict)
            check = next(c for c in verdict["checks"] if c["name"] == "flows.parallel")
            self.assertEqual(check["status"], "warning")
            self.assertEqual(check["warnings"], validation["warnings"])

        # A decision of its own keeps the second flow.
        self.document["threats"][0]["targetIds"].remove("F2")
        cells[7].update(
            disposition="not-applicable",
            threatIds=[],
            rationale="A correction replaces values the handler validates again.",
        )
        self.assertEqual(self.verifier.validate_document(self.document), [])
        self.assertEqual(self.verifier.parallel_flow_warnings(self.document), [])

    def test_unassessed_same_zone_transfers_can_carry_distinct_assets(self) -> None:
        self.document["elements"][0]["boundaryIds"] = ["TB1"]
        submit = self.document["flows"][0]
        submit["crossesTrustBoundary"] = False
        self.document["assets"].append(
            {**self.document["assets"][0], "id": "AS2", "name": "Receipt"}
        )
        self.document["flows"].append(
            {**submit, "id": "F2", "name": "Submit receipt", "assetIds": ["AS2"]}
        )
        self.document["inventory"][0]["targetIds"].append("F2")
        self.document["threats"][0]["targetIds"] = ["P1"]
        self.document["coverage"] = [
            cell for cell in self.document["coverage"] if cell["targetId"] == "P1"
        ]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        self.assertEqual(self.verifier.parallel_flow_warnings(self.document), [])

    def test_operations_name_what_each_step_does_on_a_shared_flow(self) -> None:
        submit = self.document["flows"][0]
        self.document["flows"].append(
            {
                **submit,
                "id": "F2",
                "name": "Return receipt",
                "sourceId": "P1",
                "targetId": "A1",
                "material": False,
            }
        )
        submit["reviewContext"] = "Carries the caller's request fields."
        path = self.document["workflowPaths"][0]
        step = path["operations"][0]
        path["flowIds"] = ["F1", "F2", "F1"]
        path["operations"] = [
            step,
            {
                "flowId": "F2",
                "text": "Acknowledge the request.",
                "evidenceIds": ["E001"],
            },
            {
                "flowId": "F1",
                "text": "Send a correction.",
                "evidenceIds": ["E001", "E003"],
            },
        ]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        validator = sys.modules[self.verifier.validate_document.__module__]
        work = copy.deepcopy(self.document)
        del work["workflowPaths"][0]["flowIds"]
        self.assertEqual(validator.assemble_document(work), self.document)
        for change, expected in (
            (path["operations"][:2], "describe each of the 3 steps in flowIds once"),
            (
                [path["operations"][1], *path["operations"][1:]],
                "operations[0]: names F2 but step 1 of flowIds is F1",
            ),
            (
                [{**step, "evidenceIds": ["E999"]}, *path["operations"][1:]],
                "operations[0]: unknown evidence ids ['E999']",
            ),
        ):
            with self.subTest(expected=expected):
                document = copy.deepcopy(self.document)
                document["workflowPaths"][0]["operations"] = change
                self.assertIn(
                    expected, "; ".join(self.verifier.validate_document(document))
                )
        report = self.verifier.render_threat_model(self.document)
        self.assertEqual(report.count(submit["reviewContext"]), 1)
        self.assertEqual(report.count(self.document["evidence"][0]["claim"]), 1)
        self.assertIn("[1.1](#path-1-step-1), [1.3](#path-1-step-3)", report)
        for anchor in re.findall(r"\]\(#([^)]+)\)", report):
            self.assertEqual(report.count(f'id="{anchor}"'), 1, anchor)
        table = report.split("### Workflow Paths\n")[1].split("\n## ")[0]
        rows = [
            [cell.strip() for cell in line.split("|")[1:-1]]
            for line in table.splitlines()
            if "path-1-step-" in line
        ]
        self.assertEqual(
            [row[3] for row in rows],
            [step["text"], "Acknowledge the request.", "Send a correction."],
        )
        self.assertEqual(
            [row[4] for row in rows],
            [
                "[E001](#evidence-e001)",
                "[E001](#evidence-e001)",
                "[E001](#evidence-e001), [E003](#evidence-e003)",
            ],
        )

    def test_a_boundary_must_keep_a_member_the_diagram_can_draw(self) -> None:
        template = self.document["boundaries"][0]
        self.document["boundaries"].extend(
            {**template, "id": f"TB{index}", "name": name}
            for index, name in ((2, "Left zone"), (3, "Right zone"), (4, "Shared role"))
        )
        self.document["inventory"][0]["targetIds"].extend(["TB2", "TB3", "TB4"])
        outsider = {
            "name": "Gateway",
            "kind": "external",
            "material": False,
            "evidenceIds": ["E001"],
        }
        memberships = {
            "X1": ["TB2"],
            "X2": ["TB2", "TB4"],
            "X3": ["TB3", "TB4"],
            "X4": ["TB3"],
        }
        self.document["elements"].extend(
            {**outsider, "id": key, "name": f"Gateway {key}", "boundaryIds": value}
            for key, value in memberships.items()
        )
        errors = self.verifier.validate_document(self.document)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("boundaries.TB4: no member can be drawn inside it", errors[0])
        # Partial overlap is drawable once one member lists the boundary first.
        self.document["elements"][-2]["boundaryIds"] = ["TB4", "TB3"]
        self.assertEqual(self.verifier.validate_document(self.document), [])

    def test_nested_transitions_respect_shared_ancestors_and_exemptions(self) -> None:
        self.document["boundaries"].extend(
            [
                {
                    **self.document["boundaries"][0],
                    "id": "TB2",
                    "name": "Worker",
                    "parentId": "TB1",
                },
                {
                    "id": "TB3",
                    "name": "Origin host",
                    "axis": "host",
                    "evidenceIds": ["E001"],
                },
                {
                    "id": "TB4",
                    "name": "Volume",
                    "axis": "network-namespace",
                    "evidenceIds": ["E001"],
                },
            ]
        )
        self.document["inventory"][0]["targetIds"].extend(["TB2", "TB3", "TB4"])
        source, target = self.document["elements"]
        source["boundaryIds"] = ["TB1", "TB3"]
        target["boundaryIds"] = ["TB2", "TB1", "TB4"]
        self.document["flows"][0]["crossingExemptions"] = [
            {
                "boundaryId": "TB4",
                "rationale": "Projected file",
                "evidenceIds": ["E001"],
            }
        ]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        report = self.verifier.render_threat_model(self.document)
        self.assertIn("Leave Origin host (TB3) [host]", report)
        self.assertIn("Enter Worker (TB2) [authority]", report)
        self.assertNotRegex(report, r"(Enter|Leave) (Service boundary|Volume)")
        self.assertIn(
            "Exempt: Volume (TB4) [network-namespace]: Projected file (E001)", report
        )
        validator = sys.modules[self.verifier.validate_document.__module__]
        work = copy.deepcopy(self.document)
        del work["flows"][0]["crossesTrustBoundary"]
        self.assertEqual(validator.assemble_document(work), self.document)
        work["elements"][0]["boundaryIds"] = ["TB2", "TB1"]
        self.assertFalse(validator.assemble_document(work)["flows"][0]["crossesTrustBoundary"])
        for memberships in (["TB2", "TB4"], ["TB1", "TB2", "TB4"]):
            target["boundaryIds"] = memberships
            self.assertIn(
                "include parent TB1 after TB2",
                "; ".join(self.verifier.validate_document(self.document)),
            )
        self.document["boundaries"][0]["parentId"] = "TB2"
        self.assertIn(
            "cyclic parent hierarchy",
            "; ".join(self.verifier.validate_document(self.document)),
        )

    def test_ledger_requires_explicit_architecture_inputs(self) -> None:
        for field in ("inventory", "guarantees", "workflowPaths", "labelStyle"):
            with self.subTest(field=field):
                document = self.document.copy()
                del document[field]
                self.assertIn(
                    f"missing top-level fields: ['{field}']",
                    self.verifier.validate_document(document),
                )

    def test_workflow_mode_is_not_part_of_the_ledger_or_report(self) -> None:
        report = self.verifier.render_threat_model(self.document)
        self.assertNotRegex(report, r"\|\s*Mode\s*\|")
        self.document["scope"]["mode"] = "formal-package"
        self.assertIn(
            "scope: unknown fields: ['mode']",
            self.verifier.validate_document(self.document),
        )

    def test_only_the_current_report_satisfies_read_only_parity(self) -> None:
        document = self.document
        document["scope"]["ownershipDecision"]["action"] = "analysis-only"
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            ledger = package / "analysis.json"
            ledger.write_text(json.dumps(document), encoding="utf-8")
            report = package / "threat-model.md"

            def render(*options: str, valid: bool = True):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(SCRIPTS / "render_analysis.py"),
                        str(ledger),
                        "--json",
                        *options,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
                return json.loads(result.stdout)

            self.assertIn("missing", render("--check", valid=False)["failures"][0])
            self.assertEqual(render()["changed"], [str(report)])
            self.assertEqual(set(package.iterdir()), {ledger, report})
            expected = report.read_bytes()
            render("--check")
            self.assertTrue(self.verifier.verify_package(package)["valid"])

            other = package / "data-flow.md"
            other.write_bytes(b"Not a generated output.")
            split = b"# Threat Model\n\n[Architecture](./data-flow.md)\n"
            report.write_bytes(split)
            self.assertIn("stale", render("--check", valid=False)["failures"][0])
            self.assertFalse(self.verifier.verify_package(package)["valid"])
            self.assertEqual(report.read_bytes(), split)
            self.assertEqual(render()["changed"], [str(report)])
            self.assertEqual(report.read_bytes(), expected)
            self.assertEqual(other.read_bytes(), b"Not a generated output.")
            self.assertEqual(render()["changed"], [])
            self.assertTrue(self.verifier.verify_package(package)["valid"])

    def test_workflow_branches_in_package_and_standalone_reports(self) -> None:
        self.document["elements"].append(
            {
                "id": "X1",
                "name": "Gateway",
                "kind": "external",
                "boundaryIds": [],
                "material": False,
                "evidenceIds": ["E001"],
            }
        )
        self.document["evidence"][0]["claim"] = (
            "The client sends a request to the gateway. The gateway forwards a valid "
            "request to the handler or returns a rejection to the client."
        )
        forward = self.document["flows"][0]
        forward.update(name="Forward request", sourceId="X1")
        self.document["flows"].extend(
            [
                {
                    **forward,
                    "id": "F2",
                    "name": "Reject request",
                    "targetId": "A1",
                    "crossesTrustBoundary": False,
                },
                {
                    **forward,
                    "id": "F3",
                    "name": "Receive request",
                    "sourceId": "A1",
                    "targetId": "X1",
                    "crossesTrustBoundary": False,
                },
            ]
        )
        self.document["workflowPaths"] = [
            {"name": "Forward", "flowIds": ["F3", "F1"], "evidenceIds": ["E001"]},
            {"name": "Reject", "flowIds": ["F3", "F2"], "evidenceIds": ["E001"]},
        ]
        self.document["inventory"].append(
            {
                "name": "Gateway",
                "evidenceIds": ["E001"],
                "targetIds": ["X1", "F2", "F3"],
            }
        )
        self.assertEqual(self.verifier.validate_document(self.document), [])
        package = self.verifier.render_threat_model(self.document)
        standalone = self.verifier.render_threat_model(self.document, standalone=True)
        self.assertIn("[analysis.json](./analysis.json)", package)
        self.assertIn("`.tm7`", package)
        self.assertNotIn("analysis.json", standalone)
        self.assertNotIn("`.tm7`", standalone)
        actor = self.document["threatActors"][0]
        for report in (package, standalone):
            self.assertIn("## Architecture and Data Flows", report)
            self.assertIn("### Architecture Reconciliation", report)
            self.assertIn("### Trust Boundaries", report)
            self.assertIn("### Elements", report)
            self.assertIn("### Data Flows", report)
            self.assertNotIn("## Flow Index", report)
            self.assertNotIn("data-flow.md", report)
            self.assertNotIn("```mermaid", report)
            actor_row = next(
                line for line in report.splitlines() if actor["name"] in line
            )
            self.assertIn(actor["motivation"], actor_row)
            self.assertIn(", ".join(actor["evidenceIds"]), actor_row)
            paths = report.split("### Workflow Paths\n")[1].split("\n## ")[0]
            forward, reject = paths.split("Reject\n")
            self.assertEqual(re.findall(r"#flow-(f\d+)", forward), ["f3", "f1"])
            self.assertEqual(re.findall(r"#flow-(f\d+)", reject), ["f3", "f2"])
            self.assertIn("Caller -> Gateway", forward)
            self.assertIn("Gateway -> Request handler", forward)
            self.assertIn("Gateway -> Caller", reject)
            self.assertNotIn("Gateway -> Request handler", reject)

    def test_workflow_paths_resolve_stable_ids_and_validate_each_handoff(self) -> None:
        self.use_local_flow_numbers()
        path = {"name": "Publish", "flowIds": ["F9"], "evidenceIds": ["E001"]}
        self.document["workflowPaths"] = [path]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        rendered = self.verifier.render_threat_model(self.document)
        self.assertIn("#### 1. PG2: Build / Publish\n\nEvidence: E001", rendered)
        path_text = rendered.split("### Workflow Paths\n")[1]
        self.assertIn("Build sender -> Build receiver", path_text)
        self.assertNotIn("Caller -> Request handler", path_text)
        self.document["evidence"].append(
            {
                "id": "E004",
                "type": "assumption",
                "reference": "review",
                "claim": "Unconfirmed order",
            }
        )
        for steps, refs, reason in (
            (["F1", "F9"], ["E001"], "F1 ends at P1, but F9 starts at X2"),
            (["F9", "F99"], ["E001"], "unknown flow F99"),
            ([], ["E001"], "flowIds: must have at least 1 items"),
            (["F9"], [], "evidenceIds: must have at least 1 items"),
            (["F9"], ["E999"], "unknown evidence ids"),
            (["F9"], ["E004"], "assumptions alone"),
        ):
            with self.subTest(steps=steps, evidence=refs):
                path.update(flowIds=steps, evidenceIds=refs)
                errors = self.verifier.validate_document(self.document)
                self.assertTrue(
                    any(
                        "workflowPaths[0]" in error and reason in error
                        for error in errors
                    ),
                    errors,
                )

    def test_workflow_links_require_a_distinct_destination_and_evidence(self) -> None:
        self.use_local_flow_numbers()
        link = {"kind": "continues-on", "path": "Publish", "evidenceIds": ["E001"]}
        paths = [
            {
                "name": "Submit",
                "flowIds": ["F1"],
                "evidenceIds": ["E001"],
                "links": [link],
            },
            {"name": "Publish", "flowIds": ["F9"], "evidenceIds": ["E001"]},
        ]
        self.document["workflowPaths"] = paths
        for kind in ("continues-on", "related-view"):
            link["kind"] = kind
            self.assertEqual(self.verifier.validate_document(self.document), [])
            report = self.verifier.render_threat_model(self.document)
            label = "Continues on" if kind == "continues-on" else "Related view"
            self.assertIn("[2.1](#path-2-step-1)", report)
            self.assertIn(f"{label}: [Build / Publish](#path-2) (E001)", report)
            self.assertIn("[Build](#sheet-pg2)", report)
            self.assertIn("[Build records (F9)](#flow-f9)", report)
            for anchor in ("sheet-pg2", "path-2", "path-2-step-1", "flow-f9"):
                self.assertEqual(report.count(f'id="{anchor}"'), 1)
        for replacement in (
            {"path": "Submit"},
            {"path": "Absent"},
            {"evidenceIds": ["E999"]},
            {"kind": "next-number"},
        ):
            with self.subTest(replacement=replacement):
                paths[0]["links"] = [{**link, **replacement}]
                self.assertTrue(self.verifier.validate_document(self.document))
        paths[0]["links"] = [link, link]
        self.assertTrue(self.verifier.validate_document(self.document))

    def test_steps_without_operations_reference_their_flows_evidence(self) -> None:
        self.document["elements"][1]["reviewContext"] = "Owns the request decision."
        self.document["boundaries"][0]["reviewContext"] = (
            "Service authority begins here."
        )
        self.document["flows"][0]["reviewContext"] = (
            "Intent: record the request.\nUnknown: <receipt> | [link](url)"
        )
        del self.document["workflowPaths"][0]["operations"]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        report = self.verifier.render_threat_model(self.document)
        context, paths = report.split("### Review Context\n")[1].split(
            "### Workflow Paths\n"
        )
        self.assertIn("Owns the request decision.", context)
        self.assertIn("Service authority begins here.", context)
        self.assertIn(
            "Intent: record the request.<br>Unknown: &#60;receipt&#62; &#124; &#91;link&#93;&#40;url&#41;",
            context,
        )
        row = next(
            line for line in paths.splitlines() if "Caller -> Request handler" in line
        )
        self.assertIn("[Submit request (F1)](#flow-f1)", row)
        self.assertIn("[E001](#evidence-e001)", row)
        self.assertNotIn("E002", row)
        self.document["flows"][0]["reviewContext"] = " \n "
        self.assertTrue(
            any(
                "reviewContext" in error
                for error in self.verifier.validate_document(self.document)
            )
        )

    def test_empty_workflow_paths_do_not_invent_a_sequence(self) -> None:
        self.document["workflowPaths"] = []
        self.assertEqual(self.verifier.validate_document(self.document), [])
        rendered = self.verifier.render_threat_model(self.document)
        self.assertIn("No evidenced workflow path was identified.", rendered)
        self.assertNotIn("#path-", rendered)
        self.assertIn("Submit request", rendered)

    def use_local_flow_numbers(self) -> None:
        self.document["workflowPaths"] = []
        self.document["pages"] = [
            {"id": "PG1", "name": "Runtime"},
            {"id": "PG2", "name": "Build"},
        ]
        for item in self.document["boundaries"] + self.document["elements"]:
            item["pageId"] = "PG1"
        for kind in ("boundaries", "components", "flows"):
            for item in self.outputs[kind]["items"]:
                item["DiagramHeader"] = "Runtime"
        self.outputs["diagrams"]["items"][0]["header"] = "Runtime"
        for alias, name in (("X2", "Build sender"), ("X3", "Build receiver")):
            self.document["elements"].append(
                {
                    "id": alias,
                    "name": name,
                    "kind": "external",
                    "boundaryIds": [],
                    "pageId": "PG2",
                    "material": False,
                    "evidenceIds": ["E001"],
                }
            )
            self.outputs["components"]["items"].append(
                {
                    "ID": alias.lower(),
                    "Name": f"{alias}: {name}",
                    "DiagramHeader": "Build",
                }
            )
        self.outputs["components"]["count"] += 2
        self.document["flows"][0]["displayId"] = "F1"
        self.document["flows"].append(
            {
                **self.document["flows"][0],
                "id": "F9",
                "displayId": "F1",
                "name": "Build records",
                "sourceId": "X2",
                "targetId": "X3",
                "crossesTrustBoundary": False,
                "material": False,
            }
        )
        self.outputs["flows"]["items"].append(
            {
                "ID": "f9",
                "Name": "F1: Build records",
                "DiagramHeader": "Build",
                "SourceComponentID": "x2",
                "TargetComponentID": "x3",
            }
        )
        self.outputs["flows"]["count"] += 1
        self.outputs["flow-aliases"] = {"f1": "F1", "f9": "F9"}
        self.outputs["diagrams"]["items"].append(
            {
                "id": "build-page",
                "header": "Build",
                "componentCount": 2,
                "connectorCount": 1,
                "trustBoundaryCount": 0,
            }
        )
        self.outputs["diagrams"]["count"] += 1

    def use_local_object_numbers(self) -> None:
        self.use_local_flow_numbers()
        self.document["inventory"].append(
            {"name": "Build", "evidenceIds": ["E001"], "targetIds": ["TB9"]}
        )
        self.document["boundaries"].append(
            {
                **self.document["boundaries"][0],
                "id": "TB9",
                "name": "Build boundary",
                "pageId": "PG2",
            }
        )
        for element in self.document["elements"]:
            if element["pageId"] == "PG2":
                element["boundaryIds"] = ["TB9"]
        for identifier, kind, name in (
            ("A9", "actor", "Build caller"),
            ("P9", "process", "Build process"),
            ("DS9", "data-store", "Build store"),
        ):
            self.document["elements"].append(
                {
                    "id": identifier,
                    "name": name,
                    "kind": kind,
                    "pageId": "PG2",
                    "boundaryIds": ["TB9"],
                    "material": False,
                    "evidenceIds": ["E001"],
                }
            )
        validator = sys.modules[self.verifier.validate_document.__module__]
        for kind, ledger_kind, alias_key in (
            ("boundaries", "boundaries", "boundary-aliases"),
            ("components", "elements", "component-aliases"),
        ):
            items = self.document[ledger_kind]
            items.sort(key=lambda item: validator.natural_key(item["id"]))
            counts: dict[tuple[str, str], int] = {}
            for item in items:
                prefix = re.sub(r"[0-9]+$", "", item["id"])
                key = (item["pageId"], prefix)
                counts[key] = counts.get(key, 0) + 1
                item["displayId"] = f"{prefix}{counts[key]}"
            self.outputs[kind] = {
                "count": len(items),
                "items": [
                    {
                        "ID": item["id"].lower(),
                        "Name": f"{item['displayId']}: {item['name']}",
                        "DiagramHeader": (
                            "Runtime" if item["pageId"] == "PG1" else "Build"
                        ),
                    }
                    for item in items
                ],
            }
            self.outputs[alias_key] = {item["id"].lower(): item["id"] for item in items}
        for page in self.outputs["diagrams"]["items"]:
            for kind, count_key in (
                ("components", "componentCount"),
                ("boundaries", "trustBoundaryCount"),
            ):
                page[count_key] = sum(
                    item["DiagramHeader"] == page["header"]
                    for item in self.outputs[kind]["items"]
                )

    def test_object_labels_preserve_stable_references_and_render_mapping(self) -> None:
        self.use_local_object_numbers()
        original = copy.deepcopy(self.document)
        baseline = copy.deepcopy(self.document)
        for item in baseline["boundaries"] + baseline["elements"]:
            del item["displayId"]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        validator = sys.modules[self.verifier.validate_document.__module__]
        errors: list[str] = []
        validator.check_id_stability(self.document, baseline, errors.append)
        self.assertEqual(errors, [])
        rendered = self.verifier.render_threat_model(self.document)
        for pattern in (
            r"\|\s*PG2\s*\|\s*P1\s*\|\s*P9\s*\|\s*Build process\s*\|",
            r"\|\s*PG2\s*\|\s*TB1\s*\|\s*TB9\s*\|\s*Build boundary\s*\|",
            r"\|\s*PG2\s*\|\s*DS1\s*\|\s*DS9\s*\|\s*Build store\s*\|",
        ):
            self.assertRegex(rendered, pattern)
        self.assertEqual(self.document, original)
        self.assertEqual(self.verifier.render_threat_model(self.document), rendered)
        self.assertEqual(self.document["coverage"], baseline["coverage"])
        self.assertEqual(self.document["threats"], baseline["threats"])

    def test_object_numbering_requires_pages_and_contiguous_matching_prefixes(
        self,
    ) -> None:
        original = copy.deepcopy(self.document)
        for kind in ("boundaries", "elements"):
            self.document = copy.deepcopy(original)
            item = self.document[kind][0]
            item["displayId"] = item["id"]
            self.assertIn(
                f"{kind}.{item['id']}: displayId requires a pages declaration",
                self.verifier.validate_document(self.document),
            )
        self.document = original
        self.use_local_object_numbers()
        baseline = copy.deepcopy(self.document)
        for value in ("X1", "X3", "X0", "X01", "P2", "A2", "DS2", None):
            with self.subTest(value=value):
                item = next(
                    item for item in self.document["elements"] if item["id"] == "X3"
                )
                item["displayId"] = value
                self.assertTrue(self.verifier.validate_document(self.document))
        del item["displayId"]
        self.assertTrue(self.verifier.validate_document(self.document))
        self.document = copy.deepcopy(baseline)
        for value in ("TB2", "TB0", "TB01", "X1"):
            with self.subTest(boundary=value):
                self.document["boundaries"][1]["displayId"] = value
                self.assertTrue(self.verifier.validate_document(self.document))
        self.document = copy.deepcopy(baseline)
        for item in self.document["flows"]:
            del item["displayId"]
        store = next(item for item in self.document["elements"] if item["id"] == "DS9")
        del store["displayId"]
        self.assertEqual(self.verifier.validate_document(self.document), [])

    def test_native_object_aliases_disambiguate_labels_and_enforce_identity(
        self,
    ) -> None:
        self.use_local_object_numbers()
        self.assertEqual(self.check()["status"], "pass", self.check())
        baseline = copy.deepcopy(self.outputs)
        for alias_key, identifier, wrong_alias in (
            ("component-aliases", "p9", "P1"),
            ("boundary-aliases", "tb9", "TB1"),
        ):
            with self.subTest(alias_key=alias_key):
                self.outputs = copy.deepcopy(baseline)
                self.outputs[alias_key] = {}
                self.assertEqual(self.check()["status"], "fail")
                self.outputs = copy.deepcopy(baseline)
                self.outputs[alias_key][identifier] = wrong_alias
                self.assertEqual(self.check()["status"], "fail")
        for kind, identifier, field, value in (
            ("components", "p9", "Name", "P9: Build process"),
            ("components", "p9", "DiagramHeader", "Runtime"),
            ("boundaries", "tb9", "Name", "TB9: Build boundary"),
            ("boundaries", "tb9", "DiagramHeader", "Runtime"),
            ("flows", "f9", "SourceComponentID", "p9"),
        ):
            with self.subTest(kind=kind, field=field):
                self.outputs = copy.deepcopy(baseline)
                item = next(
                    item
                    for item in self.outputs[kind]["items"]
                    if item["ID"] == identifier
                )
                item[field] = value
                self.assertEqual(self.check()["status"], "fail")

    def test_page_local_labels_preserve_stable_references_and_render_mapping(
        self,
    ) -> None:
        baseline = copy.deepcopy(self.document)
        self.use_local_flow_numbers()
        original = copy.deepcopy(self.document)
        self.assertEqual(self.verifier.validate_document(self.document), [])
        validator = sys.modules[self.verifier.validate_document.__module__]
        errors: list[str] = []
        validator.check_id_stability(self.document, baseline, errors.append)
        self.assertEqual(errors, [])
        rendered = self.verifier.render_threat_model(self.document)
        self.assertIn("stable IDs", rendered)
        row = next(line for line in rendered.splitlines() if 'id="flow-f9"' in line)
        self.assertEqual(
            [cell.strip() for cell in row.split("|")[1:7]],
            [
                "PG2 / [Build](#sheet-pg2)",
                "F1",
                "F9",
                '<a id="flow-f9"></a>Build records',
                "X2",
                "X3",
            ],
        )
        self.assertEqual(self.document, original)
        self.assertEqual(self.verifier.render_threat_model(self.document), rendered)
        self.assertEqual(self.document["coverage"], baseline["coverage"])
        self.assertEqual(self.document["threats"], baseline["threats"])

    def test_local_numbering_requires_pages_and_complete_contiguous_labels(
        self,
    ) -> None:
        self.document["flows"][0]["displayId"] = "F1"
        self.assertIn(
            "flows.F1: displayId requires a pages declaration",
            self.verifier.validate_document(self.document),
        )
        self.use_local_flow_numbers()
        second = {
            **self.document["flows"][1],
            "id": "F10",
            "name": "Build result",
            "displayId": "F2",
        }
        self.document["flows"].append(second)
        self.assertEqual(self.verifier.validate_document(self.document), [])
        for value in ("F1", "F3", "F0", "F01", "1", None):
            with self.subTest(value=value):
                second["displayId"] = value
                self.assertTrue(self.verifier.validate_document(self.document))
        del second["displayId"]
        self.assertTrue(
            any(
                "number every flow" in error
                for error in self.verifier.validate_document(self.document)
            )
        )
        self.document["flows"].pop()
        del self.document["flows"][0]["displayId"]
        self.assertEqual(self.verifier.validate_document(self.document), [])
        self.document["flows"][1]["name"] = "F1: Build records"
        self.assertTrue(
            any(
                "bare phrase" in error
                for error in self.verifier.validate_document(self.document)
            )
        )

    def test_native_aliases_disambiguate_repeated_flow_labels(self) -> None:
        self.use_local_flow_numbers()
        self.assertEqual(self.check()["status"], "pass", self.check())
        baseline = copy.deepcopy(self.outputs)
        for aliases in ({}, {"f1": "F1", "f9": "F1"}, {"f1": "F9", "f9": "F1"}):
            with self.subTest(aliases=aliases):
                self.outputs["flow-aliases"] = aliases
                self.assertEqual(self.check()["status"], "fail")
        self.outputs = copy.deepcopy(baseline)
        self.outputs["flows"]["items"][1]["Name"] = "F9: Build records"
        self.assertIn("F9 name differs", self.check()["detail"])
        self.outputs = copy.deepcopy(baseline)
        self.outputs["flows"]["items"][1]["SourceComponentID"] = "x3"
        self.assertIn("F9 sourceId differs", self.check()["detail"])
        self.outputs = copy.deepcopy(baseline)
        self.outputs["flows"]["items"][1]["DiagramHeader"] = "Runtime"
        self.assertIn("F9 page differs", self.check()["detail"])

    def test_native_alias_readback_rejects_missing_or_mismatched_objects(self) -> None:
        flow = self.outputs["flows"]["items"][0]
        detail = {
            "id": flow["ID"],
            "name": flow["Name"],
            "properties": {"Alias": "F1"},
        }
        for objects in (
            {},
            {"wrong": {**detail, "id": "wrong"}},
            {"f1": {**detail, "name": "wrong"}},
            {"f1": {**detail, "properties": {}}},
            {"f1": {**detail, "properties": {"Alias": " "}}},
            {"f1": detail, "extra": {**detail, "id": "extra"}},
        ):
            with self.subTest(objects=objects):
                _, errors = self.verifier.native_aliases(self.outputs["flows"], objects)
                self.assertTrue(errors)
        for inventory in ({}, {"items": "invalid"}, {"items": [{}]}):
            with self.subTest(inventory=inventory):
                aliases, errors = self.verifier.native_aliases(
                    inventory, {"f1": detail}
                )
                self.assertEqual(aliases, {})
                self.assertTrue(errors)

    def test_bulk_alias_failure_is_not_replaced_by_label_inference(self) -> None:
        page = {"elements": [{"id": "X1"}], "flows": []}
        duplicate = {"elements": [], "flows": [{"id": "x1"}]}
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            model = package / "model.tm7"
            model.write_bytes(b"fixture")
            for payload in (
                None,
                "not json",
                json.dumps({"schema": "tmforge-json", "elements": []}),
                json.dumps({"schema": "tmforge-json", "diagrams": [page, duplicate]}),
            ):

                def run(command, allowed, timeout):
                    if command[1] == "convert":
                        if payload is None:
                            return None, "conversion failed"
                        path = Path(command[command.index("--out") + 1])
                        path.write_text(payload, encoding="utf-8")
                        return '{"data": {"format": "tmforge-json"}}', None
                    self.assertNotEqual(command[1], "show")
                    return '{"data": {"items": []}}', None

                with (
                    self.subTest(payload=payload),
                    patch.object(self.verifier, "run_process", side_effect=run),
                ):
                    checks = self.verifier.tmforge_model_checks(
                        model, package, ["mock-tmforge"], 60, display_id_kinds={"flows"}
                    )
                    failed = [c["name"] for c in checks if c["status"] == "fail"]
                    self.assertEqual(failed, ["tmforge.model.tm7.alias-readback"])
                    self.assertTrue(
                        any(c["name"].endswith(".stale-register") for c in checks)
                    )

    def test_verified_lifecycle_requires_baseline_not_embedded_approval(self) -> None:
        self.document["scope"]["lifecycle"] = "verified"
        self.document["scope"].pop("baseline", None)
        self.assertIn(
            "verified lifecycle requires baseline.revision",
            self.verifier.validate_document(self.document),
        )
        self.document["scope"]["baseline"] = {
            "revision": "fixture-revision",
            "date": "2026-09-23",
        }
        self.assertIn(
            "verified lifecycle cannot have unresolved coverage",
            "; ".join(self.verifier.validate_document(self.document)),
        )
        self.document["scope"]["exclusions"].append(
            "Caller attribution is out of scope."
        )
        self.resolve_open_cells()
        self.assertEqual(self.verifier.validate_document(self.document), [])
        report = self.verifier.render_threat_model(self.document)
        self.assertRegex(report, r"(?m)^\|\s*Revision\s*\|\s*Date\s*\|$")
        self.assertIn("fixture-revision", report)
        self.assertNotIn("Approved By", report)
        self.document["scope"]["baseline"]["approvedBy"] = "invented approver"
        self.assertIn(
            "scope.baseline: unknown fields: ['approvedBy']",
            self.verifier.validate_document(self.document),
        )

    def test_ledger_names_are_bare_phrases_not_display_labels(self) -> None:
        for kind in ("boundaries", "elements", "flows"):
            for separator in (": ", " "):
                with self.subTest(kind=kind, separator=separator):
                    document = copy.deepcopy(self.document)
                    item = document[kind][0]
                    item["name"] = f"{item['id']}{separator}{item['name']}"
                    errors = self.verifier.validate_document(document)
                    self.assertTrue(
                        any("bare phrase" in error for error in errors), errors
                    )

    def use_name_labels(self) -> None:
        self.use_local_flow_numbers()
        self.document["labelStyle"] = "name"
        for flow in self.document["flows"]:
            del flow["displayId"]
        for kind, ledger_kind, alias_key in (
            ("boundaries", "boundaries", "boundary-aliases"),
            ("components", "elements", "component-aliases"),
            ("flows", "flows", "flow-aliases"),
        ):
            names = {
                item["id"].lower(): item["name"] for item in self.document[ledger_kind]
            }
            for item in self.outputs[kind]["items"]:
                item["Name"] = names[item["ID"]]
            self.outputs[alias_key] = {key: key.upper() for key in names}

    def test_name_labels_need_distinct_names_per_page_and_no_display_ids(self) -> None:
        self.use_name_labels()
        self.assertEqual(self.verifier.validate_document(self.document), [])
        receiver = self.document["elements"][-1]
        submit, build = self.document["flows"]
        # Another page is another diagram, so a name may repeat there.
        receiver["name"], build["name"] = "Caller", "Submit request"
        self.assertEqual(self.verifier.validate_document(self.document), [])
        receiver["name"] = " build  SENDER "
        self.document["flows"].append(
            {
                **build,
                "id": "F10",
                "name": "submit REQUEST",
                "sourceId": "X3",
                "targetId": "X2",
            }
        )
        submit["displayId"] = "F1"
        errors = self.verifier.validate_document(self.document)
        for expected in (
            "elements.X3: name ' build  SENDER ' is already used by X2",
            "flows.F10: name 'submit REQUEST' is already used by F9",
            'flows.F1: displayId is not used when labelStyle is "name"',
        ):
            self.assertTrue(any(error.startswith(expected) for error in errors), errors)
        self.document["labelStyle"] = "names"
        self.assertEqual(
            self.verifier.validate_document(self.document),
            ["labelStyle: must be one of ['id-and-name', 'name']"],
        )

    def test_name_labels_render_names_before_ids_and_map_their_pages(self) -> None:
        self.use_name_labels()
        report = self.verifier.render_threat_model(self.document)
        for expected in (
            "Enter Service boundary (TB1) [authority]",
            '<a id="sheet-pg2"></a>Build',
        ):
            self.assertIn(expected, report)
        self.assertNotRegex(report, r"\b(?:TB|DS|PG|[AFPX])\d+(?::| -) ")
        for cells in (
            '[Build](#sheet-pg2)|<a id="flow-f9"></a>Build records|F9|Build sender (X2)'
            "|Build receiver (X3)|Request data (AS1)",
            "Runtime|Request handler|P1|process|Service boundary (TB1)",
            "Request handler (P1)|Tampering",
            "Submit request (F1), Request handler (P1)",
        ):
            row = r"\s*\|\s*".join(re.escape(cell) for cell in cells.split("|"))
            self.assertRegex(report, rf"\|\s*{row}\s*\|")

    def test_name_labelled_models_match_by_alias_and_whole_name(self) -> None:
        self.use_name_labels()
        self.assertEqual(self.check()["status"], "pass", self.check())
        baseline = copy.deepcopy(self.outputs)
        for alias_key in ("boundary-aliases", "component-aliases", "flow-aliases"):
            with self.subTest(alias_key=alias_key):
                self.outputs = copy.deepcopy(baseline)
                self.outputs[alias_key] = {}
                self.assertEqual(self.check()["status"], "fail")
        for kind, name in (
            ("boundaries", "TB1: Service boundary"),
            ("components", "A1: Caller"),
            ("flows", "Submit requests"),
        ):
            with self.subTest(kind=kind):
                self.outputs = copy.deepcopy(baseline)
                self.outputs[kind]["items"][0]["Name"] = name
                self.assertIn("name differs", self.check()["detail"])

    def test_package_reads_all_aliases_once_across_pages(self) -> None:
        self.use_name_labels()
        self.document["flows"][1]["name"] = self.document["flows"][0]["name"]
        self.outputs["flows"]["items"][1]["Name"] = self.document["flows"][1]["name"]
        pages = {
            page["name"]: {"elements": [], "flows": []}
            for page in self.document["pages"]
        }
        for kind in ("components", "boundaries", "flows"):
            for item in reversed(self.outputs[kind]["items"]):
                identifier = item["ID"].upper()
                detail = {
                    "id": identifier,
                    "name": item["Name"],
                    "properties": {"alias": identifier},
                }
                if kind == "boundaries":
                    detail["kind"] = "boundary"
                page = pages[item["DiagramHeader"]]
                page["flows" if kind == "flows" else "elements"].append(detail)
        projection = {
            "schema": "tmforge-json",
            **pages["Runtime"],
            "diagrams": list(pages.values()),
        }
        readbacks = []
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            (package / "analysis.json").write_text(
                json.dumps(self.document), encoding="utf-8"
            )
            (package / "model.tm7").write_text("mock model, not XML", encoding="utf-8")
            (package / "model.tm.evidence.json").write_text(
                json.dumps({"state": "draft"}), encoding="utf-8"
            )
            self.write_report(package)

            def run(
                command: list[str], allowed: set[int], timeout: int
            ) -> tuple[str, None]:
                if command[1] in {"--version", "render"}:
                    return "fixture", None
                data: dict[str, Any] = {"threats": []}
                if command[1] == "list":
                    data = self.outputs.get(command[2], {"items": []})
                self.assertNotEqual(command[1], "show")
                if command[1] == "convert":
                    self.assertEqual(
                        command[2:5],
                        [str(package / "model.tm7"), "--to", "tmforge-json"],
                    )
                    path = Path(command[command.index("--out") + 1])
                    self.assertFalse(path.is_relative_to(package))
                    readbacks.append(path)
                    path.write_text(json.dumps(projection), encoding="utf-8")
                    data = {"format": "tmforge-json"}
                return json.dumps({"data": data}), None

            with patch.object(self.verifier, "run_process", side_effect=run):
                report = self.verifier.verify_package(package, ["mock-tmforge"])
            self.assertTrue(report["valid"], report)
            self.assertEqual(len(readbacks), 1)
            self.assertFalse(readbacks[0].exists())
            self.assertEqual(report["inventory"]["unresolvedCoverage"], 4)
            self.assertIn(
                "coverage.unresolved",
                [
                    item["name"]
                    for item in report["checks"]
                    if item["status"] == "warning"
                ],
            )

    def test_optional_pages_preserve_single_page_ledgers(self) -> None:
        self.assertEqual(self.verifier.validate_document(self.document), [])
        self.document["pages"] = [
            {"id": "PG1", "name": "Runtime"},
            {"id": "PG2", "name": "Distribution"},
        ]
        for item in self.document["boundaries"] + self.document["elements"]:
            item["pageId"] = "PG1"
        self.assertEqual(self.verifier.validate_document(self.document), [])
        for kind in ("boundaries", "elements"):
            for invalid in (None, "PG9"):
                with self.subTest(kind=kind, invalid=invalid):
                    document = copy.deepcopy(self.document)
                    if invalid is None:
                        del document[kind][0]["pageId"]
                    else:
                        document[kind][0]["pageId"] = invalid
                    self.assertTrue(
                        any(
                            "pageId" in error
                            for error in self.verifier.validate_document(document)
                        )
                    )

    def test_page_ids_survive_reordering_and_cannot_be_renumbered(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        baseline = {
            "pages": [{"id": "PG1", "name": "Runtime"}, {"id": "PG2", "name": "Build"}]
        }
        current = {"pages": list(reversed(copy.deepcopy(baseline["pages"])))}
        errors: list[str] = []
        validator.check_id_stability(current, baseline, errors.append)
        self.assertEqual(errors, [])
        current["pages"][0]["id"] = "PG3"
        validator.check_id_stability(current, baseline, errors.append)
        self.assertTrue(
            any("pages: existing entries were renumbered" in error for error in errors),
            errors,
        )

    def test_baseline_allows_removing_entries(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        for section in (
            "pages",
            "boundaries",
            "elements",
            "flows",
            "assets",
            "threatActors",
            "threats",
        ):
            with self.subTest(section=section):
                label_key = "title" if section == "threats" else "name"
                baseline = {
                    section: [
                        {"id": "ID1", label_key: "Retained entry"},
                        {"id": "ID2", label_key: "Obsolete entry"},
                    ]
                }
                current = {section: [copy.deepcopy(baseline[section][0])]}
                errors: list[str] = []
                validator.check_id_stability(current, baseline, errors.append)
                self.assertEqual(errors, [])

    def test_surviving_findings_cannot_be_renumbered(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        document = copy.deepcopy(self.document)
        document["threats"][0]["id"] = "CURRENT-S-999"
        errors: list[str] = []
        validator.check_id_stability(document, self.document, errors.append)
        self.assertTrue(any("renumbered" in error for error in errors), errors)

    def test_rendered_disposition_keeps_only_current_entry(self) -> None:
        document = copy.deepcopy(self.document)
        threat = document["threats"][0]
        threat["triage"] = [
            {
                "date": "2026-09-22",
                "reviewer": "reviewer@example.com",
                "decision": "confirmed",
                "status": threat["status"],
                "rationale": rationale,
            }
            for rationale in ("Historical review decision.", "Current review decision.")
        ]
        report = self.verifier.render_threat_model(document)
        self.assertIn("Current review decision.", report)
        self.assertNotIn("Historical review decision.", report)
        self.assertNotIn("## Review Dispositions", report)

    def test_pages_reject_ambiguous_names_and_cross_page_references(self) -> None:
        self.document["pages"] = [
            {"id": "PG1", "name": "Runtime"},
            {"id": "PG2", "name": "Distribution"},
        ]
        for item in self.document["boundaries"] + self.document["elements"]:
            item["pageId"] = "PG1"
        duplicate = copy.deepcopy(self.document)
        duplicate["pages"][1]["name"] = "Runtime"
        self.assertIn(
            "duplicate page name: 'Runtime'", self.verifier.validate_document(duplicate)
        )
        duplicate["pages"][1]["id"] = "PG1"
        self.assertIn(
            "duplicate page id: PG1", self.verifier.validate_document(duplicate)
        )
        self.document["elements"][0]["pageId"] = "PG2"
        errors = self.verifier.validate_document(self.document)
        self.assertTrue(
            any("endpoints are on different pages" in error for error in errors), errors
        )
        self.document["boundaries"][0]["pageId"] = "PG2"
        errors = self.verifier.validate_document(self.document)
        self.assertTrue(
            any("boundary TB1 is on another page" in error for error in errors), errors
        )

    def test_unknown_nested_fields_fail_the_ledger_contract(self) -> None:
        self.document["pages"] = [{"id": "PG1", "name": "Runtime"}]
        for item in self.document["boundaries"] + self.document["elements"]:
            item["pageId"] = "PG1"
        paths: tuple[tuple[str | int, ...], ...] = (
            ("pages", 0),
            ("scope",),
            ("scope", "inputs", 0),
            ("scope", "ownershipDecision"),
            ("inventory", 0),
            ("guarantees", 0),
            ("evidence", 0),
            ("boundaries", 0),
            ("elements", 0),
            ("flows", 0),
            ("assets", 0),
            ("threatActors", 0),
            ("coverage", 0),
            ("threats", 0),
            ("threats", 0, "currentControls", 0),
            ("threats", 0, "triage", 0),
            ("assumptions", 0),
            ("summary",),
            ("summary", "riskCounts"),
        )
        self.assertEqual(self.verifier.validate_document(self.document), [])
        for path in paths:
            with self.subTest(path=path):
                document = copy.deepcopy(self.document)
                target: Any = document
                location = ""
                for segment in path:
                    target = target[segment]
                    location += (
                        f"[{segment}]"
                        if isinstance(segment, int)
                        else ("." if location else "") + segment
                    )
                target["unexpectedReviewField"] = "must not be silently ignored"
                self.assertIn(
                    f"{location}: unknown fields: ['unexpectedReviewField']",
                    self.verifier.validate_document(document),
                )

    def test_page_membership_and_missing_empty_pages_are_checked(self) -> None:
        self.document["pages"] = [
            {"id": "PG1", "name": "Runtime"},
            {"id": "PG2", "name": "Build"},
        ]
        for item in self.document["boundaries"] + self.document["elements"]:
            item["pageId"] = "PG1"
        for kind in ("boundaries", "components", "flows"):
            for item in self.outputs[kind]["items"]:
                item["DiagramHeader"] = "Runtime"
        self.outputs["diagrams"]["items"][0]["header"] = "Runtime"
        self.assertIn("missing ledger pages: Build", self.check()["detail"])
        self.outputs["diagrams"]["items"].append(
            {
                "id": "page-two",
                "header": "Build",
                "componentCount": 0,
                "connectorCount": 0,
                "trustBoundaryCount": 0,
            }
        )
        self.outputs["diagrams"]["count"] = 2
        self.assertEqual(self.check()["status"], "pass", self.check())
        self.outputs["flows"]["items"][0]["DiagramHeader"] = "Build"
        self.outputs["diagrams"]["items"][0]["connectorCount"] = 0
        self.outputs["diagrams"]["items"][1]["connectorCount"] = 1
        self.assertIn("page differs from ledger", self.check()["detail"])

    def test_page_inventory_keeps_an_isolated_page_without_inventing_a_path(
        self,
    ) -> None:
        self.document["workflowPaths"] = []
        self.document["pages"] = [
            {"id": "PG1", "name": "Runtime"},
            {"id": "PG2", "name": "Build"},
        ]
        for item in self.document["boundaries"] + self.document["elements"]:
            item["pageId"] = "PG1"
        self.document["elements"].append(
            {
                "id": "X99",
                "name": "Build worker",
                "kind": "external",
                "boundaryIds": [],
                "material": False,
                "evidenceIds": ["E001"],
                "pageId": "PG2",
            }
        )
        original = copy.deepcopy(self.document)
        rendered = self.verifier.render_threat_model(self.document)
        pages = rendered.split("### Diagram Pages\n")[1].split("\n### ")[0]
        self.assertNotIn(
            "X99", next(line for line in pages.splitlines() if "Runtime" in line)
        )
        self.assertRegex(pages, r"Build\s*\|\s*None\s*\|\s*X99\s*\|\s*None\s*\|")
        self.assertIn("No evidenced workflow path was identified.", rendered)
        self.assertEqual(self.document, original)
        self.assertEqual(self.verifier.render_threat_model(self.document), rendered)

    @unittest.skipUnless(
        os.environ.get("TMFORGE_PLUGIN_TEST_CLI"), "opt-in real CLI round trip"
    )
    def test_multi_page_layout_round_trip_through_real_tmforge(self) -> None:
        self.check_multi_page_round_trip(local_numbering=False)

    @unittest.skipUnless(
        os.environ.get("TMFORGE_PLUGIN_TEST_CLI"), "opt-in real CLI round trip"
    )
    def test_local_flow_labels_round_trip_through_real_tmforge(self) -> None:
        self.check_multi_page_round_trip(local_numbering=True)

    @unittest.skipUnless(
        os.environ.get("TMFORGE_PLUGIN_TEST_CLI"), "opt-in real CLI round trip"
    )
    def test_local_object_labels_round_trip_through_real_tmforge(self) -> None:
        self.check_multi_page_round_trip(local_numbering=True, local_objects=True)

    @unittest.skipUnless(
        os.environ.get("TMFORGE_PLUGIN_TEST_CLI"), "opt-in real CLI round trip"
    )
    def test_name_labels_round_trip_through_real_tmforge(self) -> None:
        self.check_multi_page_round_trip(local_numbering=False, named=True)

    def check_multi_page_round_trip(
        self, local_numbering: bool, local_objects: bool = False, named: bool = False
    ) -> None:
        invocation = shlex.split(os.environ["TMFORGE_PLUGIN_TEST_CLI"])
        if named:
            self.document["labelStyle"] = "name"

        def label(item: dict[str, Any]) -> str:
            if named:
                return item["name"]
            return f"{item.get('displayId', item['id'])}: {item['name']}"

        if local_objects:
            self.use_local_object_numbers()
        elif local_numbering:
            self.use_local_flow_numbers()
        else:
            self.document["pages"] = [
                {"id": "PG1", "name": "Runtime"},
                {"id": "PG2", "name": "Build"},
            ]
            for item in self.document["boundaries"] + self.document["elements"]:
                item["pageId"] = "PG1"
            self.document["elements"].append(
                {
                    "id": "X99",
                    "name": "Build worker",
                    "kind": "external",
                    "boundaryIds": [],
                    "material": False,
                    "evidenceIds": ["E001"],
                    "pageId": "PG2",
                }
            )
        forward = self.document["flows"][0]
        self.document["flows"].append(
            {
                **forward,
                "id": "F2",
                "name": "Return",
                "sourceId": forward["targetId"],
                "targetId": forward["sourceId"],
                "material": False,
                **({"displayId": "F2"} if local_numbering else {}),
            }
        )
        self.document["flows"].sort(key=lambda item: int(item["id"][1:]))
        self.assertEqual(self.verifier.validate_document(self.document), [])
        controls = {
            "data-store": "Encrypted",
            "process": "AuthenticationScheme",
            "external": "AuthenticatesItself",
            "actor": "AuthenticatesItself",
        }
        manifest = {
            "schema": "tmforge-manifest",
            "version": 1,
            "name": "Multi-page layout regression",
            "boundaries": [
                {
                    "alias": item["id"],
                    "name": label(item),
                }
                for item in self.document["boundaries"]
            ],
            "elements": [
                {
                    "alias": item["id"],
                    "name": label(item),
                    "kind": {"data-store": "store", "actor": "external"}.get(
                        item["kind"], item["kind"]
                    ),
                    **(
                        {"boundary": item["boundaryIds"][0]}
                        if item["boundaryIds"]
                        else {}
                    ),
                    "props": {controls[item["kind"]]: "Unknown"},
                }
                for item in self.document["elements"]
            ],
            "flows": [
                {
                    "alias": item["id"],
                    "name": label(item),
                    "from": item["sourceId"],
                    "to": item["targetId"],
                    "props": {"Protocol": "Unknown"},
                }
                for item in self.document["flows"]
            ],
        }

        def run(command: list[str]) -> None:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=60,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        with tempfile.TemporaryDirectory(prefix="tmforge-plugin-pages-") as directory:
            package = Path(directory).resolve()
            ledger, source, candidate, model, exported = [
                package / name
                for name in (
                    "analysis.json",
                    "source.tm.json",
                    "candidate.tm.json",
                    "model.tm7",
                    "exported.tm.json",
                )
            ]
            ledger.write_text(json.dumps(self.document), encoding="utf-8")
            source.write_text(json.dumps(manifest), encoding="utf-8")
            run(
                [
                    sys.executable,
                    "-B",
                    str(SCRIPTS / "layout.py"),
                    str(ledger),
                    "--manifest",
                    str(source),
                    "--out",
                    str(candidate),
                    "--tmforge",
                    shlex.join(invocation),
                ]
            )
            run(
                [
                    *invocation,
                    "apply",
                    str(candidate),
                    "--out",
                    str(model),
                    *(["--workflow-ledger", str(ledger)] if named else []),
                ]
            )
            if named:
                self.write_report(package)
                (package / "model.tm.evidence.json").write_text(
                    '{"state":"draft"}', encoding="utf-8"
                )
                run(
                    [
                        sys.executable,
                        "-B",
                        str(ROOT / "test/plugin/score_accuracy.py"),
                        "ballot",
                        str(package),
                        "--tmforge",
                        shlex.join(invocation),
                    ]
                )
            inventories: dict[str, Any] = {}
            checks = self.verifier.tmforge_model_checks(
                model,
                package,
                invocation,
                60,
                inventories,
                display_id_kinds=(
                    {"boundaries", "components", "flows"}
                    if local_objects or named
                    else {"flows"} if local_numbering else set()
                ),
            )
            self.assertTrue(all(check["status"] == "pass" for check in checks), checks)
            parity = self.verifier.model_inventory_check(self.document, inventories)
            self.assertEqual(parity["status"], "pass", parity)
            geometry = check_layout.check(model, ledger)
            self.assertTrue(geometry["ok"], geometry)
            self.assertEqual(len(geometry["pages"]), 2)
            self.assertEqual(geometry["obstructedLabels"], 0, geometry)
            run(
                [
                    *invocation,
                    "export",
                    "--geometry",
                    "--out",
                    str(exported),
                    str(model),
                ]
            )
            actual = json.loads(exported.read_text(encoding="utf-8"))
            for kind in ("boundaries", "elements", "flows"):
                restored = {item["alias"]: item for item in actual[kind]}
                for original in manifest[kind]:
                    self.assertEqual(
                        restored[original["alias"]]["name"], original["name"]
                    )
                    for property_name, value in original.get("props", {}).items():
                        self.assertEqual(
                            restored[original["alias"]]["props"][property_name], value
                        )
            self.assertEqual(json.loads(source.read_text()), manifest)

    def test_optional_nested_objects_use_schema_field_names(self) -> None:
        document = copy.deepcopy(self.document)
        document["scope"]["baseline"] = {
            "revision": "a" * 40,
            "date": "2026-09-22",
        }
        document["scope"]["inputs"][0]["provider"] = "manual"
        document["assets"][0]["owner"] = "service-owner"
        document["flows"][0]["crossingExemptions"] = []
        self.assertEqual(self.verifier.validate_document(document), [])
        document["scope"]["baseline"]["unexpectedReviewField"] = True
        self.assertIn(
            "scope.baseline: unknown fields: ['unexpectedReviewField']",
            self.verifier.validate_document(document),
        )
        document["flows"][0]["crossingExemptions"] = [
            {
                "boundaryId": "TB1",
                "rationale": "Fixture exemption",
                "evidenceIds": ["E001"],
                "unexpectedReviewField": True,
            }
        ]
        self.assertIn(
            "flows[0].crossingExemptions[0]: unknown fields: ['unexpectedReviewField']",
            self.verifier.validate_document(document),
        )

    def test_unknown_field_errors_are_deterministic_and_do_not_mutate_input(
        self,
    ) -> None:
        self.document["scope"]["zUnknown"] = True
        self.document["scope"]["aUnknown"] = True
        self.document["unexpectedTopLevel"] = True
        original = copy.deepcopy(self.document)
        expected = [
            "unknown top-level fields: ['unexpectedTopLevel']",
            "scope: unknown fields: ['aUnknown', 'zUnknown']",
        ]
        self.assertEqual(self.verifier.validate_document(self.document), expected)
        self.assertEqual(self.verifier.validate_document(self.document), expected)
        self.assertEqual(self.document, original)

    def test_missing_material_cannot_remove_required_coverage(self) -> None:
        for collection in ("elements", "flows"):
            for item in self.document[collection]:
                del item["material"]
        self.document["coverage"] = []
        errors = self.verifier.validate_document(self.document)
        self.assertIn("elements[0]: missing required fields: ['material']", errors)
        self.assertIn("flows[0]: missing required fields: ['material']", errors)

    def test_material_flags_require_actual_booleans(self) -> None:
        invalid_values: tuple[object, ...] = (None, 0, 1, "true", [], {})
        for collection, field in (
            ("elements", "material"),
            ("flows", "material"),
            ("flows", "crossesTrustBoundary"),
        ):
            for value in invalid_values:
                with self.subTest(collection=collection, field=field, value=value):
                    document = copy.deepcopy(self.document)
                    document[collection][0][field] = value
                    document["coverage"] = []
                    self.assertIn(
                        f"{collection}[0].{field}: must be boolean",
                        self.verifier.validate_document(document),
                    )

    def test_missing_item_fields_and_wrong_nested_types_are_rejected(self) -> None:
        for collection, field in (
            ("elements", "kind"),
            ("elements", "name"),
            ("flows", "crossesTrustBoundary"),
            ("evidence", "reference"),
        ):
            with self.subTest(collection=collection, field=field):
                document = copy.deepcopy(self.document)
                del document[collection][0][field]
                self.assertIn(
                    f"{collection}[0]: missing required fields: ['{field}']",
                    self.verifier.validate_document(document),
                )
        self.document["elements"][0]["kind"] = []
        self.document["flows"][0]["sourceId"] = {}
        self.document["threats"][0]["likelihood"] = True
        errors = self.verifier.validate_document(self.document)
        self.assertTrue(
            any("elements[0].kind: must be one of" in error for error in errors)
        )
        self.assertIn("flows[0].sourceId: must be string", errors)
        self.assertIn("threats[0].likelihood: must be integer", errors)

    def test_schema_size_uniqueness_pattern_and_bounds_are_enforced(self) -> None:
        cases: tuple[tuple[tuple[str | int, ...], object, str], ...] = (
            (("threatActors",), [], "threatActors: must have at least 1 items"),
            (
                ("boundaries", 0, "name"),
                "",
                "boundaries[0].name: must have at least 1 characters",
            ),
            (
                ("elements", 1, "boundaryIds"),
                ["TB1", "TB1"],
                "elements[1].boundaryIds: items must be unique",
            ),
            (
                ("flows", 0, "assetIds"),
                ["AS1", "AS1"],
                "flows[0].assetIds: items must be unique",
            ),
            (("scope", "slug"), "Not a slug", "scope.slug: must match pattern"),
            (
                ("threats", 0, "confidence"),
                -0.1,
                "threats[0].confidence: violates minimum 0",
            ),
            (
                ("threats", 0, "likelihood"),
                6,
                "threats[0].likelihood: violates maximum 5",
            ),
            (
                ("threats", 0, "confidence"),
                float("nan"),
                "threats[0].confidence: must be finite",
            ),
            (("schemaVersion",), 2, "schemaVersion: must equal 1"),
        )
        for path, replacement, expected in cases:
            with self.subTest(path=path, replacement=replacement):
                document = copy.deepcopy(self.document)
                target: Any = document
                for segment in path[:-1]:
                    target = target[segment]
                target[path[-1]] = replacement
                errors = self.verifier.validate_document(document)
                self.assertTrue(any(expected in error for error in errors), errors)

    def test_schema_dates_and_conditional_requirements_are_enforced(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        for value in ("not-a-date", "2026-02-30", "20260922"):
            with self.subTest(date=value):
                document = copy.deepcopy(self.document)
                document["scope"]["baseline"] = {"revision": "abc", "date": value}
                self.assertIn(
                    "scope.baseline.date: must be a real calendar date in YYYY-MM-DD format",
                    validator.schema_field_errors(document),
                )
        for decision, field, required_value in (
            ("duplicate", "relatedThreatIds", [self.document["threats"][0]["id"]]),
            ("disputed", "reference", "review-thread"),
            ("resolved", "evidenceIds", ["E001"]),
        ):
            with self.subTest(decision=decision):
                document = copy.deepcopy(self.document)
                entry = document["threats"][0]["triage"][0]
                entry["decision"] = decision
                entry.pop(field, None)
                self.assertIn(
                    f"threats[0].triage[0]: missing required fields: ['{field}']",
                    validator.schema_field_errors(document),
                )
                entry[field] = required_value
                self.assertEqual(validator.schema_field_errors(document), [])
        for status in ("implemented", "partial", "unknown"):
            with self.subTest(status=status):
                document = copy.deepcopy(self.document)
                control = document["threats"][0]["currentControls"][0]
                control["implementationStatus"] = status
                control.pop("gap", None)
                self.assertEqual(
                    validator.schema_field_errors(document),
                    (
                        []
                        if status == "implemented"
                        else [
                            "threats[0].currentControls[0]: missing required fields: ['gap']"
                        ]
                    ),
                )

    def test_schema_boundary_values_pass_without_mutation(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        for confidence in (0, 1, 0.5):
            for score in (1, 25):
                document = copy.deepcopy(self.document)
                document["scope"]["baseline"] = {"revision": "a", "date": "2024-02-29"}
                document["boundaries"][0]["name"] = "x"
                document["threats"][0]["confidence"] = confidence
                document["threats"][0]["score"] = score
                before = copy.deepcopy(document)
                self.assertEqual(validator.schema_field_errors(document), [])
                self.assertEqual(document, before)

    def test_unsupported_schema_keywords_fail_even_for_absent_optional_fields(
        self,
    ) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        schema = copy.deepcopy(validator.analysis_schema())
        schema["properties"]["scope"]["properties"]["baseline"]["maxProperties"] = 3
        validator.analysis_schema.cache_clear()
        try:
            with patch.object(validator, "load_document", return_value=schema):
                with self.assertRaisesRegex(
                    ValueError, "unsupported analysis schema keywords.*maxProperties"
                ):
                    self.verifier.validate_document(self.document)
        finally:
            validator.analysis_schema.cache_clear()

    def disposition_document(self, status: str) -> dict[str, Any]:
        document = copy.deepcopy(self.document)
        document["evidence"][1]["type"] = "source"
        document["evidence"].extend(
            [
                {
                    "id": "E004",
                    "type": "test",
                    "reference": "test-run/42",
                    "claim": "The mitigation verification passed.",
                },
                {
                    "id": "E005",
                    "type": "change-record",
                    "reference": "risk-review/42",
                    "claim": "The decision owner approved this disposition.",
                },
                {
                    "id": "E006",
                    "type": "contract",
                    "reference": "transfer/42",
                    "claim": "The receiving service carries this risk.",
                },
            ]
        )
        threat = document["threats"][0]
        threat["status"] = status
        control = threat["currentControls"][0]
        control["implementationStatus"] = "implemented"
        control.pop("gap", None)
        threat["triage"].append(
            {
                "date": "2026-09-22",
                "reviewer": "decision-owner@example.com",
                "decision": "confirmed" if status == "accepted" else "resolved",
                "status": status,
                "rationale": "The cited records support this disposition.",
                "reference": "review/42",
                "evidenceIds": (
                    ["E002", "E004"]
                    if status == "mitigated"
                    else ["E005" if status == "accepted" else "E006"]
                ),
            }
        )
        return document

    def test_closed_statuses_require_explicit_latest_dispositions(self) -> None:
        for status in ("mitigated", "accepted", "transferred"):
            with self.subTest(status=status):
                document = copy.deepcopy(self.document)
                document["threats"][0]["status"] = status
                self.assertTrue(
                    any(
                        "latest triage entry" in error
                        for error in self.verifier.validate_document(document)
                    )
                )
                document = self.disposition_document(status)
                self.assertEqual(self.verifier.validate_document(document), [])
                report = self.verifier.render_threat_model(document)
                self.assertIn("decision-owner@example.com", report)
                self.assertIn(
                    status,
                    report.partition("#### Review Disposition")[2].partition(
                        "#### Current Controls"
                    )[0],
                )
                document["threats"][0]["triage"].append(
                    {
                        "date": "2026-09-23",
                        "reviewer": "reviewer@example.com",
                        "decision": "disputed",
                        "rationale": "Closure needs more evidence.",
                        "reference": "review/43",
                    }
                )
                self.assertTrue(
                    any(
                        "latest triage entry" in error
                        for error in self.verifier.validate_document(document)
                    )
                )
        for status in ("open", "unknown"):
            document = copy.deepcopy(self.document)
            document["threats"][0]["status"] = status
            document["threats"][0]["mitigationOwner"] = "unassigned"
            self.assertEqual(self.verifier.validate_document(document), [])

    def test_mitigated_status_requires_implementation_and_verification(self) -> None:
        for label in (
            "partial control",
            "no control",
            "documentation only",
            "no implementation",
            "no verification",
            "unknown evidence",
        ):
            with self.subTest(case=label):
                document = self.disposition_document("mitigated")
                threat = document["threats"][0]
                if label == "partial control":
                    threat["currentControls"][0].update(
                        implementationStatus="partial", gap="Not deployed"
                    )
                elif label == "no control":
                    threat["currentControls"] = []
                elif label == "documentation only":
                    for evidence in document["evidence"]:
                        evidence["type"] = "documentation"
                else:
                    threat["triage"][-1]["evidenceIds"] = {
                        "no implementation": ["E004"],
                        "no verification": ["E002"],
                        "unknown evidence": ["E999"],
                    }[label]
                self.assertTrue(self.verifier.validate_document(document))

    def test_implemented_control_needs_evidence_beyond_intent(self) -> None:
        def intent_only() -> bool:
            return any(
                "implemented control cites only" in error
                for error in self.verifier.validate_document(self.document)
            )

        control = self.document["threats"][0]["currentControls"][0]
        control["implementationStatus"] = "implemented"
        control.pop("gap")
        self.assertEqual(self.verifier.validate_document(self.document), [])
        for kind in ("documentation", "change-record", "assumption"):
            with self.subTest(kind=kind):
                self.document["evidence"][1]["type"] = kind
                self.assertTrue(intent_only())
        control["evidenceIds"] = ["E001", "E002"]
        self.assertFalse(intent_only())

    def test_root_rejects_source_citations_that_do_not_exist(self) -> None:
        validator = sys.modules[self.verifier.validate_document.__module__]
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            repository, other = base / "repository", base / "other"
            for path in (
                repository / "src/handler.example",
                other / "lib/client.example",
                base / "outside.example",
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("handleRequest\n", encoding="utf-8")
            evidence = self.document["evidence"][0]
            cases = (
                ("src/handler.example", True),
                ("src\\handler.example:12-20", True),
                ("src/handler.example#L4-L9", True),
                ("https://example.com/src/missing.example", True),
                ("lib/client.example", True),
                ("src/missing.example", False),
                ("../outside.example", False),
                (" ", False),
            )
            for reference, exists in cases:
                with self.subTest(reference=reference):
                    evidence["reference"] = reference
                    errors = validator.source_citation_errors(
                        self.document, [repository, other]
                    )
                    self.assertEqual(not errors, exists, errors)
            evidence["reference"] = "lib/client.example"
            ledger = base / "analysis.json"
            ledger.write_text(json.dumps(self.document), encoding="utf-8")
            for roots, code in (([repository, other], 0), ([repository], 1)):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(SCRIPTS / "validate_analysis.py"),
                        str(ledger),
                        *(part for root in roots for part in ("--root", str(root))),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, code, result.stderr)
            self.assertIn("evidence.E001: source reference", result.stderr)

    def test_disposition_requires_recorded_decisions_and_named_owners(self) -> None:
        for status in ("mitigated", "accepted", "transferred"):
            for field, value in (
                ("reviewer", "unassigned"),
                ("decision", "deferred"),
                ("reference", " "),
                ("status", "unknown"),
            ):
                with self.subTest(status=status, field=field):
                    document = self.disposition_document(status)
                    document["threats"][0]["triage"][-1][field] = value
                    self.assertTrue(self.verifier.validate_document(document))
            if status != "transferred":
                document = self.disposition_document(status)
                document["threats"][0]["mitigationOwner"] = "unassigned"
                self.assertTrue(
                    any(
                        "named mitigationOwner" in error
                        for error in self.verifier.validate_document(document)
                    )
                )
        for status in ("accepted", "transferred"):
            document = self.disposition_document(status)
            document["threats"][0]["triage"][-1]["evidenceIds"] = ["E001"]
            self.assertTrue(
                any(
                    "change-record or contract" in error
                    for error in self.verifier.validate_document(document)
                )
            )

    def test_transfer_requires_named_owner_or_cited_contract(self) -> None:
        document = self.disposition_document("transferred")
        threat = document["threats"][0]
        threat["mitigationOwner"] = "unassigned"
        self.assertEqual(self.verifier.validate_document(document), [])
        threat["triage"][-1]["evidenceIds"] = ["E005"]
        self.assertTrue(
            any(
                "named mitigationOwner" in error
                for error in self.verifier.validate_document(document)
            )
        )
        threat["mitigationOwner"] = "Receiving service owner"
        self.assertEqual(self.verifier.validate_document(document), [])

    def test_explicit_historical_resolution_allows_reopening(self) -> None:
        document = self.disposition_document("mitigated")
        threat = document["threats"][0]
        threat["status"] = "open"
        threat["triage"].append(
            {
                "date": "2026-09-23",
                "reviewer": "reviewer@example.com",
                "decision": "corrected",
                "status": "open",
                "rationale": "A new deployment reintroduced the risk.",
            }
        )
        self.assertEqual(self.verifier.validate_document(document), [])

    def test_matching_inventory_and_case_insensitive_fields_pass(self) -> None:
        self.assertEqual(self.check()["status"], "pass")

    def test_unrelated_or_renamed_model_is_rejected(self) -> None:
        for name in (
            "P99: Unrelated process",
            "P1: Different process",
            "Request handler",
        ):
            with self.subTest(name=name):
                self.outputs["components"]["items"][1]["Name"] = name
                self.assertEqual(self.check()["status"], "fail")

    def test_missing_extra_duplicate_and_inconsistent_counts_fail(self) -> None:
        original = copy.deepcopy(self.outputs["components"])
        for items, count in (
            (original["items"][:1], 1),
            (original["items"] * 2, 4),
            (original["items"], 99),
            (None, 0),
        ):
            with self.subTest(items=items, count=count):
                self.outputs["components"] = {"items": items, "count": count}
                self.assertEqual(self.check()["status"], "fail")

    def test_reversed_flow_and_unknown_diagram_fail(self) -> None:
        self.outputs["flows"]["items"][0]["SourceComponentID"] = "p1"
        self.assertIn("F1 sourceId differs", self.check()["detail"])
        self.outputs["components"]["items"][0]["DiagramHeader"] = "Unrelated diagram"
        self.assertIn("unknown diagram", self.check()["detail"])

    def test_model_authoring_requires_a_retained_diagram(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            ownership = self.document["scope"]["ownershipDecision"]
            for action in ("create", "update", "append", "replace"):
                with self.subTest(action=action):
                    ownership["action"] = action
                    if action != "create":
                        ownership["modelReference"] = "model.tm7"
                    (package / "analysis.json").write_text(
                        json.dumps(self.document), encoding="utf-8"
                    )
                    self.write_report(package)
                    verdict = self.verifier.verify_package(package)
                    failures = {
                        check["name"]
                        for check in verdict["checks"]
                        if check["status"] == "fail"
                    }
                    expected = {"tmforge.artifacts"}
                    if action == "create":
                        expected.add("lifecycle.parity")
                    self.assertEqual(failures, expected)

    def test_new_model_requires_matching_lifecycle_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            self.assertEqual(
                self.verifier.lifecycle_check(self.document, package)["status"], "fail"
            )
            sidecar = package / "model.tm.evidence.json"
            sidecar.write_text(json.dumps({"state": "draft"}), encoding="utf-8")
            self.assertEqual(
                self.verifier.lifecycle_check(self.document, package)["status"], "pass"
            )
            sidecar.write_text(json.dumps({"state": "verified"}), encoding="utf-8")
            self.assertEqual(
                self.verifier.lifecycle_check(self.document, package)["status"], "fail"
            )
            sidecar.unlink()
            self.document["scope"]["ownershipDecision"].update(
                action="verify-only", modelReference="model.tm7"
            )
            self.assertEqual(
                self.verifier.lifecycle_check(self.document, package)["status"],
                "skipped",
            )

    def test_linked_artifacts_fail_before_any_tmforge_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            package = root / "package"
            package.mkdir()
            outside = root / "external"
            outside.write_bytes(b"fixture")
            for name in (
                "analysis.json",
                "threat-model.md",
                "model.tm7",
                "model.tm.json",
                "model.tm.suppressions.json",
                "model.tm.evidence.json",
            ):
                for target in (outside, package / "internal-target", root / "missing"):
                    with self.subTest(name=name, target=target.name):
                        (package / "internal-target").write_bytes(b"fixture")
                        artifact = package / name
                        try:
                            artifact.symlink_to(target)
                        except OSError as exc:
                            self.skipTest(f"symlinks are unavailable: {exc}")
                        try:
                            with patch.object(self.verifier, "run_process") as run:
                                result = self.verifier.verify_package(
                                    package, ["mock-tmforge"]
                                )
                            self.assertFalse(result["valid"])
                            self.assertEqual(
                                result["checks"][0]["name"], "artifacts.paths"
                            )
                            self.assertIn("symlink", result["checks"][0]["detail"])
                            run.assert_not_called()
                        finally:
                            artifact.unlink()

    def test_model_reparse_attribute_fails_before_tmforge(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            model = package / "model.tm7"
            model.write_bytes(b"fixture")
            original_stat = os.stat

            def reparse(path, *args, **kwargs):
                if (
                    path in (model.name, model)
                    and kwargs.get("follow_symlinks") is False
                ):
                    return SimpleNamespace(
                        st_mode=stat.S_IFREG,
                        st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                    )
                return original_stat(path, *args, **kwargs)

            with (
                patch.object(os, "stat", side_effect=reparse),
                patch.object(self.verifier, "run_process") as run,
            ):
                result = self.verifier.verify_package(package, ["mock-tmforge"])
            self.assertFalse(result["valid"])
            self.assertIn("reparse", result["checks"][0]["detail"])
            run.assert_not_called()

    def test_linked_package_and_direct_readers_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            package = root / "package"
            package.mkdir()
            model = package / "model.tm7"
            outside = root / "model.tm7"
            outside.write_bytes(b"fixture")
            linked = root / "linked"
            try:
                linked.symlink_to(package, target_is_directory=True)
                model.symlink_to(outside)
            except OSError as exc:
                self.skipTest(f"symlinks are unavailable: {exc}")
            self.assertFalse(self.verifier.verify_package(linked)["valid"])
            for reader in (
                self.verifier.file_sha256,
                self.verifier.load_document,
                check_layout.read_geometry,
            ):
                with (
                    self.subTest(reader=reader.__name__),
                    self.assertRaisesRegex(ValueError, "symlink"),
                ):
                    reader(model)
            with patch.object(self.verifier, "run_process") as run:
                checks = self.verifier.tmforge_model_checks(
                    model, package, ["mock-tmforge"], 1
                )
            self.assertEqual(checks[0]["status"], "fail")
            run.assert_not_called()

    def test_model_parity_checks_each_authored_review_context(self) -> None:
        for kind, inventory in (
            ("boundaries", "boundaries"),
            ("elements", "components"),
            ("flows", "flows"),
        ):
            item = self.document[kind][0]
            item["reviewContext"] = f"Purpose of {item['id']}"
            self.assertIn(
                f"{item['id']} review context differs", self.check()["detail"]
            )
            self.outputs[inventory]["items"][0]["ReviewContext"] = item["reviewContext"]
        self.assertEqual(self.check()["status"], "pass")
        self.outputs["flows"]["items"][0]["ReviewContext"] = self.document["elements"][
            0
        ]["reviewContext"]
        self.assertIn("F1 review context differs", self.check()["detail"])

    def test_package_verdict_includes_model_parity(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            (package / "analysis.json").write_text(
                json.dumps(self.document), encoding="utf-8"
            )
            (package / "model.tm7").write_text("mock model, not XML", encoding="utf-8")
            (package / "model.tm.evidence.json").write_text(
                json.dumps({"state": "draft"}), encoding="utf-8"
            )
            self.write_report(package)

            def run(
                command: list[str], allowed: set[int], timeout: int
            ) -> tuple[str, None]:
                if command[1] in {"--version", "render"}:
                    return "fixture", None
                data = (
                    self.outputs.get(command[2], {"items": []})
                    if command[1] == "list"
                    else {"threats": []}
                )
                return json.dumps({"data": data}), None

            with patch.object(self.verifier, "run_process", side_effect=run):
                self.assertTrue(
                    self.verifier.verify_package(package, ["mock-tmforge"])["valid"]
                )
                self.outputs["components"]["items"][1][
                    "Name"
                ] = "P99: Unrelated process"
                report = self.verifier.verify_package(package, ["mock-tmforge"])
                self.assertFalse(report["valid"])
                self.assertTrue(
                    any(
                        check["name"] == "models.parity" and check["status"] == "fail"
                        for check in report["checks"]
                    )
                )

    def test_inventories_cover_the_ledger_across_multiple_models(self) -> None:
        self.document["elements"].append({"id": "X1", "name": "Other system"})
        other = {
            "boundaries": {"items": [], "count": 0},
            "flows": {"items": [], "count": 0},
            "components": {
                "items": [
                    {
                        "id": "other-id",
                        "name": "X1: Other system",
                        "diagramHeader": "Other diagram",
                    }
                ],
                "count": 1,
            },
            "diagrams": {
                "items": [
                    {
                        "id": "other-diagram-id",
                        "header": "Other diagram",
                        "componentCount": 1,
                        "connectorCount": 0,
                        "trustBoundaryCount": 0,
                    }
                ],
                "count": 1,
            },
        }
        models = {"model.tm7": self.outputs, "other.tm7": other}
        self.assertEqual(
            self.verifier.model_inventory_check(self.document, models)["status"], "pass"
        )
        models["duplicate.tm7"] = other
        self.assertIn(
            "duplicate components alias X1",
            self.verifier.model_inventory_check(self.document, models)["detail"],
        )

    def test_suppression_contract_and_analyzer_failures_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            model = package / "checkout model.tm7"
            model.write_text("fixture", encoding="utf-8")
            sidecar = package / "model.tm.suppressions.json"
            valid = {
                "files": [
                    {
                        "file": model.name,
                        "suppressions": [
                            {
                                "rule": "TM1014",
                                "model": "Diagram 1",
                                "target": "fixture descriptor",
                                "justification": "Reviewed and accepted",
                            }
                        ],
                    }
                ]
            }
            for contents in (
                "{invalid",
                "{}",
                json.dumps({"files": []}),
                json.dumps({"files": [{"file": "../escape.tm7", "suppressions": []}]}),
                json.dumps(
                    {
                        "files": [
                            {"file": model.name, "suppressions": [{"rule": "TM1014"}]}
                        ]
                    }
                ),
            ):
                sidecar.write_text(contents, encoding="utf-8")
                with (
                    self.subTest(contents=contents),
                    patch.object(self.verifier, "run_process") as run,
                ):
                    self.assertEqual(
                        self.verifier.suppression_checks(package, ["mock-tmforge"], 90)[
                            0
                        ]["status"],
                        "fail",
                    )
                    run.assert_not_called()
            sidecar.write_text(json.dumps(valid), encoding="utf-8")
            with patch.object(
                self.verifier,
                "run_process",
                return_value=(json.dumps({"data": {"ruleReports": []}}), None),
            ) as run:
                self.assertEqual(
                    self.verifier.suppression_checks(package, ["mock-tmforge"], 90)[0][
                        "status"
                    ],
                    "pass",
                )
                self.assertEqual(run.call_args.args[1:], ({0}, 90))
                self.assertIn(str(sidecar), run.call_args.args[0])
            for failure in (
                "exit 2: TM0001 skipped suppression",
                "exit 2: remaining finding",
                "timed out",
            ):
                with (
                    self.subTest(failure=failure),
                    patch.object(
                        self.verifier, "run_process", return_value=(None, failure)
                    ),
                ):
                    check = self.verifier.suppression_checks(
                        package, ["mock-tmforge"], 90
                    )[0]
                    self.assertEqual(check["status"], "fail")
                    self.assertIn(failure, check["detail"])
            self.assertEqual(
                self.verifier.suppression_checks(package, None, 90)[0]["status"], "fail"
            )


class FlowLabelSpacingTests(unittest.TestCase):
    def setUp(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "label_spacing", SCRIPTS / "layout.py"
        )
        assert spec is not None and spec.loader is not None
        self.layout = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
            spec.loader.exec_module(self.layout)

    def native_cli(self) -> str:
        invocation = os.environ.get("TMFORGE_PLUGIN_TEST_CLI")
        if not invocation:
            self.skipTest("opt-in real CLI layout plan")
        return invocation

    def native_layouts(self, document, **options):
        return self.layout.plan_pages(
            document, shlex.split(self.native_cli()), **options
        )[0]

    def test_fan_in_clears_crossings_on_the_saved_model_without_more_space(
        self,
    ) -> None:
        cli = shlex.split(self.native_cli())
        pairs = [(i, 13 + i % 3) for i in range(1, 13)] + [(3, 14), (6, 14), (8, 13)]
        document = {
            "labelStyle": "name",
            "elements": [{"id": f"P{i}", "name": f"Worker {i}"} for i in range(1, 16)],
            "flows": [
                {
                    "id": f"F{i}",
                    "name": f"Send {i}",
                    "sourceId": f"P{source}",
                    "targetId": f"P{target}",
                }
                for i, (source, target) in enumerate(pairs, 1)
            ],
        }
        manifest = {
            "elements": [
                {"alias": item["id"], "name": item["name"], "kind": "process"}
                for item in document["elements"]
            ],
            "flows": [
                {
                    "alias": item["id"],
                    "name": item["name"],
                    "from": item["sourceId"],
                    "to": item["targetId"],
                }
                for item in document["flows"]
            ],
        }
        layouts = self.native_layouts(document)
        candidate = self.layout.manifest_with_layout(document, manifest, layouts)
        with tempfile.TemporaryDirectory() as directory:
            ledger = Path(directory).resolve() / "analysis.json"
            ledger.write_text(json.dumps(document), encoding="utf-8")
            report = self.layout.native_layout_report(candidate, ledger, cli)
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["obstructedLabels"], 0)
        self.assertEqual(report["crossings"], 0)
        # The previous placement needed this much space and still had four crossings.
        self.assertLessEqual(report["canvas"]["width"], 1415)
        self.assertLessEqual(report["canvas"]["height"], 1104)
        self.assertEqual(candidate["flows"], manifest["flows"])

    def test_planner_gets_only_projected_geometry_and_visible_labels(self) -> None:
        document = {
            "labelStyle": "name",
            "boundaries": [
                {"id": "TB1", "name": "Site"},
                {"id": "TB2", "name": "Service"},
            ],
            "elements": [
                {"id": "P1", "name": "First", "boundaryIds": ["TB1"]},
                {"id": "P2", "name": "Second", "boundaryIds": ["TB1", "TB2"]},
            ],
            "flows": [
                {
                    "id": "F1",
                    "name": "Notify",
                    "sourceId": "P1",
                    "targetId": "P2",
                    "reviewContext": "private",
                }
            ],
            "evidence": [{"claim": "private"}],
        }
        original = copy.deepcopy(document)
        topology, warnings = self.layout.project_page("", document)
        self.assertEqual(warnings, [])
        self.assertEqual(topology["boundaries"][1]["parentId"], "TB1")
        self.assertEqual(topology["elements"][1]["parentId"], "TB2")
        self.assertEqual(topology["flows"][0]["name"], "Notify")
        self.assertNotIn("private", json.dumps(topology))
        self.assertEqual(document, original)
        document["labelStyle"] = "id-and-name"
        document["flows"][0].update(id="F111", displayId="F1")
        topology, _ = self.layout.project_page("", document)
        self.assertEqual(topology["flows"][0]["name"], "F1: Notify")
        self.assertEqual(topology["flows"][0]["id"], "F111")

    def test_one_selected_process_produces_restarted_and_unseeded_pages(self) -> None:
        document = {
            "pages": [{"id": "PG1", "name": "A"}, {"id": "PG2", "name": "B"}],
            "elements": [{"id": "P1", "pageId": "PG1"}, {"id": "P2", "pageId": "PG2"}],
            "flows": [],
        }
        invocation = [sys.executable, "/chosen cli/launcher.py", "--"]

        def run(command, **kwargs):
            self.assertEqual(command[: len(invocation)], invocation)
            self.assertEqual(
                command[len(invocation) :],
                ["layout", "--plan", "-", "--json", "--restarts", "8", "--seed", "7"],
            )
            self.assertEqual(
                [p["id"] for p in json.loads(kwargs["input"])["pages"]], ["PG1", "PG2"]
            )
            pages = [
                {
                    "id": "PG1",
                    "boxes": {"P1": [40, 40, 190, 70]},
                    "length": 0,
                    "crossings": 0,
                    "warnings": [],
                },
                {
                    "id": "PG2",
                    "boxes": {"P2": [40, 40, 190, 70]},
                    "length": 0,
                    "crossings": 0,
                    "warnings": [],
                },
            ]
            baseline = copy.deepcopy(pages)
            baseline[1]["boxes"]["P2"][0] = 60
            data = {"pages": pages, "baseline": baseline}
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps({"schemaVersion": 1, "command": "layout", "data": data}),
                "",
            )

        with patch.object(self.layout.subprocess, "run", side_effect=run) as native:
            layouts, baseline = self.layout.plan_pages(document, invocation, 8, 7)
        native.assert_called_once()
        self.assertEqual(layouts[1]["width"], 230)
        self.assertEqual(baseline[1]["width"], 250)

    def test_missing_or_malformed_native_plans_never_replace_output(self) -> None:
        page = {
            "id": "",
            "boxes": {"P1": [1, 2, 190, 70]},
            "length": 0,
            "crossings": 0,
            "warnings": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            ledger, manifest = root / "analysis.json", root / "model.tm.json"
            ledger.write_text(json.dumps({"elements": [{"id": "P1", "name": "API"}]}))
            original = '{"elements":[{"alias":"P1","name":"P1: API"}]}'
            manifest.write_text(original)
            args = [
                "layout.py",
                str(ledger),
                "--manifest",
                str(manifest),
                "--out",
                str(manifest),
                "--tmforge",
                "selected",
            ]
            for data in (
                None,
                {},
                {"pages": []},
                {"pages": [{**page, "id": "wrong"}]},
                {"pages": [{**page, "boxes": {}}]},
                {"pages": [{**page, "boxes": {"P1": [1, 2, -3, 4]}}]},
            ):
                response = json.dumps(
                    {"schemaVersion": 1, "command": "layout", "data": data}
                )
                result = subprocess.CompletedProcess(
                    [], 1 if data is None else 0, response, "unknown option"
                )
                with (
                    self.subTest(data=data),
                    patch.object(
                        self.layout.subprocess, "run", return_value=result
                    ) as native,
                    patch.object(sys, "argv", args),
                    redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(self.layout.main(), 2)
                    native.assert_called_once()
                    self.assertEqual(manifest.read_text(), original)

    def test_tall_boundary_uses_multiple_columns_without_changing_the_inventory(
        self,
    ) -> None:
        document = {
            "boundaries": [{"id": "TB1", "name": "Publisher tenant"}],
            "elements": [
                {"id": f"P{index}", "boundaryIds": ["TB1"]} for index in range(1, 13)
            ],
            "flows": [],
        }
        original = copy.deepcopy(document)
        layout = self.native_layouts(document)[0]
        boxes = layout["boxes"]
        self.assertEqual(
            set(boxes), {"TB1", *(item["id"] for item in document["elements"])}
        )
        self.assertGreater(
            len({boxes[item["id"]][0] for item in document["elements"]}), 1
        )
        self.assertLessEqual(layout["maxBoundaryAspect"], 3.0)
        self.assertLessEqual(layout["width"], check_layout.MAX_CANVAS_X)
        self.assertLessEqual(layout["height"], check_layout.MAX_CANVAS_Y)
        self.assertEqual(document, original)
        self.assertEqual(self.native_layouts(document), [layout])

    def test_nested_packing_preserves_ancestors_membership_and_header_clearance(
        self,
    ) -> None:
        document = {
            "boundaries": [
                {"id": "TB1", "name": "Publisher tenant"},
                {
                    "id": "TB2",
                    "name": "Publisher-managed resource group storing artifacts",
                    "parentId": "TB1",
                },
                {"id": "TB3", "name": "Metadata", "parentId": "TB1"},
                {"id": "TB4", "name": "Artifact collections", "parentId": "TB2"},
            ],
            "elements": [
                {
                    "id": f"P{index}",
                    "name": f"Worker {index}",
                    "boundaryIds": ["TB4", "TB2", "TB1"],
                }
                for index in range(1, 11)
            ]
            + [
                {"id": "P11", "name": "Store", "boundaryIds": ["TB2", "TB1"]},
                {"id": "P12", "name": "Writer", "boundaryIds": ["TB2", "TB1"]},
                {"id": "P13", "name": "Reader", "boundaryIds": ["TB3", "TB1"]},
                {"id": "P14", "name": "Client", "boundaryIds": []},
            ],
            "flows": [
                {"id": "F1", "name": "Upload", "sourceId": "P14", "targetId": "P1"},
                {"id": "F2", "name": "Read", "sourceId": "P1", "targetId": "P13"},
            ],
        }
        original = copy.deepcopy(document)
        layout = self.native_layouts(document)[0]
        boxes = layout["boxes"]
        self.assertEqual(
            set(boxes),
            {
                item["id"]
                for kind in ("boundaries", "elements")
                for item in document[kind]
            },
        )
        geometry = {
            kind: {
                item["id"]: dict(
                    zip(("left", "top", "width", "height"), boxes[item["id"]])
                )
                for item in document[kind]
            }
            for kind in ("boundaries", "elements")
        }
        report = check_layout._check_geometry(
            Path("preview.tm7"), {**geometry, "connectors": []}, document
        )
        self.assertTrue(report["ok"], report["failures"])
        for item in document["boundaries"] + document["elements"]:
            parent_id = item.get("parentId") or next(
                iter(item.get("boundaryIds", [])), None
            )
            if parent_id is None:
                continue
            x, y, width, height = boxes[item["id"]]
            px, py, parent_width, parent_height = boxes[parent_id]
            self.assertGreaterEqual(x, px + 30)
            self.assertGreaterEqual(y, py + 60)
            self.assertLessEqual(x + width, px + parent_width - 30)
            self.assertLessEqual(y + height, py + parent_height - 30)
        for boundary in document["boundaries"]:
            self.assertGreaterEqual(
                boxes[boundary["id"]][2],
                len(f"{boundary['id']}: {boundary['name']}") * check_layout.LABEL_CHAR_W
                + 60,
            )
        manifest = {
            "boundaries": [
                {"alias": item["id"], "name": f"{item['id']}: {item['name']}"}
                for item in document["boundaries"]
            ],
            "elements": [
                {
                    "alias": item["id"],
                    "name": f"{item['id']}: {item['name']}",
                    "boundary": next(iter(item["boundaryIds"]), None),
                    "kind": "process",
                    "props": {"AuthenticationScheme": "Unknown"},
                }
                for item in document["elements"]
            ],
            "flows": [
                {
                    "alias": item["id"],
                    "name": f"{item['id']}: {item['name']}",
                    "from": item["sourceId"],
                    "to": item["targetId"],
                }
                for item in document["flows"]
            ],
        }
        refreshed = self.layout.manifest_with_layout(document, manifest, [layout])
        for kind in ("boundaries", "elements"):
            for before, after in zip(manifest[kind], refreshed[kind]):
                self.assertEqual(
                    {
                        key: value
                        for key, value in after.items()
                        if key not in ("x", "y", "width", "height")
                    },
                    before,
                )
        self.assertEqual(refreshed["flows"], manifest["flows"])
        self.assertEqual(document, original)

    def test_boundary_nests_inside_the_one_that_holds_all_its_members(self) -> None:
        document: dict[str, Any] = {
            "boundaries": [
                {"id": "TB1", "name": "Cluster", "axis": "authority"},
                {"id": "TB2", "name": "Manager", "axis": "process-isolation"},
            ],
            "elements": [
                {"id": "P1", "name": "API", "boundaryIds": ["TB1"]},
                {"id": "P2", "name": "Reconciler", "boundaryIds": ["TB1", "TB2"]},
                {"id": "P3", "name": "Webhook", "boundaryIds": ["TB1", "TB2"]},
            ],
            "flows": [
                {"id": "F1", "name": "Notify", "sourceId": "P1", "targetId": "P2"}
            ],
        }
        layout = self.native_layouts(document)[0]
        self.assertEqual(layout["warnings"], [])
        boxes = layout["boxes"]
        geometry = {
            kind: {
                item["id"]: dict(
                    zip(("left", "top", "width", "height"), boxes[item["id"]])
                )
                for item in document[kind]
            }
            for kind in ("boundaries", "elements")
        }
        report = check_layout._check_geometry(
            Path("preview.tm7"), {**geometry, "connectors": []}, document
        )
        self.assertTrue(report["ok"], report["failures"])
        self.assertEqual(report["warnings"], [])
        within = check_layout._contains
        self.assertTrue(
            within(geometry["boundaries"]["TB1"], geometry["boundaries"]["TB2"])
        )
        self.assertTrue(
            within(geometry["boundaries"]["TB2"], geometry["elements"]["P2"])
        )
        self.assertFalse(
            check_layout._overlaps(
                geometry["boundaries"]["TB2"], geometry["elements"]["P1"]
            )
        )
        manifest = {
            "boundaries": [
                {"alias": item["id"], "name": f"{item['id']}: {item['name']}"}
                for item in document["boundaries"]
            ],
            "elements": [
                {
                    "alias": item["id"],
                    "name": f"{item['id']}: {item['name']}",
                    "boundary": item["boundaryIds"][-1],
                    "kind": "process",
                }
                for item in document["elements"]
            ],
            "flows": [{"alias": "F1", "name": "F1: Notify", "from": "P1", "to": "P2"}],
        }
        refreshed = self.layout.manifest_with_layout(document, manifest, [layout])
        self.assertEqual(
            [item["boundary"] for item in refreshed["elements"]], ["TB1", "TB2", "TB2"]
        )
        manifest["elements"][1]["boundary"] = "TB1"
        with self.assertRaisesRegex(ValueError, "P2 boundary must be 'TB2'"):
            self.layout.manifest_with_layout(document, manifest, [layout])

        # Boundaries that share only some members cannot nest. Each shared member
        # stays with the boundary it lists first and the other membership is reported.
        document["elements"].append(
            {"id": "P4", "name": "Probe", "boundaryIds": ["TB2"]}
        )
        partial = self.native_layouts(document)[0]
        self.assertTrue(
            any(
                item.startswith(
                    "boundary TB2 is drawn without 2 of its 3 members (P2, P3)"
                )
                for item in partial["warnings"]
            ),
            partial["warnings"],
        )
        document["boundaries"].append({"id": "TB3", "name": "Site", "axis": "host"})
        document["elements"][2]["boundaryIds"] = ["TB3", "TB2"]
        document["elements"][3]["boundaryIds"] = ["TB3"]
        with self.assertRaisesRegex(ValueError, "boundary TB2 would be drawn empty"):
            self.native_layouts(document)

    def test_generated_layouts_satisfy_the_checker_for_arbitrary_memberships(
        self,
    ) -> None:
        rng = random.Random(7)
        refused = drawn = 0
        for trial in range(150):
            names = [f"TB{index}" for index in range(1, rng.randint(2, 7))]
            boundaries: list[dict[str, Any]] = [
                {"id": name, "name": name} for name in names
            ]
            for index, boundary in enumerate(boundaries[1:], 1):
                if rng.random() < 0.25:
                    boundary["parentId"] = names[rng.randrange(index)]
            parent = {item["id"]: item.get("parentId") for item in boundaries}

            def lineage(name: str) -> list[str]:
                return [name, *lineage(parent[name])] if parent[name] else [name]

            elements = []
            for index in range(1, rng.randint(2, 9)):
                listed: list[str] = []
                for name in rng.sample(names, rng.randint(0, min(3, len(names)))):
                    listed.extend(item for item in lineage(name) if item not in listed)
                # The ledger contract lists a boundary before its declared ancestors.
                listed.sort(key=lambda item: -len(lineage(item)))
                elements.append(
                    {"id": f"P{index}", "name": f"P{index}", "boundaryIds": listed}
                )
            document = {"boundaries": boundaries, "elements": elements, "flows": []}
            try:
                boxes = self.native_layouts(document)[0]["boxes"]
            except ValueError as error:
                self.assertIn("would be drawn empty", str(error))
                refused += 1
                continue
            geometry = {
                kind: {
                    item["id"]: dict(
                        zip(("left", "top", "width", "height"), boxes[item["id"]])
                    )
                    for item in document[kind]
                }
                for kind in ("boundaries", "elements")
            }
            report = check_layout._check_geometry(
                Path("preview.tm7"), {**geometry, "connectors": []}, document
            )
            self.assertEqual(report["failures"], [], (trial, document))
            drawn += 1
        self.assertGreater(drawn, 100)
        self.assertGreater(refused, 0)

    def test_name_labels_measure_and_require_the_name_alone(self) -> None:
        document = {
            "labelStyle": "name",
            "boundaries": [],
            "elements": [
                {"id": "P1", "name": "Sender", "boundaryIds": []},
                {"id": "P2", "name": "Receiver", "boundaryIds": []},
            ],
            "flows": [
                {"id": "F1", "name": "x" * 40, "sourceId": "P1", "targetId": "P2"}
            ],
        }
        layouts = self.native_layouts(document)
        prefixed = {key: document[key] for key in ("boundaries", "elements", "flows")}
        self.assertEqual(
            self.native_layouts(prefixed)[0]["width"] - layouts[0]["width"],
            len("F1: ") * check_layout.LABEL_CHAR_W,
        )
        manifest = {
            "elements": [
                {"alias": item["id"], "name": item["name"]}
                for item in document["elements"]
            ],
            "flows": [{"alias": "F1", "from": "P1", "to": "P2", "name": "x" * 40}],
        }
        refreshed = self.layout.manifest_with_layout(document, manifest, layouts)
        self.assertEqual(refreshed["flows"], manifest["flows"])
        manifest["flows"][0]["name"] = "F1: " + "x" * 40
        with self.assertRaisesRegex(ValueError, "without an ID"):
            self.layout.manifest_with_layout(document, manifest, layouts)

    def test_six_columns_wrap_without_dropping_shapes_or_memberships(self) -> None:
        elements = [
            {"id": f"P{index}", "boundaryIds": [f"TB{index}"]} for index in range(1, 7)
        ]
        flows = [
            {
                "id": f"F{index}",
                "name": "request",
                "sourceId": f"P{index}",
                "targetId": f"P{index + 1}",
            }
            for index in range(1, 6)
        ]
        original = copy.deepcopy((elements, flows))
        document = {
            "boundaries": [{"id": f"TB{i}"} for i in range(1, 7)],
            "elements": elements,
            "flows": flows,
        }
        boxes = self.native_layouts(document)[0]["boxes"]
        self.assertEqual(len(boxes), 12)
        self.assertLessEqual(
            max(box[0] + box[2] for box in boxes.values()), check_layout.MAX_CANVAS_X
        )
        self.assertLessEqual(
            max(box[1] + box[3] for box in boxes.values()), check_layout.MAX_CANVAS_Y
        )
        self.assertGreater(boxes["TB6"][1], boxes["TB1"][1] + boxes["TB1"][3])
        for element in elements:
            child = boxes[element["id"]]
            parent = boxes[element["boundaryIds"][0]]
            self.assertGreaterEqual(child[0], parent[0])
            self.assertGreaterEqual(child[1], parent[1])
            self.assertLessEqual(child[0] + child[2], parent[0] + parent[2])
            self.assertLessEqual(child[1] + child[3], parent[1] + parent[3])
        self.assertEqual((elements, flows), original)
        self.assertEqual(self.native_layouts(document)[0]["boxes"], boxes)

    def test_slot_permutation_prefers_clear_labels_over_shorter_edges(self) -> None:
        members = {"left": ["P1", "P2"], "middle": ["P3", "P4"], "right": ["P5", "P6"]}
        elements = [
            {"id": alias, "boundaryIds": [group]}
            for group, aliases in members.items()
            for alias in aliases
        ]
        flows = [{"id": "F1", "name": "request", "sourceId": "P1", "targetId": "P5"}]
        flows.extend(
            [
                {"id": "F2", "name": "first", "sourceId": "P1", "targetId": "P3"},
                {"id": "F3", "name": "next", "sourceId": "P3", "targetId": "P5"},
            ]
        )
        document = {
            "boundaries": [{"id": name} for name in members],
            "elements": elements,
            "flows": flows,
        }
        result = self.native_layouts(document)[0]
        self.assertFalse(result["warnings"])
        self.assertEqual(result["crossings"], 0)
        self.assertNotEqual(result["boxes"]["P1"][1], result["boxes"]["P5"][1])

    def test_seeded_restarts_explore_cycle_layerings_without_mutating_topology(
        self,
    ) -> None:
        elements = [
            {"id": f"P{index}", "boundaryIds": [f"TB{index}"]} for index in range(1, 5)
        ]
        flows = [
            {
                "id": f"F{index}",
                "name": "hop",
                "sourceId": f"P{index}",
                "targetId": f"P{index % 4 + 1}",
            }
            for index in range(1, 5)
        ]
        original = copy.deepcopy((elements, flows))
        document = {
            "boundaries": [{"id": f"TB{i}"} for i in range(1, 5)],
            "elements": elements,
            "flows": flows,
        }
        result = self.native_layouts(document, restarts=8, seed=7)
        self.assertEqual(self.native_layouts(document, restarts=8, seed=7), result)
        self.assertEqual((elements, flows), original)

    def test_restarts_improve_a_fixed_layering_local_minimum(self) -> None:
        elements = [
            {"id": f"P{index}", "boundaryIds": [f"TB{index}"]} for index in range(1, 6)
        ]
        pairs = [(1, 2), (1, 4), (2, 3), (2, 5), (5, 1), (5, 2), (5, 4)]
        flows = [
            {
                "id": f"F{index}",
                "name": "hop",
                "sourceId": f"P{source}",
                "targetId": f"P{target}",
            }
            for index, (source, target) in enumerate(pairs, start=1)
        ]
        original = copy.deepcopy((elements, flows))
        document = {
            "boundaries": [{"id": f"TB{i}"} for i in range(1, 6)],
            "elements": elements,
            "flows": flows,
        }
        baseline = self.native_layouts(document)[0]
        self.assertEqual(baseline["crossings"], 1)
        self.assertEqual(baseline["warnings"], [])
        previous = (0, baseline["crossings"], baseline["length"])
        for restarts in (1, 4, 8):
            with self.subTest(restarts=restarts):
                selected, original_pages = self.layout.plan_pages(
                    document, shlex.split(self.native_cli()), restarts=restarts
                )
                self.assertEqual(original_pages, [baseline])
                page = selected[0]
                current = len(page["warnings"]), page["crossings"], page["length"]
                self.assertLessEqual(current, previous)
                self.assertEqual(
                    self.native_layouts(document, restarts=restarts), selected
                )
                previous = current
        self.assertEqual(previous[:2], (0, 0))
        self.assertEqual((elements, flows), original)

    def test_page_layouts_are_independent_and_selectable(self) -> None:
        document = {
            "pages": [{"id": "PG1", "name": "Runtime"}, {"id": "PG2", "name": "Build"}],
            "boundaries": [],
            "elements": [{"id": "P1", "pageId": "PG1"}, {"id": "P2", "pageId": "PG2"}],
            "flows": [],
        }
        original = copy.deepcopy(document)
        layouts = self.native_layouts(document)
        self.assertEqual([layout["id"] for layout in layouts], ["PG1", "PG2"])
        self.assertEqual(set(layouts[0]["boxes"]), {"P1"})
        self.assertEqual(set(layouts[1]["boxes"]), {"P2"})
        self.assertEqual(layouts[0]["boxes"]["P1"], layouts[1]["boxes"]["P2"])
        for selector in ("PG2", "Build", "2"):
            self.assertEqual(self.native_layouts(document, page=selector), [layouts[1]])
        with self.assertRaisesRegex(ValueError, "unknown or ambiguous page"):
            self.native_layouts(document, page="missing")
        self.assertEqual(document, original)
        document["flows"] = [{"id": "F1", "sourceId": "P1", "targetId": "P2"}]
        with self.assertRaisesRegex(ValueError, "different pages"):
            self.native_layouts(document)
        document["flows"][0]["targetId"] = "missing"
        with self.assertRaisesRegex(ValueError, "declared elements"):
            self.native_layouts(document)

    def test_cli_page_json_and_input_errors(self) -> None:
        document = {
            "pages": [{"id": "PG1", "name": "Runtime"}],
            "elements": [{"id": "P1", "pageId": "PG1"}],
            "flows": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            ledger = Path(directory) / "analysis.json"
            ledger.write_text(json.dumps(document), encoding="utf-8")
            output, errors = io.StringIO(), io.StringIO()
            with (
                patch.object(
                    sys,
                    "argv",
                    [
                        "layout.py",
                        str(ledger),
                        "--json",
                        "--page",
                        "Runtime",
                        "--tmforge",
                        self.native_cli(),
                    ],
                ),
                redirect_stdout(output),
                redirect_stderr(errors),
            ):
                self.assertEqual(self.layout.main(), 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["pages"][0]["id"], "PG1")
            self.assertEqual(set(result["pages"][0]["boxes"]), {"P1"})
            for content in ("invalid json", "[]", '{"pages": []}'):
                with self.subTest(content=content):
                    ledger.write_text(content, encoding="utf-8")
                    output, errors = io.StringIO(), io.StringIO()
                    with (
                        patch.object(
                            sys,
                            "argv",
                            [
                                "layout.py",
                                str(ledger),
                                "--json",
                                "--tmforge",
                                self.native_cli(),
                            ],
                        ),
                        redirect_stdout(output),
                        redirect_stderr(errors),
                    ):
                        self.assertEqual(self.layout.main(), 2)
                    self.assertEqual(output.getvalue(), "")
                    self.assertIn("ERROR:", errors.getvalue())

    def test_manifest_review_context_sync_is_opt_in_and_clears_old_text(self) -> None:
        document: dict[str, Any] = {
            "boundaries": [
                {"id": "TB1", "name": "Zone", "reviewContext": "Authority changes."}
            ],
            "elements": [
                {
                    "id": "P1",
                    "name": "API",
                    "boundaryIds": ["TB1"],
                    "reviewContext": "Receives orders.",
                }
            ],
            "flows": [
                {
                    "id": "F1",
                    "name": "Call",
                    "sourceId": "P1",
                    "targetId": "P1",
                    "reviewContext": "Intent: record.\nOutcome unknown.",
                }
            ],
        }
        manifest: dict[str, Any] = {
            "boundaries": [{"alias": "TB1", "name": "TB1: Zone"}],
            "elements": [
                {
                    "alias": "P1",
                    "name": "P1: API",
                    "boundary": "TB1",
                    "props": {"Owner": "Ops"},
                }
            ],
            "flows": [
                {
                    "alias": "F1",
                    "name": "F1: Call",
                    "from": "P1",
                    "to": "P1",
                    "props": {"ReviewContext": "Old", "Protocol": "Unknown"},
                }
            ],
        }
        layouts = [{"boxes": {"TB1": (0, 0, 250, 150), "P1": (20, 40, 100, 50)}}]
        refresh = self.layout.manifest_with_layout
        self.assertEqual(
            refresh(document, manifest, layouts)["flows"], manifest["flows"]
        )
        updated = refresh(document, manifest, layouts, sync_review_context=True)
        for kind in ("boundaries", "elements", "flows"):
            self.assertEqual(
                updated[kind][0]["props"]["ReviewContext"],
                document[kind][0].pop("reviewContext"),
            )
        cleared = refresh(document, updated, layouts, sync_review_context=True)
        self.assertNotIn("props", cleared["boundaries"][0])
        self.assertEqual(cleared["elements"][0]["props"], {"Owner": "Ops"})
        self.assertEqual(cleared["flows"][0]["props"], {"Protocol": "Unknown"})
        self.assertEqual(manifest["flows"][0]["props"]["ReviewContext"], "Old")

    def test_manifest_refresh_preserves_controls_stencils_and_direction(self) -> None:
        document = {
            "pages": [{"id": "PG1", "name": "Runtime"}, {"id": "PG2", "name": "Build"}],
            "boundaries": [],
            "elements": [
                {"id": "P1", "name": "Sender", "boundaryIds": [], "pageId": "PG1"},
                {"id": "P2", "name": "Receiver", "boundaryIds": [], "pageId": "PG1"},
            ],
            "flows": [
                {"id": "F1", "name": "request", "sourceId": "P1", "targetId": "P2"}
            ],
        }
        manifest = {
            "schema": "tmforge-manifest",
            "version": 1,
            "name": "Preserved model",
            "elements": [
                {
                    "alias": item["id"],
                    "name": f"{item['id']}: {item['name']}",
                    "kind": "process",
                    "stencil": "web-application",
                    "props": {"AuthenticationScheme": "Unknown"},
                }
                for item in document["elements"]
            ],
            "flows": [
                {
                    "alias": "F1",
                    "from": "P1",
                    "to": "P2",
                    "name": "F1: request",
                    "props": {"Protocol": "Unknown"},
                }
            ],
        }
        original = copy.deepcopy(manifest)
        layouts = [
            {
                "boxes": {"P1": [70, 70, 190, 70], "P2": [430, 70, 190, 70]},
                "warnings": [],
                "id": "PG1",
                "name": "Runtime",
            },
            {"boxes": {}, "warnings": [], "id": "PG2", "name": "Build"},
        ]
        result = self.layout.manifest_with_layout(document, manifest, layouts)
        self.assertEqual(manifest, original)
        self.assertEqual(result["flows"], manifest["flows"])
        self.assertEqual(
            result["pages"],
            [{"alias": "PG1", "name": "Runtime"}, {"alias": "PG2", "name": "Build"}],
        )
        for item, before in zip(result["elements"], manifest["elements"]):
            self.assertEqual(item["props"], before["props"])
            self.assertEqual(item["stencil"], before["stencil"])
            self.assertEqual(item["page"], "PG1")
            self.assertTrue(
                all(type(item[field]) is int for field in ("x", "y", "width", "height"))
            )
        self.assertEqual(
            self.layout.manifest_with_layout(document, result, layouts), result
        )
        for field, value in (("from", "P2"), ("alias", "F99"), ("name", "wrong")):
            broken = copy.deepcopy(manifest)
            broken["flows"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.layout.manifest_with_layout(document, broken, layouts)
        with tempfile.TemporaryDirectory() as directory:
            ledger, template, destination = [
                Path(directory) / name
                for name in ("analysis.json", "model.tm.json", "candidate.tm.json")
            ]
            ledger.write_text(json.dumps(document), encoding="utf-8")
            template.write_text(json.dumps(manifest), encoding="utf-8")
            arguments = [
                "layout.py",
                str(ledger),
                "--tmforge",
                "selected-cli --",
                "--manifest",
                str(template),
                "--out",
                str(destination),
            ]
            with (
                patch.object(sys, "argv", arguments),
                patch.object(
                    self.layout, "plan_pages", return_value=(layouts, layouts)
                ),
                patch.object(
                    self.layout, "select_native_layout", return_value=(False, {})
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(self.layout.main(), 0)
            self.assertEqual(json.loads(destination.read_text()), result)
            self.assertEqual(json.loads(template.read_text()), original)
            with (
                patch.object(sys, "argv", [*arguments[:-1], str(ledger)]),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(self.layout.main(), 2)
            self.assertEqual(json.loads(ledger.read_text()), document)
            destination.write_text("previous candidate", encoding="utf-8")
            warned = copy.deepcopy(layouts)
            warned[0]["warnings"] = ["fixture collision"]
            with (
                patch.object(sys, "argv", [*arguments, "--strict"]),
                patch.object(self.layout, "plan_pages", return_value=(warned, warned)),
                patch.object(
                    self.layout, "select_native_layout", return_value=(False, {})
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(self.layout.main(), 1)
            self.assertEqual(destination.read_text(), "previous candidate")

            restarted_layouts = copy.deepcopy(layouts)
            box = restarted_layouts[0]["boxes"]["P1"]
            restarted_layouts[0]["boxes"]["P1"] = (box[0] + 20, *box[1:])
            native_arguments = [*arguments, "--restarts", "1"]
            baseline_report = {
                "failures": [],
                "crossings": 6,
                "obstructedLabels": 0,
                "canvas": {"width": 1695, "height": 1082},
            }
            restarted_report = {
                **baseline_report,
                "crossings": 8,
                "canvas": {"width": 1695, "height": 1312},
            }
            with (
                patch.object(sys, "argv", native_arguments),
                patch.object(
                    self.layout,
                    "plan_pages",
                    return_value=(restarted_layouts, layouts),
                ),
                patch.object(
                    self.layout,
                    "native_layout_report",
                    side_effect=[baseline_report, restarted_report],
                ) as native,
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(self.layout.main(), 0)
            self.assertEqual(json.loads(destination.read_text()), result)
            self.assertNotEqual(
                native.call_args_list[0].args[0], native.call_args_list[1].args[0]
            )
            self.assertEqual(native.call_args_list[0].args[-1], ["selected-cli", "--"])
            destination.write_text("previous candidate", encoding="utf-8")
            with (
                patch.object(sys, "argv", native_arguments),
                patch.object(
                    self.layout, "plan_pages", return_value=(restarted_layouts, layouts)
                ),
                patch.object(
                    self.layout,
                    "native_layout_report",
                    side_effect=ValueError("native apply failed"),
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(self.layout.main(), 2)
            self.assertEqual(destination.read_text(), "previous candidate")

    def test_manifest_retries_only_saved_collisions_and_respects_explicit_budget(self):
        def pages(x):
            return [
                {
                    "id": "",
                    "name": "Diagram 1",
                    "boxes": {"P1": [x, 40, 60, 40]},
                    "warnings": [],
                }
            ]

        clear = {
            "failures": [],
            "crossings": 5,
            "obstructedLabels": 0,
            "labelOverlaps": 0,
            "canvas": {"width": 1600, "height": 1800},
        }
        blocked = {
            **clear,
            "labelOverlaps": 2,
            "warnings": ["two native label overlaps"],
        }
        first, alternative = pages(40), pages(80)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            ledger, manifest, out = (
                root / "analysis.json",
                root / "input.json",
                root / "out.json",
            )
            ledger.write_text(
                '{"labelStyle":"name","elements":[{"id":"P1","name":"Worker"}]}'
            )
            manifest.write_text(
                '{"elements":[{"alias":"P1","name":"Worker","kind":"process"}]}'
            )
            args = [
                "layout.py",
                str(ledger),
                "--manifest",
                str(manifest),
                "--out",
                str(out),
                "--tmforge",
                "selected --",
            ]
            for flags, reports, plans, expected_x, exit_code in (
                ([], [clear], [(0, 0)], 40, 0),
                ([], [blocked, clear], [(0, 0), (8, 7)], 80, 0),
                (["--seed", "0"], [blocked, blocked], [(0, 0), (8, 0)], 40, 0),
                (["--restarts", "0"], [blocked], [(0, 0)], 40, 0),
                (
                    ["--restarts", "2", "--seed", "3"],
                    [blocked, blocked],
                    [(2, 3)],
                    40,
                    0,
                ),
                (["--strict"], [blocked, blocked], [(0, 0), (8, 7)], None, 1),
            ):
                out.write_text("unchanged")
                errors = io.StringIO()
                with (
                    self.subTest(flags=flags, plans=plans),
                    patch.object(sys, "argv", [*args, *flags]),
                    patch.object(
                        self.layout,
                        "plan_pages",
                        side_effect=lambda doc, cli, n, seed, page=None: (
                            alternative if n else first,
                            first,
                        ),
                    ) as plan,
                    patch.object(
                        self.layout, "native_layout_report", side_effect=reports
                    ) as measure,
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(errors),
                ):
                    self.assertEqual(self.layout.main(), exit_code, errors.getvalue())
                    self.assertEqual([c.args[2:4] for c in plan.call_args_list], plans)
                    self.assertTrue(
                        all(
                            c.args[1] == ["selected", "--"] for c in plan.call_args_list
                        )
                    )
                    self.assertEqual(measure.call_count, len(reports))
                    if expected_x is None:
                        self.assertEqual(out.read_text(), "unchanged")
                    else:
                        self.assertEqual(
                            json.loads(out.read_text())["elements"][0]["x"], expected_x
                        )
                    if reports[-1] == blocked:
                        self.assertIn(
                            "WARNING: two native label overlaps", errors.getvalue()
                        )

    def test_only_pages_that_clear_labels_can_grow_within_native_limits(self):
        before = {
            "failures": [],
            "crossings": 10,
            "obstructedLabels": 4,
            "labelOverlaps": 2,
            "obstructedRoutes": 3,
            "canvas": {"width": 1800, "height": 1582},
        }
        clear = {
            **before,
            "obstructedLabels": 0,
            "labelOverlaps": 0,
            "canvas": {"width": 1800, "height": 1899},
        }
        self.assertTrue(self.layout.improves_layout(before, clear))
        for change in (
            {"labelOverlaps": 1},
            {"obstructedLabels": 1},
            {"obstructedRoutes": 4},
            {"crossings": 11},
            {"failures": ["outside boundary"]},
            {"canvas": {**clear["canvas"], "bottom": 2091}},
            {"canvas": {**clear["canvas"], "right": 1891}},
        ):
            with self.subTest(change=change):
                self.assertFalse(
                    self.layout.improves_layout(before, {**clear, **change})
                )
        second = {**clear, "canvas": before["canvas"]}
        self.assertFalse(
            self.layout.improves_layout(
                {"failures": [], "pages": [before, second]},
                {"failures": [], "pages": [clear, clear]},
            )
        )

    def test_native_retry_blocks_changed_trust_crossings(self):
        changed = {
            "schemaVersion": 1,
            "command": "diff",
            "data": {
                "added": [],
                "removed": [],
                "modified": [],
                "crossings": [{"flowId": "F1"}],
            },
        }
        with (
            patch.object(
                self.layout.subprocess,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, json.dumps(changed), ""),
                ],
            ),
            patch.object(
                self.layout.check_layout, "check", return_value={"failures": []}
            ),
            self.assertRaisesRegex(ValueError, "trust-boundary crossings"),
        ):
            self.layout.native_layout_report(
                {},
                Path("analysis.json"),
                ["selected", "--"],
                compare_to=Path("original.tm7"),
            )

    def test_native_layout_selection_rejects_preview_winners_that_regress(self) -> None:
        baseline = {"name": "unseeded"}
        restarted = {"name": "preview winner"}

        def report(crossings=6, labels=0, height=1082, failures=None):
            return {
                "crossings": crossings,
                "obstructedLabels": labels,
                "failures": failures or [],
                "canvas": {"width": 1695, "height": height},
            }

        cases = [
            (report(crossings=8, height=1312), False),
            (report(crossings=5, height=1312), False),
            (report(crossings=5, labels=1), False),
            (report(crossings=5, failures=["outside boundary"]), False),
            (report(), False),
            (report(crossings=5), True),
            (report(height=1000), True),
        ]
        for candidate_report, expected in cases:
            with (
                self.subTest(candidate=candidate_report),
                patch.object(
                    self.layout,
                    "native_layout_report",
                    side_effect=[report(), candidate_report],
                ) as evaluate,
            ):
                selected, result = self.layout.select_native_layout(
                    baseline, restarted, Path("analysis.json"), ["chosen", "--"]
                )
            self.assertEqual(selected, expected)
            self.assertEqual(
                result["selected"], "restarted" if expected else "unseeded"
            )
            self.assertEqual(
                evaluate.call_args_list[0].args,
                (baseline, Path("analysis.json"), ["chosen", "--"]),
            )
        with patch.object(
            self.layout, "native_layout_report", return_value=report()
        ) as evaluate:
            self.assertFalse(
                self.layout.select_native_layout(
                    baseline, baseline, Path("analysis.json"), ["chosen"]
                )[0]
            )
            self.assertEqual(evaluate.call_count, 1)
        with patch.object(
            self.layout,
            "native_layout_report",
            side_effect=[
                report(failures=["bad baseline"]),
                report(failures=["bad candidate"]),
            ],
        ):
            with self.assertRaisesRegex(ValueError, "native layout check failed"):
                self.layout.select_native_layout(
                    baseline, restarted, Path("analysis.json"), ["chosen"]
                )

    def test_native_proportion_preference_balances_routing_and_each_page(self) -> None:
        def page(crossings: int, excess: float) -> dict[str, Any]:
            return {
                "crossings": crossings,
                "obstructedLabels": 0,
                "failures": [],
                "canvas": {"width": 1200, "height": 1600},
                "boundaryAspectExcess": excess,
            }

        def report(pages: list[dict[str, Any]]) -> dict[str, Any]:
            return {
                **page(sum(item["crossings"] for item in pages), 0),
                "pages": pages,
            }

        baseline = report([page(6, 1.0), page(6, 0.5)])
        cases = [
            (report([page(6, 0.2), page(6, 0.5)]), True),
            (report([page(6, 1.0), page(4, 0.6)]), True),
            (report([page(6, 1.0), page(5, 2.0)]), False),
            (report([page(6, 0.0), page(6, 0.6)]), False),
            (report([page(7, 0.0), page(6, 0.0)]), False),
        ]
        for candidate, expected in cases:
            with (
                self.subTest(candidate=candidate),
                patch.object(
                    self.layout,
                    "native_layout_report",
                    side_effect=[baseline, candidate],
                ),
            ):
                selected, _ = self.layout.select_native_layout(
                    {"name": "baseline"},
                    {"name": "candidate"},
                    Path("analysis.json"),
                    ["chosen"],
                )
                self.assertEqual(selected, expected)

    def test_previews_and_manifest_generation_require_a_selected_native_cli(
        self,
    ) -> None:
        for options in (
            ["--json"],
            ["--manifest", "model.tm.json", "--out", "output.json"],
        ):
            with (
                self.subTest(options=options),
                patch.object(sys, "argv", ["layout.py", "analysis.json", *options]),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as raised,
            ):
                self.layout.main()
            self.assertEqual(raised.exception.code, 2)

    def test_native_evaluation_keeps_cli_and_writes_only_temporary_artifacts(
        self,
    ) -> None:
        selected = [sys.executable, "/chosen cli/launcher.py", "--"]
        captured: list[Path] = []

        def apply(command, **kwargs):
            self.assertEqual(command[: len(selected)], selected)
            self.assertEqual(command[len(selected)], "apply")
            self.assertEqual(kwargs["timeout"], 300)
            source = Path(command[len(selected) + 1])
            captured.append(source.parent)
            self.assertEqual(json.loads(source.read_text()), {"name": "candidate"})
            self.assertEqual(Path(command[-1]).parent, source.parent)
            return subprocess.CompletedProcess(command, 0, "", "")

        with (
            patch.object(self.layout.subprocess, "run", side_effect=apply),
            patch.object(
                self.layout.check_layout, "check", return_value={"ok": True}
            ) as inspect,
        ):
            self.assertEqual(
                self.layout.native_layout_report(
                    {"name": "candidate"}, Path("analysis.json"), selected
                ),
                {"ok": True},
            )
        self.assertEqual(inspect.call_args.args[1], Path("analysis.json"))
        self.assertFalse(captured[0].exists())
        for error in (OSError("missing CLI"), subprocess.TimeoutExpired(selected, 300)):
            with (
                self.subTest(error=error),
                patch.object(self.layout.subprocess, "run", side_effect=error),
            ):
                with self.assertRaisesRegex(
                    ValueError, "native layout evaluation failed"
                ):
                    self.layout.native_layout_report(
                        {}, Path("analysis.json"), selected
                    )
        with patch.object(
            self.layout.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                selected, 1, "", "invalid manifest"
            ),
        ):
            with self.assertRaisesRegex(
                ValueError, "native layout apply failed.*invalid manifest"
            ):
                self.layout.native_layout_report({}, Path("analysis.json"), selected)

    def test_cli_reports_obstruction_in_text_and_json_modes(self) -> None:
        flows = [
            {"id": "F2", "name": "hop", "sourceId": "P1", "targetId": "P2"},
            {"id": "F3", "name": "hop", "sourceId": "P2", "targetId": "P3"},
            {"id": "F1", "name": "x" * 150, "sourceId": "P1", "targetId": "P3"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            ledger = Path(directory) / "analysis.json"
            ledger.write_text(
                json.dumps(
                    {"elements": [{"id": f"P{i}"} for i in range(1, 4)], "flows": flows}
                ),
                encoding="utf-8",
            )
            for options in ([], ["--json"], ["--strict"], ["--json", "--strict"]):
                with self.subTest(options=options):
                    output, errors = io.StringIO(), io.StringIO()
                    with (
                        patch.object(
                            sys,
                            "argv",
                            [
                                "layout.py",
                                str(ledger),
                                "--tmforge",
                                self.native_cli(),
                                *options,
                            ],
                        ),
                        redirect_stdout(output),
                        redirect_stderr(errors),
                    ):
                        self.assertEqual(
                            self.layout.main(), 1 if "--strict" in options else 0
                        )
                    self.assertIn("overlaps P2", errors.getvalue())
                    if "--json" in options:
                        (page,) = json.loads(output.getvalue())["pages"]
                        self.assertIn("P1", page["boxes"])
                        self.assertTrue(
                            any("overlaps P2" in w for w in page["warnings"])
                        )

    def test_cli_still_accepts_a_clear_adjacent_layout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ledger = Path(directory) / "analysis.json"
            ledger.write_text(
                json.dumps(
                    {
                        "elements": [{"id": "P1"}, {"id": "P2"}],
                        "flows": [
                            {
                                "id": "F1",
                                "sourceId": "P1",
                                "name": "short",
                                "targetId": "P2",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with (
                patch.object(
                    sys,
                    "argv",
                    ["layout.py", str(ledger), "--tmforge", self.native_cli()],
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(self.layout.main(), 0)


if __name__ == "__main__":
    unittest.main()
