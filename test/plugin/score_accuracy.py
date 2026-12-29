"""Compare blind Strider package reviews against finding and optional architecture keys."""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(
    0,
    str(
        Path(__file__).resolve().parents[2]
        / "plugins/tmforge/skills/strider-threat-modeling/scripts"
    ),
)
from validate_analysis import validate_document
from validate_changed_packages import package_files
from validate_package import file_sha256, verify_package

READABILITY = ("labels", "routes", "boundaries")
MISSING_METRICS = {
    "actor": "missingActors",
    "component": "missingComponents",
    "boundary": "missingBoundaries",
    "flow": "missingFlows",
}


def read_object(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def read_key(path: Path) -> tuple[dict, dict]:
    key = read_object(path)
    if isinstance(key.get("architecture"), dict):
        if set(key) != {"findings", "architecture"} or not isinstance(
            key["findings"], dict
        ):
            raise ValueError("expected findings and architecture maps")
        findings, architecture = key["findings"], key["architecture"]
    else:
        findings, architecture = key, {}
    if findings.keys() & {"extra", "unmatched"} or any(
        not name.strip() or not isinstance(text, str) or not text.strip()
        for name, text in findings.items()
    ):
        raise ValueError("expected a mapping of unique finding IDs to descriptions")
    for name, item in architecture.items():
        if (
            not name.strip()
            or name in {"supported", "unsupported"}
            or not isinstance(item, dict)
            or not isinstance(item.get("kind"), str)
            or item["kind"] not in MISSING_METRICS
            or not isinstance(item.get("description"), str)
            or not item["description"].strip()
        ):
            raise ValueError(f"invalid architecture key: {name!r}")
    for name, item in architecture.items():
        if item["kind"] == "flow":
            for end in ("source", "target"):
                ref = item.get(end)
                if not isinstance(ref, str) or architecture.get(ref, {}).get(
                    "kind"
                ) not in ("actor", "component"):
                    raise ValueError(
                        f"architecture.{name}.{end} must name an actor or component"
                    )
    return findings, architecture


def read_run(run: Path) -> tuple[dict, dict]:
    models = [path for path in package_files(run) if path.suffix == ".tm7"]
    if not models:
        raise ValueError(f"{run}: comparison requires a retained .tm7 model")
    raw = (run / "analysis.json").read_bytes()
    ledger = json.loads(raw)
    errors = validate_document(ledger)
    if errors:
        raise ValueError(f"{run}: invalid ledger: {'; '.join(errors)}")
    return ledger, {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "native": {
            path.relative_to(run).as_posix(): {
                "sha256": file_sha256(path),
                "viewer": None,
                **dict.fromkeys(READABILITY),
                "notes": None,
            }
            for path in models
        },
        "findings": dict.fromkeys(t["id"] for t in ledger["threats"]),
        "architecture": dict.fromkeys(
            item["id"]
            for group in ("boundaries", "elements", "flows")
            for item in ledger[group]
        ),
        "controls": dict.fromkeys(
            f"{t['id']}:{index}"
            for t in ledger["threats"]
            for index, _ in enumerate(t["currentControls"], 1)
        ),
    }


def ballot(run: Path, tmforge: str) -> dict:
    """Check native readback before asking a reviewer to grade the saved files."""
    invocation = shlex.split(tmforge)
    if not invocation:
        raise ValueError("--tmforge must name the approved CLI")
    _, template = read_run(run)
    report = verify_package(run, tmforge_invocation=invocation)
    failures = [
        f"{check['name']}: {check['detail']}"
        for check in report["checks"]
        if check["status"] == "fail"
        or (check["name"].startswith("layout.") and check["status"] == "skipped")
    ]
    if failures:
        raise ValueError(f"{run}: package verification failed: {'; '.join(failures)}")
    return template


def grade_native(run: Path, models: dict, grades: object) -> int:
    if not isinstance(grades, dict) or grades.keys() != models.keys():
        raise ValueError(f"{run}: review must cover exactly the retained .tm7 files")
    unreadable = 0
    for name, model in models.items():
        grade = grades[name]
        if not isinstance(grade, dict) or grade.get("sha256") != model["sha256"]:
            raise ValueError(f"{run}: review is not for this revision of {name}")
        for field in ("viewer", "notes"):
            if not isinstance(grade.get(field), str) or not grade[field].strip():
                raise ValueError(f"{run}: {name} needs native review {field}")
        for field in READABILITY:
            if grade.get(field) not in ("pass", "fail"):
                raise ValueError(f"{run}: missing or invalid grade for {name} {field}")
        unreadable += any(grade[field] == "fail" for field in READABILITY)
    return unreadable


def missing_architecture(ledger: dict, grades: dict, expected: dict) -> list[str]:
    matched = set()
    for group, kind in (
        ("elements", "component"),
        ("boundaries", "boundary"),
        ("flows", "flow"),
    ):
        for item in ledger[group]:
            grade = grades[item["id"]]
            if grade not in expected:
                continue
            actual = "actor" if item.get("kind") == "actor" else kind
            if expected[grade]["kind"] != actual:
                raise ValueError(f"{item['id']}: wrong architecture kind for {grade}")
            if kind == "flow" and any(
                grades[item[f"{end}Id"]] != expected[grade][end]
                for end in ("source", "target")
            ):
                raise ValueError(
                    f"{item['id']}: directed endpoints do not match {grade}"
                )
            matched.add(grade)
    return sorted(expected.keys() - matched)


def score(
    run: Path, expected: dict, architecture_key: dict
) -> tuple[Counter, list[str], dict]:
    ledger, template = read_run(run)
    review = read_object(run / "review.json")
    if review.get("sha256") != template["sha256"]:
        raise ValueError(f"{run}: review is not for this ledger revision")
    unreadable = grade_native(run, template["native"], review.get("native"))
    for group, allowed in (
        ("findings", {*expected, "extra", "unmatched"}),
        ("architecture", {*architecture_key, "supported", "unsupported"}),
        ("controls", {"supported", "unsupported", "not-credited"}),
    ):
        rows = review.get(group)
        if not isinstance(rows, dict) or rows.keys() != template[group].keys():
            raise ValueError(f"{run}: {group} must cover exactly the ledger entries")
        for key, value in rows.items():
            if not isinstance(value, str) or value not in allowed:
                raise ValueError(f"{run}: missing or invalid grade for {group}.{key}")

    findings = Counter(review["findings"].values())
    matched = len(findings.keys() & expected.keys())
    architecture = Counter(review["architecture"].values())
    controls = Counter(review["controls"].values())
    counts = Counter(
        nativeModels=len(template["native"]),
        unreadableModels=unreadable,
        reported=findings.total(),
        supported=matched + findings["extra"],
        matched=matched,
        expected=len(expected),
        architecture=architecture.total(),
        unsupportedArchitecture=architecture["unsupported"],
        creditedControls=controls["supported"] + controls["unsupported"],
        incorrectControlCredits=controls["unsupported"],
    )
    missing = missing_architecture(ledger, review["architecture"], architecture_key)
    if architecture_key:
        counts["expectedArchitecture"] = len(architecture_key)
        counts["matchedArchitecture"] = len(architecture_key) - len(missing)
        for kind, metric in MISSING_METRICS.items():
            counts[metric] = sum(
                architecture_key[key]["kind"] == kind for key in missing
            )
    return counts, missing, review["native"]


def metrics(counts: Counter) -> dict:
    result = {
        **counts,
        "precision": counts["supported"] / counts["reported"]
        if counts["reported"]
        else None,
        "recall": counts["matched"] / counts["expected"]
        if counts["expected"]
        else None,
    }
    if counts["expectedArchitecture"]:
        result["architectureRecall"] = (
            counts["matchedArchitecture"] / counts["expectedArchitecture"]
        )
    return result


def compare(key: Path, inline: list[Path], references: list[Path]) -> dict:
    expected, architecture = read_key(key)
    if len(inline) != len(references):
        raise ValueError("supply equal numbers of inline and reference runs")
    settings = read_object(inline[0] / "run.json")
    for field in ("model", "prompt", "sources", "tools", "budget"):
        if not settings.get(field):
            raise ValueError(f"run.json must specify {field}")

    seen = set()
    results = {}
    for variant, runs in (("inline", inline), ("references", references)):
        totals = Counter()
        trials = []
        for run in runs:
            if run.resolve() in seen:
                raise ValueError(f"{run}: repeated run directory")
            seen.add(run.resolve())
            if read_object(run / "run.json") != settings:
                raise ValueError(f"{run}: run settings differ from {inline[0]}")
            counts, missing, native = score(run, expected, architecture)
            totals.update(counts)
            trial = {"run": str(run), "native": native, **metrics(counts)}
            if architecture:
                trial["missingArchitectureIds"] = missing
            trials.append(trial)
        results[variant] = {"pooled": metrics(totals), "trials": trials}
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    review = commands.add_parser(
        "ballot", help="verify a native package and print a blank review"
    )
    review.add_argument("run", type=Path)
    review.add_argument("--tmforge", required=True, help="approved tmforge invocation")
    comparison = commands.add_parser("compare", help="score reviewed runs for one case")
    comparison.add_argument("key", type=Path)
    comparison.add_argument("--inline", nargs="+", type=Path, required=True)
    comparison.add_argument("--references", nargs="+", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "ballot":
            result = ballot(args.run, args.tmforge)
        else:
            result = compare(args.key, args.inline, args.references)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
