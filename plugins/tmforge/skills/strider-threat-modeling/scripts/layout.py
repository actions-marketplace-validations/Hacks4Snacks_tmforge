#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import json
import math
import shlex
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import check_layout
from generate_suppressions import require_distinct_output, write_sidecar
from validate_analysis import (
    as_object_list,
    as_string_list,
    boundary_projection,
    display_id,
    load_document,
    natural_key,
    page_views,
    uses_name_labels,
)

ASPECT_CROSSING_WEIGHT = 10.0
RECOVERY_RESTARTS = 8
RECOVERY_SEED = 7


def project_page(
    page_id: str, view: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    """Give the planner only visible labels, explicit containment and directed edges."""
    named = uses_name_labels(view)

    def label(item: dict[str, Any]) -> str:
        name = item.get("name", "")
        if named:
            return name
        return f"{display_id(item)}: {name}" if name else display_id(item)

    boundaries = view.get("boundaries", [])
    elements = view.get("elements", [])
    declared = {item["id"] for item in boundaries}
    for boundary in boundaries:
        parent = boundary.get("parentId")
        if parent and parent not in declared:
            raise ValueError(
                f"boundary {boundary['id']} parent {parent} is not declared"
            )
    for element in elements:
        for alias in element.get("boundaryIds", []):
            if alias not in declared:
                raise ValueError(
                    f"element {element['id']} boundary {alias} is not declared"
                )

    parents, homes, undrawn = boundary_projection(boundaries, elements)
    warnings = []
    for alias in sorted(undrawn, key=natural_key):
        missing = undrawn[alias]
        total = sum(alias in item.get("boundaryIds", []) for item in elements)
        if len(missing) == total:
            raise ValueError(
                f"boundary {alias} would be drawn empty; list it first in boundaryIds "
                "on at least one member"
            )
        warnings.append(
            f"boundary {alias} is drawn without {len(missing)} of its {total} members "
            f"({', '.join(missing)}); their memberships overlap without nesting"
        )
    return {
        "id": page_id,
        "boundaries": [
            {"id": item["id"], "name": label(item), "parentId": parents[item["id"]]}
            for item in boundaries
        ],
        "elements": [
            {"id": item["id"], "name": label(item), "parentId": homes[item["id"]]}
            for item in elements
        ],
        "flows": [
            {
                "id": item["id"],
                "name": label(item),
                "sourceId": item["sourceId"],
                "targetId": item["targetId"],
            }
            for item in view.get("flows", [])
        ],
    }, warnings


def read_placement(
    placement: dict[str, Any],
    topology: dict[str, Any],
    name: str,
    projection_warnings: list[str],
) -> dict[str, Any]:
    """Reject incomplete native results before applying any geometry to a manifest."""
    aliases = {
        item["id"] for key in ("elements", "boundaries") for item in topology[key]
    }
    boxes = placement.get("boxes")
    warnings = as_string_list(placement.get("warnings"))
    if (
        placement.get("id") != topology["id"]
        or not isinstance(boxes, dict)
        or boxes.keys() != aliases
        or warnings is None
        or type(placement.get("crossings")) is not int
        or placement["crossings"] < 0
        or type(placement.get("length")) not in (int, float)
        or not math.isfinite(placement["length"])
        or placement["length"] < 0
    ):
        raise ValueError(f"invalid native layout or mismatched inventory for {name}")
    for alias, box in boxes.items():
        if (
            not isinstance(box, list)
            or len(box) != 4
            or not all(type(v) in (int, float) and math.isfinite(v) for v in box)
            or min(box[:2]) < 0
            or min(box[2:]) <= 0
        ):
            raise ValueError(f"invalid native rectangle for {alias}")
    proportions, aspect_warnings = check_layout.boundary_proportions(
        {
            item["id"]: {
                "width": boxes[item["id"]][2],
                "height": boxes[item["id"]][3],
                "name": item["name"],
            }
            for item in topology["boundaries"]
        }
    )
    return {
        "id": topology["id"],
        "name": name,
        "boxes": boxes,
        "width": max((b[0] + b[2] for b in boxes.values()), default=0),
        "height": max((b[1] + b[3] for b in boxes.values()), default=0),
        "crossings": placement["crossings"],
        "length": placement["length"],
        **proportions,
        "warnings": [*warnings, *projection_warnings, *aspect_warnings],
    }


def plan_pages(
    document: dict[str, Any],
    invocation: list[str],
    restarts: int = 0,
    seed: int = 0,
    page: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Plan all selected pages and their unseeded baseline in one tmforge process."""
    if not invocation or not invocation[0]:
        raise ValueError("--tmforge must not be empty")
    views = page_views(document)
    if page is not None:
        views = [
            (metadata, view)
            for index, (metadata, view) in enumerate(views, start=1)
            if (page.isdigit() and int(page) == index)
            or (
                not page.isdigit()
                and page in (metadata.get("id"), metadata.get("name", "Diagram 1"))
            )
        ]
        if len(views) != 1:
            raise ValueError(f"unknown or ambiguous page {page!r}")
    projections = [project_page(str(meta.get("id", "")), view) for meta, view in views]
    command = [
        *invocation,
        "layout",
        "--plan",
        "-",
        "--json",
        "--restarts",
        str(restarts),
        "--seed",
        str(seed),
    ]
    try:
        result = subprocess.run(
            command,
            input=json.dumps({"pages": [plan for plan, _ in projections]}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"native layout planning failed: {exc}") from exc
    if result.returncode:
        raise ValueError(
            f"tmforge layout --plan failed ({result.returncode}); select a CLI supporting "
            f"--plan: {(result.stderr or result.stdout).strip()[-2000:]}"
        )
    response = json.loads(result.stdout)
    if (
        not isinstance(response, dict)
        or response.get("schemaVersion") != 1
        or response.get("command") != "layout"
        or not isinstance(response.get("data"), dict)
    ):
        raise ValueError("invalid tmforge layout --plan response")

    def read(key: str) -> list[dict[str, Any]]:
        results = as_object_list(response["data"].get(key))
        if results is None or len(results) != len(views):
            raise ValueError(f"incomplete native layout {key}")
        return [
            read_placement(
                placement, topology, str(meta.get("name", "Diagram 1")), warnings
            )
            for placement, (topology, warnings), (meta, _) in zip(
                results, projections, views
            )
        ]

    layouts = read("pages")
    return layouts, read("baseline") if restarts else layouts


def manifest_with_layout(
    document: dict[str, Any],
    manifest: dict[str, Any],
    layouts: list[dict[str, Any]],
    *,
    sync_review_context: bool = False,
) -> dict[str, Any]:
    """Refresh an existing manifest without dropping controls, stencils, or topology."""
    if manifest.get("schema", "tmforge-manifest") != "tmforge-manifest":
        raise ValueError("--manifest must name a tmforge authoring manifest")
    result = copy.deepcopy(manifest)
    named = uses_name_labels(document)
    boxes = {alias: box for layout in layouts for alias, box in layout["boxes"].items()}
    homes: dict[str, str | None] = {}
    for _, view in page_views(document):
        homes.update(
            boundary_projection(
                as_object_list(view.get("boundaries")) or [],
                as_object_list(view.get("elements")) or [],
            )[1]
        )
    for kind in ("boundaries", "elements", "flows"):
        canonical = {item["id"]: item for item in document.get(kind, [])}
        items = result.get(kind, [])
        aliases = [item.get("alias") for item in items]
        if len(aliases) != len(set(aliases)) or set(aliases) != set(canonical):
            raise ValueError(
                f"manifest {kind} aliases must exactly match the ledger; no objects are added or removed by layout"
            )
        for item in items:
            alias = item["alias"]
            source = canonical[alias]
            expected_name = (
                source["name"] if named else f"{display_id(source)}: {source['name']}"
            )
            if item.get("name") != expected_name:
                raise ValueError(
                    f"manifest {alias} name must be {expected_name!r}; "
                    + (
                        'labelStyle "name" draws the ledger name without an ID'
                        if named
                        else "ledger names hold the bare phrase"
                    )
                )
            if sync_review_context:
                context = source.get("reviewContext")
                if "reviewContext" in source and (
                    not isinstance(context, str) or not context.strip()
                ):
                    raise ValueError(
                        f"ledger {alias} reviewContext must be nonblank text"
                    )
                props = item.get("props", {})
                if not isinstance(props, dict):
                    raise ValueError(f"manifest {alias} props must be an object")
                for key in list(props):
                    if key.casefold() == "reviewcontext":
                        del props[key]
                        if not props:
                            item.pop("props", None)
                if context is not None:
                    item.setdefault("props", {})["ReviewContext"] = context
            if kind == "flows":
                if (
                    item.get("from") != source["sourceId"]
                    or item.get("to") != source["targetId"]
                ):
                    raise ValueError(
                        f"manifest flow {alias} endpoints differ from the ledger"
                    )
                continue
            if kind == "elements" and item.get("boundary") != homes.get(alias):
                raise ValueError(
                    f"manifest element {alias} boundary must be {homes.get(alias)!r}, "
                    "the innermost boundary the layout draws it in"
                )
            if alias not in boxes:
                raise ValueError(
                    f"no generated geometry for {alias}; layout draws every boundary "
                    "and element on its declared page"
                )
            item.update(
                zip(
                    ("x", "y", "width", "height"),
                    (round(value) for value in boxes[alias]),
                )
            )
            if document.get("pages"):
                item["page"] = source["pageId"]
            elif "page" in item:
                raise ValueError(
                    "declare ledger pages before refreshing a page-assigned manifest"
                )
    if document.get("pages"):
        previous_pages = {page["alias"]: page for page in result.get("pages", [])}
        page_ids = {page["id"] for page in document["pages"]}
        if set(previous_pages) - page_ids:
            raise ValueError(
                "manifest contains pages absent from the ledger; layout will not remove them"
            )
        result["pages"] = [
            {
                **previous_pages.get(page["id"], {}),
                "alias": page["id"],
                "name": page["name"],
            }
            for page in document["pages"]
        ]
    elif result.get("pages"):
        raise ValueError("declare ledger pages before refreshing a multi-page manifest")
    return result


def native_layout_report(
    manifest: dict[str, Any],
    analysis: Path,
    invocation: list[str],
    *,
    model: Path | None = None,
    compare_to: Path | None = None,
) -> dict[str, Any]:
    """Measure a disposable native artifact using the selected CLI, never a global fallback."""
    if model is None:
        with tempfile.TemporaryDirectory(prefix="tmforge-layout-") as temporary:
            return native_layout_report(
                manifest,
                analysis,
                invocation,
                model=Path(temporary).resolve() / "model.tm7",
                compare_to=compare_to,
            )
    source = model.with_suffix(".tm.json")
    write_sidecar(source, manifest)

    def run(verb: str, *args: str) -> str:
        try:
            result = subprocess.run(
                [*invocation, verb, *args], capture_output=True, text=True, timeout=300
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError(f"native layout evaluation failed: {exc}") from exc
        if result.returncode:
            raise ValueError(
                f"native layout {verb} failed ({result.returncode}): {(result.stderr or result.stdout).strip()[-2000:]}"
            )
        return result.stdout

    run("apply", str(source), "--out", str(model))
    report = check_layout.check(model, analysis, tmforge=invocation)
    if compare_to is not None and not report["failures"]:
        diff = json.loads(run("diff", str(compare_to), str(model), "--json"))
        data = diff.get("data") if isinstance(diff, dict) else None
        fields = ("added", "removed", "modified", "crossings")
        if (
            not isinstance(data, dict)
            or diff.get("command") != "diff"
            or diff.get("schemaVersion") != 1
            or not all(isinstance(data.get(key), list) for key in fields)
        ):
            raise ValueError("invalid native layout diff response")
        if any(data[key] for key in fields):
            raise ValueError("layout changed model content or trust-boundary crossings")
    return report


def has_label_collisions(report: dict[str, Any]) -> bool:
    return bool(report.get("labelOverlaps") or report.get("obstructedLabels"))


def improves_layout(baseline: dict[str, Any], candidate: dict[str, Any]) -> bool:
    """Allow extra space only on pages whose saved labels become clear."""
    original = baseline.get("pages", [baseline])
    proposed = candidate.get("pages", [candidate])
    if candidate["failures"] or len(original) != len(proposed):
        return False
    improved = False
    for before, after in zip(original, proposed):
        if after["failures"] or before.get("id") != after.get("id"):
            return False
        canvas = after["canvas"]
        if (
            canvas.get("right", canvas["width"]) > check_layout.MAX_CANVAS_X
            or canvas.get("bottom", canvas["height"]) > check_layout.MAX_CANVAS_Y
        ):
            return False
        cleared = has_label_collisions(before) and not has_label_collisions(after)

        def metrics(page: dict[str, Any]) -> tuple[float, ...]:
            return (
                len(page["failures"]),
                page.get("labelOverlaps", 0),
                page["obstructedLabels"],
                page.get("obstructedRoutes", 0),
                page["crossings"],
                page["crossings"]
                + ASPECT_CROSSING_WEIGHT * page.get("boundaryAspectExcess", 0.0),
                0 if cleared else page["canvas"]["width"],
                0 if cleared else page["canvas"]["height"],
            )

        old, new = metrics(before), metrics(after)
        if any(y > x for x, y in zip(old, new)):
            return False
        improved |= new != old
    return improved


def layout_summary(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "crossings": report["crossings"],
        "labelOverlaps": report.get("labelOverlaps", 0),
        "obstructedLabels": report["obstructedLabels"],
        "obstructedRoutes": report.get("obstructedRoutes", 0),
        "canvas": report["canvas"],
        "maxBoundaryAspect": report.get("maxBoundaryAspect", 0.0),
    }


def select_native_layout(
    baseline: dict[str, Any],
    restarted: dict[str, Any],
    analysis: Path,
    invocation: list[str],
    *,
    recover: Callable[[], dict[str, Any]] | None = None,
    saved: Path | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Measure the saved baseline before spending the optional recovery budget."""
    with tempfile.TemporaryDirectory(prefix="tmforge-layout-") as temporary:
        directory = Path(temporary).resolve()
        original = saved or directory / "baseline.tm7"
        baseline_report: dict[str, Any]
        if saved is not None:
            baseline_report = check_layout.check(saved, analysis, tmforge=invocation)
        else:
            baseline_report = native_layout_report(
                baseline, analysis, invocation, model=original
            )
        attempted = False
        if (
            recover is not None
            and not baseline_report["failures"]
            and has_label_collisions(baseline_report)
        ):
            attempted = True
            restarted = recover()
        restarted_report = (
            native_layout_report(
                restarted,
                analysis,
                invocation,
                model=directory / "restarted.tm7",
                compare_to=original,
            )
            if restarted != baseline
            else baseline_report
        )
    improved = improves_layout(baseline_report, restarted_report)
    selected = restarted_report if improved else baseline_report
    failures = as_string_list(selected["failures"])
    if failures is None or failures:
        raise ValueError(
            "native layout check failed: "
            + "; ".join(failures or ["invalid geometry report"])
        )
    return improved, {
        "selected": "restarted" if improved else "unseeded",
        "automaticRecovery": attempted,
        "unseeded": layout_summary(baseline_report),
        "restarted": layout_summary(restarted_report),
        "warnings": selected.get("warnings", []),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Plan a ledger's geometry with tmforge."
    )
    parser.add_argument("analysis", type=Path, help="path to analysis.json")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="emit geometry as JSON")
    output.add_argument(
        "--manifest",
        type=Path,
        help="refresh geometry and pages in an existing manifest, preserving its other fields",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="atomically write the refreshed manifest; otherwise emit it on stdout",
    )
    parser.add_argument(
        "--sync-review-context",
        action="store_true",
        help="with --manifest, copy reviewer text from the ledger by alias; remove it where omitted",
    )
    parser.add_argument(
        "--page", help="lay out one page by id, name, or one-based index"
    )
    parser.add_argument(
        "--strict", action="store_true", help="exit 1 when layout warnings remain"
    )
    parser.add_argument(
        "--recover-from",
        type=Path,
        help="with --manifest, use the saved draft as the baseline for automatic label recovery",
    )
    parser.add_argument(
        "--restarts",
        type=int,
        help="explicit restart budget (0 to 64); default: retry only a colliding manifest",
    )
    parser.add_argument(
        "--seed", type=int, help="seed for --restarts; fixed output per seed"
    )
    parser.add_argument(
        "--tmforge", required=True, help="approved CLI command supporting layout --plan"
    )
    args = parser.parse_args()
    if args.restarts is not None and not 0 <= args.restarts <= 64:
        parser.error("--restarts must be between 0 and 64")
    if args.out is not None and args.manifest is None:
        parser.error("--out requires --manifest")
    if args.sync_review_context and args.manifest is None:
        parser.error("--sync-review-context requires --manifest")
    if args.manifest is not None and args.page is not None:
        parser.error("--manifest refreshes all pages; --page is for layout previews")
    if args.recover_from is not None and (
        args.manifest is None or args.restarts is not None or args.sync_review_context
    ):
        parser.error(
            "--recover-from requires --manifest without --restarts or --sync-review-context"
        )
    try:
        invocation = shlex.split(args.tmforge)
        if not invocation or not invocation[0]:
            raise ValueError("--tmforge must not be empty")
        if args.out is not None:
            require_distinct_output(args.out, (args.analysis, args.recover_from))
        ledger = load_document(args.analysis)
        template = load_document(args.manifest) if args.manifest is not None else None
        layouts: list[dict[str, Any]] = []
        baseline_layouts: list[dict[str, Any]] = []
        if args.recover_from is None:
            layouts, baseline_layouts = plan_pages(
                ledger, invocation, args.restarts or 0, args.seed or 0, args.page
            )
        candidate = None
        native_warnings: list[str] = []
        if template is not None:

            def placed(pages: list[dict[str, Any]]) -> dict[str, Any]:
                return manifest_with_layout(
                    ledger,
                    template,
                    pages,
                    sync_review_context=args.sync_review_context,
                )

            def recover() -> dict[str, Any]:
                nonlocal candidate, layouts
                seed = RECOVERY_SEED if args.seed is None else args.seed
                layouts, _ = plan_pages(ledger, invocation, RECOVERY_RESTARTS, seed)
                candidate = placed(layouts)
                return candidate

            candidate = template if args.recover_from else placed(layouts)
            baseline = placed(baseline_layouts) if args.restarts else candidate
            use_restarted, comparison = select_native_layout(
                baseline,
                candidate,
                args.analysis,
                invocation,
                recover=recover if args.restarts is None else None,
                saved=args.recover_from,
            )
            if not use_restarted:
                candidate, layouts = baseline, baseline_layouts
            native_warnings = comparison.pop("warnings", [])
            print(
                "Native layout comparison: " + json.dumps(comparison, sort_keys=True),
                file=sys.stderr,
            )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if candidate is not None:
        if args.out is None:
            print(json.dumps(candidate, indent=2))
    elif args.json:
        print(json.dumps({"pages": layouts}, indent=2, sort_keys=True))
    else:
        for layout in layouts:
            if ledger.get("pages"):
                print(f"{layout['id']}: {layout['name']}")
            print(
                f"{len(layout['boxes'])} shapes, canvas {layout['width']:.0f}x{layout['height']:.0f}"
            )
            print(
                f"predicted crossings: {layout['crossings']}, total edge length: {layout['length']:.0f}"
            )
    for warning in native_warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    for layout in layouts:
        prefix = f"{layout['id']}: {layout['name']}: " if ledger.get("pages") else ""
        for warning in layout["warnings"]:
            print(f"WARNING: {prefix}{warning}", file=sys.stderr)
    if args.strict and (
        native_warnings or any(layout["warnings"] for layout in layouts)
    ):
        return 1
    if candidate is not None and args.out is not None:
        if args.recover_from and not use_restarted and args.out == args.manifest:
            return 0
        try:
            write_sidecar(args.out, candidate)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(f"Wrote layout to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
