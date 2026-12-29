#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import json
import math
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import date
from functools import cache
from pathlib import Path
from typing import cast

from generate_suppressions import artifact_stream, require_distinct_output, write_sidecar

JsonObject = dict[str, object]

CATEGORIES = ("S", "T", "R", "I", "D", "E")
CATEGORY_ORDER = {category: index for index, category in enumerate(CATEGORIES)}
LEVELS = ("critical", "high", "medium", "low")
STATUSES = {"open", "mitigated", "accepted", "transferred", "unknown"}
ORIGINS = {"manual", "generated", "imported"}
TRIAGE_DECISIONS = {
    "confirmed",
    "corrected",
    "deferred",
    "disputed",
    "duplicate",
    "resolved",
}
TRIAGE_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
LIFECYCLES = {"draft", "verified", "stale", "not-verified", "unvalidated"}
SCOPE_INPUT_KINDS = {
    "user-request",
    "selection",
    "file",
    "directory",
    "component",
    "work-item",
    "issue",
    "pull-request",
    "branch",
    "commit",
    "document",
    "existing-model",
    "other",
}
SCOPE_INPUT_ROLES = {"primary", "supporting", "excluded"}
SCOPE_INPUT_STATUSES = {"resolved", "unavailable"}
NATIVE_MODEL_ACTIONS = {"create", "update", "append", "replace"}
OWNERSHIP_ACTIONS = NATIVE_MODEL_ACTIONS | {"analysis-only", "verify-only"}
FINDING_TYPES = {
    "design-gap",
    "implementation-defect",
    "operational-gap",
    "unknown",
}
CONTROL_STATUSES = {"implemented", "partial", "unknown"}
BOUNDARY_AXES = {
    "authority",
    "host",
    "network-segment",
    "network-namespace",
    "process-isolation",
}
PLACEMENT_EVIDENCE_KINDS = {"process", "data-store"}
THREAT_ACTOR_CAPABILITIES = {"low", "moderate", "high", "unknown"}
THREAT_ACTOR_ACCESS = {
    "external",
    "authenticated",
    "privileged",
    "internal",
    "supply-chain",
    "physical",
    "compromised-component",
    "unknown",
}
IMPLEMENTATION_EVIDENCE_TYPES = {
    "runtime",
    "deployed-configuration",
    "generated-configuration",
    "source",
    "test",
    "schema",
}
EVIDENCE_TYPES = IMPLEMENTATION_EVIDENCE_TYPES | {
    "contract",
    "procedure",
    "documentation",
    "change-record",
    "assumption",
}
INTENT_EVIDENCE_TYPES = {"documentation", "change-record", "assumption"}
SOURCE_LINE_SUFFIX_RE = re.compile(r"(?::|#L?)[0-9]+(?:-L?[0-9]+)?$")
THREAT_ID_RE = re.compile(r"^([A-Z0-9]{1,12})-([STRIDE])-[0-9]{3,}$")
SCOPE_INPUT_ID_RE = re.compile(r"^SI[0-9]{3,}$")
SCOPE_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ID_PATTERNS = {
    "evidence": re.compile(r"^E[0-9]{3,}$"),
    "guarantees": re.compile(r"^G[0-9]{3,}$"),
    "boundaries": re.compile(r"^TB[0-9]+$"),
    "elements": re.compile(r"^(A|X|P|DS)[0-9]+$"),
    "flows": re.compile(r"^F[0-9]+$"),
    "assets": re.compile(r"^AS[0-9]+$"),
    "threatActors": re.compile(r"^TA[0-9]+$"),
    "assumptions": re.compile(r"^(A|U)[0-9]{3,}$"),
}


def natural_key(value: str) -> tuple[tuple[int, int | str], ...]:
    """Return a comparable key with numeric substrings ordered numerically."""
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part.lower())
        for part in re.split(r"([0-9]+)", value)
        if part
    )


def risk_level(score: int) -> str:
    """Map a numeric risk score to its controlled level."""
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"


def risk_counts(threats: Iterable[JsonObject]) -> dict[str, int]:
    counts = Counter(str(threat.get("level")) for threat in threats)
    return {level: counts[level] for level in LEVELS}


def as_object(value: object) -> JsonObject | None:
    """Narrow a JSON value to an object."""
    return cast(JsonObject, value) if isinstance(value, dict) else None


def native_model_action(document: object) -> str | None:
    """Identify model authoring even during rebuild preflight, before validation."""
    root = as_object(document) or {}
    scope = as_object(root.get("scope")) or {}
    ownership = as_object(scope.get("ownershipDecision")) or {}
    action = ownership.get("action")
    return (
        action if isinstance(action, str) and action in NATIVE_MODEL_ACTIONS else None
    )


def as_object_list(value: object) -> list[JsonObject] | None:
    """Narrow a JSON value to an array of objects."""
    if not isinstance(value, list):
        return None
    values = cast(list[object], value)
    if any(not isinstance(item, dict) for item in values):
        return None
    return [cast(JsonObject, item) for item in values]


def as_string_list(value: object) -> list[str] | None:
    """Narrow a JSON value to an array of strings."""
    if not isinstance(value, list):
        return None
    values = cast(list[object], value)
    if any(not isinstance(item, str) for item in values):
        return None
    return cast(list[str], values)


def check_placement_evidence(
    element_id: str,
    element: JsonObject,
    evidence: dict[str, JsonObject],
    error: Callable[[str], None],
) -> None:
    """Require evidence for where a running component is deployed.

    Where a component runs decides which boundaries it sits in and therefore which
    flows cross a boundary at all. It is routinely inferred from the repository or
    component name that produced it, which silently places components in the wrong
    cluster, host, or namespace, so it must be evidenced explicitly.
    """
    if element.get("kind") not in PLACEMENT_EVIDENCE_KINDS:
        return
    if element.get("material") is False:
        return
    placement = as_string_list(element.get("placementEvidenceIds"))
    if placement is None or not placement:
        error(
            f"elements.{element_id}: placementEvidenceIds must be a non-empty string "
            f"array naming the evidence that establishes where this component runs"
        )
        return
    unknown_ids = sorted(item for item in placement if item not in evidence)
    if unknown_ids:
        error(f"elements.{element_id}: unknown placement evidence ids {unknown_ids}")
    declared = set(as_string_list(element.get("evidenceIds")) or [])
    missing = sorted(set(placement) - declared)
    if missing:
        error(
            f"elements.{element_id}: placementEvidenceIds {missing} must also appear in "
            f"evidenceIds"
        )


def check_producer_provenance(
    elements: dict[str, JsonObject],
    flows: dict[str, JsonObject],
    error: Callable[[str], None],
) -> None:
    """Require every material store to name its writer or explain the absence.

    A store with no inbound flow is where models acquire invented elements. The
    reasoning is plausible and wrong: something must write this object, no in-scope
    component does, therefore an operator must. That turns an unfinished trace into an
    actor and misstates who is trusted, which identity an attacker must obtain, and
    where the mitigation belongs. Requiring an explicit rationale keeps the judgement
    visible and arguable instead of asserted through a placeholder source.
    """
    written: set[str] = set()
    for flow in flows.values():
        if flow.get("material") is False:
            continue
        target_id = flow.get("targetId")
        if isinstance(target_id, str):
            written.add(target_id)

    for element_id in sorted(elements, key=natural_key):
        element = elements[element_id]
        if element.get("kind") != "data-store" or element.get("material") is not True:
            continue
        rationale = element.get("producerRationale")
        has_rationale = isinstance(rationale, str) and rationale.strip() != ""
        if element_id in written:
            if has_rationale:
                error(
                    f"elements.{element_id}: producerRationale is only for a store with "
                    f"no material inbound flow; this store is written by a modelled flow"
                )
            continue
        if not has_rationale:
            error(
                f"elements.{element_id}: material data store has no material inbound "
                f"flow, so it must record producerRationale naming the excluded "
                f"renderer, external service, or bootstrap step that writes it, or gain "
                f"the missing inbound flow"
            )


def coverage_targets(document: JsonObject) -> set[str]:
    return {
        str(item["id"])
        for kind in ("elements", "flows")
        for item in as_object_list(document.get(kind)) or []
        if isinstance(item.get("id"), str)
        and item.get("material") is True
        and (kind == "elements" or item.get("crossesTrustBoundary") is True)
    }


def ordered_coverage(coverage: list[JsonObject]) -> list[JsonObject]:
    return sorted(
        coverage,
        key=lambda item: (
            natural_key(str(item.get("targetId", ""))),
            CATEGORY_ORDER.get(str(item.get("category", "")), len(CATEGORIES)),
        ),
    )


def threats_by_cell(threats: Iterable[JsonObject]) -> dict[tuple[str, str], list[str]]:
    claimed: dict[tuple[str, str], list[str]] = {}
    for threat in threats:
        category = threat.get("category")
        threat_id = threat.get("id")
        if not isinstance(category, str) or not isinstance(threat_id, str):
            continue
        for target_id in as_string_list(threat.get("targetIds")) or []:
            claimed.setdefault((target_id, category), []).append(threat_id)
    return claimed


def guarantee_mapping_errors(
    guarantee: JsonObject, threat_index: dict[str, JsonObject]
) -> list[str]:
    """Check authored guarantee links, never infer a link from shared targets."""
    refs = as_string_list(guarantee.get("threatIds"))
    if refs is None:
        return ["supply threatIds, or [] and a rationale for no finding"]
    rationale = guarantee.get("rationale")
    if not refs and not (isinstance(rationale, str) and rationale.strip()):
        return ["supply a rationale when threatIds is empty"]
    targets = set(as_string_list(guarantee.get("targetIds")) or [])
    errors = []
    if not targets:
        errors.append("supply targetIds")
    if len(refs) != len(set(refs)):
        errors.append("threatIds contains duplicates")
    for ref in refs:
        threat = threat_index.get(ref)
        if threat is None:
            errors.append(f"unknown threat id {ref!r}")
        elif targets.isdisjoint(as_string_list(threat.get("targetIds")) or []):
            errors.append(f"{ref} has no target in common with this guarantee")
    return errors


def check_coverage_threat_agreement(
    coverage: list[JsonObject],
    threat_index: dict[str, JsonObject],
    error: Callable[[str], None],
) -> None:
    """Reject a cell marked unresolved or not applicable that a threat already claims.

    Coverage and threats are edited separately, so adding a threat routinely leaves the
    matching cell asserting that the category does not apply. Both statements then
    validate in isolation while contradicting each other, and the rendered document
    argues against itself. Every conflict is reported together so one pass resolves
    them all rather than one per run.
    """
    claimed = threats_by_cell(threat_index.values())
    conflicts: list[str] = []
    for cell in coverage:
        if cell.get("disposition") == "applicable":
            continue
        target_id = cell.get("targetId")
        category = cell.get("category")
        if not isinstance(target_id, str) or not isinstance(category, str):
            continue
        owners = claimed.get((target_id, category))
        if owners:
            conflicts.append(f"({target_id},{category}) claimed by {owners}")
    if conflicts:
        error(
            "unresolved or not-applicable coverage contradicted by threats that name the same target "
            f"and category: {conflicts}"
        )


def unresolved_count(document: JsonObject) -> int:
    return sum(
        cell.get("disposition") == "unresolved"
        for cell in as_object_list(document.get("coverage")) or []
    )


def unresolved_questions(document: JsonObject) -> dict[str, list[JsonObject]]:
    """Group unresolved cells by the evidence question that decides them."""
    questions: dict[str, list[JsonObject]] = {}
    for cell in as_object_list(document.get("coverage")) or []:
        if cell.get("disposition") == "unresolved":
            questions.setdefault(str(cell.get("unknownId")), []).append(cell)
    return questions


def parallel_flow_warnings(document: JsonObject) -> list[str]:
    """Flag possible duplication in a valid ledger, never infer equivalence from coverage."""
    findings: dict[str, list[str]] = {}
    for threat in as_object_list(document.get("threats")) or []:
        for target_id in as_string_list(threat.get("targetIds")) or []:
            findings.setdefault(target_id, []).append(str(threat["id"]))
    cells: dict[str, list[tuple[object, ...]]] = {}
    for cell in as_object_list(document.get("coverage")) or []:
        cells.setdefault(str(cell.get("targetId")), []).append(
            (
                cell.get("category"),
                cell.get("disposition"),
                tuple(sorted(as_string_list(cell.get("threatIds")) or [])),
                cell.get("unknownId"),
            )
        )
    groups: dict[tuple[object, ...], list[str]] = {}
    for flow in as_object_list(document.get("flows")) or []:
        if flow.get("material") is not True:
            continue
        flow_id = str(flow["id"])
        assessment = (
            flow.get("sourceId"),
            flow.get("targetId"),
            frozenset(as_string_list(flow.get("assetIds")) or []),
            frozenset(
                item["boundaryId"]
                for item in as_object_list(flow.get("crossingExemptions")) or []
            ),
            tuple(cells.get(flow_id, [])),
            tuple(findings.get(flow_id, [])),
        )
        groups.setdefault(assessment, []).append(flow_id)
    return [
        f"Review parallel flows {', '.join(ids)} ({source} -> {target}). "
        "Keep distinct authority, protection or lifecycle effects separate. "
        "Reuse a flow only for evidenced equivalent transfers."
        for (source, target, *_), ids in groups.items()
        if len(ids) > 1
    ]


def check_triage(
    threat_id: str,
    threat: JsonObject,
    evidence: dict[str, JsonObject],
    threat_ids: set[str],
    error: Callable[[str], None],
) -> None:
    """Validate the review-disposition trail recorded against one threat.

    Review is where a finding is most easily lost: a reviewer says it is fixed, or
    already covered, or somebody else's, and the assertion closes it. These rules make
    each of those claims carry what a later reader needs to re-check it. `resolved`
    demands evidence and a status that already reflects the fix, so a finding cannot be
    closed on assertion alone. `duplicate` demands the threat it defers to, so the risk
    lands somewhere rather than nowhere. `disputed` demands a reference, so the argument
    stays readable after the pull request that carried it is merged and forgotten.
    """
    if "triage" not in threat:
        return
    entries = as_object_list(threat.get("triage"))
    if entries is None:
        error(f"{threat_id}: triage must be an array of objects")
        return
    if not entries:
        error(f"{threat_id}: triage must be omitted rather than empty")
        return

    order_keys: list[tuple[str, str]] = []
    for index, entry in enumerate(entries):
        owner = f"{threat_id}.triage[{index}]"

        entry_date = entry.get("date")
        if (
            not isinstance(entry_date, str)
            or TRIAGE_DATE_RE.fullmatch(entry_date) is None
        ):
            error(f"{owner}: date must be an ISO calendar date, YYYY-MM-DD")
            entry_date = ""
        else:
            try:
                date.fromisoformat(entry_date)
            except ValueError:
                error(f"{owner}: date {entry_date!r} is not a real calendar date")
                entry_date = ""

        reviewer = entry.get("reviewer")
        if not isinstance(reviewer, str) or not reviewer.strip():
            error(f"{owner}: reviewer must be a non-empty string")
            reviewer = ""
        order_keys.append((entry_date, reviewer))

        rationale = entry.get("rationale")
        if not isinstance(rationale, str) or not rationale.strip():
            error(f"{owner}: rationale must be a non-empty string")

        decision = entry.get("decision")
        if decision not in TRIAGE_DECISIONS:
            error(f"{owner}: invalid decision {decision!r}")

        reference = entry.get("reference")
        has_reference = isinstance(reference, str) and bool(reference.strip())
        if "reference" in entry and not has_reference:
            error(f"{owner}: reference must be a non-empty string when present")

        related_ids = as_string_list(entry.get("relatedThreatIds"))
        if "relatedThreatIds" in entry:
            if not related_ids:
                error(f"{owner}: relatedThreatIds must be a non-empty string array")
                related_ids = []
            else:
                if len(related_ids) != len(set(related_ids)):
                    error(f"{owner}: relatedThreatIds contains duplicates")
                if threat_id in related_ids:
                    error(f"{owner}: relatedThreatIds must not name its own threat")
                unknown_related = sorted(
                    item for item in related_ids if item not in threat_ids
                )
                if unknown_related:
                    error(f"{owner}: unknown threat ids {unknown_related}")
        else:
            related_ids = []

        triage_evidence = as_string_list(entry.get("evidenceIds"))
        if "evidenceIds" in entry:
            if not triage_evidence:
                error(f"{owner}: evidenceIds must be a non-empty string array")
                triage_evidence = []
            else:
                if len(triage_evidence) != len(set(triage_evidence)):
                    error(f"{owner}: evidenceIds contains duplicates")
                missing_evidence = sorted(
                    item for item in triage_evidence if item not in evidence
                )
                if missing_evidence:
                    error(f"{owner}: unknown evidence ids {missing_evidence}")
        else:
            triage_evidence = []

        work_item_ids = as_string_list(entry.get("workItemIds"))
        if "workItemIds" in entry:
            if not work_item_ids:
                error(f"{owner}: workItemIds must be a non-empty string array")
            elif len(work_item_ids) != len(set(work_item_ids)):
                error(f"{owner}: workItemIds contains duplicates")

        if decision == "duplicate" and not related_ids:
            error(f"{owner}: duplicate decision requires relatedThreatIds")
        if decision == "disputed" and not has_reference:
            error(f"{owner}: disputed decision requires a reference")
        if decision == "resolved":
            if not triage_evidence:
                error(
                    f"{owner}: resolved decision requires evidenceIds proving the fix"
                )
            if entry.get("status", threat.get("status")) not in {
                "mitigated",
                "transferred",
            }:
                error(
                    f"{owner}: resolved decision requires threat status 'mitigated' or "
                    f"'transferred', found {entry.get('status', threat.get('status'))!r}"
                )

    if order_keys != sorted(order_keys):
        error(f"{threat_id}: triage must be sorted by date then reviewer")


def check_status(
    threat_id: str,
    threat: JsonObject,
    evidence: dict[str, JsonObject],
    error: Callable[[str], None],
) -> None:
    """Require an explicit, evidenced disposition before a risk leaves recommendations."""
    status = threat.get("status")
    if status not in {"mitigated", "accepted", "transferred"}:
        return
    entries = as_object_list(threat.get("triage")) or []
    if not entries or entries[-1].get("status") != status:
        error(
            f"{threat_id}: {status} status requires the latest triage entry to record the same status"
        )
        return
    entry = entries[-1]
    expected_decision = "confirmed" if status == "accepted" else "resolved"
    if entry.get("decision") != expected_decision:
        error(
            f"{threat_id}: {status} status requires a {expected_decision!r} triage decision"
        )

    def named(value: object) -> bool:
        return isinstance(value, str) and value.strip().casefold() not in {
            "",
            "unassigned",
            "unknown",
            "tbd",
            "todo",
            "none",
            "n/a",
        }

    if not named(entry.get("reviewer")):
        error(
            f"{threat_id}: {status} status requires a named decision owner in triage.reviewer"
        )
    if (
        not isinstance(entry.get("reference"), str)
        or not str(entry["reference"]).strip()
    ):
        error(f"{threat_id}: {status} status requires a disposition reference")
    evidence_ids = set(as_string_list(entry.get("evidenceIds")) or [])
    evidence_types = {
        evidence[evidence_id].get("type")
        for evidence_id in evidence_ids
        if evidence_id in evidence
    }
    owner_required = status != "transferred" or "contract" not in evidence_types
    if owner_required and not named(threat.get("mitigationOwner")):
        error(f"{threat_id}: {status} status requires a named mitigationOwner")

    if status == "mitigated":
        implementation_ids = {
            evidence_id
            for control in as_object_list(threat.get("currentControls")) or []
            if control.get("implementationStatus") == "implemented"
            for evidence_id in as_string_list(control.get("evidenceIds")) or []
            if evidence_id in evidence
            and evidence[evidence_id].get("type")
            in {
                "source",
                "deployed-configuration",
                "generated-configuration",
                "runtime",
            }
        }
        if not evidence_ids.intersection(implementation_ids):
            error(
                f"{threat_id}: mitigated status requires triage evidence for an implemented current control"
            )
        if not evidence_types.intersection({"test", "runtime"}):
            error(
                f"{threat_id}: mitigated status requires test or runtime verification evidence in triage"
            )
    elif not evidence_types.intersection({"change-record", "contract"}):
        error(
            f"{threat_id}: {status} status requires change-record or contract evidence in triage"
        )


def check_id_stability(
    document: JsonObject,
    baseline: JsonObject,
    error: Callable[[str], None],
) -> None:
    """Compare a rebuilt ledger with its predecessor to catch renumbering.

    ID allocation is positional, so re-deriving IDs from a changed inventory shifts
    every entry after an insertion. Anything keyed by ID then attaches to the wrong
    element while remaining syntactically valid, which is why this is checked rather
    than trusted. Obsolete entries may be removed: Git preserves their history and
    ordinary document validation checks the remaining references and coverage.
    """
    for section in (
        "pages",
        "boundaries",
        "elements",
        "flows",
        "assets",
        "threatActors",
    ):
        current = {
            str(item.get("id")): str(item.get("name"))
            for item in as_object_list(document.get(section)) or []
        }
        previous = {
            str(item.get("id")): str(item.get("name"))
            for item in as_object_list(baseline.get(section)) or []
        }
        moved = sorted(
            f"{item_id}: {previous[item_id]!r} -> {current[item_id]!r}"
            for item_id in previous.keys() & current.keys()
            if previous[item_id] != current[item_id]
        )
        if moved:
            error(f"{section}: ids were reassigned to different entries: {moved}")
        renamed = {name: item_id for item_id, name in previous.items()}
        rehomed = sorted(
            f"{name!r}: {renamed[name]} -> {item_id}"
            for item_id, name in current.items()
            if name in renamed and renamed[name] != item_id
        )
        if rehomed:
            error(f"{section}: existing entries were renumbered: {rehomed}")

    for section, field in (("threats", "title"), ("guarantees", "statement")):
        current = {
            str(item.get("id")): str(item.get(field))
            for item in as_object_list(document.get(section)) or []
        }
        previous = {
            str(item.get("id")): str(item.get(field))
            for item in as_object_list(baseline.get(section)) or []
        }
        previous_titles = {
            title: item_id
            for item_id, title in previous.items()
            if item_id not in current
        }
        renumbered = sorted(
            f"{title!r}: {previous_titles[title]} -> {item_id}"
            for item_id, title in current.items()
            if title in previous_titles and item_id not in previous
        )
        if renumbered:
            error(f"{section}: existing entries were renumbered: {renumbered}")


def boundary_transitions(source: JsonObject, target: JsonObject) -> dict[str, str]:
    """Exit inner boundaries first and enter outer boundaries first, before exemptions."""
    origin = as_string_list(source.get("boundaryIds")) or []
    destination = as_string_list(target.get("boundaryIds")) or []
    return {
        **{key: "Leave" for key in origin if key not in destination},
        **{key: "Enter" for key in reversed(destination) if key not in origin},
    }


def boundary_projection(
    boundaries: list[JsonObject], elements: list[JsonObject]
) -> tuple[dict[str, str | None], dict[str, str | None], dict[str, list[str]]]:
    """Decide how one page's boundary memberships are drawn.

    A diagram can nest rectangles but cannot overlap them partly. Each boundary is drawn
    inside the smallest boundary that holds all of its members, whatever its axis, and
    each element inside its innermost boundary. That keeps a flow's drawn crossings
    equal to the ones its endpoints' memberships imply. When two of an element's
    boundaries share only some members, neither can contain the other, so the element
    stays with the one it lists first.

    Returns ``(parents, homes, undrawn)``: the boundary each boundary is drawn inside,
    the boundary each element is drawn in, and for each boundary the members that are
    drawn outside it.
    """
    declared = {str(item["id"]): item.get("parentId") for item in boundaries}
    listed = {
        str(item["id"]): [str(key) for key in item.get("boundaryIds") or []]
        for item in elements
    }
    held: dict[str, set[str]] = {key: set() for key in declared}
    for element_id, keys in listed.items():
        for key in keys:
            held.setdefault(key, set()).add(element_id)

    above: dict[str, list[str]] = {}
    for key in held:
        chain: list[str] = []
        current = declared.get(key)
        while isinstance(current, str) and current in held:
            if current == key or current in chain:
                raise ValueError(f"boundary {key} has a cyclic parent hierarchy")
            chain.append(current)
            current = declared.get(current)
        above[key] = chain
    # A declared parent holds its descendants' members even if a member omits it.
    reach = {key: set(members) for key, members in held.items()}
    for key, chain in above.items():
        for ancestor in chain:
            reach[ancestor] |= held[key]

    # Outermost first, so every candidate container is settled before its contents.
    ranked = sorted(
        held, key=lambda key: (-len(reach[key]), len(above[key]), natural_key(key))
    )
    parents: dict[str, str | None] = {}
    lineage: dict[str, list[str]] = {}
    for index, key in enumerate(ranked):
        options = [
            other
            for other in ranked[:index]
            if other in above[key] or (reach[key] and reach[key] <= reach[other])
        ]
        if above[key]:
            # Stay inside the declared parent, which asserts enforced containment.
            options = [
                other
                for other in options
                if other == above[key][0] or above[key][0] in lineage[other]
            ]
        parent = options[-1] if options else None
        parents[key] = parent
        lineage[key] = [key, *lineage[parent]] if parent else [key]

    homes: dict[str, str | None] = {}
    for element_id, keys in listed.items():
        options = [key for key in keys if keys[0] in lineage[key]]
        homes[element_id] = (
            max(options, key=lambda key: len(lineage[key])) if options else None
        )
    undrawn: dict[str, list[str]] = {}
    for key, members in held.items():
        outside = sorted(
            (member for member in members if key not in lineage[str(homes[member])]),
            key=natural_key,
        )
        if outside:
            undrawn[key] = outside
    return parents, homes, undrawn


def check_crossing_consistency(
    flows: dict[str, JsonObject],
    elements: dict[str, JsonObject],
    evidence: dict[str, JsonObject],
    error: Callable[[str], None],
) -> None:
    """Reconcile each flow's crossing claim with the topology that implies it.

    A flow crosses every boundary that contains exactly one of its endpoints, so the
    crossed set is the symmetric difference of the endpoint boundary sets. Overlap on
    one axis does not cancel a crossing on another: a pod-to-pod call inside one
    authority zone still leaves a network namespace.

    A flow may decline a derived crossing only by recording an explicit, evidenced
    ``crossingExemptions`` entry. That keeps a real judgement, such as a Secret reaching
    a container as a projected file rather than over the network, visible and arguable
    instead of asserted silently.
    """
    for flow_id in sorted(flows, key=natural_key):
        flow = flows[flow_id]
        source = elements.get(str(flow.get("sourceId")))
        target = elements.get(str(flow.get("targetId")))
        if source is None or target is None:
            continue
        derived = set(boundary_transitions(source, target))

        exemptions = as_object_list(flow.get("crossingExemptions")) or []
        exempted: set[str] = set()
        for index, exemption in enumerate(exemptions):
            boundary_id = exemption.get("boundaryId")
            rationale = exemption.get("rationale")
            if not isinstance(boundary_id, str) or boundary_id not in derived:
                error(
                    f"flows.{flow_id}.crossingExemptions[{index}]: boundaryId "
                    f"{boundary_id!r} is not a derived crossing for this flow "
                    f"{sorted(derived, key=natural_key)}"
                )
                continue
            if not isinstance(rationale, str) or not rationale.strip():
                error(
                    f"flows.{flow_id}.crossingExemptions[{index}]: rationale must be "
                    f"non-empty"
                )
            evidence_ids = as_string_list(exemption.get("evidenceIds"))
            if not evidence_ids:
                error(
                    f"flows.{flow_id}.crossingExemptions[{index}]: evidenceIds must be "
                    f"a non-empty string array"
                )
            else:
                unknown_ids = sorted(
                    item for item in evidence_ids if item not in evidence
                )
                if unknown_ids:
                    error(
                        f"flows.{flow_id}.crossingExemptions[{index}]: unknown evidence "
                        f"ids {unknown_ids}"
                    )
            if boundary_id in exempted:
                error(
                    f"flows.{flow_id}: duplicate crossing exemption for {boundary_id}"
                )
            exempted.add(boundary_id)

        remaining = derived - exempted
        declared = flow.get("crossesTrustBoundary")
        if remaining and declared is not True:
            error(
                f"flows.{flow_id}: crossesTrustBoundary is {declared!r} but the topology "
                f"places the endpoints in different boundaries "
                f"{sorted(remaining, key=natural_key)}. Set it to true, or record a "
                f"crossingExemptions entry with evidence for each boundary."
            )
        if not derived and declared is True:
            error(
                f"flows.{flow_id}: crossesTrustBoundary is true but both endpoints hold "
                f"identical boundary membership "
                f"{source.get('boundaryIds')}"
            )
        if derived and not remaining and declared is True:
            error(
                f"flows.{flow_id}: every derived crossing is exempted, so "
                f"crossesTrustBoundary must be false"
            )


@cache
def analysis_schema() -> JsonObject:
    schema = load_document(
        Path(__file__).resolve().parents[1] / "assets" / "analysis.schema.json"
    )
    supported = {
        "$defs",
        "$id",
        "$ref",
        "$schema",
        "title",
        "description",
        "type",
        "enum",
        "const",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "minItems",
        "uniqueItems",
        "minLength",
        "pattern",
        "format",
        "minimum",
        "maximum",
        "allOf",
        "oneOf",
        "if",
        "then",
        "else",
    }

    def check(definition: JsonObject) -> None:
        unsupported = sorted(definition.keys() - supported)
        if unsupported:
            raise ValueError(f"unsupported analysis schema keywords: {unsupported}")
        if definition.get("format") not in (None, "date"):
            raise ValueError(
                f"unsupported analysis schema format: {definition['format']}"
            )
        for field in ("properties", "$defs"):
            for child in (as_object(definition.get(field)) or {}).values():
                check(cast(JsonObject, child))
        for field in ("items", "if", "then", "else"):
            child = as_object(definition.get(field))
            if child is not None:
                check(child)
        for field in ("allOf", "oneOf"):
            for child in as_object_list(definition.get(field)) or []:
                check(child)

    check(schema)
    return schema


def schema_field_errors(document: JsonObject) -> list[str]:
    """Enforce the bundled schema before deriving semantic relationships."""
    schema = analysis_schema()
    definitions = cast(JsonObject, schema["$defs"])
    json_types = {
        "object": (dict,),
        "array": (list,),
        "string": (str,),
        "boolean": (bool,),
        "integer": (int,),
        "number": (int, float),
        "null": (type(None),),
    }

    def visit(value: object, definition: JsonObject, path: str) -> list[str]:
        errors: list[str] = []
        reference = definition.get("$ref")
        if isinstance(reference, str):
            errors.extend(
                visit(
                    value,
                    cast(JsonObject, definitions[reference.removeprefix("#/$defs/")]),
                    path,
                )
            )
        expected_type = definition.get("type")
        if (
            isinstance(expected_type, str)
            and type(value) not in json_types[expected_type]
        ):
            errors.append(f"{path}: must be {expected_type}")
            return errors
        choices = definition.get("enum")
        if isinstance(choices, list) and not any(
            type(value) is type(choice) and value == choice for choice in choices
        ):
            errors.append(f"{path}: must be one of {choices}")
            return errors
        if "const" in definition and (
            type(value) is not type(definition["const"]) or value != definition["const"]
        ):
            errors.append(f"{path}: must equal {definition['const']!r}")
        if isinstance(value, str):
            minimum_length = definition.get("minLength")
            if isinstance(minimum_length, int) and len(value) < minimum_length:
                errors.append(f"{path}: must have at least {minimum_length} characters")
            pattern = definition.get("pattern")
            if isinstance(pattern, str) and re.search(pattern, value) is None:
                errors.append(f"{path}: must match pattern {pattern!r}")
            if definition.get("format") == "date":
                try:
                    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value) is None:
                        raise ValueError("not an ISO date")
                    date.fromisoformat(value)
                except ValueError:
                    errors.append(
                        f"{path}: must be a real calendar date in YYYY-MM-DD format"
                    )
        if type(value) in (int, float):
            number = cast(int | float, value)
            if isinstance(number, float) and not math.isfinite(number):
                errors.append(f"{path}: must be finite")
            for keyword in ("minimum", "maximum"):
                limit = definition.get(keyword)
                if isinstance(limit, (int, float)) and (
                    number < limit if keyword == "minimum" else number > limit
                ):
                    errors.append(f"{path}: violates {keyword} {limit}")
        mapping = as_object(value)
        if mapping is not None:
            properties = as_object(definition.get("properties")) or {}
            required = as_string_list(definition.get("required")) or []
            missing = sorted(set(required) - mapping.keys())
            if path and missing:
                errors.append(f"{path}: missing required fields: {missing}")
            unknown = sorted(mapping.keys() - properties.keys())
            if path and definition.get("additionalProperties") is False and unknown:
                errors.append(f"{path}: unknown fields: {unknown}")
            for name in sorted(mapping.keys() & properties.keys()):
                child = as_object(properties[name])
                if child is not None:
                    errors.extend(
                        visit(mapping[name], child, f"{path}.{name}" if path else name)
                    )
        elif isinstance(value, list):
            minimum_items = definition.get("minItems")
            if isinstance(minimum_items, int) and len(value) < minimum_items:
                errors.append(f"{path}: must have at least {minimum_items} items")
            if definition.get("uniqueItems") is True and any(
                item in value[:index] for index, item in enumerate(value)
            ):
                errors.append(f"{path}: items must be unique")
            item_schema = as_object(definition.get("items"))
            if item_schema is not None:
                for index, item in enumerate(cast(list[object], value)):
                    errors.extend(visit(item, item_schema, f"{path}[{index}]"))
        for constraint in as_object_list(definition.get("allOf")) or []:
            errors.extend(visit(value, constraint, path))
        alternatives = as_object_list(definition.get("oneOf"))
        if (
            alternatives is not None
            and sum(not visit(value, alternative, path) for alternative in alternatives)
            != 1
        ):
            errors.append(f"{path}: must match exactly one alternative: {alternatives}")
        condition = as_object(definition.get("if"))
        if condition is not None:
            branch = "else" if visit(value, condition, path) else "then"
            consequence = as_object(definition.get(branch))
            if consequence is not None:
                errors.extend(visit(value, consequence, path))
        return errors

    return visit(document, schema, "")


def display_id(item: JsonObject) -> str:
    """Return a diagram label ID without changing the stable reference ID."""
    return str(item.get("displayId", item["id"]))


def uses_name_labels(document: JsonObject) -> bool:
    """Report whether diagrams label objects by name alone instead of ``ID: Name``."""
    return document.get("labelStyle") == "name"


def label_errors(document: JsonObject) -> list[str]:
    """A name-labelled diagram shows nothing else, so a name must identify one object."""
    if not uses_name_labels(document):
        return []
    errors: list[str] = []
    elements = {
        str(item.get("id")): item
        for item in as_object_list(document.get("elements")) or []
    }
    owners: dict[tuple[str, str, str], object] = {}
    for kind in ("boundaries", "elements", "flows"):
        for item in as_object_list(document.get(kind)) or []:
            identifier = item.get("id")
            if "displayId" in item:
                errors.append(
                    f'{kind}.{identifier}: displayId is not used when labelStyle is "name"'
                )
            name = item.get("name")
            if not isinstance(name, str):
                continue
            page = (
                elements.get(str(item.get("sourceId")), {}) if kind == "flows" else item
            )
            key = (kind, str(page.get("pageId")), " ".join(name.split()).casefold())
            first = owners.setdefault(key, identifier)
            if first != identifier:
                errors.append(
                    f"{kind}.{identifier}: name {name!r} is already used by {first} on "
                    'the same page; labelStyle "name" needs a distinct name for each'
                )
    return errors


def page_errors(document: JsonObject) -> list[str]:
    """Validate page membership without changing topology or choosing a default page."""
    errors: list[str] = []
    pages = as_object_list(document.get("pages")) or []
    boundaries = as_object_list(document.get("boundaries")) or []
    elements = as_object_list(document.get("elements")) or []
    flows = as_object_list(document.get("flows")) or []
    if "pages" in document and not pages:
        errors.append("pages must be a non-empty array of page objects")
    page_ids: set[str] = set()
    names: set[str] = set()
    for page in pages:
        identifier, name = page.get("id"), page.get("name")
        if (
            not isinstance(identifier, str)
            or re.fullmatch(r"PG[0-9]+", identifier) is None
        ):
            errors.append(f"invalid page id: {identifier!r}; use PG1, PG2, ...")
        elif identifier in page_ids:
            errors.append(f"duplicate page id: {identifier}")
        else:
            page_ids.add(identifier)
        if not isinstance(name, str) or not name.strip():
            errors.append(f"page {identifier}: name must be a non-empty string")
        elif name in names:
            errors.append(f"duplicate page name: {name!r}")
        else:
            names.add(name)
    numbered_pages: dict[tuple[str, str], list[JsonObject]] = {}
    for kind, items in (("boundaries", boundaries), ("elements", elements)):
        for item in items:
            page_id = item.get("pageId")
            if pages and (not isinstance(page_id, str) or page_id not in page_ids):
                errors.append(
                    f"{kind}.{item.get('id')}: pageId must name a declared page"
                )
            elif not pages and "pageId" in item:
                errors.append(
                    f"{kind}.{item.get('id')}: pageId requires a pages declaration"
                )
            if "displayId" in item and not pages:
                errors.append(
                    f"{kind}.{item.get('id')}: displayId requires a pages declaration"
                )
            prefix = re.sub(r"[0-9]+$", "", str(item.get("id", "")))
            numbered_pages.setdefault((str(page_id), prefix), []).append(item)
    boundary_index = {str(item.get("id")): item for item in boundaries}
    element_index = {str(item.get("id")): item for item in elements}
    parents = {
        key: str(item["parentId"])
        for key, item in boundary_index.items()
        if item.get("parentId")
    }
    checked: set[str] = set()
    for boundary_id in parents:
        chain: set[str] = set()
        current = boundary_id
        while current in parents and current not in checked:
            if current in chain:
                errors.append(f"boundaries.{current}: cyclic parent hierarchy")
                break
            chain.add(current)
            current = parents[current]
        checked.update(chain)
    for boundary in boundaries:
        parent = boundary_index.get(str(boundary.get("parentId")))
        if parent and parent.get("pageId") != boundary.get("pageId"):
            errors.append(
                f"boundaries.{boundary.get('id')}: parent boundary is on another page"
            )
    for element in elements:
        memberships = as_string_list(element.get("boundaryIds")) or []
        for index, boundary_id in enumerate(memberships):
            parent_id = parents.get(boundary_id)
            if parent_id and parent_id not in memberships[index + 1 :]:
                errors.append(
                    f"elements.{element.get('id')}: boundaryIds must include parent "
                    f"{parent_id} after {boundary_id} (innermost first)"
                )
            member_boundary = boundary_index.get(boundary_id)
            if member_boundary and member_boundary.get("pageId") != element.get(
                "pageId"
            ):
                errors.append(
                    f"elements.{element.get('id')}: boundary {boundary_id} is on another page"
                )
    for flow in flows:
        if "displayId" in flow and not pages:
            errors.append(
                f"flows.{flow.get('id')}: displayId requires a pages declaration"
            )
        source = element_index.get(str(flow.get("sourceId")))
        target = element_index.get(str(flow.get("targetId")))
        if source is None or target is None:
            errors.append(
                f"flows.{flow.get('id')}: sourceId and targetId must name declared elements"
            )
            continue
        if source and target and source.get("pageId") != target.get("pageId"):
            errors.append(
                f"flows.{flow.get('id')}: endpoints are on different pages; "
                "tmforge connectors must stay on one page"
            )
        numbered_pages.setdefault((str(source.get("pageId")), "F"), []).append(flow)
    for (page_id, prefix), items in numbered_pages.items():
        if not any("displayId" in item for item in items):
            continue
        identifiers = [item.get("displayId") for item in items]
        expected = {f"{prefix}{index}" for index in range(1, len(items) + 1)}
        if any(not isinstance(identifier, str) for identifier in identifiers) or {
            identifier for identifier in identifiers if isinstance(identifier, str)
        } != expected:
            kind = {"F": "flow", "TB": "boundary"}.get(prefix, f"{prefix} element")
            errors.append(
                f"page {page_id}: displayId values must number every {kind} "
                f"exactly once from {prefix}1 to {prefix}{len(items)}"
            )
    return errors


def page_views(document: JsonObject) -> list[tuple[JsonObject, JsonObject]]:
    """Return ordered page-local views, or the whole ledger for a single diagram."""
    errors = page_errors(document)
    if errors:
        raise ValueError("; ".join(errors))
    pages = as_object_list(document.get("pages")) or []
    if not pages:
        return [({}, document)]
    views: list[tuple[JsonObject, JsonObject]] = []
    for page in pages:
        view = dict(document)
        view.pop("pages", None)
        for kind in ("boundaries", "elements"):
            view[kind] = [
                item
                for item in as_object_list(document.get(kind)) or []
                if item.get("pageId") == page["id"]
            ]
        element_ids = {
            str(item["id"]) for item in as_object_list(view["elements"]) or []
        }
        view["flows"] = [
            flow
            for flow in as_object_list(document.get("flows")) or []
            if flow.get("sourceId") in element_ids
            and flow.get("targetId") in element_ids
        ]
        views.append((page, view))
    return views


def validate_document(document: object) -> list[str]:
    """Return all deterministic contract violations in a ledger."""
    errors: list[str] = []

    def error(message: str) -> None:
        errors.append(message)

    root = as_object(document)
    if root is None:
        return ["top level must be a JSON object"]

    schema = analysis_schema()
    missing = sorted(set(as_string_list(schema["required"]) or []) - root.keys())
    unknown = sorted(root.keys() - (as_object(schema["properties"]) or {}).keys())
    if missing:
        error(f"missing top-level fields: {missing}")
    if unknown:
        error(f"unknown top-level fields: {unknown}")
    errors.extend(schema_field_errors(root))
    if errors:
        return errors
    page_problems = page_errors(root)
    errors.extend(page_problems)
    errors.extend(label_errors(root))
    if root.get("schemaVersion") != 1:
        error("schemaVersion must be 1")

    scope = as_object(root.get("scope"))
    if scope is None:
        error("scope must be an object")
        scope = {}
    scope_name = scope.get("name")
    if not isinstance(scope_name, str) or not scope_name.strip():
        error("scope.name must be a non-empty string")
    scope_slug = scope.get("slug")
    if not isinstance(scope_slug, str) or SCOPE_SLUG_RE.fullmatch(scope_slug) is None:
        error("scope.slug must be lowercase kebab-case")

    if scope.get("lifecycle") not in LIFECYCLES:
        error(f"scope.lifecycle must be one of {sorted(LIFECYCLES)}")
    if scope.get("lifecycle") == "verified":
        baseline = as_object(scope.get("baseline"))
        if baseline is None or not baseline.get("revision"):
            error("verified lifecycle requires baseline.revision")

    exclusions = as_string_list(scope.get("exclusions"))
    if exclusions is None:
        error("scope.exclusions must be a string array")

    scope_inputs = as_object_list(scope.get("inputs"))
    if not scope_inputs:
        error("scope.inputs must be a non-empty array of objects")
        scope_inputs = []
    scope_input_ids: list[str] = []
    seen_scope_input_ids: set[str] = set()
    primary_scope_inputs = 0
    scope_input_evidence: list[tuple[str, list[str]]] = []
    for position, scope_input in enumerate(scope_inputs):
        owner = f"scope.inputs[{position}]"
        input_id = scope_input.get("id")
        if (
            not isinstance(input_id, str)
            or SCOPE_INPUT_ID_RE.fullmatch(input_id) is None
        ):
            error(f"{owner}.id is invalid: {input_id!r}")
        else:
            if input_id in seen_scope_input_ids:
                error(f"duplicate scope input id: {input_id}")
            seen_scope_input_ids.add(input_id)
            scope_input_ids.append(input_id)
            owner = f"scope.inputs.{input_id}"

        kind = scope_input.get("kind")
        role = scope_input.get("role")
        status = scope_input.get("status")
        if kind not in SCOPE_INPUT_KINDS:
            error(f"{owner}: invalid kind {kind!r}")
        if role not in SCOPE_INPUT_ROLES:
            error(f"{owner}: invalid role {role!r}")
        elif role == "primary":
            primary_scope_inputs += 1
        if status not in SCOPE_INPUT_STATUSES:
            error(f"{owner}: invalid status {status!r}")
        for field in ("reference", "rationale"):
            value = scope_input.get(field)
            if not isinstance(value, str) or not value.strip():
                error(f"{owner}: {field} must be non-empty")

        evidence_ids_value = scope_input.get("evidenceIds")
        evidence_ids = (
            as_string_list(evidence_ids_value) if evidence_ids_value is not None else []
        )
        if evidence_ids is None:
            error(f"{owner}: evidenceIds must be a string array")
            evidence_ids = []
        elif len(evidence_ids) != len(set(evidence_ids)):
            error(f"{owner}: evidenceIds contains duplicates")
        if (
            kind != "user-request"
            and role != "excluded"
            and status == "resolved"
            and not evidence_ids
        ):
            error(f"{owner}: resolved non-user scope input requires evidenceIds")
        scope_input_evidence.append((owner, evidence_ids))

    if scope_input_ids != sorted(scope_input_ids, key=natural_key):
        error("scope.inputs must be sorted by natural id order")
    if primary_scope_inputs < 1:
        error("scope.inputs must contain at least one primary input")

    ownership = as_object(scope.get("ownershipDecision"))
    if ownership is None:
        error("scope.ownershipDecision must be an object")
        ownership = {}
    action = ownership.get("action")
    if action not in OWNERSHIP_ACTIONS:
        error(
            f"scope.ownershipDecision.action must be one of {sorted(OWNERSHIP_ACTIONS)}"
        )
    rationale = ownership.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        error("scope.ownershipDecision.rationale must be non-empty")
    model_reference = ownership.get("modelReference")
    if action in {"verify-only", "update", "append", "replace"} and (
        not isinstance(model_reference, str) or not model_reference.strip()
    ):
        error(f"scope.ownershipDecision action {action!r} requires modelReference")

    collections: dict[str, list[JsonObject]] = {}
    for name in ID_PATTERNS:
        values = as_object_list(root[name])
        if values is None:
            error(f"{name} must be an array of objects")
            values = []
        collections[name] = values

    coverage = as_object_list(root.get("coverage"))
    if coverage is None:
        error("coverage must be an array of objects")
        coverage = []
    collections["coverage"] = coverage

    threats = as_object_list(root.get("threats"))
    if threats is None:
        error("threats must be an array of objects")
        threats = []
    collections["threats"] = threats

    def index_collection(name: str) -> dict[str, JsonObject]:
        index: dict[str, JsonObject] = {}
        ids: list[str] = []
        pattern = ID_PATTERNS[name]
        for position, item in enumerate(collections[name]):
            item_id = item.get("id")
            if not isinstance(item_id, str) or pattern.fullmatch(item_id) is None:
                error(f"{name}[{position}].id is invalid: {item_id!r}")
                continue
            if item_id in index:
                error(f"duplicate {name} id: {item_id}")
            index[item_id] = item
            ids.append(item_id)
            label = item.get("name")
            if name in {"boundaries", "elements", "flows"} and isinstance(label, str):
                if any(
                    re.match(rf"^{re.escape(identifier)}(?:\s|:|$)", label.strip())
                    for identifier in {item_id, display_id(item)}
                ):
                    error(
                        f"{name}.{item_id}.name: use the bare phrase without an ID; "
                        + (
                            "name labels show no ID"
                            if uses_name_labels(root)
                            else "renderers add the display ID to the diagram name"
                        )
                    )
        if ids != sorted(ids, key=natural_key):
            error(f"{name} must be sorted by natural id order")
        return index

    evidence = index_collection("evidence")
    boundaries = index_collection("boundaries")
    elements = index_collection("elements")
    flows = index_collection("flows")
    assets = index_collection("assets")
    threat_actors = index_collection("threatActors")
    assumptions = index_collection("assumptions")
    guarantees = index_collection("guarantees")

    for evidence_id, evidence_item in evidence.items():
        evidence_type = evidence_item.get("type")
        if evidence_type not in EVIDENCE_TYPES:
            error(f"evidence.{evidence_id}: invalid type {evidence_type!r}")

    for owner, evidence_ids in scope_input_evidence:
        missing_ids = sorted(
            evidence_id for evidence_id in evidence_ids if evidence_id not in evidence
        )
        if missing_ids:
            error(f"{owner}: unknown evidence ids {missing_ids}")

    def check_unknown(owner: str, item: JsonObject) -> None:
        unknown_id = str(item.get("unknownId"))
        gap = assumptions.get(unknown_id, {})
        if gap.get("kind") != "unknown" or not all(
            str(gap.get(field, "")).strip() for field in ("text", "evidenceNeeded")
        ):
            error(
                f"{owner}: unknownId {unknown_id} must reference an unknown "
                "with a question and the evidence needed"
            )

    for entry in scope_inputs:
        if "unknownId" in entry:
            owner = f"scope.inputs.{entry['id']}"
            if entry["status"] != "unavailable":
                error(f"{owner}: only unavailable inputs can reference an unknown")
            check_unknown(owner, entry)

    threat_index: dict[str, JsonObject] = {}
    threat_ids: list[str] = []
    for position, threat in enumerate(threats):
        threat_id = threat.get("id")
        if not isinstance(threat_id, str):
            error(f"threats[{position}].id is invalid: {threat_id!r}")
            continue
        match = THREAT_ID_RE.fullmatch(threat_id)
        if match is None:
            error(f"threats[{position}].id is invalid: {threat_id!r}")
            continue
        if threat_id in threat_index:
            error(f"duplicate threat id: {threat_id}")
        threat_index[threat_id] = threat
        threat_ids.append(threat_id)
        if threat.get("area") != match.group(1):
            error(f"{threat_id}: area does not match the id prefix")
        if threat.get("category") != match.group(2):
            error(f"{threat_id}: category does not match the id category")
        if threat.get("origin") not in ORIGINS:
            error(f"{threat_id}: invalid origin {threat.get('origin')!r}")
        if threat.get("findingType") not in FINDING_TYPES:
            error(f"{threat_id}: invalid findingType {threat.get('findingType')!r}")
    if threat_ids != sorted(threat_ids, key=natural_key):
        error("threats must be sorted by natural id order")

    def check_evidence_ids(owner: str, item: JsonObject) -> None:
        evidence_ids = as_string_list(item.get("evidenceIds"))
        if not evidence_ids:
            error(f"{owner}: evidenceIds must be a non-empty string array")
            return
        if len(evidence_ids) != len(set(evidence_ids)):
            error(f"{owner}: evidenceIds contains duplicates")
        missing_ids = sorted(
            evidence_id for evidence_id in evidence_ids if evidence_id not in evidence
        )
        if missing_ids:
            error(f"{owner}: unknown evidence ids {missing_ids}")

    for name, index in (
        ("boundaries", boundaries),
        ("elements", elements),
        ("flows", flows),
        ("assets", assets),
        ("threatActors", threat_actors),
        ("threats", threat_index),
    ):
        for item_id, item in index.items():
            check_evidence_ids(f"{name}.{item_id}", item)

    architecture = boundaries | elements | flows

    def check_source_targets(owner: str, item: JsonObject) -> set[str]:
        check_evidence_ids(owner, item)
        if all(
            evidence.get(ref, {}).get("type") == "assumption"
            for ref in as_string_list(item.get("evidenceIds")) or []
        ):
            error(f"{owner}: assumptions alone do not establish a source claim")
        targets = set(as_string_list(item.get("targetIds")) or [])
        missing = sorted(targets - architecture.keys(), key=natural_key)
        if missing:
            error(f"{owner}: unknown architecture targets {missing}")
        return targets

    mapped: set[str] = set()
    for position, item in enumerate(as_object_list(root["inventory"]) or []):
        owner = f"inventory[{position}]"
        mapped.update(check_source_targets(owner, item))
        if "unknownId" in item:
            check_unknown(owner, item)
    unmapped = sorted(
        (
            key
            for key, item in architecture.items()
            if key not in mapped and (key in boundaries or item.get("material"))
        ),
        key=natural_key,
    )
    if unmapped:
        error(f"inventory: missing mappings for material architecture {unmapped}")

    for guarantee_id, guarantee in guarantees.items():
        owner = f"guarantees.{guarantee_id}"
        check_source_targets(owner, guarantee)
        for problem in guarantee_mapping_errors(guarantee, threat_index):
            error(f"{owner}: {problem}")

    paths = as_object_list(root["workflowPaths"]) or []
    path_names = [path.get("name") for path in paths]
    for path_index, path in enumerate(paths):
        owner = f"workflowPaths[{path_index}]"
        check_evidence_ids(owner, path)
        if all(
            evidence.get(ref, {}).get("type") == "assumption"
            for ref in as_string_list(path.get("evidenceIds")) or []
        ):
            error(f"{owner}: assumptions alone do not establish handoff order")
        previous = None
        flow_ids = as_string_list(path.get("flowIds")) or []
        for step, flow_id in enumerate(flow_ids):
            flow = flows.get(flow_id)
            if flow is None:
                error(f"{owner}.flowIds[{step}]: unknown flow {flow_id}")
            elif previous is not None and previous["targetId"] != flow["sourceId"]:
                error(
                    f"{owner}.flowIds[{step}]: {previous['id']} ends at {previous['targetId']}, "
                    f"but {flow_id} starts at {flow['sourceId']}"
                )
            previous = flow

        operations = as_object_list(path.get("operations"))
        if operations is not None and len(operations) != len(flow_ids):
            error(
                f"{owner}.operations: describe each of the {len(flow_ids)} steps in "
                "flowIds once, in the same order"
            )
        for step, operation in enumerate(operations or []):
            step_owner = f"{owner}.operations[{step}]"
            if step < len(flow_ids) and operation.get("flowId") != flow_ids[step]:
                error(
                    f"{step_owner}: names {operation.get('flowId')} but step "
                    f"{step + 1} of flowIds is {flow_ids[step]}"
                )
            check_evidence_ids(step_owner, operation)
            if all(
                evidence.get(ref, {}).get("type") == "assumption"
                for ref in as_string_list(operation.get("evidenceIds")) or []
            ):
                error(f"{step_owner}: assumptions alone do not establish an operation")

        destinations: set[str] = set()
        for link_index, link in enumerate(as_object_list(path.get("links")) or []):
            link_owner = f"{owner}.links[{link_index}]"
            destination = str(link.get("path", ""))
            if destination == path.get("name") or path_names.count(destination) != 1:
                error(f"{link_owner}: destination must name exactly one other workflow")
            if destination in destinations:
                error(f"{link_owner}: duplicate workflow destination {destination}")
            destinations.add(destination)
            check_evidence_ids(link_owner, link)
            if all(
                evidence.get(ref, {}).get("type") == "assumption"
                for ref in as_string_list(link.get("evidenceIds")) or []
            ):
                error(
                    f"{link_owner}: assumptions alone do not establish a workflow link"
                )

    for boundary_id, boundary in boundaries.items():
        axis = boundary.get("axis")
        if axis not in BOUNDARY_AXES:
            error(
                f"boundaries.{boundary_id}: axis must be one of {sorted(BOUNDARY_AXES)}, "
                f"got {axis!r}. A boundary must declare what kind of trust change it "
                f"represents so membership and nesting stay consistent."
            )
        parent_id = boundary.get("parentId")
        if parent_id is not None and parent_id not in boundaries:
            error(f"boundaries.{boundary_id}: unknown parentId {parent_id!r}")
        if parent_id == boundary_id:
            error(f"boundaries.{boundary_id}: cannot be its own parent")
        # Nesting asserts containment. Containment across different axes is a claim the
        # deployment usually cannot enforce, so only same-axis nesting is permitted.
        if parent_id is not None and parent_id in boundaries and axis in BOUNDARY_AXES:
            parent_axis = boundaries[parent_id].get("axis")
            if parent_axis != axis:
                error(
                    f"boundaries.{boundary_id}: parentId {parent_id!r} has axis "
                    f"{parent_axis!r} but this boundary has axis {axis!r}. Nesting is "
                    f"permitted only within one axis where containment is enforced by a "
                    f"verified control; record the relationship as multiple boundaryIds "
                    f"on the member elements instead."
                )

    boundary_members: dict[str, list[str]] = {bid: [] for bid in boundaries}

    for element_id, element in elements.items():
        boundary_ids = as_string_list(element.get("boundaryIds"))
        if boundary_ids is None:
            error(f"elements.{element_id}: boundaryIds must be a string array")
            continue
        unknown_ids = sorted(item for item in boundary_ids if item not in boundaries)
        if unknown_ids:
            error(f"elements.{element_id}: unknown boundary ids {unknown_ids}")
        for boundary_id in boundary_ids:
            if boundary_id in boundary_members:
                boundary_members[boundary_id].append(element_id)
        check_placement_evidence(element_id, element, evidence, error)

    for boundary_id in sorted(boundary_members, key=natural_key):
        if not boundary_members[boundary_id]:
            error(
                f"boundaries.{boundary_id}: has no member elements. An empty boundary "
                f"renders as an empty region and usually means elements were assigned on "
                f"a different axis than the one this boundary declares."
            )

    for _, view in [] if page_problems else page_views(root):
        try:
            undrawn = boundary_projection(
                as_object_list(view.get("boundaries")) or [],
                as_object_list(view.get("elements")) or [],
            )[2]
        except ValueError:
            continue  # the cyclic hierarchy is already reported
        for boundary_id in sorted(undrawn, key=natural_key):
            if len(undrawn[boundary_id]) == len(boundary_members.get(boundary_id, [])):
                error(
                    f"boundaries.{boundary_id}: no member can be drawn inside it. Each "
                    f"member lists first another boundary that shares only some of "
                    f"{boundary_id}'s members, so the diagram would show an empty "
                    f"region. List {boundary_id} first in boundaryIds on at least one "
                    f"member."
                )

    for flow_id, flow in flows.items():
        if flow.get("sourceId") not in elements:
            error(f"flows.{flow_id}: unknown sourceId {flow.get('sourceId')!r}")
        if flow.get("targetId") not in elements:
            error(f"flows.{flow_id}: unknown targetId {flow.get('targetId')!r}")
        asset_ids = as_string_list(flow.get("assetIds"))
        if asset_ids is None:
            error(f"flows.{flow_id}: assetIds must be a string array")
            continue
        unknown_ids = sorted(item for item in asset_ids if item not in assets)
        if unknown_ids:
            error(f"flows.{flow_id}: unknown asset ids {unknown_ids}")

    check_crossing_consistency(flows, elements, evidence, error)
    check_producer_provenance(elements, flows, error)

    for actor_id, actor in threat_actors.items():
        for field in ("name", "motivation"):
            value = actor.get(field)
            if not isinstance(value, str) or not value.strip():
                error(f"threatActors.{actor_id}: {field} must be non-empty")
        capability = actor.get("capability")
        if capability not in THREAT_ACTOR_CAPABILITIES:
            error(f"threatActors.{actor_id}: invalid capability {capability!r}")
        access = as_string_list(actor.get("access"))
        if not access:
            error(f"threatActors.{actor_id}: access must be a non-empty string array")
        else:
            if len(access) != len(set(access)):
                error(f"threatActors.{actor_id}: access contains duplicates")
            invalid_access = sorted(set(access) - THREAT_ACTOR_ACCESS)
            if invalid_access:
                error(
                    f"threatActors.{actor_id}: invalid access values {invalid_access}"
                )
        target_asset_ids = as_string_list(actor.get("targetAssetIds"))
        if not target_asset_ids:
            error(
                f"threatActors.{actor_id}: targetAssetIds must be a non-empty "
                "string array"
            )
        else:
            unknown_ids = sorted(
                asset_id for asset_id in target_asset_ids if asset_id not in assets
            )
            if unknown_ids:
                error(f"threatActors.{actor_id}: unknown asset ids {unknown_ids}")

    valid_targets = set(elements) | set(flows)
    for threat_id, threat in threat_index.items():
        target_ids = as_string_list(threat.get("targetIds"))
        if not target_ids:
            error(f"{threat_id}: targetIds must be a non-empty string array")
            target_ids = []
        unknown_targets = sorted(
            item for item in target_ids if item not in valid_targets
        )
        if unknown_targets:
            error(f"{threat_id}: unknown target ids {unknown_targets}")

        asset_ids = as_string_list(threat.get("assetIds"))
        if asset_ids is None:
            error(f"{threat_id}: assetIds must be a string array")
        else:
            unknown_ids = sorted(item for item in asset_ids if item not in assets)
            if unknown_ids:
                error(f"{threat_id}: unknown asset ids {unknown_ids}")

        likelihood = threat.get("likelihood")
        impact = threat.get("impact")
        if not isinstance(likelihood, int) or not 1 <= likelihood <= 5:
            error(f"{threat_id}: likelihood must be an integer from 1 to 5")
        if not isinstance(impact, int) or not 1 <= impact <= 5:
            error(f"{threat_id}: impact must be an integer from 1 to 5")
        if isinstance(likelihood, int) and isinstance(impact, int):
            expected_score = likelihood * impact
            if threat.get("score") != expected_score:
                error(f"{threat_id}: score must equal {expected_score}")
            expected_level = risk_level(expected_score)
            if threat.get("level") != expected_level:
                error(f"{threat_id}: level must be {expected_level!r}")
        if threat.get("status") not in STATUSES:
            error(f"{threat_id}: invalid status {threat.get('status')!r}")
        confidence = threat.get("confidence")
        if not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
            error(f"{threat_id}: confidence must be between 0 and 1")

        controls = as_object_list(threat.get("currentControls"))
        if controls is None:
            error(f"{threat_id}: currentControls must be an array of objects")
        else:
            for control_index, control in enumerate(controls):
                control_owner = f"{threat_id}.currentControls[{control_index}]"
                check_evidence_ids(control_owner, control)
                description = control.get("description")
                if not isinstance(description, str) or not description.strip():
                    error(f"{control_owner}: description must be non-empty")
                implementation_status = control.get("implementationStatus")
                if implementation_status not in CONTROL_STATUSES:
                    error(
                        f"{control_owner}: invalid implementationStatus "
                        f"{implementation_status!r}"
                    )
                gap = control.get("gap")
                if implementation_status in {"partial", "unknown"} and (
                    not isinstance(gap, str) or not gap.strip()
                ):
                    error(
                        f"{control_owner}: {implementation_status} control requires gap"
                    )
                control_evidence_types = [
                    evidence[evidence_id].get("type")
                    for evidence_id in as_string_list(control.get("evidenceIds")) or []
                    if evidence_id in evidence
                ]
                if (
                    implementation_status == "implemented"
                    and control_evidence_types
                    and INTENT_EVIDENCE_TYPES.issuperset(control_evidence_types)
                ):
                    error(
                        f"{control_owner}: implemented control cites only documentation, "
                        "change records or assumptions; cite evidence that it operates, "
                        "or mark it partial or unknown and state the gap"
                    )
        for field in (
            "mitigation",
            "mitigationOwner",
            "mitigationLocation",
            "verification",
        ):
            value = threat.get(field)
            if not isinstance(value, str) or not value.strip():
                error(f"{threat_id}: {field} must be non-empty")

        if threat.get("findingType") == "implementation-defect":
            threat_evidence_ids = as_string_list(threat.get("evidenceIds")) or []
            evidence_types = {
                evidence[evidence_id].get("type")
                for evidence_id in threat_evidence_ids
                if evidence_id in evidence
            }
            if not evidence_types.intersection(IMPLEMENTATION_EVIDENCE_TYPES):
                error(
                    f"{threat_id}: implementation-defect requires implementation "
                    "or runtime evidence"
                )

        check_triage(threat_id, threat, evidence, set(threat_index), error)
        check_status(threat_id, threat, evidence, error)

    if coverage != ordered_coverage(coverage):
        error("coverage must be sorted by natural target id and STRIDE order")

    required_targets = coverage_targets(root)

    seen_cells: set[tuple[str, str]] = set()
    open_categories: dict[str, set[str]] = {}
    for position, cell in enumerate(coverage):
        target_id = cell.get("targetId")
        category = cell.get("category")
        owner = f"coverage[{position}]({target_id},{category})"
        if not isinstance(target_id, str):
            error(f"{owner}: targetId must be a string")
            continue
        if not isinstance(category, str) or category not in CATEGORIES:
            error(f"{owner}: invalid category")
            continue
        if target_id not in required_targets:
            error(f"{owner}: target is not a required material coverage target")

        key = (target_id, category)
        if key in seen_cells:
            error(f"{owner}: duplicate coverage cell")
        seen_cells.add(key)

        disposition = cell.get("disposition")
        threat_refs = as_string_list(cell.get("threatIds"))
        if threat_refs is None:
            error(f"{owner}: threatIds must be a string array")
            threat_refs = []
        if disposition == "applicable" and not threat_refs:
            error(f"{owner}: applicable coverage requires a threat id")
        elif disposition in {"not-applicable", "unresolved"} and threat_refs:
            error(f"{owner}: {disposition} coverage cannot reference threats")
        elif disposition not in {"applicable", "not-applicable", "unresolved"}:
            error(f"{owner}: invalid disposition {disposition!r}")
        if disposition == "unresolved":
            check_unknown(owner, cell)
            open_categories.setdefault(str(cell.get("unknownId")), set()).add(category)
            restated = sorted({"rationale", "evidenceIds"} & cell.keys())
            if restated:
                error(
                    f"{owner}: remove {restated}; an unresolved cell holds only its "
                    f"unknownId, and {cell.get('unknownId')} states the question, what "
                    "raised it and what the answer decides once"
                )
            if scope.get("lifecycle") == "verified":
                error(f"{owner}: verified lifecycle cannot have unresolved coverage")
            continue
        if "unknownId" in cell:
            error(f"{owner}: only unresolved coverage can reference an unknown")
        check_evidence_ids(owner, cell)
        rationale = cell.get("rationale")
        if not isinstance(rationale, str) or not rationale.strip():
            error(f"{owner}: rationale must be non-empty")

        for threat_ref in threat_refs:
            referenced_threat = threat_index.get(threat_ref)
            if referenced_threat is None:
                error(f"{owner}: unknown threat id {threat_ref!r}")
                continue
            if referenced_threat.get("category") != category:
                error(f"{owner}: {threat_ref} has a different category")
            target_ids = as_string_list(referenced_threat.get("targetIds")) or []
            if target_id not in target_ids:
                error(f"{owner}: {threat_ref} does not include target {target_id}")

    required_cells = {
        (target_id, category)
        for target_id in required_targets
        for category in CATEGORIES
    }
    missing_cells = sorted(
        required_cells - seen_cells,
        key=lambda item: (natural_key(item[0]), CATEGORY_ORDER[item[1]]),
    )
    if missing_cells:
        error(f"missing required coverage cells: {missing_cells}")

    check_coverage_threat_agreement(coverage, threat_index, error)

    for assumption_id, assumption in assumptions.items():
        owner = f"assumptions.{assumption_id}"
        if "evidenceIds" in assumption:
            check_evidence_ids(owner, assumption)
        decides = as_object(assumption.get("decides")) or {}
        held = open_categories.get(assumption_id, set())
        if held and "evidenceIds" not in assumption:
            error(
                f"{owner}: cite in evidenceIds what raised this question; unresolved "
                "coverage depends on it"
            )
        missing_decisions = [key for key in CATEGORIES if key in held - decides.keys()]
        if missing_decisions:
            error(
                f"{owner}: decides must say what the answer settles for "
                f"{missing_decisions}; unresolved cells in those categories reference it"
            )
        unused = [key for key in CATEGORIES if key in decides.keys() - held]
        if unused:
            error(
                f"{owner}: decides names {unused}, but no unresolved cell in those "
                "categories references this unknown"
            )

    expected_counts = risk_counts(threat_index.values())
    summary = as_object(root.get("summary"))
    actual_counts = summary.get("riskCounts") if summary is not None else None
    if actual_counts != expected_counts:
        error(
            f"summary.riskCounts must equal canonical threat counts {expected_counts}"
        )

    return errors


def source_citation_errors(document: JsonObject, roots: list[Path]) -> list[str]:
    """Report source evidence whose cited path exists under none of the roots.

    Only ``source`` evidence is checked, because that type always names a file at the
    recorded revision. A URL or absolute path cannot be resolved against a repository
    root and is skipped. This proves the citation exists, not that it supports the claim.
    """
    resolved_roots = [root.resolve() for root in roots]
    errors: list[str] = []
    for item in as_object_list(document.get("evidence")) or []:
        reference = item.get("reference")
        if item.get("type") != "source" or not isinstance(reference, str):
            continue
        relative = SOURCE_LINE_SUFFIX_RE.sub("", reference.strip().replace("\\", "/"))
        if "://" in relative or relative.startswith("/") or relative[1:3] == ":/":
            continue
        candidates = ((root, (root / relative).resolve()) for root in resolved_roots)
        if not relative or not any(
            path.is_relative_to(root) and path.exists() for root, path in candidates
        ):
            errors.append(
                f"evidence.{item.get('id')}: source reference {reference!r} does not "
                "exist under any supplied --root"
            )
    return errors


def load_document(path: Path) -> JsonObject:
    """Load one top-level JSON object."""
    with artifact_stream(path) as stream:
        value: object = json.loads(stream.read().decode("utf-8"))
    document = as_object(value)
    if document is None:
        raise ValueError("top level must be a JSON object")
    return document


def pop_finding_coverage(threat: JsonObject) -> list[JsonObject]:
    """Unpack explicit applicable decisions from a working-copy finding."""
    owner = f"threats.{threat.get('id')}.coverage"
    rows = as_object_list(threat.pop("coverage"))
    if not rows:
        raise ValueError(f"{owner}: expected a non-empty array of decisions")
    targets = as_string_list(threat.get("targetIds")) or []
    for index, row in enumerate(rows):
        extra = sorted(row.keys() - {"targetIds", "rationale", "evidenceIds"})
        if extra:
            raise ValueError(f"{owner}[{index}]: unsupported fields {extra}")
        selected = as_string_list(row.get("targetIds", targets))
        if not selected or not set(selected).issubset(targets):
            raise ValueError(
                f"{owner}[{index}]: targetIds must be a non-empty subset of the finding's targets"
            )
        row.update(
            targetIds=selected,
            category=threat.get("category"),
            disposition="applicable",
        )
    return rows


def expand_coverage(
    decisions: list[JsonObject], threats: list[JsonObject]
) -> list[JsonObject]:
    """Expand only explicit decisions; a missing cell is never a default disposition."""
    claimed = threats_by_cell(threats)
    cells: list[JsonObject] = []
    for index, decision in enumerate(decisions):
        if "targetIds" in decision:
            targets = as_string_list(decision.get("targetIds"))
            if "targetId" in decision or not targets:
                raise ValueError(
                    f"coverage[{index}]: use targetId or a non-empty targetIds array"
                )
            fields = {k: v for k, v in decision.items() if k != "targetIds"}
            rows = [{**fields, "targetId": target} for target in targets]
        else:
            rows = [decision.copy()]
        for cell in rows:
            key = (str(cell.get("targetId")), str(cell.get("category")))
            cell.setdefault(
                "threatIds",
                claimed.get(key, []) if cell.get("disposition") == "applicable" else [],
            )
            cells.append(cell)
    return ordered_coverage(cells)


def assemble_document(work: JsonObject) -> JsonObject:
    """Fill omitted bookkeeping in a working copy; keep explicit claims for validation."""
    document = copy.deepcopy(work)

    def order_ids(section: JsonObject, name: str) -> None:
        items = as_object_list(section.get(name))
        if items is not None:
            section[name] = sorted(
                items, key=lambda item: natural_key(str(item.get("id")))
            )

    for name in (*ID_PATTERNS, "threats"):
        order_ids(document, name)
    order_ids(as_object(document.get("scope")) or {}, "inputs")
    elements = {
        str(item["id"]): item
        for item in as_object_list(document.get("elements")) or []
        if "id" in item
    }
    for flow in as_object_list(document.get("flows")) or []:
        source = elements.get(str(flow.get("sourceId")))
        target = elements.get(str(flow.get("targetId")))
        if source is not None and target is not None:
            exempted = {
                str(entry.get("boundaryId"))
                for entry in as_object_list(flow.get("crossingExemptions")) or []
            }
            crossings = boundary_transitions(source, target).keys() - exempted
            flow.setdefault("crossesTrustBoundary", bool(crossings))
    for path in as_object_list(document.get("workflowPaths")) or []:
        operations = as_object_list(path.get("operations"))
        if operations:
            path.setdefault("flowIds", [step.get("flowId") for step in operations])

    threats = as_object_list(document.get("threats")) or []
    inline: list[JsonObject] = []
    for threat in threats:
        if "coverage" in threat:
            inline.extend(pop_finding_coverage(threat))
        identifier = THREAT_ID_RE.fullmatch(str(threat.get("id")))
        if identifier:
            threat.setdefault("area", identifier.group(1))
        likelihood, impact = threat.get("likelihood"), threat.get("impact")
        if type(likelihood) is int and type(impact) is int:
            score = likelihood * impact
            threat.setdefault("score", score)
            threat.setdefault("level", risk_level(score))
    summary = as_object(document.setdefault("summary", {}))
    if summary is not None:
        summary.setdefault("riskCounts", risk_counts(threats))
    decisions = as_object_list(document.get("coverage", []))
    if decisions is not None and ("coverage" in document or inline):
        # One decision per cell, but any number of findings can contribute links.
        document["coverage"] = expand_coverage(decisions + inline, threats)
    return document


def categories_by_target(cells: set[tuple[str, str]]) -> dict[str, str]:
    """Keep a large work list compact and in the same order as the ledger."""
    result: dict[str, str] = {}
    for target, category in sorted(
        cells, key=lambda pair: (natural_key(pair[0]), CATEGORY_ORDER[pair[1]])
    ):
        result[target] = result.get(target, "") + category
    return result


def coverage_progress(document: JsonObject) -> JsonObject:
    """Distinguish missing decisions from gaps in the links supporting them."""
    required = {
        (target, category)
        for target in coverage_targets(document)
        for category in CATEGORIES
    }
    claimed = threats_by_cell(as_object_list(document.get("threats")) or [])
    evidence = {
        item["id"]
        for item in as_object_list(document.get("evidence")) or []
        if isinstance(item.get("id"), str)
    }
    questions = {
        str(item.get("id")): item
        for item in as_object_list(document.get("assumptions")) or []
        if item.get("kind") == "unknown"
    }
    recorded: set[tuple[str, str]] = set()
    missing_findings: set[tuple[str, str]] = set()
    conflicts: set[tuple[str, str]] = set()
    incomplete: set[tuple[str, str]] = set()
    for cell in as_object_list(document.get("coverage")) or []:
        category = str(cell.get("category"))
        key = (str(cell.get("targetId")), category)
        disposition = cell.get("disposition")
        if category not in CATEGORIES or disposition not in (
            "applicable",
            "not-applicable",
            "unresolved",
        ):
            continue
        if key in recorded or key not in required:
            conflicts.add(key)
        recorded.add(key)
        matches = set(claimed.get(key, []))
        refs = set(as_string_list(cell.get("threatIds")) or [])
        if disposition == "applicable":
            if not matches.intersection(refs):
                missing_findings.add(key)
            if refs - matches:
                conflicts.add(key)
        elif matches or refs:
            conflicts.add(key)

        if disposition == "unresolved":
            support = questions.get(str(cell.get("unknownId")), {})
            rationale = (as_object(support.get("decides")) or {}).get(category)
        else:
            support = cell
            rationale = cell.get("rationale")
        sources = as_string_list(support.get("evidenceIds"))
        if (
            not isinstance(rationale, str)
            or not rationale.strip()
            or not sources
            or not evidence.issuperset(sources)
        ):
            incomplete.add(key)

    missing = required - recorded
    return {
        "coverageCounts": {
            "required": len(required),
            "recorded": len(recorded & required),
            "missing": len(missing),
            "missingFindings": len(missing_findings),
            "conflicting": len(conflicts),
            "incomplete": len(incomplete),
        },
        "missingCoverage": categories_by_target(missing),
        "missingFindings": categories_by_target(missing_findings),
        "conflictingCoverage": categories_by_target(conflicts),
        "incompleteCoverage": categories_by_target(incomplete),
        "unresolvedCoverageCount": unresolved_count(document),
    }


def authoring_progress(document: JsonObject) -> JsonObject:
    """Report unfinished work without treating an intermediate copy as a valid ledger."""
    threats = {
        str(item["id"]): item
        for item in as_object_list(document.get("threats")) or []
        if isinstance(item.get("id"), str)
    }
    guarantee_issues = {
        str(item.get("id", f"guarantees[{index}]")): issues
        for index, item in enumerate(as_object_list(document.get("guarantees")) or [])
        if (issues := guarantee_mapping_errors(item, threats))
    }
    required = as_string_list(analysis_schema()["required"]) or []
    return {
        "stage": "work-in-progress",
        "missingSections": sorted(set(required) - document.keys()),
        "counts": {
            key: len(value)
            for key, value in document.items()
            if isinstance(value, list)
        },
        "unmappedInventory": [
            item.get("name")
            for item in as_object_list(document.get("inventory")) or []
            if not any(item.get(key) for key in ("targetIds", "excluded", "unknownId"))
        ],
        "unassessedGuarantees": list(guarantee_issues),
        "guaranteeIssues": guarantee_issues,
        **coverage_progress(document),
    }


def run_self_test() -> int:
    """Exercise one valid fixture and one intentional invariant violation."""
    fixture = Path(__file__).resolve().parents[1] / "assets" / "analysis.example.json"
    document = load_document(fixture)
    valid_errors = validate_document(document)
    if valid_errors:
        print("SELF-TEST FAILED: valid fixture was rejected", file=sys.stderr)
        for message in valid_errors:
            print(f"ERROR: {message}", file=sys.stderr)
        return 1

    invalid = copy.deepcopy(document)
    invalid_threats = as_object_list(invalid.get("threats"))
    if not invalid_threats:
        print("SELF-TEST FAILED: fixture has no threats", file=sys.stderr)
        return 1
    invalid_threats[0]["score"] = 25
    invalid_errors = validate_document(invalid)
    if not any("score must equal" in message for message in invalid_errors):
        print("SELF-TEST FAILED: invalid score was accepted", file=sys.stderr)
        return 1

    invalid_origin = copy.deepcopy(document)
    invalid_origin_threats = as_object_list(invalid_origin.get("threats")) or []
    invalid_origin_threats[0].pop("origin", None)
    invalid_origin_errors = validate_document(invalid_origin)
    if "threats[0]: missing required fields: ['origin']" not in invalid_origin_errors:
        print("SELF-TEST FAILED: missing threat origin was accepted", file=sys.stderr)
        return 1

    invalid_scope = copy.deepcopy(document)
    invalid_scope_object = as_object(invalid_scope.get("scope")) or {}
    invalid_scope_inputs = as_object_list(invalid_scope_object.get("inputs")) or []
    for scope_input in invalid_scope_inputs:
        scope_input["role"] = "supporting"
    invalid_scope_errors = validate_document(invalid_scope)
    if not any("at least one primary" in message for message in invalid_scope_errors):
        print("SELF-TEST FAILED: missing primary scope was accepted", file=sys.stderr)
        return 1

    invalid_control = copy.deepcopy(document)
    invalid_control_threats = as_object_list(invalid_control.get("threats")) or []
    invalid_controls = (
        as_object_list(invalid_control_threats[0].get("currentControls"))
        if invalid_control_threats
        else []
    )
    if not invalid_controls:
        print("SELF-TEST FAILED: fixture has no current control", file=sys.stderr)
        return 1
    invalid_controls[0].pop("gap", None)
    invalid_control_errors = validate_document(invalid_control)
    if (
        "threats[0].currentControls[0]: missing required fields: ['gap']"
        not in invalid_control_errors
    ):
        print(
            "SELF-TEST FAILED: partial control without gap was accepted",
            file=sys.stderr,
        )
        return 1

    invalid_actor = copy.deepcopy(document)
    invalid_actors = as_object_list(invalid_actor.get("threatActors")) or []
    if not invalid_actors:
        print("SELF-TEST FAILED: fixture has no threat actor", file=sys.stderr)
        return 1
    invalid_actors[0]["targetAssetIds"] = ["AS999"]
    invalid_actor_errors = validate_document(invalid_actor)
    if not any("unknown asset ids" in message for message in invalid_actor_errors):
        print(
            "SELF-TEST FAILED: unknown threat-actor asset was accepted", file=sys.stderr
        )
        return 1

    invalid_triage = copy.deepcopy(document)
    invalid_triage_threats = as_object_list(invalid_triage.get("threats")) or []
    invalid_triage_entries = as_object_list(invalid_triage_threats[0].get("triage"))
    if not invalid_triage_entries:
        print("SELF-TEST FAILED: fixture has no triage entry", file=sys.stderr)
        return 1
    invalid_triage_entries[0]["decision"] = "resolved"
    invalid_triage_errors = validate_document(invalid_triage)
    if (
        "threats[0].triage[0]: missing required fields: ['evidenceIds']"
        not in invalid_triage_errors
    ):
        print(
            "SELF-TEST FAILED: resolved triage without evidence was accepted",
            file=sys.stderr,
        )
        return 1
    invalid_triage_entries[0]["evidenceIds"] = ["E001"]
    invalid_triage_errors = validate_document(invalid_triage)
    if not any(
        "resolved decision requires threat status" in message
        for message in invalid_triage_errors
    ):
        print(
            "SELF-TEST FAILED: resolved triage on an open threat was accepted",
            file=sys.stderr,
        )
        return 1

    invalid_duplicate = copy.deepcopy(document)
    invalid_duplicate_threats = as_object_list(invalid_duplicate.get("threats")) or []
    invalid_duplicate_entries = (
        as_object_list(invalid_duplicate_threats[0].get("triage")) or []
    )
    invalid_duplicate_entries[0]["decision"] = "duplicate"
    invalid_duplicate_errors = validate_document(invalid_duplicate)
    if (
        "threats[0].triage[0]: missing required fields: ['relatedThreatIds']"
        not in invalid_duplicate_errors
    ):
        print(
            "SELF-TEST FAILED: duplicate triage without a related threat was accepted",
            file=sys.stderr,
        )
        return 1

    invalid_self_reference = copy.deepcopy(document)
    invalid_self_threats = as_object_list(invalid_self_reference.get("threats")) or []
    invalid_self_entries = as_object_list(invalid_self_threats[0].get("triage")) or []
    invalid_self_entries[0]["relatedThreatIds"] = [str(invalid_self_threats[0]["id"])]
    invalid_self_errors = validate_document(invalid_self_reference)
    if not any(
        "must not name its own threat" in message for message in invalid_self_errors
    ):
        print(
            "SELF-TEST FAILED: self-referential triage was accepted",
            file=sys.stderr,
        )
        return 1

    invalid_triage_date = copy.deepcopy(document)
    invalid_date_threats = as_object_list(invalid_triage_date.get("threats")) or []
    invalid_date_entries = as_object_list(invalid_date_threats[0].get("triage")) or []
    invalid_date_entries[0]["date"] = "2026-02-30"
    invalid_date_errors = validate_document(invalid_triage_date)
    if not any(
        "is not a real calendar date" in message for message in invalid_date_errors
    ):
        print("SELF-TEST FAILED: impossible triage date was accepted", file=sys.stderr)
        return 1

    invalid_evidence_type = copy.deepcopy(document)
    invalid_evidence_items = as_object_list(invalid_evidence_type.get("evidence")) or []
    invalid_evidence_items[0]["type"] = "design-doc"
    invalid_evidence_errors = validate_document(invalid_evidence_type)
    if not any(
        "evidence[0].type: must be one of" in message
        for message in invalid_evidence_errors
    ):
        print(
            "SELF-TEST FAILED: evidence type outside the vocabulary was accepted",
            file=sys.stderr,
        )
        return 1

    invalid_axis = copy.deepcopy(document)
    invalid_axis_boundaries = as_object_list(invalid_axis.get("boundaries")) or []
    invalid_axis_boundaries[0]["axis"] = "trust"
    if not any(
        "boundaries[0].axis: must be one of" in message
        for message in validate_document(invalid_axis)
    ):
        print("SELF-TEST FAILED: unknown boundary axis was accepted", file=sys.stderr)
        return 1

    empty_boundary = copy.deepcopy(document)
    for element in as_object_list(empty_boundary.get("elements")) or []:
        element["boundaryIds"] = []
    if not any(
        "has no member elements" in m for m in validate_document(empty_boundary)
    ):
        print("SELF-TEST FAILED: empty boundary was accepted", file=sys.stderr)
        return 1

    missing_placement = copy.deepcopy(document)
    for element in as_object_list(missing_placement.get("elements")) or []:
        element.pop("placementEvidenceIds", None)
    if not any(
        "placementEvidenceIds must be a non-empty" in m
        for m in validate_document(missing_placement)
    ):
        print(
            "SELF-TEST FAILED: process without placement evidence was accepted",
            file=sys.stderr,
        )
        return 1

    stale_crossing = copy.deepcopy(document)
    stale_flows = as_object_list(stale_crossing.get("flows")) or []
    stale_flows[0]["crossesTrustBoundary"] = False
    if not any(
        "places the endpoints in different boundaries" in m
        for m in validate_document(stale_crossing)
    ):
        print(
            "SELF-TEST FAILED: understated boundary crossing was accepted",
            file=sys.stderr,
        )
        return 1

    unbacked_exemption = copy.deepcopy(document)
    unbacked_flows = as_object_list(unbacked_exemption.get("flows")) or []
    unbacked_flows[0]["crossesTrustBoundary"] = False
    unbacked_flows[0]["crossingExemptions"] = [
        {"boundaryId": "TB1", "rationale": "not really"}
    ]
    if (
        "flows[0].crossingExemptions[0]: missing required fields: ['evidenceIds']"
        not in validate_document(unbacked_exemption)
    ):
        print(
            "SELF-TEST FAILED: crossing exemption without evidence was accepted",
            file=sys.stderr,
        )
        return 1

    dangling_exemption = copy.deepcopy(document)
    dangling_flows = as_object_list(dangling_exemption.get("flows")) or []
    dangling_flows[0]["crossesTrustBoundary"] = False
    dangling_flows[0]["crossingExemptions"] = [
        {"boundaryId": "TB1", "rationale": "not really", "evidenceIds": ["E999"]}
    ]
    if not any(
        "crossingExemptions[0]: unknown evidence ids" in m
        for m in validate_document(dangling_exemption)
    ):
        print(
            "SELF-TEST FAILED: crossing exemption citing unknown evidence was accepted",
            file=sys.stderr,
        )
        return 1

    print("OK: validator self-test passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ledger", nargs="?", type=Path)
    parser.add_argument(
        "--baseline",
        type=Path,
        help=(
            "previous revision of the same ledger; fails when a rebuild renumbered or "
            "reassigned any existing id"
        ),
    )
    parser.add_argument(
        "--root",
        action="append",
        type=Path,
        help=(
            "analyzed repository root; fails when source evidence cites a path that "
            "exists under no supplied root (repeat for each reviewed repository)"
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument(
        "--progress",
        action="store_true",
        help="list missing decisions, unsupported or conflicting coverage and guarantee link issues; not validation",
    )
    mode.add_argument(
        "--assemble",
        type=Path,
        metavar="OUTPUT",
        help="expand a working copy and write a separate canonical ledger only if valid",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.ledger is None:
        parser.error("ledger is required unless --self-test is used")
    if args.progress and (args.root or args.baseline):
        parser.error("--root and --baseline require validation, not --progress")
    for root in args.root or []:
        if not root.is_dir():
            parser.error(f"--root is not a directory: {root}")

    try:
        document = load_document(args.ledger)
        if args.progress or args.assemble is not None:
            document = assemble_document(document)
        if args.progress:
            print(json.dumps(authoring_progress(document), indent=2))
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"INVALID: {args.ledger}: {exc}", file=sys.stderr)
        return 1

    errors = validate_document(document)
    if args.baseline is not None:
        try:
            baseline = load_document(args.baseline)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"INVALID: {args.baseline}: {exc}", file=sys.stderr)
            return 1
        check_id_stability(document, baseline, errors.append)
    if args.root:
        errors.extend(source_citation_errors(document, args.root))
    if errors:
        for message in errors:
            print(f"ERROR: {message}", file=sys.stderr)
        print(f"INVALID: {len(errors)} error(s)", file=sys.stderr)
        return 1

    if args.assemble is not None:
        try:
            require_distinct_output(args.assemble, (args.ledger, args.baseline))
            write_sidecar(args.assemble, document)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {args.assemble}: {exc}", file=sys.stderr)
            return 1

    threats = as_object_list(document.get("threats")) or []
    summary = as_object(document.get("summary")) or {}
    print(
        json.dumps(
            {
                "valid": True,
                "ledger": str(args.assemble or args.ledger),
                "threatActorCount": len(
                    as_object_list(document.get("threatActors")) or []
                ),
                "threatCount": len(threats),
                "unresolvedCoverageCount": unresolved_count(document),
                "unresolvedQuestionCount": len(unresolved_questions(document)),
                "warnings": parallel_flow_warnings(document),
                "riskCounts": summary.get("riskCounts"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
