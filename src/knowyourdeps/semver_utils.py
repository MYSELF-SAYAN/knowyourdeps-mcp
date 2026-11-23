"""Semver matching, range evaluation, and version comparison utilities.

Handles OSV event ranges, introduced/fixed bounds, last_affected canary bounds,
and complex OR-delimited expressions.
"""

import re
from typing import Any

from packaging.version import InvalidVersion, Version


def compare_semver(v1: str, v2: str) -> int:
    """Compare two version strings. Returns -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2."""
    if not v1 or not v2:
        return 0
    # Clean leading 'v'
    clean1 = v1.lstrip("v").strip()
    clean2 = v2.lstrip("v").strip()

    try:
        pv1 = Version(clean1)
        pv2 = Version(clean2)
        if pv1 < pv2:
            return -1
        if pv1 > pv2:
            return 1
        return 0
    except InvalidVersion:
        # Fallback heuristic: parse numeric triplets
        p1 = [int(n) for n in re.findall(r"\d+", clean1.split("-")[0])]
        p2 = [int(n) for n in re.findall(r"\d+", clean2.split("-")[0])]
        max_len = max(len(p1), len(p2))
        p1.extend([0] * (max_len - len(p1)))
        p2.extend([0] * (max_len - len(p2)))
        for a, b in zip(p1, p2):
            if a != b:
                return -1 if a < b else 1
        return 0


def is_version_in_affected_range(target_version: str, affected_list: list[dict[str, Any]] | None = None) -> bool:
    """Determine whether target_version is affected by OSV advisory range data.

    Correctly handles:
    - Explicit affected versions array
    - introduced <= target < fixed
    - introduced <= target <= last_affected
    """
    if not target_version or target_version == "latest" or not affected_list:
        return False

    target = target_version.lstrip("v").strip()

    for item in affected_list:
        # 1. Exact version inclusion list
        versions = item.get("versions")
        if isinstance(versions, list) and (target in versions or f"v{target}" in versions):
            return True

        # 2. Ranges evaluation
        for rng in item.get("ranges", []):
            introduced: str | None = None
            fixed: str | None = None
            last_affected: str | None = None

            for event in rng.get("events", []):
                if "introduced" in event:
                    introduced = event["introduced"]
                if "fixed" in event:
                    fixed = event["fixed"]
                if "last_affected" in event:
                    last_affected = event["last_affected"]

            intro_ok = not introduced or introduced == "0" or compare_semver(target, introduced) >= 0

            upper_ok = True
            if fixed:
                upper_ok = compare_semver(target, fixed) < 0
            elif last_affected:
                upper_ok = compare_semver(target, last_affected) <= 0

            if intro_ok and upper_ok:
                return True

    return False


def is_semver_in_range(version: str, range_str: str | None) -> bool:
    """Evaluate whether version satisfies a semver range string (e.g. '>=1.0.0 <2.0.0 | >=3.0.0', '< 4.0.9')."""
    if not range_str or not version or version == "latest":
        return False

    # Handle OR-separated ranges ('|' or '||')
    clauses = [c.strip() for c in re.split(r"\|+", range_str) if c.strip()]
    if len(clauses) > 1:
        return any(is_semver_in_range(version, clause) for clause in clauses)

    clause = range_str.strip()
    clean_ver = version.lstrip("v").strip()

    # Find all (operator, target_version) constraints: e.g. '< 4.0.9', '>= 18.0.0', '= 1.0.0', or bare '1.0.0'
    matches = re.findall(r"([><]=?|==|=)?\s*([0-9]+(?:\.[0-9a-zA-Z.-]+)*)", clause)
    if not matches:
        return False

    # If all matches have NO operator (e.g. "18.0.0, 18.0.1"), this is an enumeration of affected versions (OR logic)
    if all(not op for op, _ in matches):
        return any(compare_semver(clean_ver, target) == 0 for _, target in matches)

    # Otherwise, these are bounded range constraints that must ALL hold (AND logic within clause)
    for op, target in matches:
        if not target:
            continue
        op = op or "="
        cmp_val = compare_semver(clean_ver, target)

        if op == ">" and not (cmp_val > 0):
            return False
        if op == ">=" and not (cmp_val >= 0):
            return False
        if op == "<" and not (cmp_val < 0):
            return False
        if op == "<=" and not (cmp_val <= 0):
            return False
        if op in ("=", "==") and cmp_val != 0:
            return False

    return True


def parse_affected_range(affected_list: list[dict[str, Any]] | None = None) -> str:
    """Construct human-readable string summarizing affected version boundaries."""
    if not affected_list:
        return "All prior versions"

    parts: list[str] = []
    for item in affected_list:
        for rng in item.get("ranges", []):
            introduced = ""
            upper = ""
            for event in rng.get("events", []):
                if event.get("introduced") and event["introduced"] != "0":
                    introduced = f">= {event['introduced']}"
                if event.get("fixed"):
                    upper = f"< {event['fixed']}"
                if event.get("last_affected"):
                    upper = f"<= {event['last_affected']}"

            if introduced and upper:
                parts.append(f"{introduced}, {upper}")
            elif upper:
                parts.append(upper)
            elif introduced:
                parts.append(introduced)

    return " | ".join(parts) if parts else "All prior versions"


def parse_fixed_version(
    affected_list: list[dict[str, Any]] | None = None,
) -> str | None:
    """Extract the lowest fixed version from OSV events list."""
    if not affected_list:
        return None
    for item in affected_list:
        for rng in item.get("ranges", []):
            for event in rng.get("events", []):
                if event.get("fixed"):
                    return event["fixed"]
    return None
