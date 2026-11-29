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


def _is_git_commit_range(rng: dict[str, Any]) -> bool:
    """Return True for OSV GIT commit-hash ranges (never comparable as package semver versions)."""
    if str(rng.get("type") or "").upper() == "GIT":
        return True
    for ev in rng.get("events", []):
        for val in ev.values():
            if isinstance(val, str) and re.fullmatch(r"[0-9a-f]{40}", val.strip()):
                return True
    return False


def is_version_in_affected_range(target_version: str, affected_list: list[dict[str, Any]] | None = None) -> bool:
    """Determine whether target_version is affected by OSV advisory range data.

    Correctly handles:
    - Explicit affected versions array
    - introduced <= target < fixed
    - introduced <= target <= last_affected
    Ignores GIT commit-hash ranges (`type == 'GIT'`) that cannot be evaluated as package semver bounds.
    """
    if not target_version or target_version == "latest" or not affected_list:
        return False

    target = target_version.lstrip("v").strip()

    for item in affected_list:
        # 1. Exact version inclusion list
        versions = item.get("versions")
        if isinstance(versions, list) and (target in versions or f"v{target}" in versions):
            return True

        # 2. Ranges evaluation (skip GIT commit-hash ranges)
        for rng in item.get("ranges", []):
            if not isinstance(rng, dict) or _is_git_commit_range(rng):
                continue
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
            if not isinstance(rng, dict) or _is_git_commit_range(rng):
                continue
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
    """Extract the lowest fixed version from OSV ECOSYSTEM/SEMVER events list."""
    if not affected_list:
        return None
    for item in affected_list:
        for rng in item.get("ranges", []):
            if not isinstance(rng, dict) or _is_git_commit_range(rng):
                continue
            for event in rng.get("events", []):
                if event.get("fixed"):
                    return event["fixed"]
    return None


def parse_npm_semver(version: str) -> tuple[int, int, int, tuple[int | str, ...], bool] | None:
    """Parse an npm SemVer 2.0.0 version into (major, minor, patch, prerelease_parts, is_prerelease)."""
    cleaned = version.strip().lstrip("v=").split("+", 1)[0]
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$", cleaned)
    if not match:
        return None
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre_raw = match.group(4)
    if not pre_raw:
        return (major, minor, patch, (), False)
    parts: list[int | str] = []
    for part in pre_raw.split("."):
        parts.append(int(part) if part.isdigit() else part)
    return (major, minor, patch, tuple(parts), True)


def compare_npm_semver(v1: str, v2: str) -> int:
    """Compare two npm versions strictly following SemVer 2.0.0 precedence."""
    p1 = parse_npm_semver(v1)
    p2 = parse_npm_semver(v2)
    if p1 is None or p2 is None:
        return compare_semver(v1, v2)

    if p1[:3] != p2[:3]:
        return -1 if p1[:3] < p2[:3] else 1

    # Stable releases sort higher than prereleases of the same X.Y.Z
    if not p1[4] and not p2[4]:
        return 0
    if not p1[4]:
        return 1
    if not p2[4]:
        return -1

    for a, b in zip(p1[3], p2[3]):
        if type(a) is type(b):
            if a != b:
                return -1 if a < b else 1  # type: ignore[operator]
        else:
            # SemVer 2.0.0: numeric identifiers always have lower precedence than non-numeric
            return -1 if isinstance(a, int) else 1

    if len(p1[3]) != len(p2[3]):
        return -1 if len(p1[3]) < len(p2[3]) else 1
    return 0


def compare_ecosystem_versions(v1: str, v2: str, ecosystem: str) -> int:
    """Compare two versions using npm SemVer 2.0.0 or Python PEP 440 semantics."""
    if ecosystem == "npm":
        return compare_npm_semver(v1, v2)
    return compare_semver(v1, v2)


def is_prerelease_version(version: str, ecosystem: str = "npm") -> bool:
    """Return True if the version string denotes a pre-release, canary, alpha, beta, or rc build."""
    clean = version.strip().lstrip("v=")
    if ecosystem == "npm":
        parsed = parse_npm_semver(clean)
        if parsed is not None:
            return parsed[4]
        return "-" in clean
    try:
        return Version(clean).is_prerelease
    except InvalidVersion:
        return bool(re.search(r"(?:a|b|rc|alpha|beta|dev|canary|pre)\d*", clean, re.IGNORECASE))


def expand_caret_range(raw_version: str) -> tuple[str, str] | None:
    """Expand a caret version like '1.2.3', '0.2.3', '0.0.3', or '1.2' into (>=lower, <upper) bounds."""
    clean = raw_version.strip().lstrip("^v=").split("+", 1)[0]
    core, *pre_split = clean.split("-", 1)
    pre_suffix = f"-{pre_split[0]}" if pre_split else ""
    tokens = core.split(".")
    if not tokens or not tokens[0].isdigit():
        return None

    major = int(tokens[0])
    minor_tok = tokens[1] if len(tokens) > 1 else "x"
    patch_tok = tokens[2] if len(tokens) > 2 else "x"

    minor_is_x = minor_tok.lower() in ("x", "*")
    patch_is_x = patch_tok.lower() in ("x", "*")
    if not minor_is_x and not minor_tok.isdigit():
        return None
    if not patch_is_x and not patch_tok.isdigit():
        return None

    minor = 0 if minor_is_x else int(minor_tok)
    patch = 0 if patch_is_x else int(patch_tok)
    lower = f">={major}.{minor}.{patch}{pre_suffix if (not minor_is_x and not patch_is_x) else ''}"

    if major > 0:
        upper = f"<{major + 1}.0.0-0"
    elif minor_is_x:
        upper = "<1.0.0-0"
    elif minor > 0 or patch_is_x:
        upper = f"<0.{minor + 1}.0-0"
    else:
        upper = f"<0.0.{patch + 1}-0"

    return (lower, upper)


def expand_tilde_range(raw_version: str) -> tuple[str, str] | None:
    """Expand a tilde version like '1.2.3', '1.2', or '1' into (>=lower, <upper) bounds."""
    clean = raw_version.strip().lstrip("~v=").split("+", 1)[0]
    core, *pre_split = clean.split("-", 1)
    pre_suffix = f"-{pre_split[0]}" if pre_split else ""
    tokens = core.split(".")
    if not tokens or not tokens[0].isdigit():
        return None

    major = int(tokens[0])
    minor_tok = tokens[1] if len(tokens) > 1 else "x"
    patch_tok = tokens[2] if len(tokens) > 2 else "x"

    minor_is_x = minor_tok.lower() in ("x", "*")
    patch_is_x = patch_tok.lower() in ("x", "*")
    if not minor_is_x and not minor_tok.isdigit():
        return None
    if not patch_is_x and not patch_tok.isdigit():
        return None

    minor = 0 if minor_is_x else int(minor_tok)
    patch = 0 if patch_is_x else int(patch_tok)
    lower = f">={major}.{minor}.{patch}{pre_suffix if (not minor_is_x and not patch_is_x) else ''}"

    if minor_is_x:
        upper = f"<{major + 1}.0.0-0"
    else:
        upper = f"<{major}.{minor + 1}.0-0"

    return (lower, upper)
