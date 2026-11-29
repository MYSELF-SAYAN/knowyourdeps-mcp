"""Constraint parsing, interval intersection, and version matching for npm semver and PyPI PEP 440."""

import re
from dataclasses import dataclass, field
from functools import cmp_to_key

from packaging.markers import Marker, default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from knowyourdeps.models import Ecosystem
from knowyourdeps.semver_utils import (
    compare_ecosystem_versions,
    compare_npm_semver,
    expand_caret_range,
    expand_tilde_range,
    is_prerelease_version,
    parse_npm_semver,
)

_WILDCARDS = {"", "*", "x", "X", "latest"}


@dataclass(frozen=True)
class SemverComparator:
    """Single primitive npm comparator (e.g. '>=1.2.3', '<2.0.0-0', '=1.2.3')."""

    op: str  # ">=", ">", "<=", "<", "=", "!="
    version: str


@dataclass(frozen=True)
class Bound:
    """Lower or upper boundary for mathematical interval intersection."""

    version: str | None  # None means unbounded (-inf for lower, +inf for upper)
    inclusive: bool = True


@dataclass(frozen=True)
class SemverInterval:
    """Continuous interval (lower, upper) with optional excluded exact versions."""

    lower: Bound = field(default_factory=lambda: Bound(None, True))
    upper: Bound = field(default_factory=lambda: Bound(None, True))
    exclusions: frozenset[str] = field(default_factory=frozenset)


def _strip_build_and_v(ver: str) -> str:
    return ver.strip().lstrip("v=").split("+", 1)[0]


def _normalize_partial_tuple(raw: str) -> tuple[int | None, int | None, int | None, str]:
    """Parse '1.2.x', '1.2', '1', or '1.2.3-beta.1' into (major, minor, patch, pre_suffix)."""
    clean = _strip_build_and_v(raw)
    core, *pre_split = clean.split("-", 1)
    pre = f"-{pre_split[0]}" if pre_split else ""
    parts = core.split(".")
    vals: list[int | None] = []
    for i in range(3):
        if i >= len(parts) or parts[i].lower() in ("x", "*"):
            vals.append(None)
        elif parts[i].isdigit():
            vals.append(int(parts[i]))
        else:
            vals.append(None)
    return vals[0], vals[1], vals[2], pre


def _expand_npm_comparator_token(token: str) -> list[SemverComparator]:
    """Expand one non-hyphen npm comparator token into primitive comparators."""
    tok = token.strip()
    if not tok or tok in _WILDCARDS:
        return [SemverComparator(">=", "0.0.0")]

    if tok.startswith("^"):
        bounds = expand_caret_range(tok)
        if bounds:
            return [
                SemverComparator(">=", bounds[0].removeprefix(">=")),
                SemverComparator("<", bounds[1].removeprefix("<")),
            ]

    if tok.startswith("~"):
        bounds = expand_tilde_range(tok)
        if bounds:
            return [
                SemverComparator(">=", bounds[0].removeprefix(">=")),
                SemverComparator("<", bounds[1].removeprefix("<")),
            ]

    m = re.match(r"^(>=|<=|!=|===|==|=|>|<)?\s*(.+)$", tok)
    if not m:
        return []
    raw_op = m.group(1) or ""
    raw_ver = m.group(2).strip()
    op = "=" if raw_op in ("", "=", "==", "===") else raw_op

    major, minor, patch, pre = _normalize_partial_tuple(raw_ver)
    if major is None:
        return [SemverComparator(">=", "0.0.0")]

    # Fully specified X.Y.Z
    if minor is not None and patch is not None:
        return [SemverComparator(op, f"{major}.{minor}.{patch}{pre}")]

    # Partial X-range: e.g. '1', '1.x', '1.2', '1.2.x'
    if minor is None:
        low_ver = f"{major}.0.0"
        next_ver = f"{major + 1}.0.0"
    else:
        low_ver = f"{major}.{minor}.0"
        next_ver = f"{major}.{minor + 1}.0"

    if op == "=":
        return [SemverComparator(">=", low_ver), SemverComparator("<", f"{next_ver}-0")]
    if op == ">=":
        return [SemverComparator(">=", low_ver)]
    if op == ">":
        return [SemverComparator(">=", next_ver)]
    if op == "<":
        return [SemverComparator("<", f"{low_ver}-0")]
    if op == "<=":
        return [SemverComparator("<", f"{next_ver}-0")]
    return []


def parse_npm_clause(clause: str) -> list[SemverComparator]:
    """Parse one whitespace-separated AND clause (supporting hyphen ranges 'A - B')."""
    text = clause.strip()
    if not text or text in _WILDCARDS:
        return [SemverComparator(">=", "0.0.0")]

    # Normalize space between operator and version (e.g. '>= 1.0.0' -> '>=1.0.0')
    text = re.sub(r"(>=|<=|!=|===|==|=|>|<|\^|~)\s+", r"\1", text)

    # Check hyphen range: 'A - B'
    hyphen_match = re.match(r"^([^\s]+)\s+-\s+([^\s]+)$", text)
    if hyphen_match:
        left_raw, right_raw = hyphen_match.group(1), hyphen_match.group(2)
        comps: list[SemverComparator] = []
        lm, lmi, lp, lpre = _normalize_partial_tuple(left_raw)
        if lm is not None:
            comps.append(SemverComparator(">=", f"{lm}.{lmi or 0}.{lp or 0}{lpre}"))
        rm, rmi, rp, rpre = _normalize_partial_tuple(right_raw)
        if rm is not None:
            if rmi is None:
                comps.append(SemverComparator("<", f"{rm + 1}.0.0-0"))
            elif rp is None:
                comps.append(SemverComparator("<", f"{rm}.{rmi + 1}.0-0"))
            else:
                comps.append(SemverComparator("<=", f"{rm}.{rmi}.{rp}{rpre}"))
        return comps

    comparators: list[SemverComparator] = []
    # Split on whitespace or commas
    for raw_tok in re.split(r"[\s,]+", text):
        if raw_tok:
            comparators.extend(_expand_npm_comparator_token(raw_tok))
    return comparators


def parse_npm_range(range_str: str) -> list[list[SemverComparator]]:
    """Parse an npm range expression into OR-joined clauses of AND-joined SemverComparators."""
    if not range_str or not range_str.strip():
        return [[SemverComparator(">=", "0.0.0")]]
    clauses: list[list[SemverComparator]] = []
    for raw_clause in re.split(r"\|\|+", range_str):
        stripped = raw_clause.strip()
        if not stripped:
            continue
        parsed = parse_npm_clause(stripped)
        if parsed:
            clauses.append(parsed)
    return clauses or [[SemverComparator(">=", "0.0.0")]]


def _satisfies_npm_clause(version: str, comparators: list[SemverComparator], include_prerelease: bool) -> bool:
    """Evaluate a single AND-joined comparator list against an npm version."""
    if not comparators:
        return True

    for comp in comparators:
        cmp_val = compare_npm_semver(version, comp.version)
        if comp.op == ">=" and cmp_val < 0:
            return False
        if comp.op == ">" and cmp_val <= 0:
            return False
        if comp.op == "<=" and cmp_val > 0:
            return False
        if comp.op == "<" and cmp_val >= 0:
            return False
        if comp.op == "=" and cmp_val != 0:
            return False
        if comp.op == "!=" and cmp_val == 0:
            return False

    # SemVer spec: prereleases only match if include_prerelease=True or an explicit prerelease comparator shares X.Y.Z
    parsed_v = parse_npm_semver(version)
    if parsed_v and parsed_v[4] and not include_prerelease:
        allowed = False
        for comp in comparators:
            parsed_c = parse_npm_semver(comp.version)
            if parsed_c and parsed_c[4] and parsed_c[:3] == parsed_v[:3]:
                allowed = True
                break
        if not allowed:
            return False

    return True


def _clause_to_interval(comparators: list[SemverComparator]) -> SemverInterval | None:
    """Convert an AND-list of SemverComparators into a collapsed SemverInterval, or None if impossible."""
    lower = Bound(None, True)
    upper = Bound(None, True)
    exclusions: set[str] = set()

    for comp in comparators:
        v = _strip_build_and_v(comp.version)
        if comp.op == ">=":
            cand = Bound(v, True)
            if _is_tighter_lower(cand, lower):
                lower = cand
        elif comp.op == ">":
            cand = Bound(v, False)
            if _is_tighter_lower(cand, lower):
                lower = cand
        elif comp.op == "<=":
            cand = Bound(v, True)
            if _is_tighter_upper(cand, upper):
                upper = cand
        elif comp.op == "<":
            cand = Bound(v, False)
            if _is_tighter_upper(cand, upper):
                upper = cand
        elif comp.op == "=":
            c_low = Bound(v, True)
            c_up = Bound(v, True)
            if _is_tighter_lower(c_low, lower):
                lower = c_low
            if _is_tighter_upper(c_up, upper):
                upper = c_up
        elif comp.op == "!=":
            exclusions.add(v)

    return _validate_interval(SemverInterval(lower=lower, upper=upper, exclusions=frozenset(exclusions)))


def _is_tighter_lower(cand: Bound, current: Bound) -> bool:
    if cand.version is None:
        return False
    if current.version is None:
        return True
    cmp_val = compare_npm_semver(cand.version, current.version)
    if cmp_val != 0:
        return cmp_val > 0
    return not cand.inclusive and current.inclusive


def _is_tighter_upper(cand: Bound, current: Bound) -> bool:
    if cand.version is None:
        return False
    if current.version is None:
        return True
    cmp_val = compare_npm_semver(cand.version, current.version)
    if cmp_val != 0:
        return cmp_val < 0
    return not cand.inclusive and current.inclusive


def _validate_interval(interval: SemverInterval) -> SemverInterval | None:
    if interval.lower.version is not None and interval.upper.version is not None:
        cmp_val = compare_npm_semver(interval.lower.version, interval.upper.version)
        if cmp_val > 0:
            return None
        if cmp_val == 0:
            if not interval.lower.inclusive or not interval.upper.inclusive:
                return None
            if interval.lower.version in interval.exclusions:
                return None
    return interval


def _intersect_two_intervals(a: SemverInterval, b: SemverInterval) -> SemverInterval | None:
    lower = a.lower if _is_tighter_lower(a.lower, b.lower) else b.lower
    upper = a.upper if _is_tighter_upper(a.upper, b.upper) else b.upper
    return _validate_interval(SemverInterval(lower=lower, upper=upper, exclusions=a.exclusions | b.exclusions))


def intersect_npm_ranges(ranges: list[str]) -> list[SemverInterval] | None:
    """Compute exact algebraic intersection of multiple npm semver range strings.

    Returns a list of non-empty OR-joined SemverIntervals, or None if the intersection is empty.
    """
    if not ranges:
        return [SemverInterval(lower=Bound("0.0.0", True))]

    current_union: list[SemverInterval] = [SemverInterval(lower=Bound("0.0.0", True))]
    for range_str in ranges:
        clauses = parse_npm_range(range_str)
        next_intervals = [iv for c in clauses if (iv := _clause_to_interval(c)) is not None]
        if not next_intervals:
            return None

        combined: list[SemverInterval] = []
        for left in current_union:
            for right in next_intervals:
                merged = _intersect_two_intervals(left, right)
                if merged is not None:
                    combined.append(merged)
        if not combined:
            return None
        current_union = combined

    return current_union


def format_intervals(intervals: list[SemverInterval] | None) -> str:
    """Render intersected SemverIntervals into a readable semver range expression."""
    if not intervals:
        return "<incompatible>"
    parts: list[str] = []
    for iv in intervals:
        tokens: list[str] = []
        if iv.lower.version and iv.upper.version and iv.lower.version == iv.upper.version:
            tokens.append(iv.lower.version)
        else:
            if iv.lower.version is not None:
                tokens.append(f"{'>=' if iv.lower.inclusive else '>'}{iv.lower.version}")
            if iv.upper.version is not None:
                tokens.append(f"{'<=' if iv.upper.inclusive else '<'}{iv.upper.version}")
        for exc in sorted(iv.exclusions):
            tokens.append(f"!={exc}")
        parts.append(" ".join(tokens) if tokens else "*")
    return " || ".join(parts)


# ---------------------------------------------------------------------------
# PyPI PEP 440 Specifier Handling (with Poetry ^/~ normalization)
# ---------------------------------------------------------------------------
def _normalize_poetry_spec(raw: str) -> str:
    """Convert Poetry-style ^ or ~ constraints (not ~=) into PEP 440 comma-joined specifiers."""
    clauses = [c.strip() for c in raw.split(",") if c.strip()]
    out: list[str] = []
    for clause in clauses:
        if clause.startswith("^"):
            bounds = expand_caret_range(clause)
            if bounds:
                out.extend([bounds[0], bounds[1].removesuffix("-0")])
                continue
        elif clause.startswith("~") and not clause.startswith("~="):
            bounds = expand_tilde_range(clause)
            if bounds:
                out.extend([bounds[0], bounds[1].removesuffix("-0")])
                continue
        out.append(clause)
    return ",".join(out)


def parse_pep440_specifier_set(raw: str) -> SpecifierSet:
    """Parse a Python PEP 440 constraint string (stripping markers, supporting Poetry ^/~)."""
    spec_part = raw.split(";", 1)[0].strip()
    if not spec_part or spec_part in _WILDCARDS:
        return SpecifierSet()
    if spec_part[0].isdigit():
        spec_part = f"=={spec_part}"
    normalized = _normalize_poetry_spec(spec_part)
    try:
        return SpecifierSet(normalized)
    except InvalidSpecifier:
        return SpecifierSet()


def intersect_pep440_ranges(specifier_strings: list[str]) -> SpecifierSet | None:
    """Intersect multiple PEP 440 specifier strings; return None on contradictory exact pins or bounds."""
    combined = SpecifierSet()
    for raw in specifier_strings:
        combined &= parse_pep440_specifier_set(raw)

    # Detect obvious contradictory exact pins or lower > upper bounds
    lower_bound: tuple[Version, bool] | None = None
    upper_bound: tuple[Version, bool] | None = None
    exact_pins: set[Version] = set()
    exclusions: set[Version] = set()

    for spec in combined:
        try:
            ver = Version(spec.version.rstrip(".*"))
        except InvalidVersion:
            continue
        op = spec.operator
        if op in ("==", "==="):
            if ".*" not in spec.version:
                exact_pins.add(ver)
        elif op == "!=":
            exclusions.add(ver)
        elif op == ">=":
            if lower_bound is None or ver > lower_bound[0]:
                lower_bound = (ver, True)
        elif op == ">":
            if lower_bound is None or ver > lower_bound[0] or (ver == lower_bound[0] and lower_bound[1]):
                lower_bound = (ver, False)
        elif op == "<=":
            if upper_bound is None or ver < upper_bound[0]:
                upper_bound = (ver, True)
        elif op == "<" and (upper_bound is None or ver < upper_bound[0] or (ver == upper_bound[0] and upper_bound[1])):
            upper_bound = (ver, False)

    if len(exact_pins) > 1:
        return None
    if exact_pins:
        pin = next(iter(exact_pins))
        if pin in exclusions or str(pin) not in combined:
            return None
    if lower_bound and upper_bound:
        lv, l_inc = lower_bound
        uv, u_inc = upper_bound
        if lv > uv or (lv == uv and (not l_inc or not u_inc)):
            return None
    return combined


def build_marker_environment(
    *,
    python_version: str | None = None,
    sys_platform: str | None = None,
) -> dict[str, str]:
    """Construct a PEP 508 marker evaluation environment, overlaying explicit Python/OS overrides."""
    env = {str(k): str(v) for k, v in default_environment().items()}
    if python_version:
        clean_py = python_version.strip()
        env["python_version"] = ".".join(clean_py.split(".")[:2])
        env["python_full_version"] = clean_py
    if sys_platform:
        plat = sys_platform.strip().lower()
        env["sys_platform"] = plat
        if plat.startswith("win"):
            env["os_name"] = "nt"
            env["platform_system"] = "Windows"
        elif plat == "darwin":
            env["os_name"] = "posix"
            env["platform_system"] = "Darwin"
        elif plat.startswith("linux"):
            env["os_name"] = "posix"
            env["platform_system"] = "Linux"
    return env


def parse_pep508_dependency(
    req_str: str,
    active_extras: set[str] | None = None,
    *,
    marker_env: dict[str, str] | None = None,
) -> tuple[str, str, bool] | None:
    """Parse a PyPI requires_dist entry into (name, specifier, is_optional_extra).

    Evaluates full PEP 508 environment markers (extras, python_version, sys_platform, os_name)
    and returns None when unparseable or gated off by the target environment / extras.
    """
    try:
        req = Requirement(req_str)
    except InvalidRequirement:
        return None

    is_optional = False
    if req.marker:
        marker_str = str(req.marker)
        env = dict(marker_env) if marker_env is not None else build_marker_environment()
        if "extra" in marker_str:
            is_optional = True
            if not active_extras:
                return None
            matched = False
            for ext in active_extras:
                try:
                    matched = Marker(marker_str).evaluate({**env, "extra": ext})
                except ValueError:
                    matched = False
                if matched:
                    break
            if not matched:
                return None
        else:
            # Evaluate non-extra environment markers (python_version, sys_platform, os_name, etc.)
            try:
                if not Marker(marker_str).evaluate(env):
                    return None
            except ValueError:
                pass

    return req.name, (str(req.specifier) or "*"), is_optional


def ranges_are_compatible(constraints: list[str], ecosystem: Ecosystem) -> bool:
    """Return True if all `constraints` have a non-empty mathematical intersection."""
    clean = [c.strip() for c in constraints if c and c.strip() and c.strip() not in _WILDCARDS]
    if not clean:
        return True
    if ecosystem == "npm":
        return intersect_npm_ranges(clean) is not None
    return intersect_pep440_ranges(clean) is not None


# ---------------------------------------------------------------------------
# Unified Cross-Ecosystem Evaluation & Version Selection
# ---------------------------------------------------------------------------
def satisfies_constraint(
    version: str,
    constraint: str,
    ecosystem: Ecosystem,
    *,
    include_prerelease: bool = False,
) -> bool:
    """Return True if `version` satisfies `constraint` in the target ecosystem."""
    if not version or version == "latest":
        return False
    clean_c = (constraint or "*").strip()
    if clean_c in _WILDCARDS:
        return include_prerelease or not is_prerelease_version(version, ecosystem)

    if ecosystem == "npm":
        clauses = parse_npm_range(clean_c)
        return any(_satisfies_npm_clause(version, clause, include_prerelease) for clause in clauses)

    spec_set = parse_pep440_specifier_set(clean_c)
    try:
        return spec_set.contains(version, prereleases=include_prerelease)
    except InvalidVersion:
        # Fallback to numeric clause matching when packaging rejects unusual tags
        clauses = parse_npm_range(clean_c)
        return any(_satisfies_npm_clause(version, clause, include_prerelease) for clause in clauses)


def satisfies_all(
    version: str,
    constraints: list[str],
    ecosystem: Ecosystem,
    *,
    include_prerelease: bool = False,
) -> bool:
    """Return True iff `version` satisfies every constraint in `constraints`."""
    if not constraints:
        return include_prerelease or not is_prerelease_version(version, ecosystem)
    return all(
        satisfies_constraint(version, c, ecosystem, include_prerelease=include_prerelease)
        for c in constraints
        if c is not None
    )


def sort_versions(versions: list[str], ecosystem: Ecosystem, *, descending: bool = True) -> list[str]:
    """Sort version strings semantically according to ecosystem rules."""
    unique = list(dict.fromkeys(v for v in versions if v))

    def _cmp(a: str, b: str) -> int:
        return compare_ecosystem_versions(a, b, ecosystem)

    return sorted(unique, key=cmp_to_key(_cmp), reverse=descending)


def filter_satisfying_versions(
    versions: list[str],
    constraints: list[str],
    ecosystem: Ecosystem,
    *,
    include_prerelease: bool = False,
    descending: bool = True,
) -> list[str]:
    """Filter `versions` to those matching all `constraints` and return sorted semantically."""
    matching = [v for v in versions if satisfies_all(v, constraints, ecosystem, include_prerelease=include_prerelease)]
    return sort_versions(matching, ecosystem, descending=descending)


def highest_satisfying(
    versions: list[str],
    constraints: list[str],
    ecosystem: Ecosystem,
    *,
    include_prerelease: bool = False,
) -> str | None:
    """Return the highest version in `versions` satisfying all `constraints`, or None."""
    matches = filter_satisfying_versions(
        versions,
        constraints,
        ecosystem,
        include_prerelease=include_prerelease,
        descending=True,
    )
    return matches[0] if matches else None


def lowest_satisfying(
    versions: list[str],
    constraints: list[str],
    ecosystem: Ecosystem,
    *,
    include_prerelease: bool = False,
) -> str | None:
    """Return the lowest version in `versions` satisfying all `constraints`, or None."""
    matches = filter_satisfying_versions(
        versions,
        constraints,
        ecosystem,
        include_prerelease=include_prerelease,
        descending=False,
    )
    return matches[0] if matches else None


def major_version(version: str, ecosystem: Ecosystem) -> int | None:
    """Extract the major version integer when parseable."""
    if ecosystem == "npm":
        parsed = parse_npm_semver(version)
        return parsed[0] if parsed else None
    try:
        return Version(version).major
    except InvalidVersion:
        m = re.match(r"^(\d+)", version.strip().lstrip("v="))
        return int(m.group(1)) if m else None


def classify_bump_risk(from_version: str, to_version: str, ecosystem: Ecosystem) -> str:
    """Return 'none' (patch), 'low' (minor), or 'medium' (major) bump risk."""
    if ecosystem == "npm":
        p_from = parse_npm_semver(from_version)
        p_to = parse_npm_semver(to_version)
        if p_from and p_to:
            if p_to[0] != p_from[0]:
                return "medium"
            if p_to[1] != p_from[1]:
                return "low"
            return "none"
    else:
        try:
            vf, vt = Version(from_version), Version(to_version)
            if vt.major != vf.major:
                return "medium"
            if vt.minor != vf.minor:
                return "low"
            return "none"
        except InvalidVersion:
            pass
    return "low"
