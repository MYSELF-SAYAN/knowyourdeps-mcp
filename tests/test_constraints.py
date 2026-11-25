"""Unit tests for npm semver & PEP 440 constraint parsing, intersection, and selection."""

from knowyourdeps.constraints import (
    classify_bump_risk,
    filter_satisfying_versions,
    format_intervals,
    highest_satisfying,
    intersect_npm_ranges,
    intersect_pep440_ranges,
    lowest_satisfying,
    parse_pep508_dependency,
    satisfies_all,
    satisfies_constraint,
    sort_versions,
)


def test_npm_caret_and_tilde_ranges():
    assert satisfies_constraint("1.5.2", "^1.2.3", "npm") is True
    assert satisfies_constraint("1.9.9", "^1.2.3", "npm") is True
    assert satisfies_constraint("2.0.0", "^1.2.3", "npm") is False
    assert satisfies_constraint("2.0.0-alpha.1", "^1.2.3", "npm") is False

    # 0.x caret nuances
    assert satisfies_constraint("0.2.9", "^0.2.3", "npm") is True
    assert satisfies_constraint("0.3.0", "^0.2.3", "npm") is False
    assert satisfies_constraint("0.0.3", "^0.0.3", "npm") is True
    assert satisfies_constraint("0.0.4", "^0.0.3", "npm") is False

    # Tilde ranges
    assert satisfies_constraint("1.2.9", "~1.2.3", "npm") is True
    assert satisfies_constraint("1.3.0", "~1.2.3", "npm") is False
    assert satisfies_constraint("1.8.0", "~1", "npm") is True
    assert satisfies_constraint("2.0.0", "~1", "npm") is False


def test_npm_x_ranges_hyphen_and_or_unions():
    assert satisfies_constraint("1.4.2", "1.x", "npm") is True
    assert satisfies_constraint("2.0.0", "1.x", "npm") is False
    assert satisfies_constraint("1.2.7", "1.2.*", "npm") is True
    assert satisfies_constraint("1.3.0", "1.2.*", "npm") is False

    # Hyphen range
    assert satisfies_constraint("1.5.0", "1.2.3 - 2.3.4", "npm") is True
    assert satisfies_constraint("2.3.4", "1.2.3 - 2.3.4", "npm") is True
    assert satisfies_constraint("2.3.5", "1.2.3 - 2.3.4", "npm") is False

    # OR union
    assert satisfies_constraint("1.5.0", "^1.0.0 || ^3.0.0", "npm") is True
    assert satisfies_constraint("2.1.0", "^1.0.0 || ^3.0.0", "npm") is False
    assert satisfies_constraint("3.2.0", "^1.0.0 || ^3.0.0", "npm") is True


def test_npm_prerelease_exclusion_and_opt_in():
    assert satisfies_constraint("2.0.0-alpha.1", "*", "npm") is False
    assert satisfies_constraint("2.0.0-alpha.1", "*", "npm", include_prerelease=True) is True
    assert satisfies_constraint("1.2.3-beta.2", "^1.2.3-beta.1", "npm") is True
    assert satisfies_constraint("1.2.4-alpha.1", "^1.2.3-beta.1", "npm") is False


def test_intersect_npm_ranges_algebraic():
    merged = intersect_npm_ranges(["^1.2.0", ">=1.5.0 <3.0.0"])
    assert merged is not None
    rendered = format_intervals(merged)
    assert ">=1.5.0" in rendered
    assert "<2.0.0-0" in rendered

    disjoint = intersect_npm_ranges(["^1.0.0", "^2.0.0"])
    assert disjoint is None

    union_hit = intersect_npm_ranges(["^1.0.0 || ^2.0.0", ">=1.8.0 <2.5.0"])
    assert union_hit is not None and len(union_hit) == 2

    pinned_conflict = intersect_npm_ranges(["1.2.3", "1.2.4"])
    assert pinned_conflict is None


def test_pypi_pep440_and_poetry_ranges():
    assert satisfies_constraint("2.31.0", ">=2.28.0,<3.0", "pypi") is True
    assert satisfies_constraint("3.0.0", ">=2.28.0,<3.0", "pypi") is False
    assert satisfies_constraint("2.30.5", "~=2.30.0", "pypi") is True
    assert satisfies_constraint("2.31.0", "~=2.30.0", "pypi") is False
    assert satisfies_constraint("2.31.0", "~=2.30", "pypi") is True
    assert satisfies_constraint("3.0.0", "~=2.30", "pypi") is False
    assert satisfies_constraint("1.5.0", "^1.2.0", "pypi") is True
    assert satisfies_constraint("2.0.0", "^1.2.0", "pypi") is False

    spec_ok = intersect_pep440_ranges([">=2.0,<3.0", ">=2.5,<4.0"])
    assert spec_ok is not None
    assert spec_ok.contains("2.9.0")
    assert not spec_ok.contains("2.4.0")

    spec_empty = intersect_pep440_ranges([">=2.0,<2.5", ">=2.5"])
    assert spec_empty is None


def test_parse_pep508_extras_handling():
    assert parse_pep508_dependency("urllib3>=1.21.1,<3") == ("urllib3", "<3,>=1.21.1", False)
    assert parse_pep508_dependency("PySocks>=1.5.6; extra == 'socks'") is None
    assert parse_pep508_dependency("PySocks>=1.5.6; extra == 'socks'", active_extras={"socks"}) == (
        "PySocks",
        ">=1.5.6",
        True,
    )


def test_version_filtering_sorting_and_risk_classification():
    versions = ["4.17.15", "4.18.2", "4.21.1", "5.0.0-alpha.1", "5.0.1", "4.19.2"]
    assert highest_satisfying(versions, ["^4.17.0"], "npm") == "4.21.1"
    assert lowest_satisfying(versions, [">=4.19.2", "^4.17.0"], "npm") == "4.19.2"
    assert filter_satisfying_versions(versions, ["^4.0.0", ">=4.19.0"], "npm") == ["4.21.1", "4.19.2"]
    assert satisfies_all("4.21.1", ["^4.17.0", ">=4.20.0"], "npm") is True
    assert sort_versions(["1.0.0", "1.0.0-beta.2", "1.0.0-alpha.1", "2.0.0"], "npm") == [
        "2.0.0",
        "1.0.0",
        "1.0.0-beta.2",
        "1.0.0-alpha.1",
    ]
    assert classify_bump_risk("4.17.15", "4.17.21", "npm") == "none"
    assert classify_bump_risk("4.17.15", "4.21.1", "npm") == "low"
    assert classify_bump_risk("4.17.15", "5.0.1", "npm") == "medium"
