"""Unit tests for semver evaluation, event parsing, and last_affected bounds."""

from knowyourdeps.semver_utils import (
    compare_semver,
    is_semver_in_range,
    is_version_in_affected_range,
    parse_affected_range,
    parse_fixed_version,
)


def test_compare_semver():
    assert compare_semver("1.0.0", "1.0.0") == 0
    assert compare_semver("1.0.0", "1.0.1") == -1
    assert compare_semver("2.0.0", "1.9.9") == 1
    assert compare_semver("v1.2.3", "1.2.3") == 0
    assert compare_semver("16.4.6", "16.1.5") == 1


def test_is_semver_in_range():
    assert is_semver_in_range("1.5.0", ">=1.0.0 <2.0.0") is True
    assert is_semver_in_range("2.0.0", ">=1.0.0 <2.0.0") is False
    assert is_semver_in_range("0.9.0", ">=1.0.0 <2.0.0") is False

    # OR clause
    assert is_semver_in_range("3.5.0", "<2.0.0 | >=3.0.0") is True
    assert is_semver_in_range("2.5.0", "<2.0.0 | >=3.0.0") is False

    # Ranges with spaces and operators
    assert is_semver_in_range("18.2.1", "< 4.0.9") is False
    assert is_semver_in_range("4.0.8", "< 4.0.9") is True
    assert is_semver_in_range("18.2.1", ">= 18.0.0, < 18.0.2") is False
    assert is_semver_in_range("18.0.1", ">= 18.0.0, < 18.0.2") is True
    assert is_semver_in_range("18.2.1", "18.0.0, 18.0.1") is False
    assert is_semver_in_range("18.0.1", "18.0.0, 18.0.1") is True


def test_is_version_in_affected_range_with_fixed():
    affected = [
        {
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "4.17.21"},
                    ],
                }
            ]
        }
    ]
    assert is_version_in_affected_range("4.17.15", affected) is True
    assert is_version_in_affected_range("4.17.21", affected) is False
    assert is_version_in_affected_range("4.18.0", affected) is False


def test_is_version_in_affected_range_with_last_affected():
    # Crucial regression test for canary / last_affected bug
    affected = [
        {
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "15.0.0-canary.0"},
                        {"last_affected": "15.0.0-canary.205"},
                    ],
                }
            ]
        }
    ]
    # v16.4.6 is NOT affected because upper bound is <= 15.0.0-canary.205
    assert is_version_in_affected_range("16.4.6", affected) is False
    # Version within range is affected
    assert is_version_in_affected_range("15.0.0-canary.50", affected) is True


def test_parse_affected_range_and_fixed():
    affected = [
        {
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "1.0.0"},
                        {"fixed": "1.2.5"},
                    ],
                }
            ]
        }
    ]
    assert parse_affected_range(affected) == ">= 1.0.0, < 1.2.5"
    assert parse_fixed_version(affected) == "1.2.5"


def test_git_commit_ranges_ignored_and_calendar_versions_handled():
    """PYSEC OSV entries include 40-char GIT SHA ranges alongside ECOSYSTEM ranges; SHAs must never match versions."""
    affected = [
        {
            "ranges": [
                {
                    "type": "GIT",
                    "repo": "https://github.com/certifi/python-certifi",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "bd8153872e9c6fc98f4023df9c2deaffea2fa463"},
                    ],
                },
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "2021.5.30"},
                        {"fixed": "2024.7.4"},
                    ],
                },
            ],
            "versions": ["2024.6.2"],
        }
    ]
    assert is_version_in_affected_range("2026.11.20", affected) is False
    assert is_version_in_affected_range("2024.6.2", affected) is True
    assert parse_affected_range(affected) == ">= 2021.5.30, < 2024.7.4"
    assert parse_fixed_version(affected) == "2024.7.4"
