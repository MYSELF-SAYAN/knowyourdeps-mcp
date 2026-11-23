"""Unit tests for dependency manifest parsers."""

from pathlib import Path

from knowyourdeps.models import (
    ParseLockFileInput,
    ParsePackageJsonInput,
    ParseRequirementsInput,
)
from knowyourdeps.parsers import (
    parse_package_json,
    parse_package_lock,
    parse_requirements,
)

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


def test_parse_requirements_txt_from_file():
    req_file = FIXTURES_DIR / "sample_requirements.txt"
    res = parse_requirements(ParseRequirementsInput(file_path=str(req_file)))

    assert res.total_count >= 5
    names = [d.name for d in res.dependencies]
    assert "flask" in names
    assert "requests" in names
    assert "urllib3" in names
    assert "numpy" in names
    assert "pydantic" in names
    assert "django" in names

    # Pinned versions
    flask_dep = next(d for d in res.dependencies if d.name == "flask")
    assert flask_dep.pinned_version == "3.0.0"

    # Extras
    pydantic_dep = next(d for d in res.dependencies if d.name == "pydantic")
    assert "email" in pydantic_dep.extras

    # Warnings for skipped lines
    assert any("base.txt" in w for w in res.warnings)
    assert any("editable" in w for w in res.warnings)


def test_parse_package_json():
    pkg_file = FIXTURES_DIR / "sample_package.json"
    res = parse_package_json(ParsePackageJsonInput(file_path=str(pkg_file), include_dev=True))

    assert res.project_name == "sample-project"
    assert res.project_version == "1.0.0"
    assert res.total_count == 6  # 3 deps + 2 devDeps + 1 peerDep

    names = {d.name: d for d in res.dependencies}
    assert "react" in names
    assert "lodash" in names
    assert names["lodash"].pinned_version == "4.17.15"
    assert "typescript" in names
    assert names["typescript"].is_dev is True
    assert "react-dom" in names


def test_parse_package_lock():
    lock_file = FIXTURES_DIR / "sample_package_lock.json"
    res = parse_package_lock(ParseLockFileInput(file_path=str(lock_file)))

    assert res.lockfile_version == 3
    assert res.total_count == 3
    names = {d.name: d for d in res.dependencies}
    assert "lodash" in names
    assert names["lodash"].pinned_version == "4.17.15"
    assert "react" in names
    assert names["react"].pinned_version == "18.2.0"
    assert "typescript" in names
    assert names["typescript"].is_dev is True
