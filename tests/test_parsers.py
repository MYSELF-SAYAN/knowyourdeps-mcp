"""Unit tests for dependency manifest parsers."""

from pathlib import Path

import pytest

from knowyourdeps.models import (
    ParseLockFileInput,
    ParseManifestInput,
    ParsePackageJsonInput,
    ParseRequirementsInput,
)
from knowyourdeps.parsers import (
    parse_manifest,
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


def test_parse_package_json_and_lock_accept_dict_content():
    pkg_dict = {
        "name": "test-app",
        "version": "1.0.0",
        "dependencies": {"lodash": "^4.17.21", "alias-es": "npm:lodash-es@4.17.21", "pinned": "=1.2.3"},
        "devDependencies": {"typescript": "v5.5.3"},
    }
    pkg_res = parse_package_json(ParsePackageJsonInput(content=pkg_dict))
    pkg_map = {d.name: d for d in pkg_res.dependencies}
    assert pkg_res.total_count == 4
    assert pkg_map["lodash"].constraint == "^4.17.21"
    assert pkg_map["lodash"].pinned_version is None
    assert pkg_map["lodash-es"].pinned_version == "4.17.21"
    assert pkg_map["pinned"].pinned_version == "1.2.3"
    assert pkg_map["typescript"].pinned_version == "5.5.3"
    assert pkg_map["typescript"].is_dev is True

    lock_dict = {
        "name": "test-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {"name": "test-app", "version": "1.0.0", "dependencies": {"lodash": "^4.17.21"}},
            "node_modules/lodash": {"version": "4.17.21"},
            "node_modules/wrap-ansi-cjs": {"name": "wrap-ansi", "version": "7.0.0"},
        },
    }
    lock_res = parse_package_lock(ParseLockFileInput(content=lock_dict))
    lock_map = {d.name: d for d in lock_res.dependencies}
    assert lock_res.total_count == 2
    assert lock_map["lodash"].pinned_version == "4.17.21"
    assert lock_map["wrap-ansi"].pinned_version == "7.0.0"


def test_parse_package_lock_v1_recursive_nesting():
    v1_lock = {
        "name": "legacy-app",
        "version": "1.0.0",
        "lockfileVersion": 1,
        "dependencies": {
            "express": {
                "version": "4.18.2",
                "dependencies": {
                    "qs": {
                        "version": "6.11.0",
                        "dependencies": {"side-channel": {"version": "1.0.4"}},
                    }
                },
            }
        },
    }
    full_res = parse_package_lock(ParseLockFileInput(content=v1_lock))
    assert {d.name: d.pinned_version for d in full_res.dependencies} == {
        "express": "4.18.2",
        "qs": "6.11.0",
        "side-channel": "1.0.4",
    }
    shallow_res = parse_package_lock(ParseLockFileInput(content=v1_lock, max_depth=2))
    assert {d.name for d in shallow_res.dependencies} == {"express", "qs"}


def test_parse_requirements_edge_cases_and_encodings(tmp_path):
    req_text = (
        "\ufeff--index-url https://pypi.org/simple\n"
        "requests==2.31.0 \\\n"
        "    --hash=sha256:abcdef123456\n"
        "uvicorn===0.29.0\n"
        "httpx>=0.27.0 # inline comment\n"
    )
    utf16_file = tmp_path / "requirements.txt"
    utf16_file.write_bytes(req_text.encode("utf-16"))

    res = parse_requirements(ParseRequirementsInput(file_path=str(utf16_file)))
    dep_map = {d.name: d for d in res.dependencies}
    assert dep_map["requests"].pinned_version == "2.31.0"
    assert dep_map["uvicorn"].pinned_version == "0.29.0"
    assert dep_map["httpx"].constraint == ">=0.27.0"
    assert res.warnings == []

    list_res = parse_requirements(ParseRequirementsInput(content=["flask==3.0.0", "click>=8.1"]))
    assert list_res.total_count == 2


def test_missing_file_path_reports_remote_hint():
    with pytest.raises(FileNotFoundError, match="pass its contents via 'content'"):
        parse_requirements(ParseRequirementsInput(file_path="nonexistent_requirements.txt"))


def test_parse_manifest_auto_detection():
    pyproject = """
[project]
name = "demo"
version = "0.1.0"
dependencies = ["fastapi>=0.115.0", "pydantic==2.9.0"]

[dependency-groups]
dev = ["pytest>=8.0.0"]
"""
    py_res = parse_manifest(ParseManifestInput(content=pyproject))
    py_map = {d.name: d for d in py_res.dependencies}
    assert py_map["pydantic"].pinned_version == "2.9.0"
    assert py_map["pytest"].is_dev is True

    uv_lock = """
[[package]]
name = "httpx"
version = "0.28.1"

[[package]]
name = "anyio"
version = "4.6.0"
"""
    uv_res = parse_manifest(ParseManifestInput(content=uv_lock, filename="uv.lock"))
    assert {d.name: d.pinned_version for d in uv_res.dependencies} == {"httpx": "0.28.1", "anyio": "4.6.0"}

    yarn_lock = """# yarn lockfile v1

"lodash@^4.17.20, lodash@^4.17.21":
  version "4.17.21"

"@babel/core@npm:^7.24.0":
  version: 7.24.5
"""
    yarn_res = parse_manifest(ParseManifestInput(content=yarn_lock))
    assert {d.name: d.pinned_version for d in yarn_res.dependencies} == {
        "lodash": "4.17.21",
        "@babel/core": "7.24.5",
    }

    pnpm_lock = """lockfileVersion: '9.0'

packages:

  lodash_es@4.17.21:
    resolution: {integrity: sha512-xxx}

  /@babel/core@7.24.5(typescript@5.5.0):
    resolution: {integrity: sha512-yyy}

  'foo@1.2.3_react@18.2.0':
    resolution: {integrity: sha512-zzz}
"""
    pnpm_res = parse_manifest(ParseManifestInput(content=pnpm_lock))
    assert {d.name: d.pinned_version for d in pnpm_res.dependencies} == {
        "lodash_es": "4.17.21",
        "@babel/core": "7.24.5",
        "foo": "1.2.3",
    }
