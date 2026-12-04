"""Tests for the deterministic source-archive builder.

Paths are resolved from this test file, never from a developer's home directory
or a fixed checkout location.
"""

from __future__ import annotations

import hashlib
import importlib.util
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

TEST_FILE = Path(__file__).resolve()
REPO_ROOT = TEST_FILE.parents[2]
BUILDER = REPO_ROOT / "backend" / "scripts" / "build_source_archive.py"

spec = importlib.util.spec_from_file_location("phishguard_source_builder", BUILDER)
assert spec and spec.loader
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def _make_fixture_repo(root: Path) -> None:
    for name in builder.REQUIRED_FILES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if name == "backend/scripts/build_source_archive.py":
            shutil.copyfile(BUILDER, path)
        else:
            path.write_text(f"fixture: {name}\n", encoding="utf-8")
    for directory in (
        "backend/phishguard_backend.egg-info",
        "backend/app/__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "frontend/node_modules",
        "frontend/dist",
        "evidence",
    ):
        p = root / directory
        p.mkdir(parents=True, exist_ok=True)
        (p / "generated.txt").write_text("generated", encoding="utf-8")
    (root / ".env").write_text("SECRET=not-real\n", encoding="utf-8")
    (root / ".env.example").write_text("SECRET=placeholder\n", encoding="utf-8")
    (root / "backend" / "app" / "module.pyc").write_bytes(b"bytecode")
    (root / "backend" / ".coverage").write_bytes(b"coverage-db")


def test_default_root_is_repository_location_without_user_paths() -> None:
    assert builder.default_repo_root() == REPO_ROOT
    source = BUILDER.read_text(encoding="utf-8")
    assert str(Path.home()) not in source
    assert Path.home().name not in source
    assert "/home/" not in source


def test_builder_works_from_renamed_checkout(tmp_path: Path) -> None:
    fixture = tmp_path / "renamed-checkout"
    _make_fixture_repo(fixture)
    output = tmp_path / "out" / "fixture.zip"
    result = subprocess.run(  # noqa: S603 - fixed sys.executable and local fixture paths
        [sys.executable, str(BUILDER), "--repo-root", str(fixture), "--output", str(output)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "missing_required: none" in result.stdout
    with zipfile.ZipFile(output) as archive:
        names = archive.namelist()
    assert "backend/app/services/evidence/store.py" in names
    assert all(not name.startswith("/") for name in names)
    assert all(".." not in Path(name).parts for name in names)


def test_generated_metadata_excluded_and_sources_included(tmp_path: Path) -> None:
    fixture = tmp_path / "checkout"
    _make_fixture_repo(fixture)
    output = tmp_path / "archive.zip"
    assert builder.build(fixture, output) == 0
    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
    for required in builder.REQUIRED_FILES:
        assert required in names
    assert ".env.example" in names
    assert ".env" not in names
    assert "backend/.coverage" not in names
    assert "backend/app/module.pyc" not in names
    assert not any(".egg-info/" in name for name in names)
    assert not any("__pycache__/" in name for name in names)
    assert not any(".pytest_cache" in name for name in names)
    assert not any(".ruff_cache" in name for name in names)
    assert not any(
        name.startswith(("evidence/", "frontend/dist/", "frontend/node_modules/")) for name in names
    )


def test_equivalent_trees_produce_identical_hashes(tmp_path: Path) -> None:
    first = tmp_path / "first.zip"
    second = tmp_path / "nested" / "second.zip"
    assert builder.build(REPO_ROOT, first) == 0
    assert builder.build(REPO_ROOT, second) == 0
    first_hash = hashlib.sha256(first.read_bytes()).hexdigest()
    assert hashlib.sha256(second.read_bytes()).hexdigest() == first_hash

    relocated = tmp_path / "renamed-checkout"
    with zipfile.ZipFile(first) as archive:
        archive.extractall(relocated)
    third = tmp_path / "relocated.zip"
    assert builder.build(relocated, third) == 0
    assert hashlib.sha256(third.read_bytes()).hexdigest() == first_hash

    with zipfile.ZipFile(first) as archive:
        infos = archive.infolist()
    names = [info.filename for info in infos]
    assert names == sorted(names)
    assert all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in infos)
    assert all(info.create_system == 3 for info in infos)
    assert all(not info.filename.startswith("/") for info in infos)
