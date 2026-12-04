"""Local validation of the frontend CI delivery guard.

The workflow is loaded relative to this test file (or via PHISHGUARD_REPO_ROOT),
so these tests work from a relocated checkout. GitHub Actions itself cannot be
executed locally; the exact guard script from the workflow is executed here.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import yaml

TEST_FILE = Path(__file__).resolve()
REPO_ROOT = Path(os.environ.get("PHISHGUARD_REPO_ROOT", str(TEST_FILE.parents[2]))).resolve()
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"
config = yaml.safe_load(CI.read_text(encoding="utf-8"))
job = config["jobs"]["frontend"]
GUARD = next(step["run"] for step in job["steps"] if step.get("id") == "delivery")


def _run_guard(root: Path) -> tuple[int, str, dict[str, str]]:
    output = root / "github_output.txt"
    result = subprocess.run(  # noqa: S603 - fixed local script and temp fixture paths
        ["bash", "-c", GUARD],  # noqa: S607 - fixed executable name
        cwd=root,
        env={**os.environ, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
        check=False,
    )
    values: dict[str, str] = {}
    if output.exists():
        for line in output.read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value
    return result.returncode, result.stdout + result.stderr, values


def test_workflow_structure() -> None:
    assert "defaults" not in job
    steps = job["steps"]
    assert steps[1].get("id") == "delivery"
    assert sum(1 for step in steps if step.get("working-directory") == "frontend") >= 5
    for step in steps:
        if step.get("working-directory") == "frontend":
            assert "manifests_present" in step.get("if", "")
    assert any(step.get("name") == "Frontend acceptance summary" for step in steps)


def test_frontend_absent() -> None:
    with __import__("tempfile").TemporaryDirectory() as tmp:
        code, text, values = _run_guard(Path(tmp))
    assert code == 0
    assert "FRONTEND DELIVERY ABSENT" in text
    assert values["state"] == "absent"
    assert values["tracked"] == "false"


def test_frontend_incomplete() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        frontend = root / "frontend"
        frontend.mkdir()
        (frontend / "package.json").write_text("{}", encoding="utf-8")
        code, text, values = _run_guard(root)
    assert code == 1
    assert "required manifests are missing" in text
    assert values["state"] == "incomplete"


def test_frontend_present_untracked() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        frontend = root / "frontend"
        frontend.mkdir()
        (frontend / "package.json").write_text('{"name":"fixture"}', encoding="utf-8")
        (frontend / "package-lock.json").write_text("{}", encoding="utf-8")
        code, text, values = _run_guard(root)
    assert code == 0
    assert "FRONTEND DELIVERY UNTRACKED" in text
    assert values["state"] == "manifests_present"
    assert values["tracked"] == "false"


def test_frontend_present_tracked() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        frontend = root / "frontend"
        frontend.mkdir()
        (frontend / "package.json").write_text('{"name":"fixture"}', encoding="utf-8")
        (frontend / "package-lock.json").write_text("{}", encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)  # noqa: S607 - fixed fixture
        subprocess.run(
            ["git", "add", "frontend/package.json", "frontend/package-lock.json"],  # noqa: S603, S607 - fixed fixture paths only
            cwd=root,
            check=True,
        )
        code, text, values = _run_guard(root)
    assert code == 0
    assert "FRONTEND DELIVERY TRACKED" in text
    assert values["state"] == "manifests_present"
    assert values["tracked"] == "true"
