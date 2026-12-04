"""Build a deterministic PHISHGUARD source archive.

The default repository root is resolved from this script's actual location in
the checkout. An explicit ``--repo-root`` supports relocated or renamed
checkouts. The default output is placed outside the repository so the builder
does not leave a generated artifact in the working tree.

Only runtime evidence DATA roots are excluded. The application package
``backend/app/services/evidence`` is source and is always included.
"""

from __future__ import annotations

import argparse
import hashlib
import stat
import sys
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

# Fixed ZIP metadata gives identical hashes for equivalent source trees.
FIXED_DATE_TIME = (1980, 1, 1, 0, 0, 0)
UNIX_CREATE_SYSTEM = 3

EXCLUDED_DIRS = {
    ".git",
    ".opencode",
    "node_modules",
    "dist",
    "dist-ssr",
    ".venv",
    "venv",
    "env",
    "ENV",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".hypothesis",
    ".vite",
    ".vitest-cache",
    ".tox",
    ".nox",
    ".eggs",
    "htmlcov",
    "coverage",
    "logs",
    "tmp",
    "temp",
    ".coverage",
}

# Runtime evidence data, anchored to repository data roots, never to
# app/services/evidence, which is application source.
EXCLUDED_EVIDENCE_DIRS = {"evidence", "uploads", "backups", "pgdata", "postgres-data"}
EXCLUDED_NAMES = {
    "PHISHGUARD-Milestone-2.3.3-Code-Review.diff",
    ".coverage",
    "coverage.xml",
    ".env",
}
EXCLUDED_PREFIXES = (".coverage", ".env.")
EXCLUDED_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".pyd",
    ".tsbuildinfo",
    ".log",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".dump",
    ".bak",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".sql",
}
REQUIRED_FILES = (
    "backend/scripts/build_source_archive.py",
    "backend/app/services/evidence/__init__.py",
    "backend/app/services/evidence/store.py",
    "backend/app/services/ingestion.py",
    "frontend/package.json",
    "frontend/src/api/client.ts",
)


def default_repo_root() -> Path:
    """Repository root from this file: <repo>/backend/scripts/<name>.py."""
    return Path(__file__).resolve().parents[2]


def is_excluded(path: Path, repo_root: Path) -> bool:
    rel: PurePosixPath = PurePosixPath(path.relative_to(repo_root).as_posix())
    parts = rel.parts
    if any(part in EXCLUDED_DIRS or part.endswith(".egg-info") for part in parts[:-1]):
        return True
    if parts[0] in EXCLUDED_EVIDENCE_DIRS:
        return True
    if len(parts) > 1 and parts[0] in {"data", "var"} and parts[1] in EXCLUDED_EVIDENCE_DIRS:
        return True
    name = path.name
    if name in EXCLUDED_NAMES or name.startswith(EXCLUDED_PREFIXES):
        return name != ".env.example"
    return bool(path.suffix in EXCLUDED_SUFFIXES and "alembic" not in parts)


def collect_files(repo_root: Path) -> list[Path]:
    """Return source files in deterministic relative-path order."""
    return sorted(
        (p for p in repo_root.rglob("*") if p.is_file() and not is_excluded(p, repo_root)),
        key=lambda p: p.relative_to(repo_root).as_posix(),
    )


def write_archive(repo_root: Path, output: Path) -> list[str]:
    """Write the archive and return its relative entry names."""
    output.parent.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for path in collect_files(repo_root):
            name = path.relative_to(repo_root).as_posix()
            names.append(name)
            info = ZipInfo(name, date_time=FIXED_DATE_TIME)
            info.compress_type = ZIP_DEFLATED
            info.create_system = UNIX_CREATE_SYSTEM
            mode = path.stat().st_mode
            permissions = 0o755 if mode & stat.S_IXUSR else 0o644
            info.external_attr = (permissions & 0xFFFF) << 16
            archive.writestr(info, path.read_bytes())
    return names


def build(repo_root: Path, output: Path) -> int:
    names = write_archive(repo_root, output)
    missing = [name for name in REQUIRED_FILES if name not in names]
    forbidden = [
        name
        for name in names
        if name.startswith(("evidence/", "uploads/", "data/uploads/", "frontend/dist/"))
        or name.endswith(".egg-info")
        or "__pycache__" in name
        or ".pytest_cache" in name
        or ".ruff_cache" in name
        or (".env" in name and name != ".env.example")
        or name.endswith((".pyc", ".coverage", ".tsbuildinfo"))
    ]
    print(f"entries: {len(names)}")
    print(f"missing_required: {missing if missing else 'none'}")
    print(f"forbidden_entries: {forbidden if forbidden else 'none'}")
    print(f"sha256: {hashlib.sha256(output.read_bytes()).hexdigest()}")
    return 1 if missing or forbidden else 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root (default: resolved from this script).",
    )
    parser.add_argument(
        "--output", type=Path, default=None, help="Archive path (default: outside the repository)."
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = (args.repo_root or default_repo_root()).resolve()
    default_output = repo_root.parent / "phishguard-source.zip"
    output = (args.output or default_output).resolve()
    if not (repo_root / "backend" / "app").is_dir():
        print(f"error: not a recognizable PHISHGUARD checkout: {repo_root}", file=sys.stderr)
        return 2
    return build(repo_root, output)


if __name__ == "__main__":
    raise SystemExit(main())
