"""Fetch and cache the DMTF Redfish-Publications schemas."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = "https://github.com/DMTF/Redfish-Publications.git"
DEFAULT_REF = "fa6d23d9709aef0aba4340ef6136d332a5c9f144"
SPARSE = ("json-schema", "csdl", "profiles")


class FetchError(RuntimeError):
    pass


def cache_root() -> Path:
    if env := os.environ.get("REDFISH_PROFILE_LINT_CACHE"):
        return Path(env)
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "redfish-profile-lint"


def _git(cwd: Path, *args: str) -> None:
    try:
        proc = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True)
    except OSError as e:
        raise FetchError(f"git is required to fetch the Redfish schemas: {e}") from None
    if proc.returncode:
        raise FetchError(f"git {args[0]} failed: {proc.stderr.strip()}")


def fetch_redfish(ref: str = DEFAULT_REF, repo: str = REPO) -> Path:
    """Return a cached sparse checkout of Redfish-Publications at `ref`."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", ref) or ".." in ref:
        raise FetchError(f"invalid Redfish-Publications ref {ref!r}")
    root = cache_root()
    dest = root / f"Redfish-Publications-{ref.replace('/', '_')}"
    if all((dest / d).is_dir() for d in SPARSE):
        return dest
    root.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=".fetch-", dir=root))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "remote", "add", "origin", repo)
        _git(tmp, "sparse-checkout", "set", "--cone", *SPARSE)
        _git(tmp, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", ref)
        _git(tmp, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD")
        missing = [d for d in SPARSE if not (tmp / d).is_dir()]
        if missing:
            raise FetchError(f"{repo}@{ref} lacks {', '.join(missing)}")
        if dest.exists():
            shutil.rmtree(dest)
        tmp.rename(dest)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return dest
