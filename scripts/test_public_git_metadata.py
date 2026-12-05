#!/usr/bin/env python3
"""Regression checks for historical commit email exceptions."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from proof_pr import public_git_metadata as metadata  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)

        def git(*args: str) -> str:
            return subprocess.check_output(
                ["git", "-c", "user.name=Fixture", "-c", "user.email=someone@example.com", *args],
                cwd=repo,
                env={
                    "PATH": os.environ["PATH"],
                    "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_CONFIG_NOSYSTEM": "1",
                },
                text=True,
            ).strip()

        git("init", "-q", "--object-format=sha1")
        git("commit", "-q", "--allow-empty", "-m", "First fixture")
        first = git("rev-parse", "HEAD")
        git("tag", "-a", "fixture", "-m", "Annotated fixture")
        git("commit", "-q", "--allow-empty", "-m", "Second fixture")
        second = git("rev-parse", "HEAD")

        def findings(ref: str) -> list[tuple[str, str]]:
            return [
                (finding.object_id, finding.field)
                for finding in metadata.check_metadata(repo, [ref], metadata.DEFAULT_EMAIL_PATTERN)
            ]

        record = {"authored": "2000-01-01", "accepted": "2000-01-02", "reason": "test fixture"}
        with patch.object(metadata, "HISTORICAL_EMAIL_EXCEPTIONS", {first: record}):
            assert findings(first) == []
            assert findings("HEAD") == [(second, "author"), (second, "committer")]
            tag = "refs/tags/fixture"
            assert findings(tag) == [(git("rev-parse", tag), "tagger")]
        with patch.object(metadata, "HISTORICAL_EMAIL_EXCEPTIONS", {first[:12]: record}):
            assert findings(first) == [(first, "author"), (first, "committer")]

    authored_dates = {
        "615430269a5a7433a1cd90850dc75506875e4f71": "2026-06-20",
        "13a38bde216cdef83273c0cad25a87306e798d4e": "2026-07-03",
    }
    assert metadata.HISTORICAL_EMAIL_EXCEPTIONS == {
        sha: {
            "authored": authored,
            "accepted": "2026-12-05",
            "reason": "published history, rewrite declined",
        }
        for sha, authored in authored_dates.items()
    }
    print("historical commit email exceptions: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
