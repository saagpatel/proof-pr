"""Check public git refs for non-private email metadata."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_EMAIL_PATTERN = (
    r"(^[0-9]+\+[^@]+@users\.noreply\.github\.com$|^noreply@github\.com$)"
)
HISTORICAL_EMAIL_EXCEPTIONS = {
    "615430269a5a7433a1cd90850dc75506875e4f71": {
        "authored": "2026-06-20",
        "accepted": "2026-12-05",
        "reason": "published history, rewrite declined",
    },
    "13a38bde216cdef83273c0cad25a87306e798d4e": {
        "authored": "2026-07-03",
        "accepted": "2026-12-05",
        "reason": "published history, rewrite declined",
    },
}


@dataclass(frozen=True)
class Finding:
    ref: str
    object_id: str
    field: str
    name: str
    email: str


@dataclass(frozen=True)
class CheckSummary:
    status: str
    mode: str
    refs: list[str]
    base_ref: str | None
    tag_scope: str
    allowed_email_regex: str
    finding_count: int

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "mode": self.mode,
            "refs": self.refs,
            "base_ref": self.base_ref or "not_applicable",
            "tag_scope": self.tag_scope,
            "allowed_email_regex": self.allowed_email_regex,
            "finding_count": self.finding_count,
        }

    def as_text(self) -> str:
        return (
            "metadata scope: "
            f"status={self.status} "
            f"mode={self.mode} "
            f"refs={','.join(self.refs)} "
            f"base_ref={self.base_ref or 'not_applicable'} "
            f"tag_scope={self.tag_scope} "
            f"findings={self.finding_count}"
        )


def _git(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def _expand_refs(cwd: Path, refspecs: list[str]) -> list[str]:
    refs: list[str] = []
    for refspec in refspecs:
        if any(char in refspec for char in "*?["):
            expanded = [
                line
                for line in _git(cwd, "for-each-ref", "--format=%(refname)", refspec).splitlines()
                if line
            ]
            refs.extend(expanded)
        else:
            refs.append(refspec)
    return sorted(dict.fromkeys(refs))


def _check_email(
    *,
    findings: list[Finding],
    allowed: re.Pattern[str],
    ref: str,
    object_id: str,
    field: str,
    name: str,
    email: str,
) -> None:
    if field in ("author", "committer") and object_id in HISTORICAL_EMAIL_EXCEPTIONS:
        return
    if not allowed.search(email):
        findings.append(Finding(ref, object_id, field, name, email))


def _scan_commits(
    cwd: Path,
    ref: str,
    allowed: re.Pattern[str],
    findings: list[Finding],
    *,
    base_ref: str | None = None,
) -> None:
    revision = f"{base_ref}..{ref}" if base_ref else ref
    output = _git(cwd, "log", revision, "--format=%H%x09%an%x09%ae%x09%cn%x09%ce")
    for line in output.splitlines():
        if not line:
            continue
        commit, author_name, author_email, committer_name, committer_email = line.split("\t")
        _check_email(
            findings=findings,
            allowed=allowed,
            ref=ref,
            object_id=commit,
            field="author",
            name=author_name,
            email=author_email,
        )
        _check_email(
            findings=findings,
            allowed=allowed,
            ref=ref,
            object_id=commit,
            field="committer",
            name=committer_name,
            email=committer_email,
        )


def _scan_tag(cwd: Path, ref: str, allowed: re.Pattern[str], findings: list[Finding]) -> None:
    object_type = _git(cwd, "for-each-ref", "--format=%(objecttype)", ref).strip()
    if object_type != "tag":
        return
    object_id = _git(cwd, "rev-parse", ref).strip()
    tag = _git(cwd, "cat-file", "-p", ref)
    for line in tag.splitlines():
        if not line.startswith("tagger "):
            continue
        identity = line.removeprefix("tagger ")
        if "<" not in identity or ">" not in identity:
            findings.append(Finding(ref, object_id, "tagger", identity, ""))
            return
        name = identity.split("<", 1)[0].strip()
        email = identity.split("<", 1)[1].split(">", 1)[0]
        _check_email(
            findings=findings,
            allowed=allowed,
            ref=ref,
            object_id=object_id,
            field="tagger",
            name=name,
            email=email,
        )
        return


def check_metadata(
    cwd: Path,
    refspecs: list[str],
    email_pattern: str,
    *,
    base_ref: str | None = None,
    scan_tags: bool = True,
) -> list[Finding]:
    allowed = re.compile(email_pattern)
    findings: list[Finding] = []
    refs = _expand_refs(cwd, refspecs)
    if not refs:
        raise ValueError("no refs matched")
    for ref in refs:
        _scan_commits(cwd, ref, allowed, findings, base_ref=base_ref)
        if scan_tags and base_ref is None:
            _scan_tag(cwd, ref, allowed, findings)
    return findings


def summarize_metadata_check(
    *,
    refs: list[str],
    email_pattern: str,
    findings: list[Finding],
    status: str,
    base_ref: str | None = None,
    scan_tags: bool = True,
) -> CheckSummary:
    return CheckSummary(
        status=status,
        mode="introduced" if base_ref else "full",
        refs=refs or ["HEAD"],
        base_ref=base_ref,
        tag_scope="skipped" if not scan_tags or base_ref else "selected_refs",
        allowed_email_regex=email_pattern,
        finding_count=len(findings),
    )


def build_summary(args: argparse.Namespace, findings: list[Finding], status: str) -> CheckSummary:
    return summarize_metadata_check(
        refs=args.refs or ["HEAD"],
        email_pattern=args.allowed_email_regex,
        findings=findings,
        status=status,
        base_ref=args.base_ref or None,
        scan_tags=not args.no_tags,
    )


def print_summary(summary: CheckSummary, summary_format: str) -> None:
    if summary_format == "none":
        return
    if summary_format == "json":
        print(json.dumps(summary.as_dict(), sort_keys=True))
        return
    print(summary.as_text())


def check_public_git_metadata(args: argparse.Namespace) -> int:
    try:
        findings = check_metadata(
            Path(args.cwd).resolve(),
            args.refs or ["HEAD"],
            args.allowed_email_regex,
            base_ref=args.base_ref,
            scan_tags=not args.no_tags,
        )
    except (subprocess.CalledProcessError, ValueError) as exc:
        print(f"metadata check failed: {exc}", file=sys.stderr)
        return 2

    if findings:
        for finding in findings:
            print(
                f"{finding.ref}: {finding.object_id}: {finding.field} "
                f"{finding.name} <{finding.email}> is not allowed"
            )
        print_summary(build_summary(args, findings, "failed"), args.summary_format)
        return 1

    print("public git metadata ok")
    print_summary(build_summary(args, findings, "passed"), args.summary_format)
    return 0


def add_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "check-public-git-metadata",
        help="Fail when selected refs use non-noreply public git email metadata",
    )
    parser.add_argument("--cwd", default=".", help="Repository checkout to inspect.")
    parser.add_argument(
        "--ref",
        action="append",
        dest="refs",
        help="Ref or for-each-ref glob to inspect. Repeatable. Defaults to HEAD.",
    )
    parser.add_argument(
        "--allowed-email-regex",
        default=DEFAULT_EMAIL_PATTERN,
        help="Regex for allowed public email metadata.",
    )
    parser.add_argument(
        "--base-ref",
        help=(
            "Only inspect commits reachable from each --ref but not from this base "
            "ref, for example origin/main. Tagger metadata is skipped in range mode."
        ),
    )
    parser.add_argument(
        "--no-tags",
        action="store_true",
        help="Skip annotated tagger metadata checks for selected tag refs.",
    )
    parser.add_argument(
        "--summary-format",
        choices=("none", "text", "json"),
        default="none",
        help="Print a compact scope summary after the check result.",
    )
    parser.set_defaults(func=check_public_git_metadata)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_parser(subparsers)
    args = parser.parse_args(["check-public-git-metadata", *sys.argv[1:]])
    return args.func(args)
