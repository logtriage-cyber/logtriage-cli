#!/usr/bin/env python3
"""
Anonymity check for everything LogTriage pushes to a public place (expansion plan §1.1, 2026-12-13).

The LogTriage brand is the only public identity: no personal name, personal email, personal GitHub
handle, address or phone in code, commit metadata, manifests, READMEs or image metadata.

Checks (each one can be run alone):
  --config DIR        git config user.name / user.email of the repository in DIR are a brand identity
  --repo DIR          every commit in --range (default: all) has a brand author and committer, and no
                      commit message holds an identity string
  --tree DIR          no file under DIR holds an identity string; images carry no author/GPS metadata;
                      personal-looking email addresses (gmail, outlook...) other than the brand's are
                      reported as warnings (sample logs hold synthetic ones)

Identity strings (what must never appear) come from, in this order:
  --identities-from PRIVATE_REPO   the private repo's own commit authors (names, emails, email local
                                   parts) and its GitHub owner, minus the brand identities, plus
                                   PRIVATE_REPO/.private/identity_strings.txt (git-ignored, one per line)
  --identity-file FILE             one string per line
  $ANONYMITY_IDENTITY_STRINGS      newline- or comma-separated (a CI secret)
Without any of them (the public repos' own CI), the identity-string checks are skipped and only the
metadata checks run.

Never prints an identity string: a hit names the entry by its number and source, and the location.
Exit status 1 on any error. Standard library only, so the public repos can run it as is.
"""
from __future__ import annotations

import argparse
import fnmatch
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

BRAND_NAMES = {"logtriage", "logtriage-cyber", "logtriage-bot", "github", "github-actions[bot]",
               "dependabot[bot]", "web-flow"}
BRAND_EMAILS = ("logtriage@gmail.com", "logtriage+*@gmail.com", "*@logtriage.app", "noreply@github.com",
                "*+logtriage-cyber@users.noreply.github.com", "logtriage-cyber@users.noreply.github.com",
                "41898282+github-actions[bot]@users.noreply.github.com",
                "*+dependabot[bot]@users.noreply.github.com")
# Tokens too generic to search for even if a person's git name happens to be one.
TOO_GENERIC = {"admin", "user", "root", "github", "logtriage", "deploy", "test", "bot", "dev"}
PERSONAL_DOMAINS = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?:gmail|googlemail|outlook|hotmail|yahoo|icloud|me|proton|protonmail|live|aol|gmx|"
    r"yandex|mail)\.[A-Za-z.]{2,6}\b")
TEXT_LIMIT = 5 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", ".astro", ".mypy_cache"}
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".tif", ".tiff"}
METADATA_MARKERS = (b"Artist", b"Author", b"Copyright", b"GPSInfo", b"GPSLatitude", b"dc:creator",
                    b"photoshop:AuthorsPosition", b"xmp:CreatorTool")


@dataclass
class Identity:
    number: int
    text: str
    source: str
    pattern: re.Pattern[str]


@dataclass
class Report:
    errors: list[str]
    warnings: list[str]

    def error(self, text: str) -> None:
        self.errors.append(text)

    def warn(self, text: str) -> None:
        self.warnings.append(text)


def is_brand_email(email: str) -> bool:
    email = email.strip().lower()
    # "[bot]" is literal text in these addresses, not an fnmatch character class.
    return any(email == p if "*" not in p else fnmatch.fnmatchcase(email, p.replace("[", "[[]"))
               for p in BRAND_EMAILS)


def is_brand_name(name: str) -> bool:
    return name.strip().lower() in BRAND_NAMES


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
    return out.stdout


def _pattern(text: str) -> re.Pattern[str]:
    escaped = re.escape(text)
    # Whole words only, so a short name is not found inside unrelated identifiers.
    return re.compile(rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])", re.IGNORECASE)


def collect_identities(private_repo: Path | None, identity_file: Path | None, env: str | None) -> list[Identity]:
    raw: list[tuple[str, str]] = []
    if private_repo is not None:
        for line in _git(private_repo, "log", "--format=%an%x09%ae%x09%cn%x09%ce").splitlines():
            parts = line.split("\t")
            for name, email in ((parts[0], parts[1]), (parts[2], parts[3])) if len(parts) == 4 else ():
                if name and not is_brand_name(name):
                    raw.append((name, "git author"))
                if email and not is_brand_email(email):
                    raw.append((email, "git email"))
                    full = email.split("@", 1)[0]
                    # 12345+handle@users.noreply.github.com → handle; name+tag@x → name
                    local = full.split("+", 1)[-1] if email.lower().endswith("noreply.github.com") else full.split("+", 1)[0]
                    raw.append((local, "git email local part"))
        origin = _git(private_repo, "remote", "get-url", "origin").strip()
        m = re.search(r"github\.com[:/]+([^/]+)/", origin)
        if m and not is_brand_name(m.group(1)):
            raw.append((m.group(1), "GitHub owner of the private repo"))
        owner = os.environ.get("GITHUB_REPOSITORY_OWNER", "")
        if owner and not is_brand_name(owner):
            raw.append((owner, "GITHUB_REPOSITORY_OWNER"))
        private_file = private_repo / ".private" / "identity_strings.txt"
        if private_file.is_file():
            raw += [(s, f".private/identity_strings.txt line {n}") for n, s in _lines(private_file.read_text(encoding="utf-8"))]
    if identity_file is not None:
        raw += [(s, f"{identity_file.name} line {n}") for n, s in _lines(identity_file.read_text(encoding="utf-8"))]
    if env:
        entries = [s for s in re.split(r"[\n,]", env) if s.strip() and not s.strip().startswith("#")]
        raw += [(s, f"ANONYMITY_IDENTITY_STRINGS line {n}") for n, s in enumerate(entries, 1)]
    seen: set[str] = set()
    out: list[Identity] = []
    for text, source in raw:
        text = text.strip()
        key = text.lower()
        if len(text) < 3 or key in seen or key in TOO_GENERIC:
            continue
        seen.add(key)
        out.append(Identity(len(out) + 1, text, source, _pattern(text)))
    return out


def _lines(text: str) -> list[tuple[int, str]]:
    """(line number in the list, entry): a hit is reported by that number, never by its text."""
    return [(n, ln.strip()) for n, ln in enumerate(text.splitlines(), 1)
            if ln.strip() and not ln.lstrip().startswith("#")]


def _hit(identities: list[Identity], text: str) -> Identity | None:
    for ident in identities:
        if ident.pattern.search(text):
            return ident
    return None


def check_config(repo: Path, report: Report) -> None:
    name = _git(repo, "config", "user.name").strip()
    email = _git(repo, "config", "user.email").strip()
    if not name or not is_brand_name(name):
        report.error(f"{repo}: git config user.name is not a brand identity (set it to LogTriage)")
    if not email or not is_brand_email(email):
        report.error(f"{repo}: git config user.email is not a brand address (set it to logtriage@gmail.com)")


def check_commits(repo: Path, rev_range: str | None, identities: list[Identity], report: Report,
                  first_parent: bool = False) -> None:
    args = ["log", "--format=%H%x09%an%x09%ae%x09%cn%x09%ce%x1f%B%x1e"]
    if first_parent:  # the commits pushed to the branch itself, not those inside a merged pull request
        args.append("--first-parent")
    if rev_range:
        args.append(rev_range)
    for record in _git(repo, *args).split("\x1e"):
        record = record.strip()
        if not record:
            continue
        head, _, body = record.partition("\x1f")
        parts = head.split("\t")
        if len(parts) != 5:
            continue
        sha, an, ae, cn, ce = parts
        short = sha[:10]
        if not is_brand_name(an) or not is_brand_email(ae):
            report.error(f"commit {short}: author is not a brand identity")
        if not is_brand_name(cn) or not is_brand_email(ce):
            report.error(f"commit {short}: committer is not a brand identity")
        ident = _hit(identities, body)
        if ident:
            report.error(f"commit {short}: message holds identity at {ident.source}")


def _image_metadata(data: bytes) -> list[str]:
    found = []
    head = data[:1 << 20]
    if head.startswith(b"\xff\xd8") and b"Exif\x00\x00" in head[:65536]:
        found.append("EXIF block")
    for marker in METADATA_MARKERS:
        if marker in head:
            found.append(marker.decode())
    return found


def check_tree(root: Path, identities: list[Identity], report: Report) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            path = Path(dirpath) / fname
            rel = path.relative_to(root).as_posix()
            ident = _hit(identities, rel)
            if ident:
                report.error(f"{rel}: file path holds identity at {ident.source}")
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if path.suffix.lower() in IMAGE_SUFFIXES:
                meta = _image_metadata(data)
                if meta:
                    report.error(f"{rel}: image carries metadata ({', '.join(sorted(set(meta)))}); strip it")
                text = data.decode("latin-1")
                ident = _hit(identities, text)
                if ident:
                    report.error(f"{rel}: image bytes hold identity at {ident.source}")
                continue
            if len(data) > TEXT_LIMIT or b"\0" in data[:8192]:
                continue
            text = data.decode("utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), 1):
                ident = _hit(identities, line)
                if ident:
                    report.error(f"{rel}:{lineno}: holds identity at {ident.source}")
                for m in PERSONAL_DOMAINS.finditer(line):
                    if not is_brand_email(m.group(0)):
                        report.warn(f"{rel}:{lineno}: a personal-looking email address (check it is synthetic)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--config", type=Path, help="repository whose git config must be a brand identity")
    ap.add_argument("--repo", type=Path, help="repository whose commits to check")
    ap.add_argument("--range", dest="rev_range", help="commit range for --repo, e.g. origin/main..HEAD")
    ap.add_argument("--first-parent", action="store_true", help="with --repo: skip commits inside merged PRs")
    ap.add_argument("--tree", type=Path, help="directory whose files to scan")
    ap.add_argument("--identities-from", type=Path, help="the private repo (derives the identity strings)")
    ap.add_argument("--identity-file", type=Path)
    ap.add_argument("--require-identities", action="store_true",
                    help="fail when no identity strings are available (private-repo CI)")
    ap.add_argument("--quiet-warnings", action="store_true")
    args = ap.parse_args(argv)

    identities = collect_identities(args.identities_from, args.identity_file,
                                    os.environ.get("ANONYMITY_IDENTITY_STRINGS"))
    report = Report([], [])
    if args.require_identities and not identities:
        report.error("no identity strings available: nothing to check the content against")
    if args.config:
        check_config(args.config, report)
    if args.repo:
        check_commits(args.repo, args.rev_range, identities, report, args.first_parent)
    if args.tree:
        check_tree(args.tree, identities, report)

    if not args.quiet_warnings:
        for w in report.warnings[:50]:
            print(f"warning  {w}")
        if len(report.warnings) > 50:
            print(f"warning  ... {len(report.warnings) - 50} more")
    for e in report.errors:
        print(f"ERROR    {e}")
    print(f"anonymity check: {len(identities)} identity strings, {len(report.errors)} errors, "
          f"{len(report.warnings)} warnings")
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
