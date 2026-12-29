#!/usr/bin/env python3
"""Scan the Universal OS repository for private keys, certificates, tokens and
other secret-like material. Do not rely on file extensions only: the scan
looks at file contents and names.

Scans tracked/untracked working-tree files (excluding .git and build output)
for:
  - PEM/OpenSSH/PGP private key blocks
  - PKCS#12 / DER key-ish extensions (.key, .pem, .p12, .pfx, .jks)
  - high-confidence token patterns (AWS access key id, GitHub PAT, Slack
    token, private-key JSON markers)
  - raw Ed25519 private-key seeds cannot be distinguished from random test
    hashes, so the scan additionally flags any 32-byte hex string stored
    next to a word like `privkey`/`seed`/`secret`.
Prints a JSON summary. Exit code 1 on any finding, 0 when clean.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDE_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv"}
# The scanner source contains the detector patterns themselves, not secrets.
EXCLUDE_FILES = {"scripts/scan_secrets.py"}

CONTENT_PATTERNS = [
    ("pem_private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("openssh_private_key", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----")),
    ("pgp_private_key", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----")),
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("ethereum_private_key", re.compile(r'"private[_-]?key"\s*:\s*"[0-9a-fA-F]{64}"')),
    ("seed_assignment", re.compile(r"(?i)(priv(?:ate)?[_ -]?key|signing[_ -]?seed)[^\n]{0,20}[:=][^\n]{0,10}[0-9a-fA-F]{64}")),
]
SECRET_EXTENSIONS = {".key", ".pem", ".p12", ".pfx", ".jks", ".der", ".crt", ".cer", ".ppk"}


def candidate_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(ROOT).parts
        if any(part in EXCLUDE_DIRS for part in rel_parts):
            continue
        if path.stat().st_size > 2 * 1024 * 1024:
            continue
        files.append(path)
    return files


def main() -> int:
    findings: list[dict] = []
    scanned = 0
    for path in candidate_files():
        rel = path.relative_to(ROOT).as_posix()
        if rel in EXCLUDE_FILES:
            continue
        if path.suffix.lower() in SECRET_EXTENSIONS:
            findings.append({"file": rel, "kind": "secret_file_extension"})
        try:
            data = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        for kind, rx in CONTENT_PATTERNS:
            for m in rx.finditer(data):
                line = data[: m.start()].count("\n") + 1
                findings.append({"file": rel, "line": line, "kind": kind})
                break
    summary = {
        "scanned_files": scanned,
        "findings": findings,
        "clean": not findings,
        "patterns": [k for k, _ in CONTENT_PATTERNS],
        "secret_extensions": sorted(SECRET_EXTENSIONS),
    }
    print(json.dumps(summary, indent=2))
    return 0 if not findings else 1


if __name__ == "__main__":
    sys.exit(main())
