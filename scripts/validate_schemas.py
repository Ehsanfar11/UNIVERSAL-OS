#!/usr/bin/env python3
"""Validate Universal OS JSON Schemas and the JSON data that uses them.

Checks:
  1. Every schema in schemas/*.schema.json is a valid JSON Schema 2020-12.
  2. config/os-catalog.json matches schemas/os-catalog.schema.json.
  3. config/reference-environment.json and config/reference-hardware.json
     match their schemas.
  4. Fixtures in fixtures/drivers, fixtures/hcd, fixtures/profiles,
     fixtures/adapters, fixtures/discovery, fixtures/hardware-tests and
     fixtures/ubm match their schemas.

Exit code 0 when all files pass, 1 on any error.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]

DATA_CHECKS = [
    ("config/os-catalog.json", "schemas/os-catalog.schema.json"),
    (
        "config/reference-environment.json",
        "schemas/reference-environment.schema.json",
    ),
    (
        "config/reference-hardware.json",
        "schemas/reference-hardware.schema.json",
    ),
    ("fixtures/drivers/*.json", "schemas/driver-package.schema.json"),
    ("fixtures/hcd/*.json", "schemas/hcd-record.schema.json"),
    ("fixtures/profiles/*.json", "schemas/guest-profile.schema.json"),
    ("fixtures/adapters/*.json", "schemas/adapter-contract.schema.json"),
    ("fixtures/discovery/*.json", "schemas/hardware-capture.schema.json"),
    ("fixtures/hardware-tests/*.json", "schemas/hardware-test-report.schema.json"),
    ("fixtures/ubm/*.json", "schemas/ubm-entry.schema.json"),
    ("fixtures/ubm-manifest/*.json", "schemas/ubm-manifest.schema.json"),
]


def load_json(path: Path) -> object:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    errors: list[str] = []

    schemas: dict[str, Draft202012Validator] = {}
    schema_files = sorted((ROOT / "schemas").glob("*.schema.json"))
    if not schema_files:
        errors.append("no schema files found in schemas/")
    for schema_path in schema_files:
        rel = schema_path.relative_to(ROOT).as_posix()
        try:
            schema = load_json(schema_path)
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue
        try:
            Draft202012Validator.check_schema(schema)
        except Exception as exc:  # jsonschema.SchemaError and friends
            errors.append(f"{rel}: invalid JSON Schema: {exc}")
            continue
        schemas[rel] = Draft202012Validator(schema)
        print(f"schema ok: {rel}")

    for data_glob, schema_rel in DATA_CHECKS:
        validator = schemas.get(schema_rel)
        if validator is None:
            errors.append(f"{data_glob}: schema {schema_rel} is not loaded")
            continue
        matches = sorted(ROOT.glob(data_glob))
        if not matches:
            errors.append(f"{data_glob}: no files found")
            continue
        for data_path in matches:
            rel = data_path.relative_to(ROOT).as_posix()
            try:
                instance = load_json(data_path)
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: invalid JSON: {exc}")
                continue
            problems = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
            if problems:
                for problem in problems:
                    location = "/".join(str(part) for part in problem.path) or "(root)"
                    errors.append(f"{rel} [{location}]: {problem.message}")
            else:
                print(f"data ok: {rel}")

    if errors:
        print("\nSchema validation FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print("\nAll schemas and data files are valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
