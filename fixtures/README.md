# Fixtures

Test data for `crates/uhdm-model`. All fixture identities use the
`placeholder-*` prefix or test tokens. They are not real operating systems,
kernels, drivers or hardware, and they are not compatibility claims.

The four official OS identities (Android, Windows, Linux, macOS) are project
data, not fixtures. They live in `config/os-catalog.json`.

- `drivers/` — driver package manifests (schema: `schemas/driver-package.schema.json`)
- `hcd/` — HCD test records (schema: `schemas/hcd-record.schema.json`)
- `profiles/` — HVL guest profiles (schema: `schemas/guest-profile.schema.json`)
- `adapters/` — driver adapter install plans (schema: `schemas/adapter-contract.schema.json`)
- `discovery/` — read-only hardware captures (schema: `schemas/hardware-capture.schema.json`);
  real Surface Book 2 captures use `capture_kind = real`
- `hardware-tests/` — per-profile feature test reports (schema: `schemas/hardware-test-report.schema.json`);
  upstream and linux-surface reports stay separate
- `ubm/` — UBM boot entries (schema: `schemas/ubm-entry.schema.json`)

No real hardware capture, real test report or real HCD record exists yet.
