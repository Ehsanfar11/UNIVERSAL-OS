# Phase 6 — Manifest Key Lifecycle, Rotation, Revocation and Anti-Rollback

Date: 2026-12-29. All work is isolated: test keys are generated in `/tmp` and
deleted with the work directory; no production key is created, enrolled or
committed. The Surface Book 2 was not touched.

## 1. Manifest trust model (implemented)

- Manifest format `ubm-manifest version=1` with required header lines
  `alg=ed25519`, `key_id=<id>`, `serial=<decimal u64>` and entry lines.
- UBM pins a trust list at build time: `UBM_MANIFEST_TRUST="key_id:pubhex,..."`
  (32-byte Ed25519 public keys, hex). Empty list fails closed.
- Anti-rollback: `UBM_MANIFEST_MIN_SERIAL=<u64>` is pinned at build time
  (default 0). A correctly signed manifest with `serial < min_serial` is
  rejected with `E_MANIFEST_ROLLBACK`; a malformed serial is
  `E_MANIFEST_BAD_SERIAL`.

## 2. Rotation test

Two test keys are generated (`old`, `new`) and both are pinned:

```text
UBM_MANIFEST_TRUST="uos-test-manifest-old:<old_pub>,uos-test-manifest-new:<new_pub>"
```

- Manifest signed with `old` → accepted (`p6_01`, Phase 5 scenario 01).
- Manifest signed with `new` → accepted (`p6_07_rotated_key_accepted`,
  Phase 5 scenario 22).
- Manifest signed with an unpinned `rogue` key → rejected
  `E_MANIFEST_UNKNOWN_KEY` (Phase 5 scenario 05).

## 3. Revocation test

The same `new` key is pinned alone in a second UBM build:

```text
UBM_MANIFEST_TRUST="uos-test-manifest-new:<new_pub>"
```

- Manifest signed with the removed key `old` (valid signature, `serial=5`) →
  rejected `E_MANIFEST_UNKNOWN_KEY`, recovery reset, no boot
  (`p6_06_revoked_key_rejected`).
- Empty trust list is also fail-closed (host vector test).

Revocation is therefore enforced by the build-time trust list: an operator
rebuilds UBM without the revoked public key and with a raised
`UBM_MANIFEST_MIN_SERIAL`.

## 4. Anti-rollback / downgrade test

UBM built with `UBM_MANIFEST_MIN_SERIAL=5`:

- `serial=5` → accepted (`p6_01`, `p6_07`, Ubuntu guest scenario with
  minimum 7 and `serial=7`).
- `serial=2` with a valid signature from a trusted key → rejected
  `E_MANIFEST_ROLLBACK` (`p6_05_manifest_rollback_rejected`).
- Host tests: serial 5 vs minimum 5 accepted, minimum 6 / `u64::MAX`
  rejected; negative/hex/overflow serial strings rejected `E_MANIFEST_BAD_SERIAL`.

Limits: the pinned minimum is a build constant. Advancing it requires a new
UBM build (and firmware measurement/attestation of the new UBM); UBM cannot
read a monotonic hardware counter without a TPM NV counter, which is not
implemented. Rollback of the UBM binary itself is covered by the firmware
code-signing key (Secure Boot db) and, when measured, by PCR 8 / attestation.

## 5. Key custody and secret scan

- Private keys (`manifest*.key`, `db.key`, `pk.key`, `kek.key`, `rogue.key`)
  are generated per run under `/tmp/uos-phase*-security/keys` and never
  written into the repository.
- `scripts/scan_secrets.py` scans working-tree content and filenames (not
  only extensions) for PEM/OpenSSH/PGP private key blocks, secret-like file
  extensions (`.key .pem .p12 .pfx .jks .der .crt .cer .ppk`), AWS access key
  ids, GitHub/Slack tokens, private-key JSON seed fields and
  `private_key=64hex` assignments. It skips its own source (which holds the
  detector patterns) and build output.
- Final scan result is stored in the Phase 6 final report and run in CI.

## 6. Still blocked / not implemented

| Item | Status |
|---|---|
| Test key generation, rotation, revocation, rollback in UBM | passed (QEMU + OVMF) |
| Production key generation / HSM / custody / enrollment | blocked (owner keys and hardware; not done) |
| `dbx` revocation of UBM/UKI binaries | blocked (needs real firmware + owner keys) |
| TPM NV monotonic counter for serial | untested (not implemented) |
| Real firmware trust list update (`SetVariable` signed update) | untested (not performed) |
