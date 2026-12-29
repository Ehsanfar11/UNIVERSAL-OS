# Phase 5 — Key Ownership and Lifecycle Policy (Step 3)

Status: policy and test workflow implemented and exercised with **test keys
only** (generated in `/tmp` per run). No production key was created and no
real firmware key store was changed. This document is the policy the project
will follow when the owner approves real key provisioning.

## 1. Three independent key levels

The chain uses three separate trust levels. A key from one level must never be
used for another purpose.

| Level | Keys | Signed object | Verified by | Where the trust anchor lives |
|---|---|---|---|---|
| L1 — Secure Boot firmware | `PK`, `KEK`, `db` (and `dbx` for revocation) | UBM (`BOOTX64.EFI`) and Linux UKI (`linux-uki.efi`) | OVMF / laptop firmware | Firmware NVRAM (enrolled in Setup Mode) |
| L2 — UBM signing key | Code-signing key (X.509 code-signing cert) | The UBM UEFI application itself | Firmware `db` (L1) | `db` enrollment (an L2 certificate is enrolled in `db` or signed by a key in `db`) |
| L3 — Manifest signing key | Ed25519 key pair | Canonical `ubm.cfg` (`ubm.cfg.sig`) | UBM pinned trust list (`UBM_MANIFEST_TRUST` at build time) | Compiled into the signed UBM binary |

Why separate levels:

- **L1** is platform ownership: it controls what the firmware will execute at
  all. Losing it can make the machine unbootable until firmware recovery.
- **L2** controls which UBM binary runs. Rotating L2 changes only the UBM,
  not the platform keys.
- **L3** controls boot policy (which entries are allowed). Rotating L3 changes
  only a manifest signature and a UBM rebuild with the new pinned public key;
  no firmware variable changes.

In the proof harness L2 and one L1 key share the same test certificate
(`db`) for convenience. For production, the policy below requires L2 to be a
distinct certificate enrolled in `db` (or signed by a KEK/db key) so that
revoking UBM signing does not require revoking everything that `db` trusts.

## 2. Ownership and custody

| Item | Owner | Custodian | Handling rule |
|---|---|---|---|
| L1 PK | Project owner (device owner) | Owner offline media; optionally vendor firmware UI | Never leaves owner-controlled offline storage; never in CI or the repo |
| L1 KEK | Project owner | Owner offline storage | Used only to update `db`/`dbx` |
| L1 db / dbx | Project owner | Owner offline storage | `dbx` updates are explicit owner actions |
| L2 UBM signing key | Release manager (owner role until delegated) | Offline/HSM in the production environment | Only used in a release signing step run by the owner; never in CI |
| L3 manifest signing key | Release manager | Same as L2, separate key | Signs only canonical manifests; never used for PE signing |

No private key of L1, L2 or L3 may be:

- committed to Git (including test fixtures and documentation),
- printed in logs, reports, issues or chat,
- stored in CI secrets for untrusted pull-request builds,
- included in release artifacts, container images or caches.

Reports and documents record only **certificate/public-key SHA-256
fingerprints**. The harnesses generate test keys under `/tmp` and delete the
work directory on the next run.

## 3. Key generation

| Level | Algorithm | Generation | Notes |
|---|---|---|---|
| L1 PK | RSA-2048 or ECDSA P-256 (self-signed CA) | Offline tool (for example `openssl` or vendor tool) in a controlled environment | Referenced by owner GUID in firmware |
| L1 KEK | RSA-2048 or ECDSA P-256 | Offline | Separate key from PK |
| L1 db | RSA-2048 or ECDSA P-256 code-signing cert | Offline | Separate certs for L2 (UBM) and L1 (UKI/distro loader) are recommended |
| L2 UBM signing | RSA-2048 (or ECDSA P-256) code-signing cert | Offline/HSM | Used with `sbsign` |
| L3 manifest | **Ed25519** (RFC 8032) | Offline/HSM; public key pinned in UBM build | Private key never enters the UBM build |

The test workflow mirrors this with OpenSSL in `/tmp`:

- L1/L2: RSA-2048 self-signed certificates with `codeSigning` EKU
  (`pk`, `kek`, `db`, `rogue`).
- L3: Ed25519 keys (`manifest1`, `manifest2`, `manifest_rogue`).
- Enrollment for tests: `virt-fw-vars` writes PK/KEK/db into a **copy** of
  `OVMF_VARS_4M.fd`. No live firmware variable is touched.

## 4. Test keys vs production keys

| Property | Test key | Production key |
|---|---|---|
| Location | `/tmp/<harness>/keys`, regenerated each run | Owner-controlled offline media / HSM |
| Lifetime | One test run | Defined per policy (see rotation) |
| Trust scope | QEMU OVMF copy only | Real laptop firmware / signed UBM |
| Distribution | Not distributed; only public key/fingerprint in reports | Public cert in firmware / UBM build |
| Committed | Never | Never (private part); public key pinned in UBM is committed as a build input only |
| Flagging | Reports say "test keys only" | Requires owner sign-off record |

The build never accepts a default production key. `UBM_MANIFEST_TRUST` must be
set explicitly; an empty value makes UBM fail closed.

## 5. Multiple trusted keys and key IDs

- L3: UBM embeds a list `(key_id, public_key)`; a manifest selects its key
  with `key_id=`. Unknown `key_id` gives `E_MANIFEST_UNKNOWN_KEY`; a pinned
  `key_id` with a wrong key gives `E_MANIFEST_BAD_SIGNATURE`.
- Rotation test: the integrated suite pins two keys (`uos-test-manifest-1`,
  `uos-test-manifest-2`) and proves scenario `22_valid_rotated_manifest_key`
  (manifest signed with key 2) and scenario `01` (key 1).
- L1/L2: `db` holds multiple certificates; `dbx` removes/revokes them.

## 6. Rotation and revocation

### L3 manifest key (no firmware change)

1. Generate the new Ed25519 key pair offline.
2. Build a UBM release with both old and new public keys pinned
   (`UBM_MANIFEST_TRUST="old:...,new:..."`), sign the UBM with L2, test.
3. Start signing manifests with the new key (`key_id=<new>`).
4. Ship a UBM build with only the new key pinned; sign manifests with the new
   key only.
5. Destroy the old private key; record fingerprints and dates in the release
   record.

Revocation of the old key is effective when the UBM build that no longer
pins it is the one that runs (the UBM binary itself is covered by L2/L1).

### L2 UBM signing key

1. Generate a new L2 certificate; add it to `db` (using KEK) — or request the
   owner to do it.
2. Sign new UBM releases with the new L2 key; verify with `sbverify`.
3. Remove the old L2 certificate from `db` and add it to `dbx` when no signed
   UBM or UKI depends on it.

### L1 firmware keys

- `db`/`dbx` updates: owner action with KEK (firmware UI or signed update
  capsule). Never automated by UBM in this phase.
- `PK` change: only with owner present; a PK change rewrites KEK ownership.

### Expiry and invalid certificates

- L1/L2 X.509 certificates have validity dates; UEFI signature verification
  does not check expiry by itself. Policy: before a certificate expires,
  rotate; do not rely on firmware to reject an expired certificate.
- An expired or revoked certificate must be removed from `db`/pinned list by
  a new signed UBM/`dbx` update. UBM does not check manifest key expiry
  (no date field); trust is purely "pinned key id -> public key".

## 7. Recovery if a key is lost

| Lost key | Impact | Recovery |
|---|---|---|
| L3 manifest private key | Cannot sign new manifests for a UBM build that pins it | Build and sign a new UBM (L2) with a new pinned key (rotation path). No firmware change |
| L2 UBM signing private key | Cannot sign new UBM binaries that `db` accepts | New L2 cert added to `db` (owner/KEK); re-sign UBM |
| L1 KEK private key | Cannot update `db`/`dbx` through firmware UI | Owner performs firmware recovery or PK reset flow (must be planned with the device owner; not automated) |
| L1 PK private key | Cannot change KEK ownership | Museum/reset flow per firmware vendor; out of scope for this phase |
| `dbx` misconfiguration | Signed images may be refused | Owner-level firmware recovery; test on OVMF first |

All recovery paths are **manual owner actions** on real hardware; none is
implemented in UBM in this phase.

## 8. Environment separation

- Test and production keys use different key IDs (`uos-test-*` in tests) and
  different trust lists.
- Test harnesses run only against copies of `OVMF_VARS_4M.fd` under `/tmp`;
  they never call `SetVariable` on the host and never write to a disk.
- Production builds must not accept `uos-test-*` keys; the build input
  `UBM_MANIFEST_TRUST` is supplied by the release environment.
- CI runs only with generated test keys and never has access to L1/L2/L3
  production private keys.

## 9. Current status

| Item | Status |
|---|---|
| Key hierarchy design | implemented (this document) |
| Test key generation and pinning workflow | tested in QEMU + OVMF |
| Two-key trust list / rotation acceptance | tested (scenarios 01 and 22) |
| Revocation (`dbx`) with owner keys | untested — blocked on real hardware and owner-provided keys |
| Owner key generation / HSM storage | untested — requires owner |
| Private-key leak check | tested: repository scan in Phase 5 final checks |
