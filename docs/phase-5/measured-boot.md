# Phase 5 — Measured Boot and TPM 2.0 (Step 5)

Status: **blocked / untested** in this environment. No TPM device, no
`swtpm`, no PCR extension and no event-log measurement was run. This document
records the difference between Secure Boot and Measured Boot, what is in place,
and the exact work needed to test it.

## 1. Secure Boot is not measured boot

| Aspect | Secure Boot (tested in Phase 4/5) | Measured Boot (not tested) |
|---|---|---|
| Question answered | "May this code run?" | "What code ran, and can I prove it later?" |
| Mechanism | Signature verification of UBM and UKI against `db`; Ed25519 manifest signature in UBM | Hashing/extending every component into TPM 2.0 PCRs, recording an event log |
| Enforcement | Refuses unsigned/tampered images (firmware `Access Denied`) | Does not refuse by itself; enables sealing/attestation policies |
| State | PASS in QEMU + OVMF with test keys | BLOCKED |
| Where it fails | Unsigned image is rejected before it runs | A validly signed but vulnerable component still runs and is measured |

Secure Boot does not prove later which manifest or entry was used; measured
boot would. Both are complementary and neither replaces the other.

## 2. Current state of the proof environment

| Component | State |
|---|---|
| QEMU 8.2.2 in `/tmp/qroot` | present |
| OVMF 2024.02 (`OVMF_CODE_4M.secboot.fd`) | present; TPM 2.0 support is compiled into OVMF builds, but it only exposes TPM if QEMU provides one |
| `swtpm` / `swtpm-tools` | **not installed** in the sandbox; not downloaded by `scripts/setup_ovmf_env.sh` |
| `tpm2-tools` (`tpm2_pcrread`, `tpm2_eventlog`, `tpm2_quote`) | **not installed** in the sandbox |
| Host TPM device (`/dev/tpm0`, `/dev/tpmrm0`) | not present |
| UBM / UKI / initramfs PCR extension | **not implemented** |

Therefore no PCR value, event log or attestation result exists for this
phase. Nothing is claimed about PCR 0–7, Secure Boot policy PCR 7, or UKI
measurement (`systemd-stub` measures the UKI sections when a TPM is present,
but that code path did not run here).

## 3. What was implemented instead

- A **software boot event log** with hash chaining in UBM, the initramfs and
  `/sbin/init` (see `docs/phase-5/boot-event-logging.md`). It records the
  same stages a measured-boot event log would, and the harness verifies its
  order and hash chain, but it is **not hardware-rooted**: an attacker with
  write access to the serial log or memory can forge it. It must not be
  described as measured boot.
- The event log deliberately covers the required stages: firmware Secure
  Boot state, UBM start, manifest validation, UKI load result, kernel start
  (kernel markers), initramfs start, userspace start, errors, recovery and
  the reason a boot stopped.

## 4. Test plan when a virtual TPM is available

1. Add `swtpm` and `tpm2-tools` to `scripts/setup_ovmf_env.sh` (record
   versions/hashes in `TOOL-PROVENANCE.txt`).
2. Start QEMU with a TPM 2.0 CRB device:

   ```sh
   mkdir -p /tmp/swtpm-state
   swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm-state \
     --ctrl type=unixio,path=/tmp/swtpm-state/swtpm.sock \
     --server type=unixio,path=/tmp/swtpm-state/tpm.sock &
   qemu-system-x86_64 ... \
     -chardev socket,id=chrtpm,path=/tmp/swtpm-state/swtpm.sock \
     -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0
   ```

3. In the test userspace (or initramfs), run `tpm2_pcrread` and record
   PCRs 0–7 before poweroff; verify that PCR 7 changes with Secure Boot state
   and that the UKI/kernel/initrd measurements appear in the event log
   (`tpm2_eventlog`).
4. Add negative checks: tampered UKI must not extend the same values; changing
   one byte of the manifest must change the recorded event log chain.
5. Only after this passes, document PCR usage for `BootNext`/sealing.

## 5. What must not be claimed

- A virtual TPM is **not** a real TPM and does not prove hardware behavior of
  the Surface Book 2 (firmware TPM 2.0, PCR banks, firmware event log).
- A passing software event log is **not** measured boot and **not** remote
  attestation.
- No PCR values are reported in Phase 5 because none were measured.

Status summary: TPM 2.0 / PCR measurement / measured boot = **blocked**
(no TPM device or tools in the isolated environment); software boot event
log = **implemented and tested**.
