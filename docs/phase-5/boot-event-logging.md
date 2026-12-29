# Phase 5 — Boot Event Logging (Step 5)

Status: implemented and tested in QEMU + OVMF (TCG) on 2026-12-29. Software
log only; not measured boot and not hardware-rooted.

## 1. Format

Events are single ASCII lines on the serial console (and therefore in every
evidence serial log):

```text
UOS_BOOT_EVENT seq=<n> prev=<16 hex chars> <text...>
```

- `seq` — 1-based sequence number inside one segment.
- `prev` — first 16 hex characters of the previous event's chain digest
  (`0000000000000000` for `seq=1`).
- `<text...>` — `event=<name> key=value ...` payload, no newline.

Hash chain (per segment):

```text
digest_0 = "0" * 64                              (64 ASCII zeros)
digest_i = SHA256(hex_digest_{i-1} || text_i)    (hex_digest = lowercase hex of digest)
prev printed for event i = hex_digest_{i-1}[0..16]
```

A change to any event text, order or omission breaks the recomputed chain.

Segments: UBM (firmware/UBM events), early initramfs `/init`, and userspace
`/sbin/init` each start a new segment at `seq=1`. Cross-segment binding needs
a TPM measurement; until then the segments are independent chains in the same
serial log.

## 2. Events emitted

| Producer | Event text examples | Meaning |
|---|---|---|
| UBM | `event=firmware secureboot=ENABLED setupmode=USER` | firmware Secure Boot state at UBM start |
| UBM | `event=ubm_start build=ubm-p5-1 mode=read-only` | UBM build identity |
| UBM | `event=bootorder entries=2 duplicate=false odd_length=false` | BootOrder presence/shape (read-only) |
| UBM | `event=bootnext status=ABSENT` / `status=PRESENT id=N` | BootNext state (read-only) |
| UBM | `event=manifest result=VALID alg=ed25519 version=1 entries=1` | signed manifest accepted |
| UBM | `event=manifest result=REJECTED code=E_MANIFEST_*` | manifest rejected (with reason) |
| UBM | `event=manifest result=UNSIGNED policy=legacy_allowed secureboot=...` | legacy unsigned control path (Secure Boot off only) |
| UBM | `event=entry id=<id> result=VALID os=linux strategy=chainload_signed` | entry accepted |
| UBM | `event=entry id=<id> result=INVALID code=E_*` / `result=DISABLED reason=...` | entry rejected/disabled |
| UBM | `event=manifest_summary entries=N valid=N invalid=N disabled=N` | validation totals |
| UBM | `event=decision selected=<id> priority=<p>` | selected entry |
| UBM | `event=uki_load result=LOADED selected=<id> stage=start_image_pending` | UKI accepted by `LoadImage`, about to start |
| UBM | `event=uki_load result=REJECTED code=E_SECURE_BOOT_VERIFICATION_FAILED stage=load_image status=0x...` | firmware rejected the UKI signature |
| UBM | `event=uki_load result=FAILED code=START_IMAGE_FAILED status=0x...` | `StartImage` failed (for example corrupted kernel) |
| UBM | `event=recovery reason=<...> stage=<...>` | recovery entered and why |
| initramfs `/init` | `event=initramfs_start kernel=<ver>` | kernel ran `/init` as PID 1 |
| initramfs `/init` | `event=initramfs_rootfs result=PRESENT` / `result=MISSING code=NO_ROOTFS\|NO_INIT_IN_ROOTFS` | rootfs check |
| initramfs `/init` | `event=initramfs_pivot root=tmpfs` | switch_root handover |
| initramfs `/init` | `event=recovery reason=RECOVERY_REQUESTED\|NO_ROOTFS\|NO_INIT_IN_ROOTFS stage=initramfs` | recovery path |
| `/sbin/init` | `event=userspace_start pid=1` | userspace init started |
| `/sbin/init` | `event=userspace_log result=WRITABLE` | root filesystem write check |
| `/sbin/init` | `event=userspace_ready userland=universal-os-test-userspace` | userspace ready |
| `/sbin/init` | `event=boot_result result=OK` | boot completed before poweroff |

Kernel messages (`EFI stub: ...`, `Run /init as init process`, `Kernel
panic ...`) are emitted by the kernel/`systemd-stub` itself and are checked
as separate serial-log markers, not as chained events.

## 3. Why the "normal exit" line is missing on a UKI boot

`StartImage` on a Linux UKI does not return to UBM on success: the kernel runs
and powers the machine off. UBM therefore logs
`event=uki_load result=LOADED ... stage=start_image_pending` **before**
`StartImage`. The older `UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED`
line still appears for returning test payloads (Phase 4 `ovmf_proof.py`).

## 4. Verification in the harness

`scripts/phase5_integrated_security.py` → `verify_event_chain(log)`:

- parses every `UOS_BOOT_EVENT` line;
- restarts a segment on `seq=1`, checks `prev` against the recomputed chain
  and checks there are no sequence gaps;
- fails the scenario if `expect_event_chain` is true and the chain is broken
  or absent.

Verified scenarios with chains: `01`, `06`–`13`, `17`–`22` (see
`docs/phase-5/integrated-security-test-report.md`). Tampering detection was
also tested at the unit level in `crates/ubm-manifest/tests/vectors.rs`
(manifest bytes) and by the chain algorithm itself: any modified `text` or
`prev` value changes `SHA256(prev_hex || text)` for that event and all later
`prev` fields.

Quick independent check:

```sh
python3 - <<'EOF'
import re, hashlib
log = open("docs/phase-5/evidence/01_valid_signed_chain.serial.log").read()
chain = "0" * 64
seq = 1
for line in log.splitlines():
    m = re.match(r"^UOS_BOOT_EVENT seq=(\d+) prev=([0-9a-f]{16}) (.*)$", line.strip())
    if not m:
        continue
    n, prev, text = int(m.group(1)), m.group(2), m.group(3)
    if n == 1:
        chain, seq = "0" * 64, 1
    assert n == seq and prev == chain[:16], (n, prev, chain[:16])
    chain = hashlib.sha256((chain + text).encode()).hexdigest()
    seq += 1
print("chain ok")
EOF
```

## 5. Limits

- Software log, forgeable by anyone who can write to serial/console; not
  TPM-rooted, no attestation.
- Segments are not cryptographically bound to each other (TPM measurement
  would do that).
- The serial console is the only sink; nothing is persisted to disk (UBM and
  the test initramfs write no files except `/var/log/boot.log` inside the
  ephemeral tmpfs in the userspace scenario).
- Event log is not yet fed to Windows/Android/macOS boot paths (not
  implemented).
