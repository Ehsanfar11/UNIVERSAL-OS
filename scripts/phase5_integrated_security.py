#!/usr/bin/env python3
"""Phase 5 integrated security and failure test suite for Universal OS.

One harness that exercises the whole isolated boot chain in QEMU + OVMF:

  firmware (Secure Boot on/off) -> signed UBM -> signed manifest (Ed25519)
    -> signed Linux UKI (systemd-stub) -> kernel -> initramfs -> userspace

Covered scenarios (see SCENARIOS below):
  1  valid signed chain (UBM + manifest + UKI -> userspace, event chain)
  2  unsigned UBM rejected by firmware
  3  unsigned manifest rejected (secure boot on)
  4  manifest with bad signature
  5  manifest with unknown key id
  6  unsigned UKI rejected by firmware
  7  UKI with invalid (corrupted) signature
  8  UKI signed with a key outside db
  9  UKI tampered after signing (content changed, manifest hash matches)
  10 invalid (non-PE) EFI file
  11 missing boot file
  12 duplicate entry in signed manifest
  13 corrupted config (signed manifest with unknown field)
  14 corrupted initramfs
  15 kernel execution failure (corrupted kernel inside signed UKI)
  16 userspace entry failure (/sbin/init cannot execute)
  17 secure boot off control
  18 recovery after all boot options fail
  19 userspace without a root filesystem (recovery)
  20 userspace rootfs without /sbin/init (recovery)
  21 recovery requested by kernel command line
  22 valid signed chain with a rotated (second pinned) manifest key

For each scenario the report records expected state, actual result, QEMU exit
code, firmware Secure Boot state, UBM error code, serial log path, input and
output hashes and PASS/FAIL. No real hardware, no real boot entry, no network
and no host change; test keys stay in /tmp. Exit code 0 only when every
scenario passes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import linux_userspace as lu  # noqa: E402
import ovmf_secureboot_uki_proof as sbp  # noqa: E402

WORK = Path(os.environ.get("PHASE5_WORK", "/tmp/uos-phase5-security"))
EVIDENCE = REPO / "docs" / "phase-5" / "evidence"
EVIDENCE.mkdir(parents=True, exist_ok=True)

UBM_ELF = REPO / "ubm" / "target" / "x86_64-unknown-uefi" / "release" / "ubm.efi"
CARGO = os.environ.get("CARGO", str(Path.home() / ".cargo" / "bin" / "cargo"))

KEY_ID_1 = "uos-test-manifest-1"
KEY_ID_2 = "uos-test-manifest-2"
KEY_ID_ROGUE = "uos-test-manifest-rogue"

CFG_PATH = "::/EFI/UniversalOS/ubm.cfg"
SIG_PATH = "::/EFI/UniversalOS/ubm.cfg.sig"
UBM_PATH = "::/EFI/BOOT/BOOTX64.EFI"
UKI_ESP_PATH = "/EFI/UniversalOS/loaders/linux-uki.efi"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def entry_line(**kw) -> str:
    parts = ["entry"]
    for k in ("id", "os", "mode", "strategy", "loader", "sha256", "profile", "priority", "enabled"):
        if k in kw and kw[k] is not None:
            parts.append(f"{k}={kw[k]}")
    return " ".join(parts)


def manifest_text(key_id: str, entries: list[str], extra: list[str] | None = None,
                  serial: int = 1) -> str:
    lines = ["ubm-manifest version=1", "alg=ed25519", f"key_id={key_id}", f"serial={serial}"]
    if extra:
        lines.extend(extra)
    lines.extend(entries)
    return "\n".join(lines) + "\n"


def sign_manifest_text(env: lu.Env, keypath: str, text: str, out: Path) -> bytes:
    src = out.parent / (out.name + ".canonical")
    src.write_bytes(text.encode("ascii"))
    r = env.run(
        [env.openssl, "pkeyutl", "-sign", "-inkey", keypath, "-rawin",
         "-in", str(src), "-out", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or out.stat().st_size != 64:
        raise RuntimeError(f"manifest signing failed: {r.stdout}")
    return out.read_bytes()


def make_esp(tools: sbp.Tools, case_dir: Path, files: dict[str, bytes],
             cfg: str | None, sig: bytes | None) -> Path:
    """Build a 64 MiB FAT16 ESP with files {esp_path: bytes}."""
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True)
    img = case_dir / "esp.img"
    with img.open("wb") as f:
        f.truncate(64 * 1024 * 1024)
    r = tools.run([tools.mkfs_fat, "-F", "16", "-n", "UOS_ESP", str(img)],
                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError(f"mkfs.fat failed: {r.stdout}")
    dirs = {"::/EFI", "::/EFI/BOOT", "::/EFI/UniversalOS", "::/EFI/UniversalOS/loaders"}
    for path in files:
        parent = path.rsplit("/", 1)[0]
        while parent.startswith("::/"):
            dirs.add(parent)
            parent = parent.rsplit("/", 1)[0]
    for d in sorted(dirs):
        r = tools.run([tools.mmd, "-i", str(img), d], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise RuntimeError(f"mmd {d} failed: {r.stdout}")

    def put(data: bytes, dest: str, name: str) -> None:
        if not dest.startswith("::"):
            dest = "::" + dest
        src = case_dir / name
        src.write_bytes(data)
        r = tools.run([tools.mcopy, "-i", str(img), str(src), dest],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise RuntimeError(f"mcopy {dest} failed: {r.stdout}")

    for esp_path, data in files.items():
        put(data, esp_path, "file-" + esp_path.rsplit("/", 1)[-1])
    if cfg is not None:
        put(cfg.encode("ascii"), CFG_PATH, "ubm.cfg")
    if sig is not None:
        put(sig, SIG_PATH, "ubm.cfg.sig")
    return img


def verify_event_chain(log: str) -> tuple[bool, int, list[str]]:
    """Verify the hash-chained UOS_BOOT_EVENT segments in a serial log.

    Each segment restarts at seq=1 with prev=0000000000000000; the chain is
    digest_i = SHA256(hex_digest_{i-1} || text_i), digest_0 = "0" * 64. The
    printed prev is the first 16 hex characters of hex_digest_{i-1}.
    """
    pattern = re.compile(r"^UOS_BOOT_EVENT seq=(\d+) prev=([0-9a-f]{16}) (.*)$")
    problems: list[str] = []
    total = 0
    chain_hex = "0" * 64
    seq_expected = 1
    for line in log.splitlines():
        m = pattern.match(line.strip())
        if not m:
            continue
        total += 1
        seq = int(m.group(1))
        prev = m.group(2)
        text = m.group(3)
        if seq == 1:
            chain_hex = "0" * 64
            seq_expected = 1
        if seq != seq_expected:
            problems.append(f"event sequence gap: got seq={seq}, expected {seq_expected}")
        if prev != chain_hex[:16]:
            problems.append(f"event chain mismatch at seq={seq}: prev={prev}, computed={chain_hex[:16]}")
        chain_hex = hashlib.sha256((chain_hex + text).encode("ascii", errors="replace")).hexdigest()
        seq_expected = seq + 1
    if total == 0:
        problems.append("no UOS_BOOT_EVENT lines found")
    return (not problems), total, problems


# ---------------------------------------------------------------------------
# Scenario definitions
# ---------------------------------------------------------------------------

def build_scenarios(files: dict[str, bytes], meta: dict) -> dict[str, dict]:
    uki_valid_sha = sha256_bytes(files["uki_valid_signed"])
    uki_unsigned_sha = sha256_bytes(files["uki_valid_unsigned"])
    uki_rogue_sha = sha256_bytes(files["uki_rogue_signed"])
    uki_badsig_sha = sha256_bytes(files["uki_bad_sig"])
    uki_tampered_sha = sha256_bytes(files["uki_tampered"])
    uki_corrupt_initrd_sha = sha256_bytes(files["uki_corrupt_initramfs_signed"])
    uki_corrupt_kernel_sha = sha256_bytes(files["uki_corrupt_kernel_signed"])
    uki_bad_init_sha = sha256_bytes(files["uki_bad_init_exec_signed"])
    uki_no_rootfs_sha = sha256_bytes(files["uki_no_rootfs_signed"])
    uki_no_init_sha = sha256_bytes(files["uki_no_init_signed"])
    uki_recovery_sha = sha256_bytes(files["uki_recovery_requested_signed"])

    not_pe = b"this is not a PE32+ EFI application, just test text\n"

    def valid_entry(uki_sha: str, **over) -> str:
        kw = dict(id="linux-uki", os="linux", mode="native", strategy="chainload_signed",
                  loader=UKI_ESP_PATH, sha256=uki_sha, priority=10, enabled="true")
        kw.update(over)
        return entry_line(**kw)

    base_entries = [valid_entry(uki_valid_sha)]
    sb_reject = ("UBM: recovery status=NO_VALID_BOOT_ENTRY "
                 "reason=E_SECURE_BOOT_VERIFICATION_FAILED stage=load_image "
                 "status=0x800000000000000f")
    ubm_recovery = "UBM: exit action=reset_cold mode=recovery"

    userspace_markers = [
        "EFI stub: UEFI Secure Boot is enabled.",
        "secureboot: Secure boot enabled",
        "Run /init as init process",
        "UOS_INIT: early initramfs pid=1",
        "LINUX_INIT: /sbin/init running as pid 1",
        "LINUX_USERS: kernel=6.8.0-163-generic",
        "LINUX_USERS: rootfs=tmpfs",
        "LINUX_USERS: var_log=boot ok kernel=6.8.0-163-generic",
        "LINUX_USERS: REACHED",
        "reboot: Power down",
    ]

    S: dict[str, dict] = {}

    S["01_valid_signed_chain"] = {
        "description": "signed UBM + signed manifest + signed UKI reaches userspace",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, base_entries),
        "sign_key": "manifest1",
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: secureboot status=ENABLED setupmode=USER",
            f"UBM: manifest status=SIGNED alg=ed25519 version=1 key_id={KEY_ID_1} serial=1 entries=1 sig=VALID",
            "UBM: bootorder status=",
            "UBM: bootnext status=",
            f"UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed loader={UKI_ESP_PATH} result=VALID sha256={uki_valid_sha}",
            "UBM: decision selected=linux-uki priority=10",
            "UOS_BOOT_EVENT seq=1 prev=0000000000000000 event=firmware secureboot=ENABLED setupmode=USER",
            "event=manifest result=VALID",
            "event=uki_load result=LOADED selected=linux-uki stage=start_image_pending",
            *userspace_markers,
        ],
        "expect_absent": ["UBM: recovery status=", "UOS_RECOVERY:", "BdsDxe: failed to load"],
        "expect_userspace": True,
        "expect_event_chain": True,
    }

    S["02_unsigned_ubm"] = {
        "description": "unsigned UBM rejected by OVMF under Secure Boot",
        "secure_boot": True,
        "ubm": "ubm_unsigned",
        "cfg": manifest_text(KEY_ID_1, base_entries),
        "sign_key": "manifest1",
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": "firmware_reject",
        "expect_present": [
            "BdsDxe: failed to load Boot0001",
            "Access Denied",
        ],
        "expect_absent": ["UBM: start", "UBM: manifest", "LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": False,
    }

    S["03_manifest_unsigned"] = {
        "description": "manifest without signature rejected when Secure Boot is on (no unsigned fallback)",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, base_entries),
        "sign_key": None,
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: secureboot status=ENABLED setupmode=USER",
            "UBM: manifest status=REJECTED reason=E_MANIFEST_UNSIGNED",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_UNSIGNED",
            ubm_recovery,
        ],
        "expect_absent": ["UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": False,
    }

    S["04_manifest_bad_signature"] = {
        "description": "manifest with a tampered signature rejected",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, base_entries),
        "sign_key": "manifest1",
        "flip_sig": True,
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: manifest status=REJECTED reason=E_MANIFEST_BAD_SIGNATURE",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_BAD_SIGNATURE",
            ubm_recovery,
        ],
        "expect_absent": ["UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": False,
    }

    S["05_manifest_unknown_key"] = {
        "description": "manifest signed by an unknown key id rejected",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_ROGUE, base_entries),
        "sign_key": "manifest_rogue",
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: manifest status=REJECTED reason=E_MANIFEST_UNKNOWN_KEY",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_UNKNOWN_KEY",
            ubm_recovery,
        ],
        "expect_absent": ["UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": False,
    }

    S["06_uki_unsigned"] = {
        "description": "unsigned UKI rejected by firmware signature check",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_unsigned_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_valid_unsigned": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            f"UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed loader={UKI_ESP_PATH} result=VALID sha256={uki_unsigned_sha}",
            sb_reject,
            ubm_recovery,
        ],
        "expect_absent": ["LINUX_USERS:", "Run /init as init process", "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["07_uki_bad_signature"] = {
        "description": "signed UKI with corrupted signature table rejected by firmware",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_badsig_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_bad_sig": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            f"result=VALID sha256={uki_badsig_sha}",
            sb_reject,
            ubm_recovery,
        ],
        "expect_absent": ["LINUX_USERS:", "Run /init as init process", "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["08_uki_untrusted_signer"] = {
        "description": "UKI signed by a key that is not in db rejected by firmware",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_rogue_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_rogue_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            f"result=VALID sha256={uki_rogue_sha}",
            sb_reject,
            ubm_recovery,
        ],
        "expect_absent": ["LINUX_USERS:", "Run /init as init process", "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["09_uki_tampered_after_signing"] = {
        "description": "signed UKI changed after signing (manifest hash matches tampered file) rejected by firmware",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_tampered_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_tampered": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            f"result=VALID sha256={uki_tampered_sha}",
            sb_reject,
            ubm_recovery,
        ],
        "expect_absent": ["LINUX_USERS:", "Run /init as init process", "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    bad_loader = "/EFI/UniversalOS/loaders/bad.efi"
    S["10_invalid_efi_file"] = {
        "description": "manifest entry points to a non-PE file: rejected by UBM, recovery",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(sha256_bytes(not_pe), id="bad-pe",
                                                    loader=bad_loader)]),
        "sign_key": "manifest1",
        "files": {"bad_file": bad_loader},
        "extra_files": {"bad_file": not_pe},
        "expect_exit": 0,
        "expect_present": [
            f"UBM: entry id=bad-pe loader={bad_loader} result=INVALID reason=E_NOT_PE",
            "UBM: summary entries=1 valid=0 invalid=1 disabled=0",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED",
            ubm_recovery,
        ],
        "expect_absent": ["LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["11_boot_file_missing"] = {
        "description": "manifest entry points to a missing loader file: rejected, recovery",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_valid_sha, id="missing-uki",
                                                    loader="/EFI/UniversalOS/loaders/missing.efi")]),
        "sign_key": "manifest1",
        "files": {},
        "expect_exit": 0,
        "expect_present": [
            "UBM: entry id=missing-uki loader=/EFI/UniversalOS/loaders/missing.efi result=INVALID reason=E_FILE_NOT_FOUND",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED",
            ubm_recovery,
        ],
        "expect_absent": ["LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["12_manifest_duplicate_entry"] = {
        "description": "signed manifest with a duplicate entry id rejected",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [
            valid_entry(uki_valid_sha),
            valid_entry(uki_valid_sha, priority=20),
        ]),
        "sign_key": "manifest1",
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: manifest status=REJECTED reason=E_MANIFEST_CONTENT code=E_DUPLICATE_ID",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_CONTENT",
            ubm_recovery,
        ],
        "expect_absent": ["UBM: decision", "LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["13_config_corrupt"] = {
        "description": "signed manifest with an unknown field rejected (fail-closed)",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, base_entries, extra=["unexpected=1"]),
        "sign_key": "manifest1",
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: manifest status=REJECTED reason=E_MANIFEST_UNKNOWN_FIELD",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_UNKNOWN_FIELD",
            ubm_recovery,
        ],
        "expect_absent": ["UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["14_corrupt_initramfs"] = {
        "description": "signed UKI with a corrupted initramfs: kernel fails before userspace",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_corrupt_initrd_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_corrupt_initramfs_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        # The exact panic text depends on how much of the gzip stream the
        # kernel can decode (VFS mount panic vs "No working init found"), and
        # the kernel itself prints "Run /init as init process" while probing
        # fallback init paths. Require the unpack failure and no userspace.
        "expect_present": [
            "EFI stub: UEFI Secure Boot is enabled.",
            "Initramfs unpacking failed",
        ],
        # "secureboot: Secure boot enabled" and "Run /init as init process"
        # are printed by the kernel itself, so only our userspace markers count.
        "expect_absent": ["LINUX_USERS:", "UOS_INIT: early initramfs pid=1"],
        "expect_userspace": False,
        "expect_event_chain": False,
    }

    S["15_kernel_execution_failure"] = {
        "description": "signed UKI with a corrupted kernel: firmware/stub fails before userspace",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_corrupt_kernel_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_corrupt_kernel_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            f"result=VALID sha256={uki_corrupt_kernel_sha}",
            "EFI stub: ERROR: Failed to decompress kernel",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=START_IMAGE_FAILED",
            "UBM: exit action=reset_cold mode=recovery",
        ],
        "expect_absent": ["LINUX_USERS:", "LINUX_INIT:", "UOS_INIT: early initramfs pid=1"],
        "expect_userspace": False,
        "expect_event_chain": False,
    }

    S["16_userspace_entry_failure"] = {
        "description": "rootfs /sbin/init cannot execute: kernel panic, no userspace",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_bad_init_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_bad_init_exec_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UOS_INIT: switch_root to /sbin/init",
            "Kernel panic - not syncing: Attempted to kill init!",
        ],
        "expect_absent": ["LINUX_USERS: REACHED", "LINUX_INIT: /sbin/init running"],
        "expect_userspace": False,
        "expect_event_chain": False,
    }

    S["17_secure_boot_off_control"] = {
        "description": "control: Secure Boot off, unsigned UBM + unsigned legacy manifest + unsigned UKI boot",
        "secure_boot": False,
        "ubm": "ubm_unsigned",
        "cfg": "# control manifest (legacy unsigned, allowed only when SB is off)\n"
               f"{valid_entry(uki_unsigned_sha)}\n",
        "sign_key": None,
        "files": {"uki_valid_unsigned": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: secureboot status=UNKNOWN setupmode=UNKNOWN",
            "UBM: WARNING dev_unsigned_manifest feature active",
            "UBM: manifest status=UNSIGNED policy=legacy_allowed_secureboot_off warning=DEV_BUILD",
            f"result=VALID sha256={uki_unsigned_sha}",
            "Command line: console=ttyS0 rdinit=/init panic=-1",
            "LINUX_USERS: REACHED",
            "UOS_BOOT_EVENT seq=1 prev=0000000000000000 event=initramfs_start",
            "reboot: Power down",
        ],
        "expect_absent": [
            "UBM: manifest status=REJECTED",
            "UBM: recovery status=",
            "EFI stub: UEFI Secure Boot is enabled.",
            "secureboot: Secure boot enabled",
            "BdsDxe: failed to load",
        ],
        "expect_userspace": True,
        "expect_event_chain": True,
    }

    S["18_recovery_all_options_failed"] = {
        "description": "signed manifest where every entry fails: recovery resets to firmware",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [
            valid_entry("f" * 64, id="wrong-hash"),
            valid_entry(uki_valid_sha, id="missing-loader",
                        loader="/EFI/UniversalOS/loaders/missing.efi"),
            entry_line(id="unknown-os", os="bsd", mode="native", strategy="none",
                       priority=1, enabled="true"),
        ]),
        "sign_key": "manifest1",
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UBM: entry id=wrong-hash loader=/EFI/UniversalOS/loaders/linux-uki.efi result=INVALID reason=E_HASH_MISMATCH",
            "UBM: entry id=missing-loader loader=/EFI/UniversalOS/loaders/missing.efi result=INVALID reason=E_FILE_NOT_FOUND",
            "UBM: entry id=unknown-os result=INVALID reason=E_UNKNOWN_OS",
            "UBM: summary entries=3 valid=0 invalid=3 disabled=0",
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED",
            ubm_recovery,
        ],
        "expect_absent": ["UBM: decision", "LINUX_USERS:", "Run /init as init process"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["19_userspace_no_rootfs"] = {
        "description": "signed UKI without a root filesystem: initramfs enters recovery",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_no_rootfs_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_no_rootfs_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "EFI stub: UEFI Secure Boot is enabled.",
            "UOS_INIT: rootfs archive missing from initramfs",
            "UOS_BOOT_EVENT seq=1 prev=0000000000000000 event=initramfs_start",
            "event=initramfs_rootfs result=MISSING code=NO_ROOTFS",
            "event=recovery reason=NO_ROOTFS stage=initramfs",
            "UOS_RECOVERY: ENTERED reason=NO_ROOTFS",
            "reboot: Power down",
        ],
        "expect_absent": ["LINUX_USERS: REACHED", "LINUX_INIT:"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["20_userspace_no_init"] = {
        "description": "rootfs present but /sbin/init missing: recovery",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_no_init_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_no_init_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "UOS_INIT: rootfs present but /sbin/init is missing or not executable",
            "event=initramfs_rootfs result=MISSING code=NO_INIT_IN_ROOTFS",
            "UOS_RECOVERY: ENTERED reason=NO_INIT_IN_ROOTFS",
            "reboot: Power down",
        ],
        "expect_absent": ["LINUX_USERS: REACHED", "LINUX_INIT:"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["21_userspace_recovery_requested"] = {
        "description": "recovery requested by kernel command line (uos.recovery=1)",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_1, [valid_entry(uki_recovery_sha)]),
        "sign_key": "manifest1",
        "files": {"uki_recovery_requested_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            "Command line: console=ttyS0 rdinit=/init panic=-1 uos.recovery=1",
            "UOS_RECOVERY: requested via cmdline",
            "event=recovery reason=RECOVERY_REQUESTED stage=initramfs",
            "UOS_RECOVERY: ENTERED reason=RECOVERY_REQUESTED",
            "reboot: Power down",
        ],
        "expect_absent": ["LINUX_USERS: REACHED", "LINUX_INIT:"],
        "expect_userspace": False,
        "expect_event_chain": True,
    }

    S["22_valid_rotated_manifest_key"] = {
        "description": "second pinned manifest key (rotation) verifies a valid manifest",
        "secure_boot": True,
        "ubm": "ubm_signed",
        "cfg": manifest_text(KEY_ID_2, base_entries),
        "sign_key": "manifest2",
        "files": {"uki_valid_signed": UKI_ESP_PATH},
        "expect_exit": 0,
        "expect_present": [
            f"UBM: manifest status=SIGNED alg=ed25519 version=1 key_id={KEY_ID_2} serial=1 entries=1 sig=VALID",
            "LINUX_USERS: REACHED",
            "reboot: Power down",
        ],
        "expect_absent": ["UBM: recovery status=", "UOS_RECOVERY:"],
        "expect_userspace": True,
        "expect_event_chain": True,
    }

    return S


def main() -> int:
    tools = sbp.Tools()
    env = lu.Env()
    missing = tools.missing()
    missing += env.missing()
    if missing:
        print("MISSING TOOLS: " + ", ".join(sorted(set(missing))))
        print("Run scripts/setup_ovmf_env.sh first.")
        return 2

    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    print("== generate test keys (in /tmp only; not committed) ==")
    keydir = WORK / "keys"
    keys = sbp.make_keys(tools, keydir, ("pk", "kek", "db", "rogue"))
    m1 = lu.generate_manifest_key(env, keydir)
    keydir2 = keydir / "k2"
    m2 = lu.generate_manifest_key(env, keydir2)
    keydir_rogue = keydir / "krogue"
    mrogue = lu.generate_manifest_key(env, keydir_rogue)
    # Rename the primary manifest key to the expected file names for clarity.
    os.replace(m1["key"], keydir / "manifest1.key")
    os.replace(m2["key"], keydir / "manifest2.key")
    os.replace(mrogue["key"], keydir / "manifest_rogue.key")
    manifest_keys = {
        "manifest1": (KEY_ID_1, m1["pub_hex"], str(keydir / "manifest1.key")),
        "manifest2": (KEY_ID_2, m2["pub_hex"], str(keydir / "manifest2.key")),
        "manifest_rogue": (KEY_ID_ROGUE, mrogue["pub_hex"], str(keydir / "manifest_rogue.key")),
    }
    trust = ",".join(f"{kid}:{pub}" for kid, pub, _ in (manifest_keys["manifest1"],
                                                        manifest_keys["manifest2"]))
    print(f"pinned manifest trust: {trust}")
    vars_enrolled = WORK / "vars-enrolled.fd"
    sbp.make_enrolled_vars(tools, keys, vars_enrolled)

    print("== build UBM with pinned manifest trust list (two test keys) ==")
    build_env = tools.env.copy()
    build_env["PATH"] = os.pathsep.join(
        [str(Path.home() / ".cargo" / "bin"), build_env.get("PATH", "")]
    )
    build_env["UBM_MANIFEST_TRUST"] = trust
    build_env["UBM_MANIFEST_MIN_SERIAL"] = "0"
    # Explicit QEMU/test build: this suite has no TPM device and includes the
    # Secure-Boot-off unsigned legacy control. Production defaults stay strict.
    build_env["UBM_BUILD_TEST_MODE"] = "1"
    build_env.pop("UBM_TPM_POLICY", None)
    b = subprocess.run(
        [CARGO, "build", "--release", "--target", "x86_64-unknown-uefi",
         "--manifest-path", str(REPO / "ubm" / "Cargo.toml"),
         "--features", "dev-legacy-serial,dev-optional-tpm,dev-unsigned-manifest"],
        env=build_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    print(b.stdout.strip().splitlines()[-1] if b.stdout.strip() else "(no output)")
    if b.returncode != 0 or not UBM_ELF.exists():
        print(b.stdout)
        return 1
    ubm_signed = WORK / "ubm-signed.efi"
    sbp.sbsign(tools, keydir, "db", UBM_ELF, ubm_signed)

    print("== build Linux test userspace and UKI variants ==")
    ukis = lu.build_uki_set(env, WORK / "uki", keydir)

    def uki_data(name: str, signed: bool = True) -> bytes:
        key = f"{name}_signed" if signed else name
        return Path(ukis["ukis"][key]["path"]).read_bytes()

    # Extra UKI variants: rogue signer, bad signature, tampered content.
    base_unsigned = Path(ukis["ukis"]["valid"]["path"])
    rogue = WORK / "uki" / "uki-valid-rogue.efi"
    sbp.sbsign(tools, keydir, "rogue", base_unsigned, rogue)
    bad_sig = WORK / "uki" / "uki-valid-bad-sig.efi"
    data = bytearray(uki_data("valid"))
    for off in range(len(data) - 256, len(data) - 192):
        data[off] ^= 0xFF
    bad_sig.write_bytes(bytes(data))
    tampered = WORK / "uki" / "uki-valid-tampered.efi"
    data = bytearray(uki_data("valid"))
    off = int(len(data) * 0.45)
    data[off] ^= 0x01
    tampered.write_bytes(bytes(data))

    files = {
        "ubm_signed": ubm_signed.read_bytes(),
        "ubm_unsigned": UBM_ELF.read_bytes(),
        "uki_valid_signed": uki_data("valid"),
        "uki_valid_unsigned": uki_data("valid", signed=False),
        "uki_rogue_signed": rogue.read_bytes(),
        "uki_bad_sig": bad_sig.read_bytes(),
        "uki_tampered": tampered.read_bytes(),
        "uki_corrupt_initramfs_signed": uki_data("corrupt_initramfs"),
        "uki_corrupt_kernel_signed": uki_data("corrupt_kernel"),
        "uki_bad_init_exec_signed": uki_data("bad_init_exec"),
        "uki_no_rootfs_signed": uki_data("no_rootfs"),
        "uki_no_init_signed": uki_data("no_init"),
        "uki_recovery_requested_signed": uki_data("recovery_requested"),
    }

    scenarios = build_scenarios(files, ukis)
    results = []
    overall = True
    for name, spec in scenarios.items():
        print(f"\n== scenario: {name} ==")
        case_dir = WORK / name
        esp_files: dict[str, bytes] = {UBM_PATH: files[spec["ubm"]]}
        for fname, esp_path in spec["files"].items():
            if "extra_files" in spec and fname in spec["extra_files"]:
                esp_files[esp_path] = spec["extra_files"][fname]
            else:
                esp_files[esp_path] = files[fname]
        sig = None
        if spec["sign_key"] is not None:
            kid, _, keypath = manifest_keys[spec["sign_key"]]
            sig_path = WORK / f"{name}.manifest.sig"
            sig = sign_manifest_text(env, keypath, spec["cfg"], sig_path)
            if spec.get("flip_sig"):
                sig = bytearray(sig)
                sig[5] ^= 0x01
                sig = bytes(sig)
        img = make_esp(tools, case_dir, esp_files, spec["cfg"], sig)
        before = sha256_file(img)
        rc, log, note = sbp.run_qemu(tools, case_dir, img, spec["secure_boot"],
                                     vars_enrolled, 180)
        after = sha256_file(img)
        log_path = EVIDENCE / f"{name}.serial.log"
        log_path.write_text(log + "\n", encoding="utf-8")

        problems: list[str] = []
        expect_exit = spec["expect_exit"]
        if expect_exit == "firmware_reject":
            if rc not in (0, -999):
                problems.append(f"qemu exit code {rc} ({note})")
        elif expect_exit == "any_clean":
            if rc not in (0, -999):
                problems.append(f"qemu exit code {rc} ({note})")
        elif rc != expect_exit:
            problems.append(f"qemu exit code {rc}, expected {expect_exit} ({note})")
        if before != after:
            problems.append(f"ESP image changed: {before} -> {after}")
        if spec["secure_boot"] and "OVMF" not in log and "BdsDxe" not in log:
            problems.append("no OVMF output in serial log")
        for marker in spec["expect_present"]:
            if marker not in log:
                problems.append(f"missing log marker: {marker}")
        for marker in spec["expect_absent"]:
            if marker in log:
                problems.append(f"unexpected log marker: {marker}")
        userspace = ("LINUX_USERS: REACHED" in log) and ("reboot: Power down" in log)
        if userspace != spec["expect_userspace"]:
            problems.append(f"userspace reached={userspace}, expected {spec['expect_userspace']}")

        chain_ok, chain_events, chain_problems = verify_event_chain(log)
        if spec["expect_event_chain"] and not chain_ok:
            problems.extend("event chain: " + p for p in chain_problems)

        # Extract firmware state and UBM error codes from the log.
        m = re.search(r"UBM: secureboot status=(\w+) setupmode=(\w+)", log)
        firmware_status = (
            f"secureboot={m.group(1)} setupmode={m.group(2)}" if m else
            ("secureboot=ENABLED (firmware rejected before UBM)" if spec["secure_boot"] else "UNKNOWN")
        )
        error_codes = sorted(set(re.findall(r"reason=(E_[A-Z0-9_]+)", log)))
        if "Access Denied" in log and "BdsDxe: failed to load" in log:
            error_codes.append("EFI_ACCESS_DENIED (firmware load of UBM)")

        ok = not problems
        overall = overall and ok
        print(f"  qemu_rc={rc} esp_hash_unchanged={before == after} userspace={userspace} "
              f"event_chain={chain_ok if spec['expect_event_chain'] else 'n/a'} "
              f"result={'PASS' if ok else 'FAIL'}")
        for p in problems:
            print("  PROBLEM: " + p)
        results.append({
            "name": name,
            "description": spec["description"],
            "expected": {
                "secure_boot": spec["secure_boot"],
                "expected_userspace": spec["expect_userspace"],
                "expected_exit": expect_exit,
                "expect_event_chain": spec["expect_event_chain"],
            },
            "actual": {
                "passed": ok,
                "qemu_exit_code": rc,
                "qemu_timed_out": rc == -999,
                "firmware_status": firmware_status,
                "ubm_error_codes": error_codes,
                "userspace_reached": userspace,
                "event_chain_valid": chain_ok if spec["expect_event_chain"] else None,
                "event_count": chain_events,
            },
            "passed": ok,
            "problems": problems,
            "inputs": {
                "ubm": spec["ubm"],
                "ubm_sha256": sha256_bytes(files[spec["ubm"]]),
                "manifest_sha256": sha256_bytes(spec["cfg"].encode("ascii")),
                "manifest_signature_sha256": sha256_bytes(sig) if sig else None,
                "esp_before_sha256": before,
            },
            "output": {
                "esp_after_sha256": after,
                "esp_unchanged": before == after,
                "serial_log": str(log_path.relative_to(REPO)),
            },
            "note": note,
        })

    def ver(cmd: list[str]) -> str:
        r = tools.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""

    report = {
        "suite": "Universal OS Phase 5 integrated security and failure tests (isolated QEMU + OVMF)",
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host_os_changed": False,
        "host_note": (
            "QEMU runs unprivileged with -net none, no host-shared folder, a copied OVMF "
            "vars file, a copied ESP image and OVMF code as the only drives. Every ESP "
            "image SHA-256 is identical before and after its run. UBM never writes a file, "
            "disk or firmware variable. Test keys stay in /tmp and are not committed."
        ),
        "manifest_trust": {
            "format": "ubm-manifest version=1 (alg=ed25519, key_id, serial, detached 64-byte signature)",
            "pinned_keys": [
                {"key_id": kid, "pubkey_hex": pub,
                 "pubkey_sha256": sha256_bytes(bytes.fromhex(pub))}
                for kid, pub, _ in manifest_keys.values() if kid != KEY_ID_ROGUE
            ],
            "untrusted_test_key_id": KEY_ID_ROGUE,
            "untrusted_test_key_pubkey_sha256": sha256_bytes(
                bytes.fromhex(manifest_keys["manifest_rogue"][1])
            ),
            "private_keys_location": "ephemeral /tmp work directory only (not committed)",
        },
        "test_key_cert_sha256": {
            "pk": keys["pk"]["cert_sha256"],
            "kek": keys["kek"]["cert_sha256"],
            "db": keys["db"]["cert_sha256"],
            "rogue_signer_not_enrolled": keys["rogue"]["cert_sha256"],
        },
        "artifacts": {
            "ubm_unsigned_sha256": sha256_file(UBM_ELF),
            "ubm_unsigned_bytes": UBM_ELF.stat().st_size,
            "ubm_signed_sha256": sha256_file(ubm_signed),
            "ubm_signed_bytes": ubm_signed.stat().st_size,
            "ovmf_code_secboot_sha256": sha256_file(Path(tools.ovmf_code_secboot)),
            "ovmf_code_plain_sha256": sha256_file(Path(tools.ovmf_code_plain)),
            "vars_enrolled_sha256": sha256_file(vars_enrolled),
            "kernel": env.kernel,
            "kernel_version": env.kernel_version,
            "kernel_sha256": sha256_file(Path(env.kernel)),
            "systemd_stub_sha256": ukis["stub_sha256"],
            "ukify_version": ver([env.ukify_python, env.ukify, "--version"]),
            "sbverify_version": ver([tools.sbverify, "--version"]),
            "initramfs": ukis["initramfs"],
            "ukis": ukis["ukis"],
            "qemu_version": ver([tools.qemu, "--version"]),
            "sbsign_version": ver([tools.sbsign, "--version"]),
        },
        "event_chain_note": (
            "Each UOS_BOOT_EVENT segment is hash-chained: digest_i = SHA256(hex_digest_i-1 || "
            "text_i) with digest_0 = 64 zeros. UBM, the initramfs and /sbin/init start their "
            "own segment; cross-segment binding needs measured boot (TPM) and is not tested."
        ),
        "scenarios": results,
        "summary": {
            "total": len(results),
            "passed": sum(1 for r in results if r["passed"]),
            "failed": sum(1 for r in results if not r["passed"]),
        },
        "overall_passed": overall,
    }
    report_path = EVIDENCE / "integrated-security-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\n== summary ==")
    for r in results:
        print(f"{r['name']}: {'PASS' if r['passed'] else 'FAIL'}")
    print(f"report: {report_path}")
    print("OVERALL: " + ("PASS" if overall else "FAIL"))
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
