#!/usr/bin/env python3
"""Phase 6 integrated security suite for Universal OS (isolated QEMU + OVMF).

Builds on the Phase 5 harness helpers and adds the Phase 6 checks:

  - Ed25519 verification through ed25519-dalek (host tests in crates/ubm-manifest)
  - manifest anti-rollback: validly signed manifest with serial below the
    pinned minimum (`UBM_MANIFEST_MIN_SERIAL`) is rejected
  - key rotation (two pinned keys) and revocation (key removed from trust list)
  - UBM hardening: path traversal, invalid priority, replaced boot file
    (hash mismatch), missing / oversized config
  - recovery request cannot bypass the UKI signature check
  - TPM 2.0 measured boot through EFI_TCG2_PROTOCOL HashLogExtendEvent into
    PCR 8 (virtual swtpm), PCR read back from the guest kernel sysfs and
    compared with the event ledger recorded on the serial line
  - required-TPM policy: absent TPM fails closed (E_TPM_REQUIRED_ABSENT);
    explicit dev-optional-tpm control build boots unmeasured
  - changed boot file changes the PCR measurement
  - TPM failure injection (swtpm killed mid-boot): UBM fails closed itself
    with E_TPM_MEASURE_FAILED before LoadImage
  - dynamic self-image measurement; missing self-image fails closed
  - Secure Boot UNKNOWN / unsigned manifest fails closed (no legacy path)
  - negative check: a tampered event ledger must not match the PCR

No real hardware is touched. Test keys and TPM state stay in /tmp.
Exit code 0 only when every scenario passes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import linux_userspace as lu  # noqa: E402
import ovmf_secureboot_uki_proof as sbp  # noqa: E402
import phase5_integrated_security as p5  # noqa: E402

WORK = Path(os.environ.get("PHASE6_WORK", "/tmp/uos-phase6-security"))
EVIDENCE = REPO / "docs" / "phase-6" / "evidence"
EVIDENCE.mkdir(parents=True, exist_ok=True)

UBM_ELF = REPO / "ubm" / "target" / "x86_64-unknown-uefi" / "release" / "ubm.efi"
CARGO = os.environ.get("CARGO", str(Path.home() / ".cargo" / "bin" / "cargo"))
QROOT = Path(os.environ.get("QROOT", "/tmp/qroot"))

KEY_OLD = "uos-test-manifest-old"
KEY_NEW = "uos-test-manifest-new"
KEY_ROGUE = "uos-test-manifest-rogue"
MIN_SERIAL = 5
UBM_PATH = "::/EFI/BOOT/BOOTX64.EFI"
UKI_ESP_PATH = "/EFI/UniversalOS/loaders/linux-uki.efi"
CFG_PATH = "::/EFI/UniversalOS/ubm.cfg"
SIG_PATH = "::/EFI/UniversalOS/ubm.cfg.sig"

ANSI_RE = sbp.ANSI_RE


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest_text(key_id: str, entries: list[str], serial: int, extra: list[str] | None = None) -> str:
    lines = ["ubm-manifest version=1", "alg=ed25519", f"key_id={key_id}", f"serial={serial}"]
    if extra:
        lines.extend(extra)
    lines.extend(entries)
    return "\n".join(lines) + "\n"


def entry_line(**kw) -> str:
    parts = ["entry"]
    for k in ("id", "os", "mode", "strategy", "loader", "sha256", "profile", "priority", "enabled"):
        if k in kw and kw[k] is not None:
            parts.append(f"{k}={kw[k]}")
    return " ".join(parts)


def build_ubm(trust: str, min_serial: int, features: tuple[str, ...] = (),
              test_mode: bool = False) -> bytes:
    """Build UBM for an isolated QEMU test.

    Production policy features stay off unless a test explicitly requests a
    dev-* feature. `dev-legacy-serial` is always enabled here so the QEMU
    serial log has line breaks; it is a logging-only feature and does not
    relax any security check.
    """
    build_env = os.environ.copy()
    build_env["PATH"] = os.pathsep.join([str(Path.home() / ".cargo" / "bin"), build_env.get("PATH", "")])
    build_env["UBM_MANIFEST_TRUST"] = trust
    build_env["UBM_MANIFEST_MIN_SERIAL"] = str(min_serial)
    if test_mode:
        build_env["UBM_BUILD_TEST_MODE"] = "1"
    else:
        build_env.pop("UBM_BUILD_TEST_MODE", None)
    feats = ["dev-legacy-serial", *features]
    b = subprocess.run(
        [CARGO, "build", "--release", "--target", "x86_64-unknown-uefi",
         "--manifest-path", str(REPO / "ubm" / "Cargo.toml"),
         "--features", ",".join(feats)],
        env=build_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if b.returncode != 0 or not UBM_ELF.exists():
        raise RuntimeError(f"UBM build failed:\n{b.stdout}")
    return UBM_ELF.read_bytes()


def verify_event_chain(log: str) -> tuple[bool, list[str]]:
    ok, _, problems = p5.verify_event_chain(log)
    return ok, problems


def verify_pcr8(log: str, tamper_label: str | None = None) -> dict:
    """Recompute PCR 8 from `UBM: measure ... result=OK` lines and compare
    with `LINUX_TPM: pcr8=` read by the guest kernel from sysfs."""
    pcr = bytes(32)
    measured: list[dict] = []
    for label, digest, result in re.findall(
        r"UBM: measure pcr=8 label=(\S+) sha256=([0-9a-f]{64}) result=(\w+)", log
    ):
        if result != "OK":
            continue
        d = bytes.fromhex(digest)
        if tamper_label is not None and label == tamper_label:
            d = bytes([d[0] ^ 0xFF]) + d[1:]
        pcr = hashlib.sha256(pcr + d).digest()
        measured.append({"label": label, "sha256": digest, "result": result})
    m = re.search(r"LINUX_TPM: pcr8=([0-9A-Fa-f]{64})", log)
    actual = m.group(1).lower() if m else None
    expected = pcr.hex()
    return {
        "expected_pcr8": expected,
        "actual_pcr8": actual,
        "match": actual is not None and actual == expected,
        "measured_events": measured,
        "measured_count": len(measured),
    }


def start_swtpm(tools: sbp.Tools, statedir: Path, sock: Path, log: Path) -> subprocess.Popen:
    statedir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [str(QROOT / "usr" / "bin" / "swtpm"), "socket", "--tpm2",
         "--tpmstate", f"dir={statedir}", "--ctrl", f"type=unixio,path={sock}",
         "--flags", "not-need-init", "--log", f"file={log}"],
        env=tools.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    for _ in range(80):
        if sock.exists():
            break
        if proc.poll() is not None:
            out = proc.stdout.read().decode(errors="replace") if proc.stdout else ""
            raise RuntimeError(f"swtpm exited early: {out}")
        time.sleep(0.1)
    if not sock.exists():
        proc.kill()
        raise RuntimeError("swtpm socket did not appear")
    return proc


def run_qemu(
    tools: sbp.Tools,
    case_dir: Path,
    img: Path,
    secure_boot: bool,
    vars_enrolled: Path,
    timeout: int,
    tpm_mode: str = "absent",
    mem_mb: int = 512,
) -> tuple[int, str, str, dict]:
    """Run one QEMU case. tpm_mode: absent | present | fail."""
    vars_file = case_dir / "vars.fd"
    code = tools.ovmf_code_secboot if secure_boot else tools.ovmf_code_plain
    vars_src = vars_enrolled if secure_boot else Path(tools.ovmf_vars_plain)
    shutil.copyfile(vars_src, vars_file)
    serial = case_dir / "serial.log"
    cmd = [
        tools.qemu, "-machine", "q35", "-m", str(mem_mb), "-smp", "1",
        "-vga", "none", "-display", "none", "-monitor", "none", "-net", "none",
        "-no-reboot", "-L", tools.qemu_data_dir,
        "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", f"if=pflash,format=raw,file={vars_file}",
        "-drive", f"if=none,id=esp,format=raw,file={img}",
        "-device", "virtio-blk-pci,drive=esp",
        "-serial", f"file:{serial}",
    ]
    tpm_info: dict = {"mode": tpm_mode}
    sw = None
    sock = None
    if tpm_mode in ("present", "fail"):
        sock = case_dir / "swtpm.sock"
        sw = start_swtpm(tools, case_dir / "tpmstate", sock, case_dir / "swtpm.log")
        cmd += [
            "-chardev", f"socket,id=chrtpm,path={sock}",
            "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
            "-device", "tpm-crb,tpmdev=tpm0",
        ]
    start = time.monotonic()
    err = ""
    rc = 0
    try:
        if tpm_mode == "fail":
            proc = subprocess.Popen(cmd, env=tools.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            # Wait until OVMF has started UBM (serial log shows the UBM banner),
            # then kill swtpm so the TPM fails in the middle of UBM. Killing it
            # at a fixed early time can hang OVMF's TPM init on slow runners.
            kill_deadline = time.monotonic() + 30.0
            while time.monotonic() < kill_deadline and proc.poll() is None:
                try:
                    if serial.exists() and "UBM: start build=" in serial.read_text(encoding="utf-8", errors="replace"):
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            if sw is not None and sw.poll() is None:
                sw.kill()
                tpm_info["swtpm_killed"] = True
            try:
                _, stderr = proc.communicate(timeout=timeout)
                rc = proc.returncode
                err = stderr.decode(errors="replace")
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = -999
                err = f"TIMEOUT after {timeout}s (process killed)"
        else:
            proc = tools.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
            rc, err = proc.returncode, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc = -999
        err = f"TIMEOUT after {timeout}s (process killed)"
        if exc.stderr:
            err += " " + (exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr)
    finally:
        if sw is not None and sw.poll() is None:
            sw.terminate()
            try:
                sw.wait(timeout=5)
            except subprocess.TimeoutExpired:
                sw.kill()
    elapsed = round(time.monotonic() - start, 2)
    raw = serial.read_text(encoding="utf-8", errors="replace") if serial.exists() else ""
    clean = ANSI_RE.sub("", raw).replace("\r", "")
    clean = "\n".join(line for line in clean.split("\n") if line.strip())
    (case_dir / "serial.clean.log").write_text(clean + "\n", encoding="utf-8")
    tpm_info["elapsed"] = elapsed
    return rc, clean, f"elapsed={elapsed}s {err.strip()}".strip(), tpm_info


def main() -> int:
    tools = sbp.Tools()
    env = lu.Env()
    missing = tools.missing() + env.missing()
    swtpm_bin = QROOT / "usr" / "bin" / "swtpm"
    if not swtpm_bin.exists():
        missing.append("swtpm")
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
    mkeys: dict[str, dict[str, str]] = {}
    for name, kid in (("old", KEY_OLD), ("new", KEY_NEW), ("rogue", KEY_ROGUE)):
        kd = keydir / f"k-{name}"
        mk = lu.generate_manifest_key(env, kd)
        mkeys[name] = {"key_id": kid, "key": mk["key"], "pub_hex": mk["pub_hex"]}

    trust_base = f"{KEY_OLD}:{mkeys['old']['pub_hex']},{KEY_NEW}:{mkeys['new']['pub_hex']}"
    trust_revoked = f"{KEY_NEW}:{mkeys['new']['pub_hex']}"
    print("== build UBM (production policy: required TPM, signed manifest, trust old+new, min serial 5) ==")
    ubm_base = build_ubm(trust_base, MIN_SERIAL)
    print("== build UBM (key 'old' revoked: trust new only, min serial 5) ==")
    ubm_revoked = build_ubm(trust_revoked, MIN_SERIAL)
    print("== build UBM (dev-optional-tpm control: explicit test feature) ==")
    ubm_opt_tpm = build_ubm(trust_base, MIN_SERIAL, features=("dev-optional-tpm",))
    print("== build UBM (dev-self-image-fail fault injection: explicit test feature) ==")
    ubm_self_fail = build_ubm(trust_base, MIN_SERIAL, features=("dev-self-image-fail",))

    vars_enrolled = WORK / "vars-enrolled.fd"
    sbp.make_enrolled_vars(tools, keys, vars_enrolled)

    def sign_ubm(name: str, data: bytes) -> bytes:
        (WORK / f"{name}.efi").write_bytes(data)
        signed = WORK / f"{name}-signed.efi"
        sbp.sbsign(tools, keydir, "db", WORK / f"{name}.efi", signed)
        return signed.read_bytes()

    ubm_base_signed_bytes = sign_ubm("ubm-base", ubm_base)
    ubm_revoked_signed_bytes = sign_ubm("ubm-revoked", ubm_revoked)
    ubm_opt_tpm_signed_bytes = sign_ubm("ubm-opt-tpm", ubm_opt_tpm)
    ubm_self_fail_signed_bytes = sign_ubm("ubm-self-fail", ubm_self_fail)

    print("== build test userspace and UKI variants ==")
    ukis = lu.build_uki_set(env, WORK / "uki", keydir)

    def uki_path(name: str, signed: bool = True) -> Path:
        k = f"{name}_signed" if signed else name
        return Path(ukis["ukis"][k]["path"])

    uki_valid = uki_path("valid").read_bytes()
    uki_alt = uki_path("alt_cmdline").read_bytes()
    uki_recovery_rogue = WORK / "uki-recovery-rogue.efi"
    sbp.sbsign(tools, keydir, "rogue", uki_path("recovery_requested", signed=False), uki_recovery_rogue)
    uki_recovery_rogue_bytes = uki_recovery_rogue.read_bytes()

    def valid_entry(uki_bytes: bytes, **over) -> str:
        kw = dict(id="linux-uki", os="linux", mode="native", strategy="chainload_signed",
                  loader=UKI_ESP_PATH, sha256=sha256_bytes(uki_bytes), priority=10, enabled="true")
        kw.update(over)
        return entry_line(**kw)

    files = {
        "ubm_base": ubm_base_signed_bytes,
        "ubm_base_raw": ubm_base,
        "ubm_revoked": ubm_revoked_signed_bytes,
        "ubm_opt_tpm": ubm_opt_tpm_signed_bytes,
        "ubm_self_fail": ubm_self_fail_signed_bytes,
        "uki_valid": uki_valid,
        "uki_alt": uki_alt,
        "uki_recovery_rogue": uki_recovery_rogue_bytes,
    }

    huge_entries = [entry_line(id=f"e{i}", os="linux", mode="instant", strategy="none",
                               profile="p1", priority=i, enabled="false") for i in range(320)]
    huge_manifest = manifest_text(KEY_OLD, huge_entries, MIN_SERIAL)
    assert len(huge_manifest.encode()) > 16 * 1024

    scenarios: dict[str, dict] = {
        "p6_01_tpm_valid_pcr_match": {
            "description": "signed chain with TPM 2.0: UBM extends PCR 8; guest PCR equals event ledger",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "old", "expect_pcr": True, "expect_userspace": True,
            "expect_present": ["UBM: tpm status=PRESENT pcr=8 policy=measure_and_log",
                               "LINUX_TPM: pcr8=", "LINUX_USERS: REACHED"],
            "expect_absent": ["UBM: recovery status=", "UOS_RECOVERY:"],
        },
        "p6_02_changed_uki_changes_pcr": {
            "description": "different signed UKI (alt cmdline) boots and changes the PCR 8 value",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_alt",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_alt)], MIN_SERIAL),
            "sign_key": "old", "expect_pcr": True, "expect_userspace": True,
            "expect_present": ["UBM: tpm status=PRESENT pcr=8 policy=measure_and_log",
                               "LINUX_TPM: pcr8=", "LINUX_USERS: REACHED"],
            "expect_absent": ["UBM: recovery status="],
        },
        "p6_03_tpm_absent_required": {
            "description": "production build, no TPM device: UBM fails closed with E_TPM_REQUIRED_ABSENT",
            "tpm": "absent", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["UBM: tpm status=ABSENT",
                               "policy=fail_closed tpm_policy=required",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_TPM_REQUIRED_ABSENT",
                               "UBM: exit action=reset_cold mode=recovery"],
            "expect_absent": ["continue_unmeasured", "UBM: measure pcr=8 label=ubm_policy sha256=",
                              "UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        },
        "p6_03b_optional_tpm_absent_control": {
            "description": "explicit dev-optional-tpm test build: logs ABSENT/SKIPPED and boots the valid chain",
            "tpm": "absent", "ubm": "ubm_opt_tpm", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": True,
            "expect_present": ["UBM: tpm status=ABSENT policy=continue_unmeasured tpm_policy=optional",
                               "result=SKIPPED reason=TPM_ABSENT",
                               "LINUX_TPM: pcr8=UNAVAILABLE", "LINUX_USERS: REACHED"],
            "expect_absent": ["UBM: measure pcr=8 label=ubm_policy sha256=", "UBM: recovery status="],
        },
        "p6_04_tpm_failure_injection": {
            "description": "swtpm killed after UBM starts: UBM fails closed itself with E_TPM_MEASURE_FAILED",
            "tpm": "fail", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False, "tpm_failure": True,
            "expect_present": ["UBM: start build=ubm-p6-2", "UBM: tpm status=PRESENT",
                               "policy=measure_and_log tpm_policy=required",
                               "result=FAIL tcg2_status=",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_TPM_MEASURE_FAILED",
                               "UBM: exit action=reset_cold mode=recovery"],
            "expect_absent": ["UBM_PANIC", "LINUX_USERS: REACHED", "Run /init as init process",
                              "LOAD_IMAGE_FAILED"],
        },
        "p6_05_manifest_rollback_rejected": {
            "description": "validly signed manifest with serial 2 below pinned minimum 5 is rejected",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], 2),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["UBM: manifest status=REJECTED reason=E_MANIFEST_ROLLBACK",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_ROLLBACK",
                               "UBM: exit action=reset_cold mode=recovery"],
            "expect_absent": ["UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        },
        "p6_06_revoked_key_rejected": {
            "description": "manifest signed with revoked key 'old' rejected by UBM pinned to key 'new'",
            "tpm": "present", "ubm": "ubm_revoked", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["UBM: manifest status=REJECTED reason=E_MANIFEST_UNKNOWN_KEY",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_UNKNOWN_KEY"],
            "expect_absent": ["UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        },
        "p6_07_rotated_key_accepted": {
            "description": "rotated key 'new' accepted under the two-key trust list",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": manifest_text(KEY_NEW, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "new", "expect_userspace": True,
            "expect_present": [f"key_id={KEY_NEW} serial={MIN_SERIAL} entries=1 sig=VALID",
                               "LINUX_USERS: REACHED", "reboot: Power down"],
            "expect_absent": ["UBM: recovery status="],
        },
        "p6_08_path_traversal_rejected": {
            "description": "loader path with '..' rejected as E_BAD_LOADER_PATH even when signed",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid, loader="/EFI/UniversalOS/../BOOT/BOOTX64.EFI")], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["result=INVALID reason=E_BAD_LOADER_PATH",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED"],
            "expect_absent": ["UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed loader=/EFI/UniversalOS/../BOOT/BOOTX64.EFI result=VALID",
                              "LINUX_USERS:"],
        },
        "p6_09_priority_out_of_range": {
            "description": "entry priority 1001 rejected (E_PRIORITY_OUT_OF_RANGE), recovery",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid, priority=1001)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["UBM: manifest status=REJECTED reason=E_MANIFEST_CONTENT code=E_PRIORITY_OUT_OF_RANGE",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_CONTENT"],
            "expect_absent": ["UBM: decision", "LINUX_USERS:"],
        },
        "p6_10_replaced_boot_file_hash_mismatch": {
            "description": "ESP boot file replaced after manifest signing: hash mismatch rejected",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_alt",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["result=INVALID reason=E_HASH_MISMATCH",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED"],
            "expect_absent": ["UBM: decision", "LINUX_USERS:"],
        },
        "p6_11_config_missing": {
            "description": "manifest file missing: fail-closed recovery (E_CONFIG_NOT_FOUND)",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": None, "sign_key": None, "expect_userspace": False,
            "expect_present": ["UBM: config status=MISSING path=/EFI/UniversalOS/ubm.cfg reason=E_CONFIG_NOT_FOUND",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=CONFIG_MISSING",
                               "UBM: exit action=reset_cold mode=recovery"],
            "expect_absent": ["UBM: entry id=", "LINUX_USERS:", "Run /init as init process"],
        },
        "p6_12_config_too_large": {
            "description": "signed manifest larger than 16 KiB rejected (E_MANIFEST_TOO_LARGE)",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_valid",
            "cfg": huge_manifest, "sign_key": "old", "expect_userspace": False,
            "expect_present": ["UBM: manifest status=REJECTED reason=E_MANIFEST_TOO_LARGE",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_MANIFEST_TOO_LARGE"],
            "expect_absent": ["UBM: entry id=", "LINUX_USERS:"],
        },
        "p6_13_recovery_request_rogue_uki": {
            "description": "uos.recovery=1 UKI signed outside db is still rejected by firmware",
            "tpm": "present", "ubm": "ubm_base", "uki": "uki_recovery_rogue",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_recovery_rogue_bytes)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_SECURE_BOOT_VERIFICATION_FAILED stage=load_image",
                               "UBM: exit action=reset_cold mode=recovery"],
            "expect_absent": ["UOS_RECOVERY:", "LINUX_USERS:", "UOS_INIT: early initramfs pid=1"],
        },
        "p6_16_self_image_unavailable": {
            "description": "fault-injected missing UBM self-image path: strict recovery E_SELF_IMAGE_UNAVAILABLE",
            "tpm": "present", "ubm": "ubm_self_fail", "uki": "uki_valid",
            "cfg": manifest_text(KEY_OLD, [valid_entry(uki_valid)], MIN_SERIAL),
            "sign_key": "old", "expect_userspace": False,
            "expect_present": ["UBM: tpm status=PRESENT",
                               "reason=E_SELF_IMAGE_UNAVAILABLE",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_SELF_IMAGE_UNAVAILABLE",
                               "UBM: exit action=reset_cold mode=recovery"],
            "expect_absent": ["result=SKIPPED", "UBM: entry id=", "LINUX_USERS:",
                              "Run /init as init process"],
        },
        "p6_17_unsigned_manifest_secureboot_unknown": {
            "description": "production build, Secure Boot UNKNOWN + unsigned manifest: fail closed, no legacy path",
            "tpm": "absent", "secure_boot": False, "ubm": "ubm_base_raw", "uki": "uki_valid",
            "cfg": "entry id=linux-uki os=linux mode=native strategy=chainload_signed "
                   "loader=/EFI/UniversalOS/loaders/linux-uki.efi "
                   f"sha256={sha256_bytes(uki_valid)} priority=10 enabled=true\n",
            "sign_key": None, "expect_userspace": False,
            "expect_present": ["UBM: secureboot status=UNKNOWN",
                               "UBM: secureboot policy=fail_closed reason=E_SECUREBOOT_UNKNOWN",
                               "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_SECUREBOOT_UNKNOWN",
                               "UBM: exit action=reset_cold mode=recovery"],
            "expect_absent": ["legacy_allowed", "dev_unsigned_manifest", "UBM: tpm status=",
                              "UBM: manifest status=UNSIGNED", "UBM: entry id=",
                              "LINUX_USERS:", "Run /init as init process"],
        },
    }

    results = []
    overall = True
    pcr_by_scenario: dict[str, str] = {}

    for name, spec in scenarios.items():
        print(f"\n== scenario: {name} ==")
        case_dir = WORK / name
        esp_files: dict[str, bytes] = {UBM_PATH: files[spec["ubm"]]}
        if spec["cfg"] is not None:
            esp_files[UKI_ESP_PATH] = files[spec["uki"]]
        sig = None
        if spec["cfg"] is not None and spec["sign_key"] is not None:
            mk = mkeys[spec["sign_key"]]
            sig_path = WORK / f"{name}.manifest.sig"
            sig = p5.sign_manifest_text(env, mk["key"], spec["cfg"], sig_path)
        img = p5.make_esp(tools, case_dir, esp_files, spec["cfg"], sig)
        before = sha256_file(img)
        secure_boot = spec.get("secure_boot", True)
        vars_for_case = vars_enrolled if secure_boot else Path(tools.ovmf_vars_plain)
        rc, log, note, tpm_info = run_qemu(
            tools, case_dir, img, secure_boot, vars_for_case, 180, tpm_mode=spec["tpm"]
        )
        after = sha256_file(img)
        log_path = EVIDENCE / f"{name}.serial.log"
        log_path.write_text(log + "\n", encoding="utf-8")

        problems: list[str] = []
        if rc != 0:
            problems.append(f"qemu exit code {rc} ({note})")
        if before != after:
            problems.append(f"ESP image changed: {before} -> {after}")
        if "OVMF" not in log and "BdsDxe" not in log:
            problems.append("no OVMF output in serial log")
        for marker in spec.get("expect_present", []):
            if marker not in log:
                problems.append(f"missing log marker: {marker}")
        for marker in spec.get("expect_absent", []):
            if marker in log:
                problems.append(f"unexpected log marker: {marker}")
        userspace = ("LINUX_USERS: REACHED" in log) and ("reboot: Power down" in log)
        if userspace != spec["expect_userspace"]:
            problems.append(f"userspace reached={userspace}, expected {spec['expect_userspace']}")

        chain_ok, chain_problems = verify_event_chain(log)
        if not chain_ok:
            problems.extend("event chain: " + p for p in chain_problems)

        pcr = verify_pcr8(log)
        if spec.get("expect_pcr"):
            if not pcr["match"]:
                problems.append(
                    f"PCR 8 mismatch: expected {pcr['expected_pcr8']} actual {pcr['actual_pcr8']}"
                )
            if pcr["measured_count"] != 4:
                problems.append(f"expected 4 measured events, got {pcr['measured_count']}")
        if name == "p6_01_tpm_valid_pcr_match" and pcr["actual_pcr8"]:
            pcr_by_scenario["baseline"] = pcr["actual_pcr8"]
        if spec.get("tpm_failure"):
            # Required-TPM production build: a failed HashLogExtendEvent must
            # make UBM fail closed itself (not rely on a later firmware error).
            failure_seen = ("result=FAIL tcg2_status=" in log) \
                and ("reason=E_TPM_MEASURE_FAILED" in log)
            if not failure_seen:
                problems.append("no UBM TPM fail-closed evidence in serial log")

        # Negative check: tampered ledger must NOT match the recorded PCR.
        if spec.get("expect_pcr") and pcr["actual_pcr8"]:
            tampered = verify_pcr8(log, tamper_label="uki")
            if tampered["match"]:
                problems.append("tampered measurement ledger unexpectedly matched PCR")
            pcr["negative_tamper_detected"] = not tampered["match"]

        if name == "p6_02_changed_uki_changes_pcr":
            base = pcr_by_scenario.get("baseline")
            if not base or not pcr["actual_pcr8"] or base == pcr["actual_pcr8"]:
                problems.append("changed UKI did not change PCR 8 value")
            else:
                pcr["changed_vs_baseline"] = True

        m = re.search(r"UBM: secureboot status=(\w+) setupmode=(\w+)", log)
        firmware_status = (f"secureboot={m.group(1)} setupmode={m.group(2)}" if m else "unknown")
        manifest_status = "ABSENT" if spec["cfg"] is None else (
            "SIGNED" if "sig=VALID" in log else ("REJECTED" if "manifest status=REJECTED" in log else
                                                  ("UNSIGNED" if "UNSIGNED" in log else "UNKNOWN")))
        uki_status = ("BOOTED" if userspace else
                      ("REJECTED" if "recovery status=" in log else "NOT_STARTED"))
        error_codes = sorted(set(re.findall(r"reason=(E_[A-Z0-9_]+)", log)))
        ok = not problems
        overall = overall and ok
        print(f"  qemu_rc={rc} esp_unchanged={before == after} userspace={userspace} "
              f"pcr_match={pcr['match'] if spec.get('expect_pcr') else 'n/a'} "
              f"event_chain={chain_ok} result={'PASS' if ok else 'FAIL'}")
        for p in problems:
            print("  PROBLEM: " + p)
        results.append({
            "name": name,
            "description": spec["description"],
            "passed": ok,
            "problems": problems,
            "inputs": {
                "ubm": spec["ubm"],
                "ubm_sha256": sha256_bytes(files[spec["ubm"]]),
                "uki": spec["uki"],
                "uki_sha256": sha256_bytes(files[spec["uki"]]),
                "manifest_sha256": sha256_bytes(spec["cfg"].encode("ascii")) if spec["cfg"] else None,
                "manifest_signature_sha256": sha256_bytes(sig) if sig else None,
                "esp_before_sha256": before,
            },
            "actual": {
                "qemu_exit_code": rc,
                "qemu_timed_out": rc == -999,
                "firmware_status": firmware_status,
                "manifest_status": manifest_status,
                "uki_status": uki_status,
                "userspace_reached": userspace,
                "ubm_error_codes": error_codes,
                "event_chain_valid": chain_ok,
                "tpm": {**tpm_info, **pcr},
            },
            "output": {
                "esp_after_sha256": after,
                "esp_unchanged": before == after,
                "serial_log": str(log_path.relative_to(REPO)),
            },
            "note": note,
        })

    report = {
        "suite": "Universal OS Phase 6 integrated security, TPM measured boot and anti-rollback suite",
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": "QEMU 8.2.2 + OVMF 2024.02 (TCG) + swtpm (virtual TPM 2.0); no real hardware",
        "min_manifest_serial_pinned": MIN_SERIAL,
        "production_tpm_policy": "required",
        "production_secureboot_policy": "ENABLED required; signed manifest required",
        "manifest_trust_base": trust_base,
        "manifest_trust_revoked": trust_revoked,
        "tpm_note": (
            "swtpm is a software TPM 2.0 emulator. PCR 8 measurement proves the UBM flow "
            "only in this isolated environment; it is not hardware TPM validation and "
            "not remote attestation."
        ),
        "artifacts": {
            "ubm_base_unsigned_sha256": sha256_bytes(ubm_base),
            "ubm_base_signed_sha256": sha256_bytes(files["ubm_base"]),
            "ubm_revoked_signed_sha256": sha256_bytes(files["ubm_revoked"]),
            "uki_valid_sha256": sha256_bytes(uki_valid),
            "uki_alt_sha256": sha256_bytes(uki_alt),
            "kernel_sha256": sha256_file(Path(env.kernel)),
            "stub_sha256": ukis["stub_sha256"],
            "swtpm_version": tools.run([str(QROOT / "usr" / "bin" / "swtpm"), "--version"],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.strip(),
            "tpm2_rc": tools.run([str(QROOT / "usr" / "bin" / "tpm2_pcrread"), "--version"],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.strip(),
            "ukis": ukis["ukis"],
        },
        "scenarios": results,
        "summary": {
            "total": len(results),
            "passed": sum(1 for r in results if r["passed"]),
            "failed": sum(1 for r in results if not r["passed"]),
        },
        "overall_passed": overall,
    }
    report_path = EVIDENCE / "phase6-security-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\n== summary ==")
    for r in results:
        print(f"{r['name']}: {'PASS' if r['passed'] else 'FAIL'}")
    print(f"report: {report_path}")
    print("OVERALL: " + ("PASS" if overall else "FAIL"))
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
