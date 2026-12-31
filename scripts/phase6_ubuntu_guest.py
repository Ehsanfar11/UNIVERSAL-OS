#!/usr/bin/env python3
"""Phase 6 Ubuntu 24.04 base guest test (isolated QEMU + OVMF + swtpm).

Boots a real distribution root filesystem (Ubuntu 24.04.5 base, official
tarball from cdimage.ubuntu.com) as a signed UKI behind the signed UBM under
Secure Boot, with TPM 2.0 measurement:

  signed UBM -> signed manifest (Ed25519, serial pinned) -> signed UKI
    (systemd-stub + kernel 6.8.0-163 + Ubuntu base initramfs) -> /init
    (bash) -> prints os-release / dpkg package versions -> PCR 8 read

It is a real Ubuntu userspace, not a full installed system: no disk,
no systemd PID 1, no networking, no graphics. The test purpose is to show
that the chain from Phase 5/6 also works with a distribution rootfs.

No real hardware is touched; test keys stay in /tmp.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import linux_userspace as lu  # noqa: E402
import ovmf_secureboot_uki_proof as sbp  # noqa: E402
import phase5_integrated_security as p5  # noqa: E402
import phase6_integrated_security as p6  # noqa: E402

WORK = Path(os.environ.get("PHASE6_UBUNTU_WORK", "/tmp/uos-ubuntu-guest"))
EVIDENCE = REPO / "docs" / "phase-6" / "evidence"
EVIDENCE.mkdir(parents=True, exist_ok=True)
UBUNTU_URL = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz"
UBUNTU_SHA256 = "e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86"
UBUNTU_TARBALL = Path(os.environ.get("UBUNTU_BASE_TARBALL", "/tmp/ubuntu-base-24.04.5-base-amd64.tar.gz"))
MIN_SERIAL = 7
KEY_ID = "uos-test-manifest-old"
UBM_PATH = "::/EFI/BOOT/BOOTX64.EFI"
UKI_ESP_PATH = "/EFI/UniversalOS/loaders/linux-uki.efi"

UBUNTU_INIT = r"""#!/bin/bash
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sys /sys 2>/dev/null
mount -t devtmpfs dev /dev 2>/dev/null
exec > /dev/console 2>&1
echo "UBUNTU_GUEST: init running as pid $$"
. /etc/os-release
echo "UBUNTU_GUEST: os_release=$PRETTY_NAME id=$ID version=$VERSION_ID"
echo "UBUNTU_GUEST: kernel=$(uname -r)"
echo "UBUNTU_GUEST: cmdline=$(cat /proc/cmdline)"
echo "UBUNTU_GUEST: tools bash=$(command -v bash) dpkg=$(command -v dpkg)"
dpkg-query -W -f='${Package} ${Version}\n' base-files libc6 2>/dev/null | sed 's/^/UBUNTU_GUEST: pkg=/'
if [ -r /sys/class/tpm/tpm0/pcr-sha256/8 ]; then
    echo "LINUX_TPM: pcr8=$(cat /sys/class/tpm/tpm0/pcr-sha256/8)"
else
    echo "LINUX_TPM: pcr8=UNAVAILABLE"
fi
echo "UBUNTU_GUEST: REACHED"
# Clean poweroff (sysrq 'o'); if sysrq is off, exit after a short wait.
echo o > /proc/sysrq-trigger 2>/dev/null
sleep 2
echo "UBUNTU_GUEST: poweroff sysrq unavailable"
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_tarball() -> Path:
    if not UBUNTU_TARBALL.exists():
        print(f"== download Ubuntu base: {UBUNTU_URL} ==")
        UBUNTU_TARBALL.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(UBUNTU_URL, UBUNTU_TARBALL)
    digest = sha256_file(UBUNTU_TARBALL)
    if digest != UBUNTU_SHA256:
        raise RuntimeError(f"Ubuntu base tarball sha256 mismatch: {digest}")
    return UBUNTU_TARBALL


def build_ubuntu_uki(env: lu.Env, work: Path) -> dict:
    root = work / "ubuntu-root"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    r = subprocess.run(["tar", "-xzf", str(UBUNTU_TARBALL), "-C", str(root),
                        "--exclude=dev/*", "--exclude=proc/*", "--exclude=sys/*"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"tar extract failed: {r.stdout}")
    init = root / "init"
    init.write_text(UBUNTU_INIT, encoding="ascii", newline="\n")
    os.chmod(init, 0o755)
    initrd = work / "ubuntu-initrd.cpio.gz"
    cmd = (
        f"find . -print0 | {shlex_quote(env.cpio)} --null -o --format=newc --owner=0:0 2>/dev/null"
        f" | gzip -n -9 > {shlex_quote(str(initrd))}"
    )
    r = subprocess.run(cmd, shell=True, cwd=root, env=env.env)
    if r.returncode != 0 or not initrd.exists():
        raise RuntimeError("Ubuntu initramfs build failed")
    uki = work / "ubuntu-uki.efi"
    r = env.run(
        [env.ukify_python, env.ukify, "build",
         "--linux", env.kernel, "--initrd", str(initrd),
         "--cmdline", "console=ttyS0 rdinit=/init panic=-1",
         "--os-release", "NAME=Ubuntu 24.04.5 Base Guest (Universal OS test)\nID=ubuntu\nVERSION_ID=24.04\n",
         "--uname", env.kernel_version, "--stub", env.stub, "--efi-arch", "x64",
         "--output", str(uki)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not uki.exists():
        raise RuntimeError(f"ukify failed: {r.stdout}")
    return {
        "rootfs_bytes": sum(p.stat().st_size for p in root.rglob("*") if p.is_file()),
        "initrd": {"path": str(initrd), "sha256": sha256_file(initrd), "bytes": initrd.stat().st_size},
        "uki_unsigned": {"path": str(uki), "sha256": sha256_file(uki), "bytes": uki.stat().st_size},
    }


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)


def main() -> int:
    tools = sbp.Tools()
    env = lu.Env()
    missing = tools.missing() + env.missing()
    if not (p6.QROOT / "usr" / "bin" / "swtpm").exists():
        missing.append("swtpm")
    if missing:
        print("MISSING TOOLS: " + ", ".join(sorted(set(missing))))
        print("Run scripts/setup_ovmf_env.sh first.")
        return 2

    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    ensure_tarball()
    print("== build Ubuntu 24.04 base guest initramfs and UKI ==")
    guest = build_ubuntu_uki(env, WORK)
    print(f"  initrd {guest['initrd']['bytes']} bytes sha256={guest['initrd']['sha256']}")
    print(f"  uki    {guest['uki_unsigned']['bytes']} bytes sha256={guest['uki_unsigned']['sha256']}")

    keydir = WORK / "keys"
    keys = sbp.make_keys(tools, keydir, ("pk", "kek", "db", "rogue"))
    mdir = keydir / "k-manifest"
    mk = lu.generate_manifest_key(env, mdir)
    trust = f"{KEY_ID}:{mk['pub_hex']}"
    print("== build UBM (trust test key, min serial 7) ==")
    ubm_bytes = p6.build_ubm(trust, MIN_SERIAL)
    (WORK / "ubm.efi").write_bytes(ubm_bytes)
    ubm_signed = WORK / "ubm-signed.efi"
    sbp.sbsign(tools, keydir, "db", WORK / "ubm.efi", ubm_signed)
    uki_signed = WORK / "ubuntu-uki-signed.efi"
    sbp.sbsign(tools, keydir, "db", Path(guest["uki_unsigned"]["path"]), uki_signed)
    if not sbp.sbverify(tools, Path(keys["db"]["crt"]), uki_signed):
        print("PRECHECK FAILED: Ubuntu UKI signature does not verify")
        return 1
    vars_enrolled = WORK / "vars-enrolled.fd"
    sbp.make_enrolled_vars(tools, keys, vars_enrolled)

    uki_bytes = uki_signed.read_bytes()
    uki_sha = sha256_bytes(uki_bytes)
    cfg = p6.manifest_text(
        KEY_ID,
        [p6.entry_line(id="ubuntu-guest", os="linux", mode="native", strategy="chainload_signed",
                       loader=UKI_ESP_PATH, sha256=uki_sha, priority=10, enabled="true")],
        MIN_SERIAL,
    )
    sig_path = WORK / "ubuntu.manifest.sig"
    sig = p5.sign_manifest_text(env, mk["key"], cfg, sig_path)

    case_dir = WORK / "case"
    esp = p5.make_esp(
        tools, case_dir,
        {UBM_PATH: ubm_signed.read_bytes(), UKI_ESP_PATH: uki_bytes},
        cfg, sig,
    )
    before = sha256_file(esp)
    print("== boot signed UBM + signed Ubuntu UKI with Secure Boot + TPM 2.0 ==")
    rc, log, note, tpm_info = p6.run_qemu(
        tools, case_dir, esp, True, vars_enrolled, 300, tpm_mode="present", mem_mb=1024
    )
    after = sha256_file(esp)
    log_path = EVIDENCE / "p6_14_ubuntu_guest.serial.log"
    log_path.write_text(log + "\n", encoding="utf-8")

    problems: list[str] = []
    if rc != 0:
        problems.append(f"qemu exit code {rc} ({note})")
    if before != after:
        problems.append("ESP image changed")
    markers = [
        "UBM: start build=ubm-p6-2",
        "UBM: secureboot status=ENABLED setupmode=USER",
        f"UBM: manifest status=SIGNED alg=ed25519 version=1 key_id={KEY_ID} serial={MIN_SERIAL} entries=1 sig=VALID",
        "UBM: tpm status=PRESENT pcr=8 policy=measure_and_log",
        "UBM: measure pcr=8 label=uki",
        "EFI stub: UEFI Secure Boot is enabled.",
        "Run /init as init process",
        "UBUNTU_GUEST: init running as pid 1",
        "UBUNTU_GUEST: os_release=Ubuntu 24.04.5 LTS id=ubuntu version=24.04",
        "UBUNTU_GUEST: pkg=base-files 13ubuntu10.5",
        "UBUNTU_GUEST: REACHED",
        "LINUX_TPM: pcr8=",
    ]
    for marker in markers:
        if marker not in log:
            problems.append(f"missing log marker: {marker}")
    for marker in ["UBM: recovery status=", "UBM_PANIC", "UBUNTU_GUEST: pcr8=UNAVAILABLE"]:
        if marker in log:
            problems.append(f"unexpected log marker: {marker}")
    chain_ok, chain_problems = p6.verify_event_chain(log)
    if not chain_ok:
        problems.extend("event chain: " + p for p in chain_problems)
    pcr = p6.verify_pcr8(log)
    if not pcr["match"] or pcr["measured_count"] != 4:
        problems.append(f"PCR 8 check failed: expected {pcr['expected_pcr8']} actual {pcr['actual_pcr8']} "
                        f"count={pcr['measured_count']}")

    ok = not problems
    print(f"  qemu_rc={rc} esp_unchanged={before == after} pcr_match={pcr['match']} "
          f"result={'PASS' if ok else 'FAIL'}")
    for p in problems:
        print("  PROBLEM: " + p)

    # Recovery/failure case: corrupt the Ubuntu initramfs inside a signed UKI.
    # The kernel must fail before any Ubuntu userspace runs, and the UBM chain
    # must not be bypassed.
    print("== recovery case: signed Ubuntu UKI with corrupted initramfs ==")
    bad_initrd = WORK / "ubuntu-initrd-corrupt.cpio.gz"
    data = bytearray(Path(guest["initrd"]["path"]).read_bytes())
    for off in range(len(data) // 3, len(data) // 3 + 64):
        data[off] ^= 0x5A
    bad_initrd.write_bytes(bytes(data))
    bad_uki = WORK / "ubuntu-uki-corrupt.efi"
    r = env.run(
        [env.ukify_python, env.ukify, "build",
         "--linux", env.kernel, "--initrd", str(bad_initrd),
         "--cmdline", "console=ttyS0 rdinit=/init panic=-1",
         "--os-release", "NAME=Ubuntu 24.04.5 Base Guest (Universal OS test)\nID=ubuntu\nVERSION_ID=24.04\n",
         "--uname", env.kernel_version, "--stub", env.stub, "--efi-arch", "x64",
         "--output", str(bad_uki)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not bad_uki.exists():
        raise RuntimeError(f"ukify failed for corrupt Ubuntu UKI: {r.stdout}")
    bad_signed = WORK / "ubuntu-uki-corrupt-signed.efi"
    sbp.sbsign(tools, keydir, "db", bad_uki, bad_signed)
    bad_bytes = bad_signed.read_bytes()
    bad_cfg = p6.manifest_text(
        KEY_ID,
        [p6.entry_line(id="ubuntu-guest-corrupt", os="linux", mode="native",
                       strategy="chainload_signed", loader=UKI_ESP_PATH,
                       sha256=sha256_bytes(bad_bytes), priority=10, enabled="true")],
        MIN_SERIAL,
    )
    bad_sig = p5.sign_manifest_text(env, mk["key"], bad_cfg, WORK / "ubuntu-corrupt.manifest.sig")
    bad_case = WORK / "case-corrupt"
    bad_esp = p5.make_esp(
        tools, bad_case,
        {UBM_PATH: ubm_signed.read_bytes(), UKI_ESP_PATH: bad_bytes},
        bad_cfg, bad_sig,
    )
    rc2, log2, note2, _ = p6.run_qemu(
        tools, bad_case, bad_esp, True, vars_enrolled, 180, tpm_mode="present", mem_mb=1024
    )
    log2_path = EVIDENCE / "p6_15_ubuntu_corrupt_rootfs.serial.log"
    log2_path.write_text(log2 + "\n", encoding="utf-8")
    rec_problems: list[str] = []
    if rc2 != 0:
        rec_problems.append(f"qemu exit code {rc2} ({note2})")
    if "Initramfs unpacking failed" not in log2:
        rec_problems.append("missing kernel initramfs failure marker")
    if "UBUNTU_GUEST:" in log2:
        rec_problems.append("Ubuntu userspace ran despite corrupted initramfs")
    chain_ok2, chain_problems2 = p6.verify_event_chain(log2)
    if not chain_ok2:
        rec_problems.extend("event chain: " + p for p in chain_problems2)
    rec_ok = not rec_problems
    print(f"  corrupt-rootfs qemu_rc={rc2} result={'PASS' if rec_ok else 'FAIL'}")
    for p in rec_problems:
        print("  PROBLEM: " + p)
    ok = ok and rec_ok

    report = {
        "suite": "Universal OS Phase 6 Ubuntu 24.04 base guest (isolated QEMU + OVMF + swtpm)",
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ubuntu_source": {
            "url": UBUNTU_URL,
            "tarball_sha256": sha256_file(UBUNTU_TARBALL),
            "tarball_bytes": UBUNTU_TARBALL.stat().st_size,
            "release": "Ubuntu 24.04.5 LTS base (official ubuntu-base tarball)",
            "note": "Official Ubuntu base root filesystem run as initramfs with a bash /init "
                    "and PID 1; NOT an installed system and NOT a systemd PID 1 boot.",
        },
        "guest": guest,
        "artifacts": {
            "ubm_unsigned_sha256": sha256_bytes(ubm_bytes),
            "ubm_signed_sha256": sha256_file(ubm_signed),
            "ubuntu_uki_signed_sha256": uki_sha,
            "ubuntu_uki_signed_bytes": len(uki_bytes),
            "manifest_sha256": sha256_bytes(cfg.encode("ascii")),
            "manifest_signature_sha256": sha256_bytes(sig),
            "kernel": env.kernel,
            "kernel_sha256": sha256_file(Path(env.kernel)),
            "systemd_stub_sha256": guest["initrd"].get("stub_sha256") or sha256_file(Path(env.stub)),
            "qemu_version": tools.run([tools.qemu, "--version"], stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT).stdout.strip().splitlines()[0],
        },
        "run": {
            "secure_boot": True,
            "tpm_mode": "present (swtpm virtual TPM 2.0)",
            "qemu_exit_code": rc,
            "esp_before_sha256": before,
            "esp_after_sha256": after,
            "esp_unchanged": before == after,
            "event_chain_valid": chain_ok,
            "event_chain_events": pcr["measured_count"],
            "pcr8": pcr,
            "serial_log": str(log_path.relative_to(REPO)),
            "note": note,
        },
        "recovery_case": {
            "description": "signed Ubuntu UKI with corrupted initramfs: kernel fails, no userspace, chain not bypassed",
            "passed": rec_ok,
            "problems": rec_problems,
            "qemu_exit_code": rc2,
            "event_chain_valid": chain_ok2,
            "serial_log": str(log2_path.relative_to(REPO)),
            "corrupt_uki_signed_sha256": sha256_bytes(bad_bytes),
        },
        "passed": ok,
        "problems": problems + rec_problems,
    }
    report_path = EVIDENCE / "ubuntu-guest-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"report: {report_path}")
    print("RESULT: " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
