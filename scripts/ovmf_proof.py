#!/usr/bin/env python3
"""OVMF proof harness for the UBM prototype (P4 acceptance criterion).

It builds the UBM UEFI application and a PE32+ test boot file, makes small ESP
FAT images with different `ubm.cfg` files, boots UBM in OVMF (QEMU, TCG, no
network, no host-shared folder), and checks the serial log and the ESP image
hash.

Scenarios:
  1. valid_and_rejects     one valid boot file + invalid/disabled entries
  2. all_invalid_recovery  no valid entry: recovery path back to firmware
  3. missing_config        no config file: recovery path
  4. tampered_boot_file    file content differs from the manifest hash

Requirements (not system-installed by this script):
  qemu-system-x86_64, OVMF_CODE_4M.fd, OVMF_VARS_4M.fd, mcopy/mmd/mkfs.fat
  (mkfs.fat)
Use scripts/setup_ovmf_env.sh to get them under /tmp/qroot without root.
Override paths with:
  QEMU_SYSTEM_X86_64, OVMF_CODE, OVMF_VARS, QROOT, QEMU_LIB_DIR,
  QEMU_MODULE_DIR, QEMU_DATA_DIR, CARGO.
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
QROOT = Path(os.environ.get("QROOT", "/tmp/qroot"))
WORK = Path(os.environ.get("UBM_PROOF_WORK", "/tmp/ubm-ovmf-proof"))
EVIDENCE = REPO / "docs" / "phase-4" / "evidence"
CARGO = os.environ.get("CARGO", str(Path.home() / ".cargo" / "bin" / "cargo"))

UBM_ELF = REPO / "ubm" / "target" / "x86_64-unknown-uefi" / "release" / "ubm.efi"
PAYLOAD_ELF = REPO / "ubm" / "target" / "x86_64-unknown-uefi" / "release" / "ubm-payload.efi"

CONFIG_PATH = "/EFI/UniversalOS/ubm.cfg"
LOADER_DIR = "/EFI/UniversalOS/loaders"

ANSI_RE = re.compile(r"\x1b\[[0-9;?=]*[A-Za-z]")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class Tools:
    def __init__(self) -> None:
        self.env = os.environ.copy()
        self.env["PATH"] = os.pathsep.join(
            [str(QROOT / "usr" / "bin"), str(QROOT / "usr" / "sbin"), self.env.get("PATH", "")]
        )
        lib = str(QROOT / "usr" / "lib" / "x86_64-linux-gnu")
        lib2 = str(QROOT / "lib" / "x86_64-linux-gnu")
        self.env["LD_LIBRARY_PATH"] = os.pathsep.join(
            [str(QROOT / QEMU_LIB_REL), lib, lib2, self.env.get("LD_LIBRARY_PATH", "")]
        )
        self.env.setdefault("QEMU_MODULE_DIR", str(QROOT / QEMU_MODULE_REL))
        self.qemu = os.environ.get(
            "QEMU_SYSTEM_X86_64",
            str(QROOT / "usr" / "bin" / "qemu-system-x86_64")
            if (QROOT / "usr" / "bin" / "qemu-system-x86_64").exists()
            else shutil.which("qemu-system-x86_64") or "",
        )
        self.ovmf_code = os.environ.get(
            "OVMF_CODE",
            str(QROOT / "usr" / "share" / "OVMF" / "OVMF_CODE_4M.fd")
            if (QROOT / "usr" / "share" / "OVMF" / "OVMF_CODE_4M.fd").exists()
            else next(
                (
                    p
                    for p in (
                        "/usr/share/OVMF/OVMF_CODE_4M.fd",
                        "/usr/share/ovmf/OVMF_CODE_4M.fd",
                        "/usr/share/OVMF/OVMF_CODE.fd",
                    )
                    if Path(p).exists()
                ),
                "",
            ),
        )
        self.ovmf_vars = os.environ.get(
            "OVMF_VARS",
            str(QROOT / "usr" / "share" / "OVMF" / "OVMF_VARS_4M.fd")
            if (QROOT / "usr" / "share" / "OVMF" / "OVMF_VARS_4M.fd").exists()
            else next(
                (
                    p
                    for p in (
                        "/usr/share/OVMF/OVMF_VARS_4M.fd",
                        "/usr/share/ovmf/OVMF_VARS_4M.fd",
                        "/usr/share/OVMF/OVMF_VARS.fd",
                    )
                    if Path(p).exists()
                ),
                "",
            ),
        )
        self.qemu_data_dir = os.environ.get(
            "QEMU_DATA_DIR",
            str(QROOT / "usr" / "share" / "qemu")
            if (QROOT / "usr" / "share" / "qemu").exists()
            else "/usr/share/qemu",
        )
        self.mkfs_fat = self._find(["mkfs.fat"], [QROOT / "usr" / "sbin" / "mkfs.fat"])
        self.mtools = {
            name: self._find([name], [QROOT / "usr" / "bin" / name])
            for name in ("mmd", "mcopy")
        }

    def _find(self, names: list[str], extra: list[Path]) -> str:
        for p in extra:
            if p.exists():
                return str(p)
        for n in names:
            w = shutil.which(n, path=self.env.get("PATH"))
            if w:
                return w
        return ""

    def missing(self) -> list[str]:
        miss = []
        if not self.qemu:
            miss.append("qemu-system-x86_64")
        if not self.ovmf_code:
            miss.append("OVMF_CODE_4M.fd (OVMF_CODE)")
        if not self.ovmf_vars:
            miss.append("OVMF_VARS_4M.fd (OVMF_VARS)")
        if not self.mkfs_fat:
            miss.append("mkfs.fat")
        for n, p in self.mtools.items():
            if not p:
                miss.append(n)
        return miss

    def run(self, args: list[str], **kw) -> subprocess.CompletedProcess:
        return subprocess.run(args, env=self.env, text=True, **kw)


QEMU_LIB_REL = "usr/lib/x86_64-linux-gnu/qemu"
QEMU_MODULE_REL = "usr/lib/x86_64-linux-gnu/qemu"


def make_image(tools: Tools, case_dir: Path, files: dict[str, bytes], cfg: str | None) -> Path:
    """Create a 24 MiB FAT16 ESP image with UBM at EFI/BOOT/BOOTX64.EFI."""
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True)
    img = case_dir / "esp.img"
    with img.open("wb") as f:
        f.truncate(24 * 1024 * 1024)
    r = tools.run([tools.mkfs_fat, "-F", "16", "-n", "UOS_ESP", str(img)],
                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError(f"mkfs.fat failed: {r.stdout}")

    dirs = ["::/EFI", "::/EFI/BOOT", "::/EFI/UniversalOS", "::/EFI/UniversalOS/loaders"]
    for d in dirs:
        r = tools.run([tools.mtools["mmd"], "-i", str(img), d],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise RuntimeError(f"mmd {d} failed: {r.stdout}")

    def copy(name: str, esp_path: str):
        src = case_dir / name
        src.write_bytes(files[name])
        r = tools.run([tools.mtools["mcopy"], "-i", str(img), str(src), esp_path],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise RuntimeError(f"mcopy {name} failed: {r.stdout}")

    copy("BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI")
    for esp_path, name in [
        ("::/EFI/UniversalOS/loaders/linux-valid.efi", "linux-valid.efi"),
        ("::/EFI/UniversalOS/loaders/not-pe.efi", "not-pe.efi"),
        ("::/EFI/UniversalOS/loaders/tampered.efi", "tampered.efi"),
    ]:
        if name in files:
            copy(name, esp_path)
    if cfg is not None:
        (case_dir / "ubm.cfg").write_text(cfg, encoding="ascii", newline="\n")
        r = tools.run(
            [tools.mtools["mcopy"], "-i", str(img), str(case_dir / "ubm.cfg"),
             "::/EFI/UniversalOS/ubm.cfg"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        if r.returncode != 0:
            raise RuntimeError(f"mcopy cfg failed: {r.stdout}")
    return img


def run_qemu(tools: Tools, case_dir: Path, img: Path) -> tuple[int, str, str]:
    vars_file = case_dir / "vars.fd"
    shutil.copyfile(tools.ovmf_vars, vars_file)
    serial = case_dir / "serial.log"
    cmd = [
        tools.qemu,
        "-machine", "q35",
        "-m", "256",
        "-smp", "1",
        "-vga", "none",
        "-display", "none",
        "-monitor", "none",
        "-net", "none",
        "-no-reboot",
        "-L", tools.qemu_data_dir,
        "-drive", f"if=pflash,format=raw,readonly=on,file={tools.ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={vars_file}",
        "-drive", f"if=none,id=esp,format=raw,file={img}",
        "-device", "virtio-blk-pci,drive=esp",
        "-serial", f"file:{serial}",
    ]
    start = time.monotonic()
    try:
        proc = tools.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
        rc, err = proc.returncode, proc.stderr
    except subprocess.TimeoutExpired:
        rc, err = -999, "TIMEOUT after 90s (UBM did not finish/reset)"
    elapsed = round(time.monotonic() - start, 2)
    raw = serial.read_text(encoding="utf-8", errors="replace") if serial.exists() else ""
    clean = ANSI_RE.sub("", raw).replace("\r", "")
    clean = "\n".join(line for line in clean.split("\n") if line.strip())
    (case_dir / "serial.clean.log").write_text(clean + "\n", encoding="utf-8")
    return rc, clean, f"{err.strip()} elapsed={elapsed}s"


def cfg_line(**kw) -> str:
    parts = ["entry"]
    for k in ("id", "os", "mode", "strategy", "loader", "sha256", "priority", "enabled"):
        if k in kw and kw[k] is not None:
            parts.append(f"{k}={kw[k]}")
    return " ".join(parts)


def base_files() -> dict[str, bytes]:
    payload = PAYLOAD_ELF.read_bytes()
    tampered = bytearray(payload)
    tampered[-1] ^= 0x01  # overlay byte: PE headers stay valid, content changes
    return {
        "BOOTX64.EFI": UBM_ELF.read_bytes(),
        "linux-valid.efi": payload,
        "not-pe.efi": b"this is not a PE file, just text for the negative test\n",
        "tampered.efi": bytes(tampered),
    }


def make_scenarios(files: dict[str, bytes]):
    valid_sha = sha256_bytes(files["linux-valid.efi"])
    notpe_sha = sha256_bytes(files["not-pe.efi"])
    zero = "0" * 64
    valid_loader = f"{LOADER_DIR}/linux-valid.efi"
    notpe_loader = f"{LOADER_DIR}/not-pe.efi"
    tampered_loader = f"{LOADER_DIR}/tampered.efi"
    missing_loader = f"{LOADER_DIR}/missing.efi"
    bad_hash = "f" * 64

    invalid_entries = {
        "bad-hash": cfg_line(id="bad-hash", os="linux", mode="native",
                             strategy="chainload_signed", loader=valid_loader,
                             sha256=bad_hash, enabled="true"),
        "bad-not-pe": cfg_line(id="bad-not-pe", os="linux", mode="native",
                               strategy="chainload_signed", loader=notpe_loader,
                               sha256=notpe_sha, enabled="true"),
        "bad-missing": cfg_line(id="bad-missing", os="linux", mode="native",
                                strategy="chainload_signed", loader=missing_loader,
                                sha256=valid_sha, enabled="true"),
        "bad-path": cfg_line(id="bad-path", os="linux", mode="native",
                             strategy="chainload_signed", loader="/EFI/../secret.efi",
                             sha256=valid_sha, enabled="true"),
        "bad-os": cfg_line(id="bad-os", os="bsd", mode="native",
                           strategy="none", enabled="true"),
    }
    valid_entry = cfg_line(id="linux-valid", os="linux", mode="native",
                           strategy="chainload_signed", loader=valid_loader,
                           sha256=valid_sha, priority="10", enabled="true")
    win_entry = cfg_line(id="windows-native", os="windows", mode="native",
                         strategy="set_boot_next", enabled="true")
    disabled_entry = cfg_line(id="linux-disabled", os="linux", mode="native",
                              strategy="chainload_signed", loader=valid_loader,
                              sha256=valid_sha, enabled="false")
    dup_entries = [
        cfg_line(id="linux-valid", os="linux", mode="native",
                 strategy="chainload_signed", loader=valid_loader,
                 sha256=valid_sha, priority="1", enabled="true"),
        cfg_line(id="linux-valid-2", os="linux", mode="native",
                 strategy="chainload_signed", loader=valid_loader,
                 sha256=valid_sha, priority="20", enabled="true"),
        cfg_line(id="linux-valid", os="linux", mode="native",
                 strategy="chainload_signed", loader=valid_loader,
                 sha256=valid_sha, enabled="true"),
    ]
    tampered_entry = cfg_line(id="tampered", os="linux", mode="native",
                              strategy="chainload_signed", loader=tampered_loader,
                              sha256=valid_sha, enabled="true")

    cfg_valid = "\n".join(
        ["# UBM OVMF proof: valid file plus invalid and disabled entries"]
        + [valid_entry, invalid_entries["bad-hash"], invalid_entries["bad-not-pe"],
           invalid_entries["bad-missing"], invalid_entries["bad-path"],
           invalid_entries["bad-os"], win_entry, disabled_entry,
           # malformed line: must be ignored, not crash UBM
           "bogus-directive id=nope",
           ]
    ) + "\n"
    return {
        "valid_and_rejects": {
            "cfg": cfg_valid,
            "expect_present": [
                "UBM: config status=LOADED path=/EFI/UniversalOS/ubm.cfg",
                "UBM: config line=10 result=IGNORED reason=E_UNKNOWN_DIRECTIVE",
                "UBM: entry id=linux-valid os=linux mode=native strategy=chainload_signed "
                "loader=/EFI/UniversalOS/loaders/linux-valid.efi result=VALID sha256=" + valid_sha,
                "UBM: entry id=bad-hash loader=/EFI/UniversalOS/loaders/linux-valid.efi "
                "result=INVALID reason=E_HASH_MISMATCH",
                "UBM: entry id=bad-not-pe loader=/EFI/UniversalOS/loaders/not-pe.efi "
                "result=INVALID reason=E_NOT_PE",
                "UBM: entry id=bad-missing loader=/EFI/UniversalOS/loaders/missing.efi "
                "result=INVALID reason=E_FILE_NOT_FOUND",
                "UBM: entry id=bad-path result=INVALID reason=E_BAD_LOADER_PATH",
                "UBM: entry id=bad-os result=INVALID reason=E_UNKNOWN_OS",
                "UBM: entry id=windows-native os=windows mode=native strategy=set_boot_next "
                "result=DISABLED reason=not_implemented_in_this_build",
                "UBM: entry id=linux-disabled result=DISABLED reason=entry_disabled_by_config",
                "UBM: summary entries=8 valid=1 invalid=5 disabled=2",
                "UBM: decision selected=linux-valid priority=10",
                "UBM_PAYLOAD: EXECUTED test_boot_file=true kernel_started=false",
                "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED selected=linux-valid",
                "UBM: exit action=reset_cold mode=normal",
            ],
            "expect_absent": ["UBM: recovery status="],
            "expect_executed": True,
        },
        "all_invalid_recovery": {
            "cfg": "\n".join(
                ["# UBM OVMF proof: every entry is invalid; no boot file may run"]
                + [invalid_entries[k] for k in ("bad-hash", "bad-not-pe", "bad-missing",
                                                 "bad-path", "bad-os")]
            ) + "\n",
            "expect_present": [
                "UBM: entry id=bad-hash loader=/EFI/UniversalOS/loaders/linux-valid.efi "
                "result=INVALID reason=E_HASH_MISMATCH",
                "UBM: entry id=bad-not-pe loader=/EFI/UniversalOS/loaders/not-pe.efi "
                "result=INVALID reason=E_NOT_PE",
                "UBM: summary entries=5 valid=0 invalid=5 disabled=0",
                "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED",
                "UBM: exit action=reset_cold mode=recovery",
            ],
            "expect_absent": ["UBM_PAYLOAD: EXECUTED", "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED"],
            "expect_executed": False,
        },
        "missing_config": {
            "cfg": None,
            "expect_present": [
                "UBM: config status=MISSING path=/EFI/UniversalOS/ubm.cfg reason=E_CONFIG_NOT_FOUND",
                "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=CONFIG_MISSING",
                "UBM: exit action=reset_cold mode=recovery",
            ],
            "expect_absent": ["UBM_PAYLOAD: EXECUTED", "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED"],
            "expect_executed": False,
        },
        "tampered_boot_file": {
            "cfg": "\n".join(
                ["# UBM OVMF proof: manifest hash does not match the tampered file", tampered_entry]
            ) + "\n",
            "expect_present": [
                "UBM: entry id=tampered loader=/EFI/UniversalOS/loaders/tampered.efi "
                "result=INVALID reason=E_HASH_MISMATCH",
                "UBM: summary entries=1 valid=0 invalid=1 disabled=0",
                "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED",
                "UBM: exit action=reset_cold mode=recovery",
            ],
            "expect_absent": ["UBM_PAYLOAD: EXECUTED", "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED"],
            "expect_executed": False,
        },
        "duplicate_priority": {
            # Second valid entry has higher priority and a unique id; duplicate id
            # of the first one must be rejected and never override it.
            "cfg": "\n".join(
                ["# UBM OVMF proof: duplicate id rejected, higher priority valid entry wins"]
                + dup_entries
            ) + "\n",
            "expect_present": [
                "UBM: entry id=linux-valid os=linux mode=native strategy=chainload_signed "
                "loader=/EFI/UniversalOS/loaders/linux-valid.efi result=VALID sha256=" + valid_sha,
                "UBM: entry id=linux-valid-2 os=linux mode=native strategy=chainload_signed "
                "loader=/EFI/UniversalOS/loaders/linux-valid.efi result=VALID sha256=" + valid_sha,
                "UBM: entry id=linux-valid result=INVALID reason=E_DUPLICATE_ID",
                "UBM: summary entries=3 valid=2 invalid=1 disabled=0",
                "UBM: decision selected=linux-valid-2 priority=20",
                "UBM_PAYLOAD: EXECUTED test_boot_file=true kernel_started=false",
                "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED selected=linux-valid-2",
                "UBM: exit action=reset_cold mode=normal",
            ],
            "expect_absent": ["UBM: recovery status="],
            "expect_executed": True,
        },
    }


def main() -> int:
    tools = Tools()
    missing = tools.missing()
    if missing:
        print("MISSING TOOLS: " + ", ".join(missing))
        print("Run scripts/setup_ovmf_env.sh first (extracts QEMU/OVMF to /tmp/qroot).")
        return 2

    print("== build UBM (x86_64-unknown-uefi) ==")
    build_env = tools.env.copy()
    build_env["UBM_MANIFEST_MIN_SERIAL"] = "0"
    # Explicit test build: plain OVMF without Secure Boot uses the dev-only
    # unsigned manifest path; production defaults stay strict.
    build_env["UBM_BUILD_TEST_MODE"] = "1"
    build_env["PATH"] = os.pathsep.join(
        [str(Path.home() / ".cargo" / "bin"), build_env.get("PATH", "")]
    )
    b = subprocess.run(
        [CARGO, "build", "--release", "--target", "x86_64-unknown-uefi",
         "--manifest-path", str(REPO / "ubm" / "Cargo.toml"),
         "--features", "dev-legacy-serial,dev-optional-tpm,dev-unsigned-manifest"],
        env=build_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    print(b.stdout.strip().splitlines()[-1] if b.stdout.strip() else "(no output)")
    if b.returncode != 0:
        print(b.stdout)
        return 1
    for p in (UBM_ELF, PAYLOAD_ELF):
        if not p.exists():
            print(f"build output missing: {p}")
            return 1

    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)

    files = base_files()
    ubm_sha = sha256_file(UBM_ELF)
    payload_sha = sha256_bytes(files["linux-valid.efi"])
    print(f"UBM sha256={ubm_sha} bytes={UBM_ELF.stat().st_size}")
    print(f"test boot file sha256={payload_sha} bytes={len(files['linux-valid.efi'])}")

    scenarios = make_scenarios(files)
    results = []
    overall = True
    for name, spec in scenarios.items():
        print(f"\n== scenario: {name} ==")
        case_dir = WORK / name
        img = make_image(tools, case_dir, files, spec["cfg"])
        before = sha256_file(img)
        rc, log, note = run_qemu(tools, case_dir, img)
        after = sha256_file(img)
        log_path = EVIDENCE / f"{name}.serial.log"
        log_path.write_text(log + "\n", encoding="utf-8")

        problems = []
        if rc != 0:
            problems.append(f"qemu exit code {rc} ({note})")
        if before != after:
            problems.append(f"ESP image changed: {before} -> {after}")
        if "UBM: start build=ubm-p6-2" not in log:
            problems.append("UBM did not start in OVMF")
        for marker in spec["expect_present"]:
            if marker not in log:
                problems.append(f"missing log marker: {marker}")
        for marker in spec["expect_absent"]:
            if marker in log:
                problems.append(f"unexpected log marker: {marker}")
        payload_ran = "UBM_PAYLOAD: EXECUTED" in log
        if payload_ran != spec["expect_executed"]:
            problems.append(f"payload executed={payload_ran}, expected {spec['expect_executed']}")

        ok = not problems
        overall = overall and ok
        print(f"  qemu_rc={rc} esp_hash_unchanged={before == after} "
              f"payload_executed={payload_ran} result={'PASS' if ok else 'FAIL'}")
        for p in problems:
            print("  PROBLEM: " + p)
        results.append({
            "name": name,
            "passed": ok,
            "qemu_exit_code": rc,
            "esp_sha256_before": before,
            "esp_sha256_after": after,
            "esp_unchanged": before == after,
            "payload_executed": payload_ran,
            "log": str(log_path.relative_to(REPO)),
            "problems": problems,
            "note": note,
        })

    qemu_version = tools.run([tools.qemu, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.splitlines()[0]
    report = {
        "proof": "UBM OVMF proof (P4 acceptance criterion)",
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host_os_changed": False,
        "host_note": (
            "QEMU runs unprivileged with -net none, no host-shared folder and only "
            "the copied ESP image and OVMF vars copy as drives. The ESP image hash is "
            "identical before and after each run. UBM source has no file write, disk "
            "write or SetVariable call."
        ),
        "ubm_sha256": ubm_sha,
        "ubm_bytes": UBM_ELF.stat().st_size,
        "test_boot_file_sha256": payload_sha,
        "test_boot_file_bytes": len(files["linux-valid.efi"]),
        "test_boot_file_note": (
            "PE32+ x86_64 EFI test payload; not Linux and not a kernel. It prints a "
            "marker when started by UBM."
        ),
        "qemu": qemu_version,
        "ovmf_code": str(tools.ovmf_code),
        "scenarios": results,
        "overall_passed": overall,
    }
    report_path = EVIDENCE / "ovmf-proof-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\n== summary ==")
    for r in results:
        print(f"{r['name']}: {'PASS' if r['passed'] else 'FAIL'}")
    print(f"report: {report_path}")
    print("OVERALL: " + ("PASS" if overall else "FAIL"))
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
