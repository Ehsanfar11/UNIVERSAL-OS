#!/usr/bin/env python3
"""OVMF Secure Boot + UKI proof harness for Universal OS (Phase 4, isolated).

It checks the next owner acceptance criterion:

  Secure Boot trust chain + Linux UKI execution in OVMF:
  - OVMF Secure Boot is on (custom test keys enrolled in a copy of OVMF vars),
  - the signed UBM is the boot image and runs only because `db` trusts it,
  - UBM loads a signed Linux UKI (systemd-stub PE with embedded kernel, initrd
    and command line); firmware verifies the UKI signature against `db`,
  - the kernel starts and reaches the initramfs `/init` (userspace marker),
  - unsigned, tampered, untrusted-signer UKI and unsigned UBM are rejected,
  - the host OS and the ESP are not changed.

No root, no KVM (TCG only), no network, no real hardware and no real boot
entry. Test keys are generated in /tmp on every run and are never committed.

Scenarios:
  1. sb_valid_signed_uki            Secure Boot ON, signed UBM + signed UKI
  2. sb_rejects_unsigned_uki        Secure Boot ON, manifest hash matches the
                                    unsigned UKI; firmware rejects the signature
  3. sb_rejects_tampered_uki        signed UKI changed after signing, manifest
                                    hash matches the tampered file
  4. sb_rejects_untrusted_signer    UKI signed with a key that is not in db
  5. sb_rejects_unsigned_ubm        Secure Boot ON, unsigned UBM: firmware
                                    rejects BOOTX64.EFI before UBM starts
  6. sb_off_control                 Secure Boot OFF, unsigned UBM + unsigned
                                    UKI run (control: rejection is from SB)

Requirements: run scripts/setup_ovmf_env.sh first (extracts to /tmp/qroot and
creates /tmp/sbtools-venv). Override with QROOT, SBVENV, UKI_KERNEL,
SB_UKI_PROOF_WORK, CARGO.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
QROOT = Path(os.environ.get("QROOT", "/tmp/qroot"))
SBVENV = Path(os.environ.get("SBVENV", "/tmp/sbtools-venv"))
WORK = Path(os.environ.get("SB_UKI_PROOF_WORK", "/tmp/ovmf-secureboot-uki-proof"))
EVIDENCE = REPO / "docs" / "phase-4" / "evidence"
CARGO = os.environ.get("CARGO", str(Path.home() / ".cargo" / "bin" / "cargo"))

UBM_ELF = REPO / "ubm" / "target" / "x86_64-unknown-uefi" / "release" / "ubm.efi"

CONFIG_PATH = "/EFI/UniversalOS/ubm.cfg"
LOADER_PATH = "/EFI/UniversalOS/loaders/linux-uki.efi"
CMDLINE = "console=ttyS0 rdinit=/init panic=-1"
OS_RELEASE = "NAME=Universal OS UKI Proof\nID=universal-os-proof\nVERSION_ID=0.1\n"

PK_GUID = "11111111-2222-3333-4444-555555555555"
KEK_GUID = "22222222-3333-4444-5555-666666666666"
DB_GUID = "33333333-4444-5555-6666-777777777777"

ANSI_RE = re.compile(r"\x1b\[[0-9;?=]*[A-Za-z]")

INIT_SCRIPT = """#!/bin/busybox sh
/bin/busybox mkdir -p /dev /proc /sys /tmp
/bin/busybox mount -t devtmpfs dev /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
exec > /dev/console 2>&1
echo "UKI_USERS: init running as pid $$"
echo "UKI_USERS: kernel=$(/bin/busybox cat /proc/sys/kernel/osrelease)"
echo "UKI_USERS: cmdline=$(/bin/busybox cat /proc/cmdline)"
echo "UKI_USERS: REACHED"
/bin/busybox poweroff -f
"""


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
            [lib, lib2, str(QROOT / "usr" / "lib" / "x86_64-linux-gnu" / "swtpm"), self.env.get("LD_LIBRARY_PATH", "")]
        )
        self.env.setdefault("QEMU_MODULE_DIR", str(QROOT / "usr" / "lib" / "x86_64-linux-gnu" / "qemu"))
        self.qemu = os.environ.get(
            "QEMU_SYSTEM_X86_64",
            str(QROOT / "usr" / "bin" / "qemu-system-x86_64")
            if (QROOT / "usr" / "bin" / "qemu-system-x86_64").exists()
            else shutil.which("qemu-system-x86_64") or "",
        )
        self.ovmf_code_secboot = os.environ.get(
            "OVMF_CODE_SECBOOT", str(QROOT / "usr" / "share" / "OVMF" / "OVMF_CODE_4M.secboot.fd")
        )
        self.ovmf_code_plain = os.environ.get(
            "OVMF_CODE_PLAIN", str(QROOT / "usr" / "share" / "OVMF" / "OVMF_CODE_4M.fd")
        )
        self.ovmf_vars_plain = os.environ.get(
            "OVMF_VARS_PLAIN", str(QROOT / "usr" / "share" / "OVMF" / "OVMF_VARS_4M.fd")
        )
        self.qemu_data_dir = os.environ.get(
            "QEMU_DATA_DIR",
            str(QROOT / "usr" / "share" / "qemu") if (QROOT / "usr" / "share" / "qemu").exists() else "/usr/share/qemu",
        )
        self.mkfs_fat = self._find(["mkfs.fat"], [QROOT / "usr" / "sbin" / "mkfs.fat"])
        self.mmd = self._find(["mmd"], [QROOT / "usr" / "bin" / "mmd"])
        self.mcopy = self._find(["mcopy"], [QROOT / "usr" / "bin" / "mcopy"])
        self.sbsign = self._find(["sbsign"], [QROOT / "usr" / "bin" / "sbsign"])
        self.sbverify = self._find(["sbverify"], [QROOT / "usr" / "bin" / "sbverify"])
        self.cpio = self._find(["cpio"], [QROOT / "usr" / "bin" / "cpio"])
        self.busybox = self._find(["busybox"], [QROOT / "usr" / "bin" / "busybox"])
        self.stub = os.environ.get(
            "UKI_STUB", str(QROOT / "usr" / "lib" / "systemd" / "boot" / "efi" / "linuxx64.efi.stub")
        )
        self.openssl = shutil.which("openssl", path=self.env.get("PATH")) or ""
        self.ukify = str(QROOT / "usr" / "bin" / "ukify")
        self.ukify_python = str(SBVENV / "bin" / "python")
        self.virt_fw_vars = str(SBVENV / "bin" / "virt-fw-vars")
        self.kernel = os.environ.get("UKI_KERNEL", "")
        if not self.kernel:
            kernels = sorted(QROOT.glob("boot/vmlinuz-*"))
            self.kernel = str(kernels[-1]) if kernels else ""
        self.kernel_version = Path(self.kernel).name.replace("vmlinuz-", "") if self.kernel else ""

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
        checks = {
            "qemu-system-x86_64": self.qemu,
            "OVMF_CODE_4M.secboot.fd": self.ovmf_code_secboot if Path(self.ovmf_code_secboot).exists() else "",
            "OVMF_CODE_4M.fd": self.ovmf_code_plain if Path(self.ovmf_code_plain).exists() else "",
            "OVMF_VARS_4M.fd": self.ovmf_vars_plain if Path(self.ovmf_vars_plain).exists() else "",
            "mkfs.fat": self.mkfs_fat,
            "mmd": self.mmd,
            "mcopy": self.mcopy,
            "sbsign": self.sbsign,
            "sbverify": self.sbverify,
            "cpio": self.cpio,
            "busybox": self.busybox,
            "openssl": self.openssl,
            "linuxx64.efi.stub": self.stub if Path(self.stub).exists() else "",
            "ukify": self.ukify if Path(self.ukify).exists() else "",
            "ukify python": self.ukify_python if Path(self.ukify_python).exists() else "",
            "virt-fw-vars": self.virt_fw_vars if Path(self.virt_fw_vars).exists() else "",
            "vmlinuz kernel": self.kernel if self.kernel and Path(self.kernel).exists() else "",
        }
        return [k for k, v in checks.items() if not v]

    def run(self, args: list[str], **kw) -> subprocess.CompletedProcess:
        kw.setdefault("env", self.env)
        kw.setdefault("text", True)
        return subprocess.run(args, **kw)


def make_keys(tools: Tools, keydir: Path, names: tuple[str, ...]) -> dict[str, dict[str, str]]:
    keydir.mkdir(parents=True, exist_ok=True)
    out: dict[str, dict[str, str]] = {}
    for name in names:
        key = keydir / f"{name}.key"
        crt = keydir / f"{name}.crt"
        r = tools.run(
            [
                tools.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(crt), "-days", "3650",
                "-subj", f"/CN=Universal OS OVMF Proof Test {name}",
                "-sha256",
                "-addext", "basicConstraints=critical,CA:FALSE",
                "-addext", "keyUsage=critical,digitalSignature",
                "-addext", "extendedKeyUsage=codeSigning",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        if r.returncode != 0:
            raise RuntimeError(f"openssl failed for {name}: {r.stdout}")
        out[name] = {
            "key": str(key),
            "crt": str(crt),
            "cert_sha256": sha256_file(crt),
        }
    return out


def make_enrolled_vars(tools: Tools, keys: dict[str, dict[str, str]], out: Path) -> str:
    r = tools.run(
        [
            tools.virt_fw_vars,
            "-i", tools.ovmf_vars_plain,
            "-o", str(out),
            "--set-pk", PK_GUID, keys["pk"]["crt"],
            "--add-kek", KEK_GUID, keys["kek"]["crt"],
            "--add-db", DB_GUID, keys["db"]["crt"],
            "--microsoft-kek", "none",
            "--microsoft-db", "none",
            "--sb",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not out.exists():
        raise RuntimeError(f"virt-fw-vars failed: {r.stdout}")
    return r.stdout.strip()


def sbsign(tools: Tools, keydir: Path, keyname: str, src: Path, dst: Path) -> None:
    r = tools.run(
        [tools.sbsign, "--key", str(keydir / f"{keyname}.key"),
         "--cert", str(keydir / f"{keyname}.crt"),
         "--output", str(dst), str(src)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not dst.exists():
        raise RuntimeError(f"sbsign failed: {r.stdout}")


def sbverify(tools: Tools, cert: Path, image: Path) -> bool:
    r = tools.run([tools.sbverify, "--cert", str(cert), str(image)],
                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.returncode == 0


def make_manifest_key(tools: Tools, keydir: Path) -> dict[str, str]:
    """Create an Ed25519 manifest signing key (test key, /tmp only)."""
    key = keydir / "manifest.key"
    r = tools.run(
        [tools.openssl, "genpkey", "-algorithm", "ed25519", "-out", str(key)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0:
        raise RuntimeError(f"openssl genpkey failed: {r.stdout}")
    pub = subprocess.run(
        [tools.openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if pub.returncode != 0 or len(pub.stdout) < 32:
        raise RuntimeError(f"openssl pubout failed: {pub.stderr.decode(errors='replace')}")
    der = pub.stdout
    pub_hex = der[-32:].hex()
    return {"key": str(key), "pub_hex": pub_hex}


def sign_manifest(tools: Tools, keypath: str, canonical: bytes, out: Path) -> None:
    src = out.parent / "manifest.canonical"
    src.write_bytes(canonical)
    r = tools.run(
        [tools.openssl, "pkeyutl", "-sign", "-inkey", keypath, "-rawin",
         "-in", str(src), "-out", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not out.exists() or out.stat().st_size != 64:
        raise RuntimeError(f"openssl pkeyutl sign failed: {r.stdout}")


def make_initrd(tools: Tools, root: Path, out: Path) -> None:
    if root.exists():
        shutil.rmtree(root)
    (root / "bin").mkdir(parents=True)
    shutil.copy2(tools.busybox, root / "bin" / "busybox")
    init = root / "init"
    init.write_text(INIT_SCRIPT, encoding="ascii", newline="\n")
    os.chmod(root / "bin" / "busybox", 0o755)
    os.chmod(init, 0o755)
    cmd = (
        f"find . -print0 | {shlex.quote(tools.cpio)} --null -o --format=newc --owner=0:0 2>/dev/null"
        f" | gzip -9 > {shlex.quote(str(out))}"
    )
    r = subprocess.run(cmd, shell=True, cwd=root, env=tools.env)
    if r.returncode != 0 or not out.exists():
        raise RuntimeError("initrd build failed")


def build_ukis(tools: Tools, keydir: Path, initrd: Path, outdir: Path) -> dict[str, Path]:
    unsigned = outdir / "uki-unsigned.efi"
    r = tools.run(
        [
            tools.ukify_python, tools.ukify, "build",
            "--linux", tools.kernel,
            "--initrd", str(initrd),
            "--cmdline", CMDLINE,
            "--os-release", OS_RELEASE,
            "--uname", tools.kernel_version,
            "--stub", tools.stub,
            "--efi-arch", "x64",
            "--output", str(unsigned),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not unsigned.exists():
        raise RuntimeError(f"ukify failed: {r.stdout}")
    signed = outdir / "uki-signed.efi"
    sbsign(tools, keydir, "db", unsigned, signed)
    rogue = outdir / "uki-rogue-signed.efi"
    sbsign(tools, keydir, "rogue", unsigned, rogue)
    tampered = outdir / "uki-tampered.efi"
    data = bytearray(signed.read_bytes())
    data[len(data) // 2] ^= 0x01
    tampered.write_bytes(bytes(data))
    return {"unsigned": unsigned, "signed": signed, "rogue": rogue, "tampered": tampered}


def make_esp(tools: Tools, case_dir: Path, files: dict[str, bytes], cfg: str,
             cfg_sig: bytes | None = None) -> Path:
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
    for d in ("::/EFI", "::/EFI/BOOT", "::/EFI/UniversalOS", "::/EFI/UniversalOS/loaders"):
        r = tools.run([tools.mmd, "-i", str(img), d],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise RuntimeError(f"mmd {d} failed: {r.stdout}")

    def copy(name: str, esp_path: str):
        src = case_dir / name
        src.write_bytes(files[name])
        r = tools.run([tools.mcopy, "-i", str(img), str(src), esp_path],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise RuntimeError(f"mcopy {name} failed: {r.stdout}")

    copy("BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI")
    copy("linux-uki.efi", "::/EFI/UniversalOS/loaders/linux-uki.efi")
    (case_dir / "ubm.cfg").write_text(cfg, encoding="ascii", newline="\n")
    r = tools.run([tools.mcopy, "-i", str(img), str(case_dir / "ubm.cfg"), "::/EFI/UniversalOS/ubm.cfg"],
                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError(f"mcopy cfg failed: {r.stdout}")
    if cfg_sig is not None:
        (case_dir / "ubm.cfg.sig").write_bytes(cfg_sig)
        r = tools.run([tools.mcopy, "-i", str(img), str(case_dir / "ubm.cfg.sig"),
                       "::/EFI/UniversalOS/ubm.cfg.sig"],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise RuntimeError(f"mcopy cfg sig failed: {r.stdout}")
    return img


def run_qemu(tools: Tools, case_dir: Path, img: Path, secure_boot: bool,
             vars_enrolled: Path, timeout: int) -> tuple[int, str, str]:
    vars_file = case_dir / "vars.fd"
    code = tools.ovmf_code_secboot if secure_boot else tools.ovmf_code_plain
    vars_src = vars_enrolled if secure_boot else Path(tools.ovmf_vars_plain)
    shutil.copyfile(vars_src, vars_file)
    serial = case_dir / "serial.log"
    cmd = [
        tools.qemu,
        "-machine", "q35",
        "-m", "512",
        "-smp", "1",
        "-vga", "none",
        "-display", "none",
        "-monitor", "none",
        "-net", "none",
        "-no-reboot",
        "-L", tools.qemu_data_dir,
        "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", f"if=pflash,format=raw,file={vars_file}",
        "-drive", f"if=none,id=esp,format=raw,file={img}",
        "-device", "virtio-blk-pci,drive=esp",
        "-serial", f"file:{serial}",
    ]
    start = time.monotonic()
    try:
        proc = tools.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        rc, err = proc.returncode, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc = -999
        err = f"TIMEOUT after {timeout}s (process killed)"
        if exc.stderr:
            err += " " + (exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr)
    elapsed = round(time.monotonic() - start, 2)
    raw = serial.read_text(encoding="utf-8", errors="replace") if serial.exists() else ""
    clean = ANSI_RE.sub("", raw).replace("\r", "")
    clean = "\n".join(line for line in clean.split("\n") if line.strip())
    (case_dir / "serial.clean.log").write_text(clean + "\n", encoding="utf-8")
    return rc, clean, f"elapsed={elapsed}s {err.strip()}".strip()


MANIFEST_KEY_ID = "uos-test-manifest-1"


def cfg_for(uki_bytes: bytes) -> str:
    """Canonical signed manifest text (Phase 5 format v1)."""
    sha = sha256_bytes(uki_bytes)
    return (
        "ubm-manifest version=1\n"
        "alg=ed25519\n"
        f"key_id={MANIFEST_KEY_ID}\n"
        "serial=1\n"
        f"entry id=linux-uki os=linux mode=native strategy=chainload_signed "
        f"loader={LOADER_PATH} sha256={sha} priority=10 enabled=true\n"
    )


def make_scenarios(files: dict[str, bytes], kernel_version: str) -> dict[str, dict]:
    uki_hashes = {k[:-4]: sha256_bytes(v) for k, v in files.items() if k.startswith("uki-")}
    common_sb_on = "UBM: secureboot status=ENABLED setupmode=USER"
    sb_reject = (
        "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_SECURE_BOOT_VERIFICATION_FAILED "
        "stage=load_image status=0x800000000000000f"
    )
    kernel_markers = [
        "EFI stub: UEFI Secure Boot is enabled.",
        "Command line: console=ttyS0 rdinit=/init panic=-1",
        "secureboot: Secure boot enabled",
        "Run /init as init process",
        "UKI_USERS: REACHED",
        "reboot: Power down",
    ]
    valid_entry = (
        "UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed "
        f"loader=/EFI/UniversalOS/loaders/linux-uki.efi result=VALID sha256={uki_hashes['uki-signed']}"
    )
    return {
        "sb_valid_signed_uki": {
            "secure_boot": True,
            "ubm": "ubm-signed.efi",
            "uki": "uki-signed.efi",
            "timeout": 120,
            "allow_timeout": False,
            "expect_present": [
                common_sb_on,
                valid_entry,
                "UBM: summary entries=1 valid=1 invalid=0 disabled=0",
                "UBM: decision selected=linux-uki priority=10",
                *kernel_markers,
                f"UKI_USERS: kernel={kernel_version}",
                "UKI_USERS: cmdline=console=ttyS0 rdinit=/init panic=-1",
            ],
            "expect_absent": [
                "UBM: recovery status=",
                "UBM_PAYLOAD: EXECUTED",
                "BdsDxe: failed to load",
            ],
            "expect_kernel": True,
        },
        "sb_rejects_unsigned_uki": {
            "secure_boot": True,
            "ubm": "ubm-signed.efi",
            "uki": "uki-unsigned.efi",
            "timeout": 120,
            "allow_timeout": False,
            "expect_present": [
                common_sb_on,
                "UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed "
                f"loader=/EFI/UniversalOS/loaders/linux-uki.efi result=VALID sha256={uki_hashes['uki-unsigned']}",
                "UBM: decision selected=linux-uki priority=10",
                sb_reject,
                "UBM: exit action=reset_cold mode=recovery",
            ],
            "expect_absent": [
                "UKI_USERS:",
                "Run /init as init process",
                "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED",
            ],
            "expect_kernel": False,
        },
        "sb_rejects_tampered_uki": {
            "secure_boot": True,
            "ubm": "ubm-signed.efi",
            "uki": "uki-tampered.efi",
            "timeout": 120,
            "allow_timeout": False,
            "expect_present": [
                common_sb_on,
                "UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed "
                f"loader=/EFI/UniversalOS/loaders/linux-uki.efi result=VALID sha256={uki_hashes['uki-tampered']}",
                sb_reject,
                "UBM: exit action=reset_cold mode=recovery",
            ],
            "expect_absent": [
                "UKI_USERS:",
                "Run /init as init process",
                "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED",
            ],
            "expect_kernel": False,
        },
        "sb_rejects_untrusted_signer": {
            "secure_boot": True,
            "ubm": "ubm-signed.efi",
            "uki": "uki-rogue-signed.efi",
            "timeout": 120,
            "allow_timeout": False,
            "expect_present": [
                common_sb_on,
                "UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed "
                f"loader=/EFI/UniversalOS/loaders/linux-uki.efi result=VALID sha256={uki_hashes['uki-rogue-signed']}",
                sb_reject,
                "UBM: exit action=reset_cold mode=recovery",
            ],
            "expect_absent": [
                "UKI_USERS:",
                "Run /init as init process",
                "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED",
            ],
            "expect_kernel": False,
        },
        "sb_rejects_unsigned_ubm": {
            "secure_boot": True,
            "ubm": "ubm-unsigned.efi",
            "uki": "uki-signed.efi",
            "timeout": 20,
            "allow_timeout": True,
            "expect_present": [
                "BdsDxe: failed to load Boot0001",
                "Access Denied",
                "BdsDxe: No bootable option or device was found.",
            ],
            "expect_absent": [
                "UBM: start",
                "UBM: secureboot",
                "UKI_USERS:",
                "Run /init as init process",
                "UBM: recovery status=",
            ],
            "expect_kernel": False,
        },
        "sb_off_control": {
            "secure_boot": False,
            "ubm": "ubm-unsigned.efi",
            "uki": "uki-unsigned.efi",
            "timeout": 120,
            "allow_timeout": False,
            "expect_present": [
                "UBM: start build=ubm-p6-2",
                "UBM: secureboot status=UNKNOWN setupmode=UNKNOWN",
                "UBM: entry id=linux-uki os=linux mode=native strategy=chainload_signed "
                f"loader=/EFI/UniversalOS/loaders/linux-uki.efi result=VALID sha256={uki_hashes['uki-unsigned']}",
                "UBM: decision selected=linux-uki priority=10",
                "Command line: console=ttyS0 rdinit=/init panic=-1",
                "Run /init as init process",
                "UKI_USERS: REACHED",
                "reboot: Power down",
            ],
            "expect_absent": [
                "UBM: recovery status=",
                "UBM: secureboot status=ENABLED",
                "EFI stub: UEFI Secure Boot is enabled.",
                "secureboot: Secure boot enabled",
                "BdsDxe: failed to load",
            ],
            "expect_kernel": True,
        },
    }


def main() -> int:
    tools = Tools()
    missing = tools.missing()
    if missing:
        print("MISSING TOOLS: " + ", ".join(missing))
        print("Run scripts/setup_ovmf_env.sh first.")
        return 2

    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    keydir = WORK / "keys"
    EVIDENCE.mkdir(parents=True, exist_ok=True)

    print("== generate test keys (in /tmp only; not committed) ==")
    keys = make_keys(tools, keydir, ("pk", "kek", "db", "rogue"))
    manifest_key = make_manifest_key(tools, keydir)
    print(f"manifest key_id={MANIFEST_KEY_ID} pubkey={manifest_key['pub_hex']}")

    print("== build UBM (x86_64-unknown-uefi) with pinned manifest trust list ==")
    build_env = tools.env.copy()
    build_env["PATH"] = os.pathsep.join(
        [str(Path.home() / ".cargo" / "bin"), build_env.get("PATH", "")]
    )
    build_env["UBM_MANIFEST_TRUST"] = f"{MANIFEST_KEY_ID}:{manifest_key['pub_hex']}"
    build_env["UBM_MANIFEST_MIN_SERIAL"] = "0"
    # Explicit QEMU/test build: no TPM device, and the SB-off control needs
    # the dev-only unsigned manifest path. Production defaults stay strict.
    build_env["UBM_BUILD_TEST_MODE"] = "1"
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
    vars_enrolled = WORK / "vars-enrolled.fd"
    enroll_log = make_enrolled_vars(tools, keys, vars_enrolled)
    print(f"db cert sha256={keys['db']['cert_sha256']} vars={vars_enrolled}")

    print("== build initramfs and signed/unsigned/rogue/tampered UKIs ==")
    initrd = WORK / "initrd.cpio.gz"
    make_initrd(tools, WORK / "initrd-root", initrd)
    ukis = build_ukis(tools, keydir, initrd, WORK)
    verify = {
        "signed_verified_by_db": sbverify(tools, Path(keys["db"]["crt"]), ukis["signed"]),
        "unsigned_rejected_by_sbverify": not sbverify(tools, Path(keys["db"]["crt"]), ukis["unsigned"]),
        "rogue_rejected_by_sbverify": not sbverify(tools, Path(keys["db"]["crt"]), ukis["rogue"]),
        "tampered_rejected_by_sbverify": not sbverify(tools, Path(keys["db"]["crt"]), ukis["tampered"]),
    }
    print("  pre-check:", verify)
    if not all(verify.values()):
        print("PRECHECK FAILED: signature verification results are not as expected")
        return 1

    # Sign UBM with the enrolled db key.
    ubm_signed = WORK / "ubm-signed.efi"
    sbsign(tools, keydir, "db", UBM_ELF, ubm_signed)
    if not sbverify(tools, Path(keys["db"]["crt"]), ubm_signed):
        print("PRECHECK FAILED: signed UBM does not verify with db cert")
        return 1

    files: dict[str, bytes] = {
        "ubm-signed.efi": ubm_signed.read_bytes(),
        "ubm-unsigned.efi": UBM_ELF.read_bytes(),
        "uki-signed.efi": ukis["signed"].read_bytes(),
        "uki-unsigned.efi": ukis["unsigned"].read_bytes(),
        "uki-rogue-signed.efi": ukis["rogue"].read_bytes(),
        "uki-tampered.efi": ukis["tampered"].read_bytes(),
    }

    scenarios = make_scenarios(files, tools.kernel_version)
    results = []
    overall = True
    for name, spec in scenarios.items():
        print(f"\n== scenario: {name} ==")
        case_dir = WORK / name
        cfg = cfg_for(files[spec["uki"]])
        sig_out = WORK / f"{name}.manifest.sig"
        sign_manifest(tools, manifest_key["key"], cfg.encode("ascii"), sig_out)
        img = make_esp(
            tools,
            case_dir,
            {"BOOTX64.EFI": files[spec["ubm"]], "linux-uki.efi": files[spec["uki"]]},
            cfg,
            sig_out.read_bytes(),
        )
        before = sha256_file(img)
        rc, log, note = run_qemu(tools, case_dir, img, spec["secure_boot"], vars_enrolled, spec["timeout"])
        after = sha256_file(img)
        log_path = EVIDENCE / f"{name}.serial.log"
        log_path.write_text(log + "\n", encoding="utf-8")

        problems = []
        if spec["allow_timeout"]:
            if rc not in (0, -999):
                problems.append(f"qemu exit code {rc} ({note})")
        elif rc != 0:
            problems.append(f"qemu exit code {rc} ({note})")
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
        kernel_ran = "Run /init as init process" in log and "UKI_USERS: REACHED" in log
        if kernel_ran != spec["expect_kernel"]:
            problems.append(f"kernel/userspace marker present={kernel_ran}, expected {spec['expect_kernel']}")

        ok = not problems
        overall = overall and ok
        print(f"  qemu_rc={rc} esp_hash_unchanged={before == after} "
              f"kernel_userspace_reached={kernel_ran} result={'PASS' if ok else 'FAIL'}")
        for p in problems:
            print("  PROBLEM: " + p)
        results.append({
            "name": name,
            "passed": ok,
            "secure_boot": spec["secure_boot"],
            "ubm_image": spec["ubm"],
            "uki_image": spec["uki"],
            "qemu_exit_code": rc,
            "qemu_timed_out": rc == -999,
            "esp_sha256_before": before,
            "esp_sha256_after": after,
            "esp_unchanged": before == after,
            "kernel_userspace_reached": kernel_ran,
            "log": str(log_path.relative_to(REPO)),
            "problems": problems,
            "note": note,
        })

    def ver(cmd: list[str]) -> str:
        r = tools.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""

    report = {
        "proof": "OVMF Secure Boot trust chain + Linux UKI execution (isolated Phase 4 step)",
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host_os_changed": False,
        "host_note": (
            "QEMU runs unprivileged with -net none, no host-shared folder and only "
            "a copied ESP image, a copied OVMF vars file and OVMF code as drives. "
            "The ESP image SHA-256 is identical before and after every run. UBM has "
            "no file write, disk write or SetVariable call; it only reads firmware "
            "variables SecureBoot and SetupMode. Test keys are generated in /tmp and "
            "are not stored in the repository or on the host trust store."
        ),
        "keys_note": (
            "Custom test keys only. Not Microsoft keys, not production keys, not in "
            "any host firmware trust store. Only certificate SHA-256 fingerprints are "
            "reported; private keys stay in the ephemeral /tmp work directory."
        ),
        "manifest_signature": {
            "format": "ubm-manifest version=1, alg=ed25519, key_id, serial, detached 64-byte signature (ubm.cfg.sig)",
            "key_id": MANIFEST_KEY_ID,
            "pubkey_hex": manifest_key["pub_hex"],
            "pubkey_sha256": sha256_bytes(bytes.fromhex(manifest_key["pub_hex"])),
            "private_key_location": "ephemeral /tmp work directory only (not committed)",
            "pinned_in_ubm_build": True,
        },
        "test_key_cert_sha256": {
            "pk": keys["pk"]["cert_sha256"],
            "kek": keys["kek"]["cert_sha256"],
            "db": keys["db"]["cert_sha256"],
            "rogue_signer_not_enrolled": keys["rogue"]["cert_sha256"],
        },
        "enrollment": {
            "tool": "virt-fw-vars (virt-firmware, no root)",
            "pk_owner_guid": PK_GUID,
            "kek_owner_guid": KEK_GUID,
            "db_owner_guid": DB_GUID,
            "sets_secure_boot_enable": True,
            "output": enroll_log,
            "vars_sha256_after_enroll": sha256_file(vars_enrolled),
        },
        "ukify": {
            "version": ver([tools.ukify_python, tools.ukify, "--version"]),
            "systemd_stub": tools.stub,
            "systemd_stub_sha256": sha256_file(Path(tools.stub)),
            "kernel": tools.kernel,
            "kernel_version": tools.kernel_version,
            "kernel_sha256": sha256_file(Path(tools.kernel)),
            "cmdline": CMDLINE,
            "initrd_sha256": sha256_file(initrd),
            "uki_unsigned_sha256": sha256_file(ukis["unsigned"]),
            "uki_unsigned_bytes": ukis["unsigned"].stat().st_size,
            "uki_signed_sha256": sha256_file(ukis["signed"]),
            "uki_signed_bytes": ukis["signed"].stat().st_size,
            "uki_rogue_signed_sha256": sha256_file(ukis["rogue"]),
            "uki_tampered_sha256": sha256_file(ukis["tampered"]),
            "signature_precheck": verify,
        },
        "ubm_unsigned_sha256": sha256_file(UBM_ELF),
        "ubm_unsigned_bytes": UBM_ELF.stat().st_size,
        "ubm_signed_sha256": sha256_file(ubm_signed),
        "ubm_signed_bytes": ubm_signed.stat().st_size,
        "qemu": ver([tools.qemu, "--version"]),
        "ovmf_code_secboot": tools.ovmf_code_secboot,
        "ovmf_code_secboot_sha256": sha256_file(Path(tools.ovmf_code_secboot)),
        "ovmf_code_plain": tools.ovmf_code_plain,
        "initramfs_note": (
            "The initrd is a minimal busybox initramfs: /init mounts devtmpfs, proc "
            "and sysfs, prints the UKI_USERS markers to the serial console and powers "
            "off. It is not a distribution root filesystem."
        ),
        "scenarios": results,
        "overall_passed": overall,
    }
    report_path = EVIDENCE / "secureboot-uki-proof-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\n== summary ==")
    for r in results:
        print(f"{r['name']}: {'PASS' if r['passed'] else 'FAIL'}")
    print(f"report: {report_path}")
    print("OVERALL: " + ("PASS" if overall else "FAIL"))
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
