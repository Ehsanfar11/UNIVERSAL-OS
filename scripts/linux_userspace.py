#!/usr/bin/env python3
"""Build the Universal OS Linux test userspace and UKI variants (Phase 5).

What this builds
----------------
1. A reproducible **diagnostic Linux userspace** (not a distribution and not
   Ubuntu): a versioned root filesystem tree assembled from `busybox-static`
   with a documented POSIX shell `/sbin/init`, basic tools (sh, mount, cat,
   ls, sha256sum, ...), a writable `/var/log` check, a recovery path and a
   hash-chained boot event log. The rootfs is packed in the UKI initramfs and
   pivoted into a tmpfs root by the early `/init`.
2. UKI variants built with systemd `ukify` (systemd-stub PE): kernel, initrd,
   command line and `os-release` are embedded in the PE sections. Variants
   cover valid boot, missing rootfs, corrupted initramfs, failed init and
   corrupted kernel. Each variant can be signed with `sbsign`.

Stand-alone use (also used by CI):

    python3 scripts/linux_userspace.py --out /tmp/uos-linux-userspace
    python3 scripts/linux_userspace.py --keydir /tmp/keys --out ... --sign

It reads tools from /tmp/qroot (scripts/setup_ovmf_env.sh) and falls back to
tools on PATH. Test keys are generated in /tmp only and never committed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
QROOT = Path(os.environ.get("QROOT", "/tmp/qroot"))
SBVENV = Path(os.environ.get("SBVENV", "/tmp/sbtools-venv"))

KERNEL_VERSION_DEFAULT = "6.8.0-163-generic"
CMDLINE = "console=ttyS0 rdinit=/init panic=-1"
OS_RELEASE = (
    "NAME=Universal OS Test Userspace\n"
    "ID=universal-os-test-userspace\n"
    "VERSION_ID=0.2\n"
    "PRETTY_NAME=Universal OS test userspace 0.2 (diagnostic busybox rootfs)\n"
)
OS_RELEASE_ID = "universal-os-test-userspace"

# Early initramfs /init: checks the rootfs tree, pivots into tmpfs and starts
# /sbin/init. Missing rootfs, corrupted rootfs or `uos.recovery=1` enter the
# recovery path instead of booting userspace.
EARLY_INIT = r"""#!/bin/busybox sh
/bin/busybox mkdir -p /dev /proc /sys /tmp
/bin/busybox mount -t devtmpfs dev /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
exec > /dev/console 2>&1

SEQ=1
CHAIN=0000000000000000000000000000000000000000000000000000000000000000
event() {
    text="$1"
    prev="${CHAIN%"${CHAIN#????????????????}"}"
    echo "UOS_BOOT_EVENT seq=$SEQ prev=$prev $text"
    CHAIN=$(printf '%s%s' "$CHAIN" "$text" | /bin/busybox sha256sum | /bin/busybox cut -d' ' -f1)
    SEQ=$((SEQ + 1))
}

echo "UOS_INIT: early initramfs pid=$$"
event "event=initramfs_start kernel=$(/bin/busybox cat /proc/sys/kernel/osrelease)"
echo "UOS_INIT: cmdline=$(/bin/busybox cat /proc/cmdline)"

case " $(/bin/busybox cat /proc/cmdline) " in
  *" uos.recovery=1 "*)
    event "event=recovery reason=RECOVERY_REQUESTED stage=initramfs"
    echo "UOS_RECOVERY: requested via cmdline"
    echo "UOS_RECOVERY: ENTERED reason=RECOVERY_REQUESTED"
    /bin/busybox poweroff -f
    ;;
esac

if [ ! -x /rootfs/sbin/init ]; then
    if [ -d /rootfs ]; then
        reason="NO_INIT_IN_ROOTFS"
        echo "UOS_INIT: rootfs present but /sbin/init is missing or not executable"
    else
        reason="NO_ROOTFS"
        echo "UOS_INIT: rootfs archive missing from initramfs"
    fi
    event "event=initramfs_rootfs result=MISSING code=$reason"
    event "event=recovery reason=$reason stage=initramfs"
    echo "UOS_RECOVERY: ENTERED reason=$reason"
    echo "UOS_RECOVERY: no userspace started; powering off"
    /bin/busybox poweroff -f
fi

event "event=initramfs_rootfs result=PRESENT"
/bin/busybox mkdir -p /newroot
/bin/busybox mount -t tmpfs -o size=64m tmpfs /newroot
if ! /bin/busybox cp -a /rootfs/. /newroot/; then
    event "event=recovery reason=ROOTFS_COPY_FAILED stage=initramfs"
    echo "UOS_RECOVERY: ENTERED reason=ROOTFS_COPY_FAILED"
    /bin/busybox poweroff -f
fi
for d in dev proc sys; do
    /bin/busybox mkdir -p "/newroot/$d"
    /bin/busybox mount --move "/$d" "/newroot/$d"
done
event "event=initramfs_pivot root=tmpfs"
echo "UOS_INIT: switch_root to /sbin/init"
exec /bin/busybox switch_root /newroot /sbin/init
"""

# Root filesystem /sbin/init: documented POSIX shell init. It records boot
# events, proves a writable root filesystem, prints markers and powers off.
ROOTFS_INIT = r"""#!/bin/busybox sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/root
exec > /dev/console 2>&1

SEQ=1
CHAIN=0000000000000000000000000000000000000000000000000000000000000000
event() {
    text="$1"
    prev="${CHAIN%"${CHAIN#????????????????}"}"
    echo "UOS_BOOT_EVENT seq=$SEQ prev=$prev $text"
    CHAIN=$(printf '%s%s' "$CHAIN" "$text" | /bin/busybox sha256sum | /bin/busybox cut -d' ' -f1)
    SEQ=$((SEQ + 1))
}

echo "LINUX_INIT: /sbin/init running as pid $$"
event "event=userspace_start pid=$$"
echo "LINUX_USERS: kernel=$(/bin/busybox cat /proc/sys/kernel/osrelease)"
echo "LINUX_USERS: cmdline=$(/bin/busybox cat /proc/cmdline)"
echo "LINUX_USERS: os_release=$(/bin/busybox head -1 /etc/os-release)"
if /bin/busybox mount | /bin/busybox grep -q ' / type tmpfs'; then
    echo "LINUX_USERS: rootfs=tmpfs"
else
    echo "LINUX_USERS: rootfs=mounted"
fi

# Prove the root filesystem is writable (log file in /var/log).
/bin/busybox mkdir -p /var/log
if echo "boot ok kernel=$(/bin/busybox cat /proc/sys/kernel/osrelease)" > /var/log/boot.log; then
    echo "LINUX_USERS: var_log=$(/bin/busybox cat /var/log/boot.log)"
    event "event=userspace_log result=WRITABLE"
else
    echo "LINUX_USERS: var_log=READ_ONLY"
    event "event=userspace_log result=READ_ONLY"
fi
echo "LINUX_USERS: tools=$(command -v sh) $(command -v mount) $(command -v sha256sum)"
/bin/busybox ls /bin | /bin/busybox wc -l | /bin/busybox awk '{print "LINUX_USERS: tool_count=" $1}'
# Read the TPM 2.0 PCR 8 value from the kernel sysfs expose (if a TPM is present).
if [ -r /sys/class/tpm/tpm0/pcr-sha256/8 ]; then
    echo "LINUX_TPM: pcr8=$(/bin/busybox cat /sys/class/tpm/tpm0/pcr-sha256/8)"
else
    echo "LINUX_TPM: pcr8=UNAVAILABLE"
fi
event "event=userspace_ready userland=$ID"
echo "LINUX_USERS: REACHED"
event "event=boot_result result=OK"
echo "LINUX_INIT: powering off (test run complete)"
/bin/busybox poweroff -f
"""

# Applets linked into the test userspace rootfs.
BUSYBOX_APPLETS = [
    "sh", "ash", "ls", "cat", "echo", "printf", "mount", "umount", "mkdir", "cp",
    "mv", "rm", "ln", "ls", "chmod", "chown", "grep", "head", "tail", "wc", "awk",
    "sed", "sort", "cut", "tr", "uname", "dmesg", "sha256sum", "poweroff", "reboot",
    "switch_root", "sleep", "date", "env", "test", "true", "false", "ps", "kill",
    "sync", "touch", "df", "free", "id", "whoami", "pwd", "readlink", "find",
]

ROOTFS_MODES = {
    "normal": ("normal", None),
    "no_init": ("no_init", None),
    "bad_init_exec": ("bad_init_exec", None),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class Env:
    """Locate build tools (QROOT first, then PATH)."""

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
        self.env.setdefault(
            "QEMU_MODULE_DIR", str(QROOT / "usr" / "lib" / "x86_64-linux-gnu" / "qemu")
        )
        self.busybox = self._find(["busybox"], [QROOT / "usr" / "bin" / "busybox"])
        self.cpio = self._find(["cpio"], [QROOT / "usr" / "bin" / "cpio"])
        self.sbsign = self._find(["sbsign"], [QROOT / "usr" / "bin" / "sbsign"])
        self.sbverify = self._find(["sbverify"], [QROOT / "usr" / "bin" / "sbverify"])
        self.openssl = shutil.which("openssl", path=self.env.get("PATH", "")) or ""
        self.ukify = str(QROOT / "usr" / "bin" / "ukify")
        if not Path(self.ukify).exists():
            self.ukify = shutil.which("ukify", path=self.env.get("PATH", "")) or ""
        self.ukify_python = str(SBVENV / "bin" / "python")
        if not Path(self.ukify_python).exists():
            self.ukify_python = sys.executable
        stub = QROOT / "usr" / "lib" / "systemd" / "boot" / "efi" / "linuxx64.efi.stub"
        if not stub.exists():
            # CI installs systemd-boot-efi from apt (/usr/lib/systemd/...).
            host_stub = Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
            stub = host_stub if host_stub.exists() else stub
        self.stub = str(stub) if stub.exists() else ""
        self.kernel = os.environ.get("UKI_KERNEL", "")
        if not self.kernel:
            kernels = sorted(QROOT.glob("boot/vmlinuz-*"))
            if kernels:
                self.kernel = str(kernels[-1])
            else:
                host = sorted(Path("/boot").glob("vmlinuz-*")) if Path("/boot").exists() else []
                if host:
                    self.kernel = str(host[-1])
        self.kernel_version = (
            Path(self.kernel).name.replace("vmlinuz-", "") if self.kernel else ""
        )

    def _find(self, names: list[str], extra: list[Path]) -> str:
        for p in extra:
            if p.exists():
                return str(p)
        for n in names:
            w = shutil.which(n, path=self.env.get("PATH", ""))
            if w:
                return w
        return ""

    def missing(self) -> list[str]:
        checks = {
            "busybox": self.busybox,
            "cpio": self.cpio,
            "sbsign": self.sbsign,
            "sbverify": self.sbverify,
            "openssl": self.openssl,
            "ukify": self.ukify,
            "linuxx64.efi.stub": self.stub,
            "vmlinuz kernel": self.kernel if self.kernel and Path(self.kernel).exists() else "",
        }
        return [k for k, v in checks.items() if not v]

    def run(self, args: list[str], **kw) -> subprocess.CompletedProcess:
        kw.setdefault("env", self.env)
        kw.setdefault("text", True)
        return subprocess.run(args, **kw)


def make_rootfs_tree(env: Env, root: Path, mode: str = "normal") -> None:
    """Create one rootfs tree under `root` (inside the initrd at /rootfs)."""
    if root.exists():
        shutil.rmtree(root)
    for d in ("bin", "sbin", "etc", "usr/bin", "var/log", "proc", "sys", "dev", "tmp", "root"):
        (root / d).mkdir(parents=True, exist_ok=True)
    shutil.copy2(env.busybox, root / "bin" / "busybox")
    os.chmod(root / "bin" / "busybox", 0o755)
    for applet in sorted(set(BUSYBOX_APPLETS)):
        for bindir in ("bin", "sbin", "usr/bin"):
            link = root / bindir / applet
            if not link.exists():
                os.symlink("busybox" if bindir == "bin" else "/bin/busybox", link)
    (root / "etc" / "os-release").write_text(OS_RELEASE, encoding="ascii", newline="\n")
    (root / "etc" / "hostname").write_text("universal-os-test\n", encoding="ascii", newline="\n")
    init = root / "sbin" / "init"
    if mode == "normal":
        init.write_text(ROOTFS_INIT, encoding="ascii", newline="\n")
        os.chmod(init, 0o755)
    elif mode == "no_init":
        # Normal rootfs but no /sbin/init: the early init must not panic and
        # must enter the recovery path.
        pass
    elif mode == "bad_init_exec":
        # /sbin/init exists but cannot be executed by the kernel (bad
        # interpreter): kernel panic after switch_root, no userspace.
        init.write_text("#!/nonexistent/interpreter\n", encoding="ascii", newline="\n")
        os.chmod(init, 0o755)
    else:
        raise ValueError(f"unknown rootfs mode: {mode}")


def make_cpio_gz(env: Env, src: Path, out: Path) -> None:
    cmd = (
        f"find . -print0 | {shlex.quote(env.cpio)} --null -o --format=newc --owner=0:0 2>/dev/null"
        f" | gzip -n -9 > {shlex.quote(str(out))}"
    )
    r = subprocess.run(cmd, shell=True, cwd=src, env=env.env)
    if r.returncode != 0 or not out.exists():
        raise RuntimeError("cpio archive build failed")


def make_early_initrd(env: Env, work: Path, out: Path) -> None:
    """Early initramfs: /init and /bin/busybox only."""
    root = work / "initrd-root"
    if root.exists():
        shutil.rmtree(root)
    (root / "bin").mkdir(parents=True)
    shutil.copy2(env.busybox, root / "bin" / "busybox")
    os.chmod(root / "bin" / "busybox", 0o755)
    init = root / "init"
    init.write_text(EARLY_INIT, encoding="ascii", newline="\n")
    os.chmod(init, 0o755)
    make_cpio_gz(env, root, out)


def make_combined_initrd(
    env: Env, work: Path, out: Path, rootfs_mode: str | None = "normal"
) -> None:
    """Combined initramfs: early /init plus optional /rootfs tree."""
    root = work / "initrd-combined"
    if root.exists():
        shutil.rmtree(root)
    (root / "bin").mkdir(parents=True)
    shutil.copy2(env.busybox, root / "bin" / "busybox")
    os.chmod(root / "bin" / "busybox", 0o755)
    init = root / "init"
    init.write_text(EARLY_INIT, encoding="ascii", newline="\n")
    os.chmod(init, 0o755)
    if rootfs_mode is not None:
        make_rootfs_tree(env, root / "rootfs", rootfs_mode)
    make_cpio_gz(env, root, out)


def build_uki(
    env: Env,
    out: Path,
    initrd: Path,
    cmdline: str = CMDLINE,
    linux: str | None = None,
) -> Path:
    r = env.run(
        [
            env.ukify_python,
            env.ukify,
            "build",
            "--linux",
            linux or env.kernel,
            "--initrd",
            str(initrd),
            "--cmdline",
            cmdline,
            "--os-release",
            OS_RELEASE,
            "--uname",
            env.kernel_version,
            "--stub",
            env.stub,
            "--efi-arch",
            "x64",
            "--output",
            str(out),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not out.exists():
        raise RuntimeError(f"ukify failed: {r.stdout}")
    return out


def generate_manifest_key(env: Env, keydir: Path) -> dict[str, str]:
    keydir.mkdir(parents=True, exist_ok=True)
    key = keydir / "manifest.key"
    r = env.run(
        [env.openssl, "genpkey", "-algorithm", "ed25519", "-out", str(key)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if r.returncode != 0:
        raise RuntimeError(f"openssl genpkey failed: {r.stdout}")
    der = subprocess.run(
        [env.openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout
    return {"key": str(key), "pub_hex": der[-32:].hex()}


def generate_code_signing_key(env: Env, keydir: Path, name: str) -> dict[str, str]:
    keydir.mkdir(parents=True, exist_ok=True)
    key = keydir / f"{name}.key"
    crt = keydir / f"{name}.crt"
    r = env.run(
        [
            env.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(crt), "-days", "3650",
            "-subj", f"/CN=Universal OS Test {name}", "-sha256",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature",
            "-addext", "extendedKeyUsage=codeSigning",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if r.returncode != 0:
        raise RuntimeError(f"openssl req failed: {r.stdout}")
    return {"key": str(key), "crt": str(crt), "cert_sha256": sha256_file(crt)}


def sign_file(env: Env, keydir: Path, keyname: str, src: Path, dst: Path) -> None:
    r = env.run(
        [
            env.sbsign, "--key", str(keydir / f"{keyname}.key"),
            "--cert", str(keydir / f"{keyname}.crt"),
            "--output", str(dst), str(src),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if r.returncode != 0 or not dst.exists():
        raise RuntimeError(f"sbsign failed: {r.stdout}")


def build_uki_set(env: Env, work: Path, keydir: Path | None = None) -> dict[str, object]:
    """Build all UKI variants. Returns a metadata dict with paths and hashes."""
    work.mkdir(parents=True, exist_ok=True)
    meta: dict[str, object] = {
        "kernel": env.kernel,
        "kernel_version": env.kernel_version,
        "stub_sha256": sha256_file(Path(env.stub)),
        "os_release": OS_RELEASE,
        "cmdline": CMDLINE,
        "initramfs": {},
        "ukis": {},
    }

    # Normal combined initramfs (early init + rootfs tree).
    initrd_normal = work / "initrd-normal.cpio.gz"
    make_combined_initrd(env, work, initrd_normal, "normal")
    meta["initramfs"]["normal"] = {
        "path": str(initrd_normal),
        "sha256": sha256_file(initrd_normal),
        "bytes": initrd_normal.stat().st_size,
    }

    # No rootfs archive.
    initrd_noroot = work / "initrd-noroot.cpio.gz"
    make_combined_initrd(env, work, initrd_noroot, None)
    meta["initramfs"]["no_rootfs"] = {
        "path": str(initrd_noroot),
        "sha256": sha256_file(initrd_noroot),
    }

    # Rootfs present but /sbin/init missing.
    initrd_noinit = work / "initrd-noinit.cpio.gz"
    make_combined_initrd(env, work, initrd_noinit, "no_init")
    meta["initramfs"]["no_init"] = {
        "path": str(initrd_noinit),
        "sha256": sha256_file(initrd_noinit),
    }

    # Rootfs with a non-executable /sbin/init (bad interpreter).
    initrd_badinit = work / "initrd-badinit.cpio.gz"
    make_combined_initrd(env, work, initrd_badinit, "bad_init_exec")
    meta["initramfs"]["bad_init_exec"] = {
        "path": str(initrd_badinit),
        "sha256": sha256_file(initrd_badinit),
    }

    # Corrupted initramfs: gzip stream broken after the header.
    initrd_bad = work / "initrd-corrupt.cpio.gz"
    data = bytearray(initrd_normal.read_bytes())
    for off in range(len(data) // 3, len(data) // 3 + 64):
        data[off] ^= 0x5A
    initrd_bad.write_bytes(bytes(data))
    meta["initramfs"]["corrupt"] = {
        "path": str(initrd_bad),
        "sha256": sha256_file(initrd_bad),
    }

    # Corrupted kernel: valid size, invalid kexec payload bytes.
    kernel_bad = work / "vmlinuz-corrupt"
    kdata = bytearray(Path(env.kernel).read_bytes())
    for off in range(len(kdata) // 4, len(kdata) // 4 + 4096):
        kdata[off] = 0
    kernel_bad.write_bytes(bytes(kdata))
    meta["corrupt_kernel_sha256"] = sha256_file(kernel_bad)

    ukis: dict[str, Path] = {}
    ukis["valid"] = build_uki(env, work / "uki-valid.efi", initrd_normal)
    ukis["no_rootfs"] = build_uki(env, work / "uki-no-rootfs.efi", initrd_noroot)
    ukis["no_init"] = build_uki(env, work / "uki-no-init.efi", initrd_noinit)
    ukis["bad_init_exec"] = build_uki(env, work / "uki-bad-init.efi", initrd_badinit)
    ukis["recovery_requested"] = build_uki(
        env,
        work / "uki-recovery-requested.efi",
        initrd_normal,
        cmdline=CMDLINE + " uos.recovery=1",
    )
    # Valid UKI with a different command line: used to show that a changed
    # boot file changes the TPM measurement and the manifest hash.
    ukis["alt_cmdline"] = build_uki(
        env,
        work / "uki-alt-cmdline.efi",
        initrd_normal,
        cmdline=CMDLINE + " uos.test=1",
    )
    ukis["corrupt_initramfs"] = build_uki(env, work / "uki-corrupt-initramfs.efi", initrd_bad)
    ukis["corrupt_kernel"] = build_uki(
        env, work / "uki-corrupt-kernel.efi", initrd_normal, linux=str(kernel_bad)
    )

    if keydir is not None:
        signed_dir = work / "signed"
        signed_dir.mkdir(exist_ok=True)
        signed: dict[str, Path] = {}
        for name, path in ukis.items():
            dst = signed_dir / f"uki-{name}-signed.efi"
            sign_file(env, keydir, "db", path, dst)
            signed[name] = dst
        meta["signed_ukis"] = {k: str(v) for k, v in signed.items()}
        ukis.update({f"{k}_signed": v for k, v in signed.items()})

    meta["ukis"] = {
        name: {
            "path": str(path),
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        }
        for name, path in ukis.items()
    }
    return meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="/tmp/uos-linux-userspace", help="output directory")
    ap.add_argument("--keydir", default="", help="directory for test keys (default: <out>/keys)")
    ap.add_argument("--sign", action="store_true", help="sign UKIs with a test db key")
    ap.add_argument("--manifest-key", action="store_true", help="also create a manifest signing key")
    args = ap.parse_args()

    env = Env()
    missing = env.missing()
    if missing:
        print("MISSING TOOLS: " + ", ".join(missing))
        print("Run scripts/setup_ovmf_env.sh first.")
        return 2
    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    keydir = Path(args.keydir) if args.keydir else out / "keys-tmp"
    keydir.mkdir(parents=True, exist_ok=True)

    if args.sign:
        for name in ("db", "rogue"):
            generate_code_signing_key(env, keydir, name)
    meta = build_uki_set(env, out / "work", keydir if args.sign else None)
    meta["date_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    meta["note"] = (
        "Test userspace only: busybox-based diagnostic rootfs, not a Linux "
        "distribution and not Ubuntu. Test keys live in /tmp."
    )
    if args.manifest_key:
        mk = generate_manifest_key(env, keydir)
        meta["manifest_key"] = {"pub_hex": mk["pub_hex"], "key_id": "uos-test-manifest-1"}
    report = out / "userspace-build-report.json"
    report.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta["ukis"], indent=2))
    print(f"report: {report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
