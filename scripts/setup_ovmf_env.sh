#!/usr/bin/env bash
# Set up a local (no-root) QEMU + OVMF + Secure Boot/UKI test environment.
#
# It downloads Ubuntu 24.04 packages with apt-get into /tmp/apt-ubm and extracts
# them into /tmp/qroot. It also creates a small Python venv (/tmp/sbtools-venv)
# with virt-firmware (to enroll Secure Boot keys into an OVMF vars file) and
# pefile (used by systemd ukify). Nothing is installed system-wide and no
# system file is changed.
#
# Reproducibility:
# - apt-get checks the Ubuntu repository signatures before download; the
#   sha256 of every downloaded .deb is written to $ROOT/TOOL-PROVENANCE.txt.
# - Tool versions are written to $ROOT/TOOL-VERSIONS.txt.
# - The kernel package can be pinned with UBM_KERNEL_PKG. Without a pin the
#   script tries 6.8.0-163-generic first and then the newest available
#   linux-image-unsigned-* package, and records which one it used.
#
# Usage: scripts/setup_ovmf_env.sh [root-dir]
set -euo pipefail

ROOT="${1:-/tmp/qroot}"
SBVENV="${SBVENV:-/tmp/sbtools-venv}"
APT_DIR="/tmp/apt-ubm"
PKG_DIR="/tmp/sbdebs"

# need_setup returns 1 when every tool is present, 0 when one is missing.
need_setup() {
  [ -x "$ROOT/usr/bin/qemu-system-x86_64" ] || return 0
  [ -f "$ROOT/usr/share/OVMF/OVMF_CODE_4M.fd" ] || return 0
  [ -f "$ROOT/usr/share/OVMF/OVMF_CODE_4M.secboot.fd" ] || return 0
  [ -f "$ROOT/usr/share/OVMF/OVMF_VARS_4M.fd" ] || return 0
  [ -x "$ROOT/usr/bin/mcopy" ] || return 0
  [ -x "$ROOT/usr/sbin/mkfs.fat" ] || return 0
  [ -x "$ROOT/usr/bin/sbsign" ] || return 0
  [ -x "$ROOT/usr/bin/sbverify" ] || return 0
  [ -x "$ROOT/usr/bin/ukify" ] || return 0
  [ -f "$ROOT/usr/lib/systemd/boot/efi/linuxx64.efi.stub" ] || return 0
  [ -x "$ROOT/usr/bin/busybox" ] || return 0
  [ -x "$ROOT/usr/bin/cpio" ] || return 0
  [ -x "$ROOT/usr/bin/swtpm" ] || return 0
  [ -x "$ROOT/usr/bin/tpm2_pcrread" ] || return 0
  compgen -G "$ROOT/boot/vmlinuz-*" >/dev/null || return 0
  "$SBVENV/bin/virt-fw-vars" --help >/dev/null 2>&1 || return 0
  "$SBVENV/bin/python" -c "import pefile" >/dev/null 2>&1 || return 0
  return 1
}

if ! need_setup; then
  echo "QEMU/OVMF/Secure Boot tools already present in $ROOT and $SBVENV"
  exit 0
fi

mkdir -p "$APT_DIR"/{lists/partial,cache/archives/partial,state} "$PKG_DIR" "$ROOT"
APT=(apt-get
  -o "Dir::State=$APT_DIR/state"
  -o "Dir::State::Lists=$APT_DIR/lists"
  -o "Dir::Cache=$APT_DIR/cache"
  -o "Dir::Cache::Archives=$APT_DIR/cache/archives"
  -o "APT::Sandbox::User=$(id -un)"
  -o "Debug::NoLocking=1")

"${APT[@]}" update -qq
# QEMU/OVMF plus their shared-library dependencies. apt verifies the
# repository signatures (Release/InRelease + package hashes).
"${APT[@]}" -d -y install --no-install-recommends qemu-system-x86 ovmf dosfstools mtools >/dev/null
for deb in "$APT_DIR"/cache/archives/*.deb; do
  dpkg-deb -x "$deb" "$ROOT"
done

# Pick the kernel package: explicit pin, then the known-good version, then the
# newest linux-image-unsigned-* available from the configured Ubuntu repo.
pick_kernel_pkg() {
  if [ -n "${UBM_KERNEL_PKG:-}" ]; then
    echo "$UBM_KERNEL_PKG"
    return
  fi
  local candidates
  candidates=$("${APT[@]}" -s install linux-image-unsigned-generic 2>/dev/null \
    | awk '/^Inst linux-image-unsigned-[0-9]/ {print $2}' | sort -V | tail -1) || true
  if [ -n "$candidates" ]; then
    echo "$candidates"
  else
    echo "linux-image-unsigned-6.8.0-163-generic"
  fi
}
KERNEL_PKG="$(pick_kernel_pkg)"
echo "kernel package: $KERNEL_PKG"

# Extra tools for the Secure Boot + UKI + userspace proofs.
EXTRA_PKGS=(sbsigntool efitools systemd-boot-efi systemd-ukify busybox-static cpio swtpm tpm2-tools "$KERNEL_PKG")
rm -f "$PKG_DIR"/*.deb
# -d install resolves and downloads dependencies (e.g. libtpms, libtss2 for
# swtpm/tpm2-tools) into the APT archive cache; apt verifies the signatures.
"${APT[@]}" -d -y install --no-install-recommends "${EXTRA_PKGS[@]}" >/dev/null
for deb in "$APT_DIR"/cache/archives/*.deb; do
  dpkg-deb -x "$deb" "$ROOT"
done

if [ ! -x "$SBVENV/bin/virt-fw-vars" ] || ! "$SBVENV/bin/python" -c "import pefile" >/dev/null 2>&1; then
  python3 -m venv "$SBVENV"
  "$SBVENV/bin/pip" install -q virt-firmware pefile
fi

# Provenance record: every package and its SHA-256.
{
  echo "# Universal OS test tool provenance (generated $(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo "# APT repository signature verification: enabled (apt-get default)"
  echo "# kernel package: $KERNEL_PKG"
  echo "apt-cache policy (selected packages):"
  "${APT[@]}" policy qemu-system-x86 ovmf "${EXTRA_PKGS[@]}" 2>/dev/null | grep -E '^[a-z0-9-]+:|Candidate:' || true
  echo "# sha256  file"
  shopt -s nullglob
  local_debs=("$APT_DIR"/cache/archives/*.deb "$PKG_DIR"/*.deb)
  shopt -u nullglob
  if [ "${#local_debs[@]}" -gt 0 ]; then
    sha256sum "${local_debs[@]}" | sort -k2
  fi
} > "$ROOT/TOOL-PROVENANCE.txt"

QEMU_VER=$(LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:$ROOT/lib/x86_64-linux-gnu" "$ROOT/usr/bin/qemu-system-x86_64" --version 2>/dev/null | head -1 || echo "see LD_LIBRARY_PATH")
{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "qemu=$QEMU_VER"
  echo "swtpm=$(LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu/swtpm:$ROOT/usr/lib/x86_64-linux-gnu:$ROOT/lib/x86_64-linux-gnu" "$ROOT/usr/bin/swtpm" --version 2>&1 | head -1)"
  echo "tpm2-tools=$(LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:$ROOT/lib/x86_64-linux-gnu" "$ROOT/usr/bin/tpm2_pcrread" --version 2>&1 | head -1)"
  echo "ovmf_secboot_sha256=$(sha256sum "$ROOT/usr/share/OVMF/OVMF_CODE_4M.secboot.fd" | cut -d' ' -f1)"
  echo "ovmf_plain_sha256=$(sha256sum "$ROOT/usr/share/OVMF/OVMF_CODE_4M.fd" | cut -d' ' -f1)"
  echo "ovmf_vars_sha256=$(sha256sum "$ROOT/usr/share/OVMF/OVMF_VARS_4M.fd" | cut -d' ' -f1)"
  echo "sbsign=$("$ROOT/usr/bin/sbsign" --version 2>&1 | head -1)"
  echo "systemd_stub_sha256=$(sha256sum "$ROOT/usr/lib/systemd/boot/efi/linuxx64.efi.stub" | cut -d' ' -f1)"
  echo "ukify=$(set -- "$(ls "$ROOT"/usr/bin/ukify 2>/dev/null)"; if [ -n "$1" ]; then sed -n 's/^Version: //p' "$ROOT"/usr/share/doc/systemd-ukify/changelog.Debian.gz 2>/dev/null | head -1; fi; ls "$ROOT"/usr/bin/ukify)"
  echo "kernel=$(ls "$ROOT"/boot/vmlinuz-* 2>/dev/null | head -1)"
  echo "kernel_sha256=$(sha256sum "$ROOT"/boot/vmlinuz-* 2>/dev/null | head -1 | cut -d' ' -f1)"
  echo "busybox=$("$ROOT/usr/bin/busybox" 2>&1 | head -1)"
  echo "python3=$(python3 --version 2>&1)"
} > "$ROOT/TOOL-VERSIONS.txt"

echo "QEMU: $QEMU_VER"
echo "OVMF:  $ROOT/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
echo "Kernel: $(ls "$ROOT"/boot/vmlinuz-* 2>/dev/null | head -1)"
echo "OK: extracted to $ROOT; virt-firmware in $SBVENV (no system files changed)"
echo "Provenance: $ROOT/TOOL-PROVENANCE.txt  Versions: $ROOT/TOOL-VERSIONS.txt"
