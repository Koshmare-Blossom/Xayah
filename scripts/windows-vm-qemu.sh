#!/usr/bin/env bash
# VM Windows x64 minimale (QEMU) pour tester l’agent Xayah.
# Prérequis: ISO Windows x64 dans WIN_ISO, 8+ Go RAM libre, KVM si disponible.
#
# Usage:
#   export WIN_ISO=/chemin/vers/win11.iso
#   ./scripts/windows-vm-qemu.sh
#
# C2: l’hôte écoute sur 8080 → la VM voit 10.0.2.2:8080 (hostfwd).
set -euo pipefail

WIN_ISO="${WIN_ISO:-}"
DISK="${DISK:-$HOME/.local/share/xayah/win-vm.qcow2}"
DISK_SIZE="${DISK_SIZE:-64G}"
RAM_MB="${RAM_MB:-4096}"
CPUS="${CPUS:-2}"
SHARE="${SHARE:-$(cd "$(dirname "$0")/.." && pwd)/agent/Bin}"

if [[ -z "$WIN_ISO" || ! -f "$WIN_ISO" ]]; then
  echo "Définis WIN_ISO vers une ISO Windows x64 installable." >&2
  echo "Exemple: export WIN_ISO=/data/Win11_23H2_English_x64.iso" >&2
  exit 1
fi

mkdir -p "$(dirname "$DISK")"
if [[ ! -f "$DISK" ]]; then
  qemu-img create -f qcow2 "$DISK" "$DISK_SIZE"
fi

KVM_ARGS=()
if [[ -r /dev/kvm ]]; then
  KVM_ARGS=(-enable-kvm -cpu host)
fi

exec qemu-system-x86_64 \
  "${KVM_ARGS[@]}" \
  -m "$RAM_MB" -smp "$CPUS" \
  -drive file="$DISK",if=virtio,format=qcow2 \
  -cdrom "$WIN_ISO" \
  -boot d \
  -netdev user,id=net0,hostfwd=tcp::8080-:8080 \
  -device virtio-net-pci,netdev=net0 \
  -virtfs local,path="$SHARE",mount_tag=xayah,security_model=none,id=share0 \
  -display default