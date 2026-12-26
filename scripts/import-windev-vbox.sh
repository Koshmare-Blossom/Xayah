#!/usr/bin/env bash
# Importe la VM WinDev VirtualBox une fois le ZIP complet (~22 Go).
set -euo pipefail
ZIP="${ZIP:-$HOME/.local/share/xayah/WinDev2407Eval.VirtualBox.zip}"
VM_NAME="${VM_NAME:-Xayah-Win11-Lab}"
MIN_BYTES=$((20 * 1024 * 1024 * 1024))
SHARE="${SHARE:-$(cd "$(dirname "$0")/.." && pwd)/agent/Bin}"
USE_VDI="${USE_VDI:-0}"
VDI="${VDI:-$HOME/.local/share/xayah/WinDev2407Eval.vdi}"
WORKDIR="${WORKDIR:-$(dirname "$ZIP")/windev-extract}"

if [[ ! -f "$ZIP" ]]; then
  echo "ZIP manquant: $ZIP" >&2
  exit 1
fi
SZ=$(stat -c%s "$ZIP")
if (( SZ < MIN_BYTES )); then
  echo "ZIP incomplet: $((SZ/1024/1024)) Mo (attendu >20 Go)" >&2
  exit 1
fi

mkdir -p "$WORKDIR"
OVA=$(find "$WORKDIR" -maxdepth 2 -name '*.ova' | head -1)
if [[ -z "$OVA" ]]; then
  echo "[*] Extraction du ZIP WinDev..."
  unzip -oq "$ZIP" -d "$WORKDIR"
  OVA=$(find "$WORKDIR" -name '*.ova' | head -1)
fi
if [[ -z "$OVA" ]]; then
  echo "Aucun .ova dans l'archive" >&2
  exit 1
fi

if VBoxManage list vms | grep -q "\"$VM_NAME\""; then
  VBoxManage controlvm "$VM_NAME" poweroff 2>/dev/null || true
  VBoxManage unregistervm "$VM_NAME" --delete 2>/dev/null || true
fi
VBoxManage list hdds | awk '/State:.*inaccessible/{show=1} show&&/UUID:/{print $2; show=0}' | while read -r uuid; do
  VBoxManage closemedium disk "$uuid" 2>/dev/null || true
done

echo "[*] Import OVA (plusieurs minutes)..."
VBoxManage import "$OVA" --vsys 0 --vmname "$VM_NAME" --cpus 2 --memory 4096

echo "[*] Réglages Windows 11 (évite erreur boot 0xc0000001)..."
VBoxManage modifyvm "$VM_NAME" --chipset ich9
VBoxManage modifyvm "$VM_NAME" --paravirtprovider none
VBoxManage modifyvm "$VM_NAME" --nic1 nat

if [[ "$USE_VDI" == "1" && -f "$VDI" ]]; then
  echo "[*] Disque VDI converti: $VDI"
  VBoxManage storageattach "$VM_NAME" --storagectl "SATA Controller" --port 0 --device 0 --medium none 2>/dev/null || true
  VBoxManage storageattach "$VM_NAME" --storagectl "SATA Controller" --port 0 --device 0 --type hdd --medium "$VDI"
else
  echo "[!] Pas de VDI à $VDI — on garde le VMDK importé." >&2
fi

VBoxManage sharedfolder add "$VM_NAME" --name xayah --hostpath "$SHARE" --automount --transient 2>/dev/null || \
  VBoxManage sharedfolder add "$VM_NAME" --name xayah --hostpath "$SHARE" --automount

cat <<EOF
[+] VM $VM_NAME prête.
    Compte WinDev: User (mot de passe vide par défaut — voir FAQ Microsoft).
    Ne pas utiliser guestcontrol avant d'avoir défini un mot de passe (verrouillage compte).

Démarre: VBoxManage startvm "$VM_NAME" --type headless
Puis:     scripts/run-vm-agent-test.sh
EOF