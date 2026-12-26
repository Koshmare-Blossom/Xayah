#!/usr/bin/env bash
# Démarre la VM lab, lance testloader + shellcode (agent lab C2 -> hôte Mugen).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VM_NAME="${VM_NAME:-Xayah-Win11-Lab}"
WIN_USER="${WIN_USER:-User}"
# WinDev: compte sans mot de passe (FAQ MS). Défini par run-xayah-lab.bat avant guestcontrol.
WIN_PASS="${WIN_PASS:-XayahLab!123}"
WIN_DOMAIN="${WIN_DOMAIN:-}"
SHARE="${SHARE:-$ROOT/agent/Bin}"
BAT="$SHARE/run-xayah-lab.bat"

if ! VBoxManage list vms | grep -q "\"$VM_NAME\""; then
  echo "VM $VM_NAME absente. Lance import-windev-vbox.sh d'abord." >&2
  exit 1
fi

bash "$ROOT/scripts/build-lab-agent.sh"
cp -f "$ROOT/tools/testloader/Bin/testloader.exe" "$SHARE/"
chmod +x "$SHARE/testloader.exe" 2>/dev/null || true

{
  echo '@echo off'
  echo "net user ${WIN_USER} ${WIN_PASS}"
  echo 'net use X: \\vboxsvr\xayah /persistent:no'
  echo 'if errorlevel 1 (echo SHARE_FAIL & exit /b 1)'
  echo 'X:\testloader.exe X:\Xayah.x64.bin'
  echo 'echo exit=%%ERRORLEVEL%% > C:\Users\Public\xayah-lab-result.txt'
} > "$BAT"

VBoxManage sharedfolder add "$VM_NAME" --name xayah --hostpath "$SHARE" --automount --transient 2>/dev/null || true

STATE=$(VBoxManage showvminfo "$VM_NAME" --machinereadable | awk -F'"' '/VMState=/{print $2}')
if [[ "$STATE" != "running" ]]; then
  echo "[*] Démarrage VM (headless)..."
  VBoxManage startvm "$VM_NAME" --type headless
fi

echo "[*] Attente session Windows (Guest Additions)..."
for i in $(seq 1 90); do
  LOGGED=$(VBoxManage guestproperty get "$VM_NAME" "/VirtualBox/GuestInfo/OS/LoggedInUsers" 2>/dev/null | awk -F': ' '/Value/{print $2}')
  GA=$(VBoxManage guestproperty get "$VM_NAME" "/VirtualBox/GuestAdd/Version" 2>/dev/null | awk -F': ' '/Value/{print $2}')
  if [[ "${LOGGED:-0}" != "0" && -n "${GA:-}" ]]; then
    echo "[+] Session active (LoggedInUsers=$LOGGED, GA=$GA)"
    break
  fi
  sleep 10
done

run_via_guestcontrol() {
  local domain_args=()
  if [[ -n "$WIN_DOMAIN" ]]; then
    domain_args=(--domain "$WIN_DOMAIN")
  fi
  VBoxManage guestcontrol "$VM_NAME" run \
    "${domain_args[@]}" \
    --username "$WIN_USER" --password "$WIN_PASS" \
    --exe "C:\\Windows\\System32\\cmd.exe" \
    --timeout 180000 \
    --no-wait-stdout --no-wait-stderr \
    --ignore-orphaned-processes \
    -- cmd.exe /c "net use X: \\\\vboxsvr\\xayah && X:\\run-xayah-lab.bat" 2>&1
}

echo "[*] Exécution run-xayah-lab.bat dans la VM..."
if run_via_guestcontrol; then
  echo "[+] guestcontrol OK (mot de passe $WIN_PASS déjà actif)"
else
  echo "[!] guestcontrol indisponible — Win+R + cmd (ne pas lancer un .bat via chemin UNC)."
  echo "    Manuel: Win+R puis coller le contenu de scripts/vm-lab-oneline.txt"
  for _ in 1 2 3; do VBoxManage controlvm "$VM_NAME" keyboardputscancode 01 81; sleep 0.2; done
  VBoxManage controlvm "$VM_NAME" keyboardputscancode e0 5b
  sleep 0.05
  VBoxManage controlvm "$VM_NAME" keyboardputscancode 13 9c
  sleep 0.05
  VBoxManage controlvm "$VM_NAME" keyboardputscancode e0 bb
  sleep 2
  VBoxManage controlvm "$VM_NAME" keyboardputfile "$ROOT/scripts/vm-lab-oneline.txt"
  VBoxManage controlvm "$VM_NAME" keyboardputscancode 1c 9c
fi

echo "[*] Attente check-in (60s)..."
sleep 60
echo "[*] Vérifie les logs du handler xayah et la session Mugen."