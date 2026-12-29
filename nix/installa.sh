# slopwall-installa: asks, erases one disk, installs without Internet. Runs on the ISO of iso.nix, which sets SRC and REV.
[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
state="Non ho toccato nessun disco."
trap '[ $? = 0 ] || printf "\nInstallazione interrotta. %s Per ricominciare: slopwall-installa\n" "$state" >&2' EXIT

# ask VARIABLE QUESTION DEFAULT CHECK: asks again until CHECK, which says what is wrong, accepts the answer.
ask() {
  local answer
  while :; do
    read -rp "$2${3:+ [$3]}: " answer || exit 1
    answer=${answer:-$3}
    if "$4" "$answer"; then printf -v "$1" %s "$answer"; return; fi
  done
}
wrong() { echo "  $1"; return 1; }
# A busy machine makes udevadm give up. Going on without it would show the wrong names of the cards, or no partitions.
settle() { until udevadm settle 2>/dev/null; do echo "  Aspetto che la macchina riconosca le sue schede e i suoi dischi. Ctrl-C per uscire."; sleep 2; done; }

cards() {
  local path name link
  printf '\n  %-12s %-18s %-12s %s\n' NOME MAC CAVO DRIVER
  for path in /sys/class/net/*; do
    [ -e "$path/device" ] || continue # only real cards
    name=${path##*/}
    link="no"; [ "$(cat "$path/carrier" 2>/dev/null)" != 1 ] || link="collegato"
    printf '  %-12s %-18s %-12s %s\n' "$name" "$(cat "$path/address")" "$link" "$(basename "$(readlink "$path/device/driver")")"
  done
  echo
}
wan='' lan=''
card() {
  if [ -z "$1" ]; then cards; return 1; fi
  if [[ ! $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$ || ! -e /sys/class/net/$1/device ]]; then wrong "Questa scheda non c'è. Invio per rivedere l'elenco."
  elif [ "$1" = "$wan" ] || [ "$1" = "$lan" ]; then wrong "Questa scheda è già presa: ne servono tre diverse."; fi
}

# Disks with something mounted are left out: one of them is the stick this runs from.
free_disk() { [ "$(lsblk -dno TYPE "/dev/$1" 2>/dev/null)" = disk ] && [ "$(lsblk -dno RO "/dev/$1" | tr -d ' ')" = 0 ] && [ -z "$(lsblk -no MOUNTPOINTS "/dev/$1" | tr -d '[:space:]')" ]; }
disks() {
  local name
  printf '\n  %-10s %-8s %-6s %s\n' NOME SPAZIO BUS MODELLO
  for name in $(lsblk -dno NAME); do
    if free_disk "$name"; then
      printf '  %-10s %-8s %-6s %s\n' "$name" "$(lsblk -dno SIZE "/dev/$name" | tr -d ' ')" "$(lsblk -dno TRAN "/dev/$name")" "$(lsblk -dno MODEL "/dev/$name")"
    fi
  done
  echo
}
disk_ok() {
  if [ -z "$1" ]; then disks; return 1; fi
  if [[ ! $1 =~ ^[A-Za-z0-9]+$ ]] || ! free_disk "$1"; then wrong "Questo disco non è nell'elenco. Scrivi solo il nome, senza /dev/. Invio per rivederlo."
  elif [ "$(lsblk -bdno SIZE "/dev/$1")" -lt 15000000000 ]; then wrong "Troppo piccolo: servono almeno 16 GB."; fi
}

pubkey() {
  if [[ ! $1 =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\ [A-Za-z0-9+/]+=*(\ .*)?$ ]] || ! ssh-keygen -lf - <<<"$1" 2>/dev/null; then
    wrong "Non è una chiave pubblica SSH valida. È la riga del file che finisce in .pub, per esempio ssh-ed25519 AAAA..."
  fi
}

# Address to number. Fails on anything that is not four numbers up to 255.
number() {
  local octet n=0
  [[ $1 =~ ^((0|[1-9][0-9]{0,2})\.){3}(0|[1-9][0-9]{0,2})$ ]] || return 1
  for octet in ${1//./ }; do [ "$octet" -le 255 ] || return 1; n=$((n * 256 + octet)); done
  echo "$n"
}
# First and last number of the network of ADDRESS/BITS.
network() {
  local n size
  n=$(number "${1%/*}") || return 1
  size=$((1 << (32 - ${1#*/})))
  echo $((n / size * size)) $((n / size * size + size - 1))
}
lan_address='' dhcp_from=''
address() {
  local n first last lan_first lan_last
  if [[ ! $1 =~ ^[0-9.]+/([89]|[12][0-9]|30)$ ]] || ! n=$(number "${1%/*}"); then wrong "Serve un indirizzo con la rete, per esempio 192.168.10.1/24."; return 1; fi
  read -r first last < <(network "$1")
  if [ "$n" = "$first" ] || [ "$n" = "$last" ]; then wrong "Questo è l'indirizzo della rete o quello di broadcast: scegline uno in mezzo."; return 1; fi
  [ -n "$lan_address" ] || return 0
  read -r lan_first lan_last < <(network "$lan_address")
  [ "$last" -lt "$lan_first" ] || [ "$first" -gt "$lan_last" ] || wrong "MGMT e LAN devono essere due reti diverse."
}
in_lan() {
  local n first last own
  read -r first last < <(network "$lan_address"); own=$(number "${lan_address%/*}")
  if ! n=$(number "$1") || [ "$n" -le "$first" ] || [ "$n" -ge "$last" ]; then wrong "Serve un indirizzo dentro la rete $lan_address."; return 1; fi
  if [ -z "$dhcp_from" ]; then [ "$n" != "$own" ] || wrong "Questo è l'indirizzo del firewall."; return; fi
  [ "$n" -ge "$(number "$dhcp_from")" ] || wrong "L'ultimo indirizzo viene prima del primo." || return 1
  [ "$own" -lt "$(number "$dhcp_from")" ] || [ "$own" -gt "$n" ] || wrong "In mezzo c'è l'indirizzo del firewall, ${lan_address%/*}."
}

mgmt='' first='' dhcp_to='' mgmt_address='' key='' disk='' # set by ask
umount -R /mnt 2>/dev/null || true # left by an interrupted run
settle # before that the cards still have the names of the kernel, eth0 and so on, and the installed system does not
for path in /sys/class/net/*; do [ ! -e "$path/device" ] || ip link set "${path##*/}" up || true; done # without this a card does not see its cable
sleep 3

cat <<'T'

  slopwall-installa
  Dieci domande, poi un disco viene cancellato. Fino all'ultima conferma non succede niente: Ctrl-C per uscire.

1. Le schede di rete. Per sapere qual è una porta sposta il cavo e premi Invio: l'elenco si aggiorna.
T
cards
ask wan "WAN, verso Internet" "" card
ask lan "LAN, la tua rete" "" card
ask mgmt "MGMT, l'unica da cui si entra in SSH" "" card

echo; echo "2. Gli indirizzi. WAN lo riceve dal provider in DHCP."
ask lan_address "Indirizzo di slopwall sulla LAN" 192.168.10.1/24 address
base=${lan_address%.*}
ask first "Primo indirizzo da dare ai dispositivi" "$base.100" in_lan
dhcp_from=$first
ask dhcp_to "Ultimo indirizzo" "$base.200" in_lan
ask mgmt_address "Indirizzo di slopwall su MGMT" 192.168.99.1/24 address

echo; echo "3. Chi entra. L'utente è admin: in SSH solo con la chiave, dalla console e per sudo con la password."
ask key "Chiave SSH pubblica, tutta su una riga" "" pubkey
while :; do
  IFS= read -rsp "Password di admin, almeno 8 caratteri: " password; echo
  [ ${#password} -ge 8 ] || { echo "  Troppo corta."; continue; }
  IFS= read -rsp "Di nuovo: " again; echo
  [ "$password" != "$again" ] || break
  echo "  Non sono uguali."
done

echo; echo "4. Il disco. Su un ASA è l'SSD, non la flash da 8 GB."
disks
ask disk "Nome del disco" "" disk_ok

cat <<T

  WAN   $wan, in DHCP
  LAN   $lan, $lan_address, DHCP da $dhcp_from a $dhcp_to
  MGMT  $mgmt, $mgmt_address
  Disco $disk, $(lsblk -dno SIZE,MODEL "/dev/$disk")

Tutto quello che c'è su $disk verrà CANCELLATO.
T
read -rp "Per procedere scrivi di nuovo il nome del disco: " again
[ "$again" = "$disk" ] || { echo "Il nome non è $disk: mi fermo."; exit 1; }
state="Il disco $disk è già stato cancellato e non è pronto."

# By id: after a reboot /dev/sda may be another disk.
device=/dev/$disk
for link in /dev/disk/by-id/*; do
  case $link in */wwn-* | */nvme-eui.* | */nvme-nvme.*) continue ;; esac
  if [ "$(readlink -f "$link")" = "/dev/$disk" ]; then device=$link; break; fi
done

# One layout for legacy BIOS and UEFI. MBR, because old BIOSes do not always boot from GPT: it ends at 2 TB.
end=100%; [ "$(lsblk -bdno SIZE "/dev/$disk")" -lt 2000000000000 ] || end=2000GB
part=/dev/$disk; [[ $disk != *[0-9] ]] || part+=p
# The volumes and arrays of an old LVM or RAID started by themselves and keep the disk busy. Their marks go too, or they come back.
while read -r name type; do
  [ -b "$name" ] || continue
  case $type in
    lvm) dmsetup -q remove "$name" ;;
    raid* | linear) mdadm -q --stop "$name" ;;
    part) wipefs -qaf "$name" ;;
  esac
done < <(lsblk -nrpo NAME,TYPE "/dev/$disk" | tac)
wipefs -qa "/dev/$disk"
parted -s "/dev/$disk" -- mklabel msdos mkpart primary fat32 1MiB 257MiB mkpart primary ext4 257MiB "$end" set 1 esp on set 2 boot on
settle
mkfs.vfat -F 32 -n EFI "${part}1" >/dev/null
mkfs.ext4 -qF -L nixos -i 8192 "${part}2"
settle
mount "${part}2" /mnt
mkdir -p /mnt/boot/efi
mount -o umask=0077 "${part}1" /mnt/boot/efi

nixos-generate-config --root /mnt
cp -rT --no-preserve=mode "$SRC" /mnt/etc/nixos/slopwall
read -r type blob comment <<<"$key"
cat > /mnt/etc/nixos/configuration.nix <<T
# Written by slopwall-installa. After a change: sudo nixos-rebuild switch
{
  imports = [
    ./hardware-configuration.nix
    ./slopwall/host.nix # slopwall $REV, as it was on the ISO. The values below win over the ones in it.
  ];

  services.slopwall = {
    wan = "$wan";
    lan = "$lan";
    mgmt = "$mgmt";
    lanAddress = "$lan_address";
    dhcpRange = { from = "$dhcp_from"; to = "$dhcp_to"; };
    mgmtAddress = "$mgmt_address";
  };

  users.users.admin.openssh.authorizedKeys.keys = [ "$type $blob $(tr -cd 'A-Za-z0-9@._-' <<<"$comment")" ];

  # GRUB for legacy BIOS and for UEFI, so the disk starts either way.
  boot.loader.grub.device = "$device";
  boot.loader.grub.efiSupport = true;
  boot.loader.grub.efiInstallAsRemovable = true;
  boot.loader.efi.efiSysMountPoint = "/boot/efi";
}
T

echo; echo "Installo. Ci vogliono alcuni minuti, senza Internet."
nixos-install --root /mnt --no-root-passwd
nixos-enter --root /mnt -c '/nix/var/nix/profiles/system/sw/bin/chpasswd' <<<"admin:$password"
umount -R /mnt

cat <<T

Fatto. Togli la chiavetta e riavvia con: sudo reboot
Poi, dal computer collegato a MGMT ($mgmt), con un indirizzo fisso nella stessa rete:
  ssh -L 8080:/run/slopwall/gui.sock admin@${mgmt_address%/*}
e apri http://localhost:8080
T
