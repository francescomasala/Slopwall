# Installare slopwall da una chiavetta

Una ISO avviabile con NixOS, slopwall e tutto quello che serve per installarli. **Non usa Internet**: durante l'installazione non scarica niente. Accende le schede solo per vedere se il cavo è collegato e non prende nessun indirizzo.

**Non ancora provata dall'inizio alla fine**, e mai su un ASA o su un'altra macchina vera. In QEMU, in BIOS e solo dalla seriale, abbiamo visto partire la ISO, le domande e la preparazione del disco, anche sopra un vecchio LVM; l'installazione che segue non l'abbiamo mai vista finire dentro la ISO. A parte, un disco installato con la stessa configurazione parte in BIOS e la GUI risponde via SSH. L'avvio in UEFI non è provato. La prova completa è `nix build -L .#checks.x86_64-linux.iso`.

Servono: una macchina x86 a 64 bit con tre porte di rete, un disco da almeno 16 GB, una chiavetta da almeno 2 GB, la tua chiave SSH pubblica. Per la RAM conta 4 GB, meglio 8: di fabbrica Suricata è acceso in modalità avvisi (vedi sotto).

## 1. Preparare la chiavetta

Su un computer con Nix, da una copia di questo repository:

    nix build .#iso
    ls result/iso

La ISO è circa 1,6 GB. Scrivila sulla chiavetta. `sdX` è la chiavetta, controllala con `lsblk`: `dd` cancella tutto.

    sudo dd bs=4M conv=fsync oflag=direct status=progress if=result/iso/NOME.iso of=/dev/sdX

## 2. Avviare

Avvia dalla chiavetta. Dalla seriale: 115200 baud, 8 bit, nessuna parità. Il menu parte da solo dopo 10 secondi e la prima voce parla sia sullo schermo sia sulla seriale. Arrivi alla shell come `nixos`, senza password; da fuori non può entrare nessuno, perché SSH è spento.

Su un ASA 5525-X prima va sistemato il BIOS: [asa-5525x.md](asa-5525x.md), passo 1.

## 3. Installare

    slopwall-installa

Chiede, nell'ordine:

1. **WAN, LAN e MGMT**. Mostra le schede con MAC, driver e se il cavo è collegato. Per capire quale porta è quale sposta il cavo e premi Invio: l'elenco si aggiorna.
2. **Gli indirizzi** di LAN, DHCP e MGMT. Invio accetta quello proposto tra parentesi.
3. **La chiave SSH pubblica**, su una riga, e la **password di `admin`**. La password serve dalla console e per `sudo`, mai in SSH. Non ce n'è una di fabbrica e `root` resta senza.
4. **Il disco**. Elenca nome, spazio e modello e non ne sceglie uno da solo.

Prima di toccare il disco mostra un riassunto e chiede di riscrivere il nome del disco. **Da lì in poi quello che c'era sopra è perso**, anche i volumi LVM e RAID di un sistema precedente (con RAID non è provato). Fino a quel momento Ctrl-C esce senza danni.

Alla fine togli la chiavetta e riavvia con `sudo reboot`.

## 4. Entrare

Collega il computer alla porta MGMT, con un indirizzo fisso nella stessa rete (per esempio `192.168.99.2/24`: lì non c'è DHCP):

    ssh -L 8080:/run/slopwall/gui.sock admin@192.168.99.1

Poi apri <http://localhost:8080>. Se SSH non risponde: [asa-5525x.md](asa-5525x.md), passo 5.

## Dopo

- Le tue risposte sono in `/etc/nixos/configuration.nix`. Dopo una modifica: `sudo nixos-rebuild switch`.
- slopwall è in `/etc/nixos/slopwall`, la copia che era sulla ISO: non si aggiorna da sola. Per aggiornarlo sostituisci la cartella con una versione nuova. Il tuo `configuration.nix` non cambia.
- Anche NixOS resta alla versione della ISO finché non aggiungi un canale: `sudo nix-channel --add https://channels.nixos.org/nixos-26.11 nixos`, poi `sudo nixos-rebuild switch --upgrade`. Fallo presto: gli aggiornamenti di sicurezza arrivano da lì.
- Con meno di 4 GB di RAM spegni Suricata dalla GUI, in *Servizi: Suricata*.
- Il disco è preparato per partire in BIOS e in UEFI. Oltre i 2 TB lo spazio resta inutilizzato, per via della tabella MBR che i BIOS vecchi vogliono.
