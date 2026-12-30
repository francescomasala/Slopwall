# slopwall su Omarchy

Omarchy ha già un firewall (ufw) che protegge il portatile. slopwall serve quando quel computer deve fare da router per altri: prende il posto di ufw, non gli si affianca.

## Quante schede di rete hai?

`nmcli device` le elenca. Le reti sono tre: WAN (Internet), LAN (i tuoi dispositivi), MGMT (l'unica da cui si entra in SSH).

| Schede | Cosa funziona | Cosa no |
|---|---|---|
| Tre | Tutto | |
| Due, per esempio Wi-Fi come WAN e cavo come LAN | Tutto per chi sta attaccato alla LAN; la GUI si apre sul computer stesso | SSH e GUI da un altro computer |
| Una | Il computer resta chiuso verso l'esterno, come con ufw | Tutto il resto: dietro non c'è nessuno. Tieniti ufw |

Un adattatore USB-Ethernet vale come scheda. Per una rete che non hai scrivi un nome che non esiste, per esempio `nessuna1`.
Regole, caos e shaper valgono per chi sta dietro, non per i programmi che girano sul firewall. Il Wi-Fi come LAN richiede un access point: slopwall non lo fa.

## Installare

```sh
cd slopwall/packaging/arch
makepkg -si
```

Dopo l'installazione è tutto spento. Finché in `settings.json` c'è scritto CAMBIAMI, i servizi non partono e la rete resta com'è.

1. **Schede.** `sudoedit /etc/slopwall/settings.json`: al posto di CAMBIAMI i nomi veri, tre nomi diversi. In `initial` ci sono gli indirizzi che il DHCP dà ai dispositivi: devono stare nella rete della LAN, quella del punto 2. Vale finché non confermi la prima configurazione; da lì in poi si cambia nella GUI, in Servizi: DNS e DHCP: Intervalli DHCP.

2. **Indirizzi.** Omarchy usa NetworkManager. La WAN resta com'è. Per le altre due (qui `enp2s0` e `enp3s0`):

   ```sh
   sudo nmcli connection add type ethernet con-name slopwall-lan ifname enp2s0 ipv4.method manual ipv4.addresses 192.168.10.1/24 ipv6.method disabled
   sudo nmcli connection add type ethernet con-name slopwall-mgmt ifname enp3s0 ipv4.method manual ipv4.addresses 192.168.99.1/24 ipv6.method disabled
   ```

   Con i cavi già collegati la scheda tiene il profilo vecchio finché non gli dici `sudo nmcli connection up slopwall-lan` (e `slopwall-mgmt`). Senza cavo l'indirizzo compare quando lo colleghi. Non usare "condividi connessione" (`ipv4.method shared`): accende un altro DHCP e altre regole.

   **Seconda WAN, facoltativa.** È una linea di riserva: si usa quando la prima non risponde. Il suo profilo NetworkManager prende indirizzo e gateway dal DHCP come al solito, ma con una metrica più alta della prima WAN (qui `enp4s0`; il Wi-Fi di solito ha 600, il cavo 100):

   ```sh
   sudo nmcli connection add type ethernet con-name slopwall-wan2 ifname enp4s0 ipv4.method auto ipv4.route-metric 2048 ipv6.method disabled
   sudo nmcli connection up slopwall-wan2
   ```

   Non va scritta in `settings.json`: si accende nella GUI, in Interfacce: WAN di riserva. Finché è spenta quella scheda è chiusa. Se la riserva è un Wi-Fi che usi già, basta `sudo nmcli connection modify NOME ipv4.route-metric 2048`.

   **IPv6, facoltativo.** NetworkManager non dà agli altri il prefisso che riceve dal provider, quindi serve un prefisso fisso: chiedilo al provider, o leggilo nel suo router se è lui a girarlo a questo computer. La WAN prende il suo indirizzo da sola (`ipv6.method auto`, il valore normale). LAN e altre porte interne invece vanno lasciate a slopwall, perché con `disabled` il kernel rifiuta ogni indirizzo IPv6:

   ```sh
   sudo nmcli connection modify slopwall-lan ipv6.method ignore
   sudo nmcli connection up slopwall-lan
   ```

   Poi si accende nella GUI, in Interfacce: IPv6, scrivendo il prefisso a mano. Leggi prima cosa c'è scritto lì sulle regole che bloccano un IPv4. Su Arch questo non è stato provato con una linea vera.

3. **ufw.** Va spento con il suo comando, altrimenti il primo `ufw reload` di uno script di Omarchy lo riaccende:

   ```sh
   sudo ufw disable
   sudo systemctl disable ufw
   ```

   Perché non tutti e due: un pacchetto passa solo se lo accettano entrambi. ufw scarta tutto quello che attraversa il computer, quindi NAT e port forward di slopwall non funzionerebbero, e nessuna delle due configurazioni lo direbbe.

4. **slopwall.**

   ```sh
   sudo systemctl enable --now slopwall-gui
   sudo reboot
   ```

   Il riavvio non è scaramanzia: toglie le regole che ufw e Docker hanno lasciato nel kernel.

## Aprire la GUI

Non ha password e non ascolta sulla rete: chi apre il socket comanda. Può farlo il gruppo `wheel`, e l'utente di Omarchy ne fa parte.

**Da un altro computer**, attaccato alla MGMT. Sul firewall serve sshd: `omarchy-security-sshd` lo accende con una chiave.

```sh
ssh -N -L 8080:/run/slopwall/gui.sock TUOUTENTE@192.168.99.1
```

**Sul computer stesso**, senza sshd (socat in Omarchy c'è già):

```sh
socat TCP-LISTEN:8080,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/run/slopwall/gui.sock
```

Poi apri <http://localhost:8080>. Attenzione: finché socat gira, qualunque programma e qualunque utente di questo computer può comandare il firewall, e nel registro risulti tu. Chiudilo con Ctrl+C appena hai finito, e non metterlo in avvio automatico.

Per l'agente AI (facoltativo) la chiave sta in `/etc/credstore/slopwall.api-key`, leggibile solo da root; poi `sudo systemctl restart slopwall-gui`.

## Suricata

Facoltativa: guarda dentro il traffico che le regole hanno già fatto passare. Sta nell'AUR, e il nome conta:

```sh
git clone https://aur.archlinux.org/suricata-nfqueue.git && cd suricata-nfqueue
sed -i 's/suricata-lua-sys-\*/suricata-lua-sys*/' PKGBUILD
makepkg -si
```

La riga con `sed` serve alla versione 8.0.7-1: con cargo 1.101 cerca un file nella cartella vecchia e si ferma con «vendored liblua.a not found». Se la ricetta è già stata corretta non cambia niente, e va bene anche `yay -S suricata-nfqueue`.

Il pacchetto che si chiama solo `suricata` è compilato senza NFQUEUE, la coda da cui slopwall le passa i pacchetti, e non parte. Se makepkg dice che non conosce una chiave PGP, è quella con cui gli autori di Suricata firmano i sorgenti: importala con `gpg --recv-keys B36FDAF2607E10E8FFA89E5E2BA9C98CCDF1E93A` solo se il numero è proprio questo ([la loro pagina](https://docs.suricata.io/en/latest/verifying-source-files.html)).

Poi si accende dalla GUI, in Servizi: Suricata: Amministrazione. Il servizio è `slopwall-suricata`, e lo accende e lo spegne slopwall. `suricata.service`, che arriva con il pacchetto, resta spento.

Con tutte le raccolte gratuite vuole circa 3 GB di RAM, e fino a 4,3 per qualche minuto quando le aggiorna. Non può prendersi più di tre quarti di quella che c'è. Se le regole vecchie e quelle nuove insieme non ci stanno, a ogni aggiornamento riparte, e per qualche minuto nessuno guarda. Con 4 GB tieni accese solo le raccolte che ti servono, con meno lasciala spenta. Se si ferma, la rete va avanti e nessuno la guarda.

## IPsec, se ti serve

`sudo pacman -S strongswan`, poi *VPN: IPsec: Site-to-Site*. Il servizio è `slopwall-ipsec` e lo accende slopwall: `strongswan.service`, che arriva con il pacchetto, deve restare spento, perché usa le stesse porte. Il resto è in [ipsec.md](ipsec.md).

## BGP e OSPF, se ti servono

`sudo pacman -S frr`, poi *Routing: Generale*. Il servizio è `slopwall-routing` e lo accende slopwall: `frr.service`, che arriva con il pacchetto, deve restare spento, perché usa le stesse porte e le stesse rotte. Il resto è in [routing.md](routing.md).

## Cosa cambia rispetto a ufw

- **LocalSend** non riceve più. Per riaprirlo: Firewall: Regole, interfaccia WAN, destinazione `firewall`, porta 53317, TCP e UDP, accetta.
- **Docker**: i container restano senza rete, e le porte pubblicate con `-p` rispondono solo da questo computer. Il rimedio semplice è `--network host`.

## Aggiornare

```sh
git pull && cd packaging/arch && makepkg -si
```

`omarchy-update` non aggiorna slopwall. `settings.json` e la configurazione restano. La GUI si riavvia da sola; le regole in prova non ancora confermate vanno perse.

## Tornare a ufw

Prima si riaccende ufw, poi si toglie slopwall: così il computer non resta mai senza firewall.

```sh
sudo systemctl enable ufw
sudo ufw enable
sudo pacman -Rns slopwall
sudo nmcli connection delete slopwall-lan slopwall-mgmt   # e slopwall-wan2, se l'hai creata
```

VLAN, WireGuard, IPsec, shaper e la scelta tra due WAN spariscono dal kernel al riavvio. Suricata si toglie a parte: `sudo pacman -Rns suricata-nfqueue`. Restano configurazione, registri, password e chiavi private: `sudo rm -r /var/lib/slopwall /var/lib/slopwall-dns /etc/credstore/slopwall.api-key`.

## Se ti sei chiuso fuori

Dalla tastiera o dalla console seriale: `sudo systemctl stop slopwall-gui && sudo nft delete table inet slopwall`. Se IPv6 era acceso aggiungi `sudo sysctl -w net.ipv6.conf.all.forwarding=0`, perché senza regole i dispositivi della LAN sarebbero aperti a tutta Internet. Al riavvio slopwall torna; per tenerlo spento, `sudo systemctl disable slopwall-gui slopwall-load slopwall-dns`.
