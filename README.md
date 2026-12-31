# slopwall

_Agentic Firewall with random chaos agent / Done at 40C3_

Un firewall con i menu e le funzioni di OPNsense, su NixOS e su Omarchy, sloppato al 40C3 nell'assembly di End Summer Camp. Con una piccola percentuale di caos, un agente e una blockchain di cui nessuno aveva bisogno. Le battute stanno nei testi e nelle funzioni inutili; il filtro dei pacchetti è vero.

![Il cruscotto](docs/img/dashboard.png)

## Cosa fa

| | |
|---|---|
| **Firewall** | Regole per interfaccia (passa, blocca, rifiuta), alias (reti, porte, MAC, liste da URL), categorie, orari, port forward, NAT uno a uno e in uscita, reflection, shaper, registro dal vivo, stati, Packet Tracer che dice prima che strada farebbe un pacchetto e chi lo fermerebbe |
| **Monitoraggio** | Processore, memoria, interfacce, connessioni nuove al secondo e sessioni VPN dal vivo, tutti i registri in un elenco solo con gravità e regola già compilata |
| **Interfacce** | LAN, WAN, una seconda WAN di riserva, IPv6 in uscita (spento di fabbrica), Management separata, altre porte e VLAN, IP virtuali, rotte, vicini, diagnostica (ping, traceroute, DNS, porte, cattura) |
| **Servizi** | DNS e DHCP con blocklist, Suricata con le raccolte di regole gratuite e le tue (IDS o IPS), porte trappola e scansioni su nftables con ban di un'ora, Wake on LAN, WireGuard con generatore di peer e codice QR, IPsec (IKEv2) tra due sedi, BGP e OSPF con filtri obbligatori |
| **Sistema** | Cruscotto, grafici, backup (anche cifrato con age su un tuo server WebDAV), storico con ripristino, registro di audit con il nome di chi ha fatto cosa, quattro occhi, syslog remoto, notifiche su ntfy o Matrix, pianificazioni, pagina di conformità ISO 27001 |
| **Slop** | Caos dallo 0 al 5 %, SlopChain (Web3: un file, un nodo, nessuna moneta) da sfidare contro quella di un altro firewall, senza rete, Oracolo che spiega perché un pacchetto è stato bloccato e gli fa l'oroscopo, Modalità Congress dal 26 al 31 dicembre, agente AI, server MCP, Lame Software, meme del Congress |

Quello che OPNsense ha e slopwall no è scritto in *Aiuto: Cosa manca*: OpenVPN, captive portal, alta disponibilità, bilanciamento tra più WAN, regole con indirizzi IPv6 e altro.

## Le tre reti

Servono tre porte: **WAN** (Internet, in DHCP), **LAN** (la tua rete) e **Management**. Una quarta può fare da WAN di riserva, per un secondo provider. Si amministra solo da Management, via SSH. La GUI non ha password e non ascolta su nessuna porta TCP: sta su un socket Unix che apre solo chi è nel gruppo `wheel`.

## Installare da una chiavetta

Per una macchina da dedicare al firewall, anche senza schermo e senza Internet:

```bash
nix build github:francescomasala/slopwall#iso
```

Scrivi la ISO su una chiavetta, avvia (BIOS o UEFI, schermo o seriale a 115200) e lancia `slopwall-installa`: chiede schede di rete, indirizzi, chiave SSH e disco. I passi sono in [docs/installer.md](docs/installer.md).

## Installare su NixOS

Con i flake:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  inputs.slopwall.url = "github:francescomasala/slopwall";

  outputs = { nixpkgs, slopwall, ... }: {
    nixosConfigurations.firewall = nixpkgs.lib.nixosSystem {
      modules = [ ./hardware-configuration.nix slopwall.nixosModules.default ./firewall.nix ];
    };
  };
}
```

`firewall.nix` è una copia di [host.nix](host.nix) senza la riga `imports`: cambia tutto quello che è segnato `CHANGE`. Senza flake: copia questa cartella in `/etc/nixos/slopwall` e importa `./slopwall/host.nix`.

Su un Cisco ASA 5525-X: [docs/asa-5525x.md](docs/asa-5525x.md). Su Omarchy: [docs/omarchy.md](docs/omarchy.md). Un tunnel IPsec, anche con un ASA che fa ancora l'ASA: [docs/ipsec.md](docs/ipsec.md). BGP e OSPF: [docs/routing.md](docs/routing.md).

## Usarlo

Dalla rete Management:

```bash
ssh -L 8080:/run/slopwall/gui.sock admin@192.168.99.1
```

Poi apri <http://localhost:8080>. Ogni modifica finisce in una bozza. **Applica** la mette in prova, **Conferma** la salva: se non confermi entro 60 secondi, o se il servizio cade, tornano le regole di prima.

Da Claude Code, che può leggere lo stato e proporre una bozza ma non applicarla:

```bash
claude mcp add slopwall -- ssh admin@192.168.99.1 slopwall mcp
```

Usa una chiave SSH dedicata che possa fare solo questo (*Servizi: MCP* spiega come): con la chiave di un amministratore un agente può arrivare anche al socket, e lì confermerebbe da solo.

## Da sapere prima di fidarsi

- **Con il caos sopra 0 un blocco non è una garanzia.** Di fabbrica è all'1 %. Se un blocco ti serve, mettilo a 0.
- IPv6 si accende in *Interfacce: IPv6*. Da Internet non fa entrare niente. Una regola che blocca un IPv4 non riconosce lo stesso dispositivo in IPv6, quindi ferma l'IPv6 di tutta la sua rete.
- Un nuovo blocco non chiude le connessioni già aperte: si tagliano in *Firewall: Diagnostica: Stati*.
- Suricata è spento di fabbrica, ma `host.nix` lo accende in modalità IDS (solo avvisi). Con tutte le raccolte vuole circa 3 GB di RAM, fino a 4,3 per qualche minuto quando le aggiorna. Se la CPU non sta al passo, parte del traffico passa senza ispezione e la pagina di Suricata lo dice. Vede solo il traffico che le regole lasciano passare e può solo scartarlo. Non legge il traffico cifrato, e se si ferma la rete va avanti senza ispezione.
- Suricata legge traffico ostile e ha bisogno di `CAP_NET_ADMIN`: chi ne prendesse il controllo potrebbe cambiare il firewall e leggere le chiavi delle VPN in uso. Gira senza essere root e vede solo la sua cartella, ma è una porta in più.
- IPsec parla con l'altra sede da root, con tre permessi e senza vedere il resto di slopwall. È spento finché non c'è un tunnel. Non è mai stato provato contro un Cisco vero.
- BGP e OSPF sono spenti finché non hanno una riga. FRR gira da root in una gabbia, con il permesso di cambiare la rete e anche `CAP_SYS_ADMIN`, senza cui non parte: chi ne prendesse il controllo potrebbe cambiare rotte e firewall. Mai provati contro un Cisco vero.
- Il «Rilevamento intrusioni» è un'altra cosa: conta i tocchi sulle porte dal lato Internet e non guarda dentro i pacchetti.
- L'agente AI manda la configurazione e i nomi dei dispositivi in LAN all'API di Claude. Senza una chiave API resta spento.
- Le notifiche passano da un server ntfy o Matrix scelto da te, e chi lo gestisce le legge. Su un ntfy pubblico basta indovinare il nome dell'argomento. Di fabbrica non ce ne sono.
- Un prodotto non può essere certificato ISO 27001: slopwall aiuta con i controlli e raccoglie prove, il resto è lavoro dell'organizzazione. Vedi [docs/iso27001.md](docs/iso27001.md).
- Non attaccare la LAN di slopwall alla rete del Congress: lì è vietato fare da server DHCP.
- Non è mai stato provato su un ASA vero. L'installazione dalla ISO è provata solo in una macchina virtuale.

## Manuale

[docs/manuale.md](docs/manuale.md) spiega ogni pagina e ha una tabella per chi viene da Cisco ASDM. Lo stesso testo si apre nella GUI con il pulsante «Come si usa».

## Provarlo

Servono root, cargo, age, nftables, iproute2, dnsmasq, conntrack, wireguard-tools, tcpdump, openssl, curl, jq, netcat-openbsd, libcap2-bin e Python 3; frr per provare BGP e OSPF (se manca, quella parte si salta). I test creano reti finte e mandano pacchetti veri:

```bash
sudo ./test.sh
```

I test in macchina virtuale, con un NixOS completo e un client, un host su Internet e un amministratore finti:

```bash
nix build .#checks.x86_64-linux.vm
```

```bash
nix build .#checks.x86_64-linux.suricata
```

L'installazione dalla ISO, in QEMU e solo dalla seriale:

```bash
nix build -L .#checks.x86_64-linux.iso
```

Il tunnel IPsec tra due macchine:

```bash
nix build -L .#checks.x86_64-linux.ipsec
```

BGP e OSPF con un altro FRR:

```bash
nix build -L .#checks.x86_64-linux.routing
```

## Licenza

[MIT](LICENSE). I caratteri in `src/fonts` hanno le loro licenze, nella stessa cartella. Le raccolte di regole di Suricata non sono qui dentro: slopwall le scarica, e *Servizi: Suricata: Raccolte* dice la licenza di ognuna.
