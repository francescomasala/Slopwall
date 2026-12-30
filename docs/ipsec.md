# Unire due sedi con IPsec

slopwall apre un tunnel IKEv2 verso un altro apparato: un altro slopwall, un router, un Cisco ASA. **La parte sull'ASA viene dalla sintassi di Cisco e non è mai stata provata su un ASA vero.** Quella di slopwall è provata in una macchina virtuale contro un secondo strongSwan (`tests/ipsec.sh`, `nix/vm-ipsec.nix`).

## L'esempio

| | Questa sede | L'altra sede |
|---|---|---|
| Indirizzo pubblico | 203.0.113.10 | 198.51.100.20 |
| Rete interna | 192.168.10.0/24 | 10.77.0.0/24 |

Le due reti interne non devono sovrapporsi. Se si sovrappongono slopwall rifiuta la riga: una delle due va rinumerata.

## Su slopwall

1. *VPN: IPsec: Site-to-Site*, Aggiungi tunnel: nome `torino`, altra sede `198.51.100.20`, la chiave precondivisa, reti di questa sede `192.168.10.0/24`, reti dell'altra sede `10.77.0.0/24`.
2. *Firewall: Regole*. Senza righe non passa niente, in nessuna direzione. Servono:
   - per andare di là: interfaccia LAN, Passa, destinazione `10.77.0.0/24`;
   - per far entrare: interfaccia `torino`, Passa, destinazione e porta di quello che vuoi aprire.
3. Applica, guarda *VPN: IPsec: Stato*, conferma.

Una chiave decente: `openssl rand -hex 24`. L'ASA accetta fino a 128 caratteri.

Se slopwall sta dietro un altro router, la WAN ha un indirizzo privato e l'altra sede non lo riconosce: scrivi l'indirizzo pubblico in «Identità di questa sede» e fai inoltrare UDP 500 e 4500 a slopwall.

## Su un Cisco ASA

Con la cifratura «AES-256-GCM, SHA-384, gruppo 20». Mai provata su un ASA vero.

```
object network SEDE-ASA
 subnet 10.77.0.0 255.255.255.0
object network SEDE-SLOPWALL
 subnet 192.168.10.0 255.255.255.0

crypto ikev2 policy 10
 encryption aes-gcm-256
 integrity null
 group 20
 prf sha384
 lifetime seconds 86400
crypto ikev2 enable outside
crypto isakmp identity address

crypto ipsec ikev2 ipsec-proposal SLOPWALL
 protocol esp encryption aes-gcm-256
 protocol esp integrity null

access-list VPN-SLOPWALL extended permit ip object SEDE-ASA object SEDE-SLOPWALL

crypto map VPN 10 match address VPN-SLOPWALL
crypto map VPN 10 set peer 203.0.113.10
crypto map VPN 10 set pfs group20
crypto map VPN 10 set ikev2 ipsec-proposal SLOPWALL
crypto map VPN interface outside

tunnel-group 203.0.113.10 type ipsec-l2l
tunnel-group 203.0.113.10 ipsec-attributes
 ikev2 remote-authentication pre-shared-key LA-CHIAVE
 ikev2 local-authentication pre-shared-key LA-CHIAVE

nat (inside,outside) source static SEDE-ASA SEDE-ASA destination static SEDE-SLOPWALL SEDE-SLOPWALL no-proxy-arp route-lookup
```

- Se `outside` ha già una crypto map, aggiungi le righe a quella con un altro numero: ogni interfaccia ne ha una sola.
- Con più reti per sede serve una riga di access-list per ogni coppia. slopwall chiede un tunnel per coppia, come fa l'ASA.
- L'ultima riga evita che il NAT dell'ASA cambi gli indirizzi prima del tunnel. Se la dimentichi il tunnel sale e non passa niente.
- `set pfs` deve esserci. Se manca il tunnel parte lo stesso e cade al primo cambio di chiavi, dopo un'ora: il guasto più antipatico.
- Per guardare: `show crypto ikev2 sa`, `show crypto ipsec sa peer 203.0.113.10`.

### Le altre cifrature

| In slopwall | `crypto ikev2 policy` | `ipsec-proposal` | `set pfs` |
|---|---|---|---|
| AES-256-GCM, SHA-384, gruppo 20 | `aes-gcm-256`, `null`, `group 20`, `prf sha384` | `aes-gcm-256`, `null` | `group20` |
| AES-128-GCM, SHA-256, gruppo 19 | `aes-gcm`, `null`, `group 19`, `prf sha256` | `aes-gcm`, `null` | `group19` |
| AES-256-CBC, SHA-256, gruppo 14 | `aes-256`, `sha256`, `group 14`, `prf sha256` | `aes-256`, `sha-256` | `group14` |
| **Più debole**: AES-256-CBC, SHA-1, gruppo 5 | `aes-256`, `sha`, `group 5`, `prf sha` | `aes-256`, `sha-1` | `group5` |

L'ultima è per gli ASA vecchi che non sanno fare altro. Il gruppo 5 è sotto gli standard di oggi e le versioni recenti di ASA non lo hanno più: usala solo se le altre non vanno.

## Cosa apre e cosa no

- Sulla WAN si aprono UDP 500, UDP 4500 ed ESP, solo per l'indirizzo dell'altra sede e solo se la riga è accesa. Se l'altra sede ha un nome, slopwall lo cerca nel DNS ogni minuto, e se l'indirizzo cambia ripartono tutti i tunnel.
- L'altra sede non riceve DNS, DHCP o Internet, e una regola fluttuante che fa passare non la riguarda. Vale solo quello che dice una riga con il nome del tunnel. Senza righe il firewall le risponde al ping e basta. Management è fuori portata da tutte e due le parti.
- Con la WAN di riserva in uso il tunnel riparte da lì, con un altro indirizzo pubblico: l'altra sede deve accettare anche quello, o un'identità scritta a mano uguale sulle due linee. Il secondo modo è provato in una macchina virtuale, andata e ritorno. Metti in conto un minuto o più prima che il tunnel riparta.
- Nel tunnel non c'è NAT. Se il tunnel non c'è, i pacchetti per l'altra sede vengono scartati: non escono in chiaro.
- **Caos**: tra le due sedi non tira i dadi. Se con una regola fai uscire l'altra sede su Internet da qui, può solo scartare, mai aprire.
- **Shaper**: i tubi valgono per il traffico verso Internet. Quello del tunnel va a piena velocità e può occupare la WAN.
- Suricata vede il traffico del tunnel in chiaro solo se guarda «anche quello tra le reti interne».

## La chiave

Si scrive nel modulo e poi non si rivede più. Sta in `/var/lib/slopwall/ipsec-keys`, in un file che legge solo root. Nella configurazione c'è un riferimento, per esempio `psk-3f9c...`: è quello che vedono storico, backup, API, MCP e agente. Per questo un backup ripristinato su una macchina nuova chiede di riscrivere la chiave. Le chiavi vecchie restano su disco, così lo storico può tornare indietro.

## Quando non va

*VPN: IPsec: Stato* dice l'ultimo problema a parole. Il resto è in *Sistema: File di log: Generale*, servizio `slopwall-ipsec`.

| Dice | Di solito è |
|---|---|
| la chiave precondivisa non è la stessa, l'altra sede rifiuta la chiave o l'identità | Una chiave copiata male, o un'identità: vedi sopra se slopwall è dietro un router |
| non hanno le stesse cifrature | `policy` o `ipsec-proposal` diversi dalla tabella |
| non ha le stesse reti | L'access-list non è lo specchio della riga di slopwall |
| il nome dell'altra sede non si trova nel DNS | Un nome scritto male, o il DNS che non va. Il tunnel parte da solo quando il nome si trova |
| non risponde | L'indirizzo, oppure qualcuno in mezzo che blocca UDP 500 e 4500 |
| Collegato, ma non passa niente | Mancano le regole su slopwall, o la riga di NAT sull'ASA |

Cambiare una riga fa ripartire tutti i tunnel IPsec, per un paio di secondi.

Non ci sono IKEv1, certificati, client in viaggio (per quelli c'è WireGuard) e IPv6.
