# BGP e OSPF

slopwall impara le rotte da altri router e racconta le sue, con [FRR](https://frrouting.org), solo in IPv4. **La parte su Cisco viene dalla sintassi di Cisco e non è mai stata provata su un apparato vero.** Quella di slopwall è provata contro un secondo FRR, versioni 8.4 e 10.7 (`tests/routing.sh`, `nix/vm-routing.nix`).

Se le reti sono due e non cambiano mai, una riga in *Sistema: Rotte: Configurazione* fa lo stesso lavoro e non ha opinioni.

## L'esempio

Un router Cisco con altre reti dietro, collegato a una porta tutta sua. La porta è in *Interfacce: Reti* con il nome `transito`.

| | slopwall | Il router Cisco |
|---|---|---|
| Indirizzo su `transito` | 172.20.0.1/30 | 172.20.0.2/30 |
| AS, se usi BGP | 65001 | 65002 |
| Reti | 192.168.10.0/24 | 10.50.0.0/16 |

**Non mettere il router nella LAN insieme ai computer.** Un computer manda i pacchetti a slopwall, slopwall li passa al router, ma il router risponde dritto al computer: il firewall vede metà della conversazione e la chiude. Vale anche per le rotte scritte a mano.

## Con BGP

Su slopwall:

1. *Routing: BGP: Generale*: AS `65001`, reti da annunciare `192.168.10.0/24`.
2. *Routing: BGP: Vicini*, Aggiungi vicino: nome `core`, interfaccia `transito`, indirizzo `172.20.0.2`, AS remoto `65002`, una password, reti accettate `10.50.0.0/16`, reti annunciate `192.168.10.0/24`.
3. *Routing: Generale*: acceso.
4. *Firewall: Regole*: interfaccia LAN, Passa, destinazione `10.50.0.0/16`. Per il verso opposto: interfaccia `transito`, Passa, sorgente `10.50.0.0/16`, destinazione quello che vuoi aprire. Verso Internet le reti dietro il router escono con la regola finale di `transito`.
5. Applica, guarda *Routing: Stato*, conferma.

Sul Cisco (IOS), mai provata:

```
ip route 10.50.0.0 255.255.0.0 Null0 250
router bgp 65002
 neighbor 172.20.0.1 remote-as 65001
 neighbor 172.20.0.1 password LA-PASSWORD
 neighbor 172.20.0.1 ttl-security hops 1
 address-family ipv4
  network 10.50.0.0 mask 255.255.0.0
  neighbor 172.20.0.1 activate
```

- La riga `ip route … Null0` serve solo se il router non ha già una rotta identica a quella da annunciare.
- `ttl-security hops 1` è obbligatoria, da tutte e due le parti: senza, slopwall scarta i pacchetti e la sessione non parte. Se il vicino non la può usare, o sta dietro un altro router, spunta «Non è collegato direttamente».
- Per guardare: `show ip bgp summary`, `show ip bgp neighbors 172.20.0.1 advertised-routes`.

## Con OSPF

Su slopwall: *Routing: OSPF: Generale*, reti accettate `10.50.0.0/16`, da annunciare `0.0.0.0/0` se gli altri devono andare su Internet da qui. *Routing: OSPF: Interfacce*: `transito`, area `0`, una chiave al massimo di 16 caratteri; poi una riga passiva per la LAN, così gli altri la conoscono. Poi l'interruttore, le regole, Applica.

Sul Cisco (IOS), mai provata:

```
interface GigabitEthernet0/0
 ip address 172.20.0.2 255.255.255.252
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 LA-CHIAVE
router ospf 1
 network 172.20.0.0 0.0.0.3 area 0
 network 10.50.0.0 0.0.255.255 area 0
```

Il numero della chiave è 1. Area, chiave e MTU devono essere uguali, e i tempi quelli normali: 10 e 40 secondi.

## Cosa entra e cosa no

- **Entra solo una rete che una riga nomina**, insieme alle più piccole che contiene. Elenco vuoto: niente.
- Un vicino non può mai dare una rotta uguale, più grande o più piccola di: Management, LAN e altre reti interne, ogni indirizzo del firewall, istanze e peer WireGuard, reti dei tunnel IPsec, rotte scritte a mano e quelle del sistema (la predefinita no), indirizzi degli altri vicini, reti che annunci tu. Se una riga dice `10.0.0.0/8` e la LAN è `10.92.0.0/24`, `10.50.0.0/16` passa, `10.92.0.128/25` no e `10.0.0.0/8` intera nemmeno.
- Vale anche con il cavo di Management staccato: slopwall ricorda la rete che aveva. Se non ne ha mai vista una, BGP e OSPF non partono finché non lo colleghi.
- Le reti accettate partono da /8: due mezze Internet sarebbero una rotta predefinita senza i suoi controlli.
- **Una rotta imparata non apre niente.** Decidono le regole, e in *Firewall: Diagnostica: Packet Tracer* si vede che strada farebbe un pacchetto.
- La rotta predefinita si prende solo con BGP, da un vicino sulla WAN, con `0.0.0.0/0` tra le reti accettate, e non con la WAN di riserva accesa. Se il sistema ne ha già una, per esempio dal DHCP, resta quella.
- Le rotte passano sempre dal vicino che le ha dette, anche se lui indica un altro router. Con OSPF decide la mappa dell'area.
- Troppe rotte: la sessione si chiude, e resta chiusa finché qualcuno non preme il pulsante. FRR 8.4 può accettarne una in più prima di accorgersene.
- slopwall non fa da passaparola: quello che impara da un vicino BGP non lo dice a un altro, e non passa da BGP a OSPF o viceversa. Dentro un'area OSPF la mappa invece gira tra tutti, è fatta così.

## Cosa si apre

- TCP 179 solo per l'indirizzo di un vicino acceso e solo sulla sua interfaccia. OSPF (protocollo 89) solo sulle interfacce accese e non passive. Management mai. Anche slopwall bussa ai vicini solo dalla loro interfaccia.
- Una regola che blocca il vicino verso «firewall» vince. Il caos non tira i dadi qui.
- Con «Blocca reti private dalla WAN» acceso, un vicino sulla WAN con un indirizzo privato resta fuori.

## Dove finisce

- FRR è il servizio `slopwall-routing`, in una gabbia: non vede il resto di slopwall e non può toccare i parametri del kernel. Ha però il permesso di cambiare la rete e `CAP_SYS_ADMIN`, senza cui non parte.
- Prima entrano i filtri, slopwall controlla che FRR li abbia presi davvero, e solo dopo si parla con i vicini. Se un pezzo di FRR muore, o non risponde per 30 secondi, si ferma tutto, le rotte spariscono e si riparte da capo. Regole e SSH da Management non se ne accorgono.
- Password e chiavi stanno in `/var/lib/slopwall/ipsec-keys`, insieme a quelle di IPsec, in file che legge solo root. Nella configurazione c'è un riferimento, per esempio `psk-3f9c...`: è quello che vedono storico, backup, API, MCP e agente. Su una macchina nuova si riscrivono.
- Quelle in uso sono anche in `/var/lib/slopwall/routing`, che si svuota quando il routing è spento.

## Quando non va

*Routing: Stato* dice l'ultimo problema a parole. Il resto è in *Sistema: File di log: Generale*, servizio `slopwall-routing`.

| Dice | Di solito è |
|---|---|
| non risponde | Password diversa, `ttl-security` che manca di là, indirizzo sbagliato. Da fuori sono uguali: i pacchetti spariscono e basta |
| i numeri di AS non corrispondono | Uno dei due ha scritto quello dell'altro |
| ha mandato più rotte del massimo | Alza il massimo se era previsto, poi riavvia la sessione |
| Collegato, ma zero rotte | La rete annunciata di là non è tra quelle accettate, o ne tocca una tua |
| OSPF fermo su «ExStart» | MTU diversa |
| Le rotte ci sono, ma non passa niente | Manca la regola |

Non ci sono IPv6, RIP, EIGRP, BFD, route reflector, community, confederazioni e aree stub. Dentro IPsec non si parla né BGP né OSPF. OSPF dentro WireGuard si può configurare, ma non è mai stato provato.
