# Manuale di slopwall

Questo testo si legge in due posti: nel file `docs/manuale.md` e nella GUI, dove ogni pagina ha un pulsante «Come si usa» che apre il suo capitolo. È lo stesso file, dentro il programma: funziona anche senza Internet, cioè quando serve.

Ogni modifica segue la stessa strada:

1. Scrivi in un modulo o in un elenco e premi **Salva**. Cambia solo la bozza: il firewall non la usa ancora.
2. In cima alla pagina leggi che cosa cambierebbe. Le righe con «Controlla bene» aprono qualcosa o spengono una protezione.
3. Premi **Applica le modifiche**. Le regole nuove entrano tutte insieme, in prova per 60 secondi.
4. Prova quello che ti serve, e apri una nuova sessione SSH: quella già aperta funziona comunque.
5. Premi **Conferma**. Se non lo fai, tornano da sole le regole di prima.

La bozza è una sola per tutti gli amministratori e si perde se il servizio si riavvia. Con il caos sopra 0 ogni tanto una connessione nuova riceve il verdetto opposto: un blocco che conta davvero vuole **Firewall: Caos** a 0.

## Per chi viene da ASDM

Le funzioni sono quelle, i posti no. Questa tabella dice dove cercare. «Manca» vuol dire che non c'è.

| In ASDM | In slopwall |
|---|---|
| Home, Device Dashboard | **Lobby: Cruscotto** |
| Home, Interface Status e Traffic Status | **Monitoraggio: Dal vivo** |
| Home, VPN Summary | **Monitoraggio: Dal vivo**, riquadri «Sessioni WireGuard» e «Tunnel IPsec» |
| Latest Syslog Messages, Real-Time Log Viewer | **Monitoraggio: Tutti i registri** |
| Create Rule dal registro | **Monitoraggio: Tutti i registri**, pulsante «Crea regola» |
| Access Rules | **Firewall: Regole** |
| Regola implicita in fondo all'elenco | **Firewall: Impostazioni** per la LAN, **Interfacce: Reti** per le altre reti |
| Livelli di sicurezza delle interfacce | Manca. Al loro posto: da Internet è chiuso, le reti interne non si parlano, Management è isolata |
| Packet Tracer | **Firewall: Diagnostica: Packet Tracer**, anche sulla bozza |
| SLA Monitor e rotta di riserva | **Interfacce: WAN di riserva** |
| NAT Rules | **Firewall: NAT: Tutte in ordine** per guardarle, le altre tre pagine NAT per cambiarle |
| Public Servers | **Firewall: NAT: Port forward** |
| Network Objects e Object Groups | **Firewall: Alias**, tipo «Host e reti». Un alias non può contenerne un altro |
| Service Objects | **Firewall: Alias**, tipo «Porte» |
| Time Ranges | **Firewall: Orari** |
| Where Used | Colonna «Dove è usato» in alias, categorie, orari, tubi, reti, istanze WireGuard e tunnel IPsec, anche per il routing |
| Threat Detection | **Servizi: Rilevamento intrusioni** |
| Service Policy Rules, limiti di banda | **Firewall: Shaper: Tubi** e **Firewall: Shaper: Regole** |
| Service Policy Rules, ispezione dei protocolli | Manca. **Servizi: Suricata: Amministrazione** confronta il traffico con delle firme, che è un'altra cosa |
| Botnet Traffic Filter, URL Filtering | In parte, con i domini: **Servizi: DNS e DHCP: Blocklist** |
| AAA Rules, Identity Options | Manca |
| Site-to-Site VPN | **VPN: IPsec: Site-to-Site** (solo IKEv2). Tra due slopwall è più semplice WireGuard: **VPN: WireGuard: Istanze** e **VPN: WireGuard: Peer** |
| Remote Access VPN, AnyConnect | Con WireGuard: **VPN: WireGuard: Generatore di peer** |
| Certificate Management | Manca |
| Static Routes | **Sistema: Rotte: Configurazione** |
| BGP | **Routing: BGP: Generale** e **Routing: BGP: Vicini** |
| OSPF | **Routing: OSPF: Generale** e **Routing: OSPF: Interfacce** |
| Prefix list e route map | Colonne «Reti accettate» e «Reti annunciate» delle stesse pagine. Altre non ce ne sono |
| Monitoring, Routing | **Routing: Stato** e **Sistema: Rotte: Stato** |
| EIGRP, RIP, OSPFv3 | Manca |
| DHCP Server, DNS | **Servizi: DNS e DHCP: Intervalli DHCP** e **Servizi: DNS e DHCP: Generale** |
| Syslog Servers | **Sistema: Impostazioni: Log remoto** |
| Packet Capture Wizard | **Interfacce: Diagnostica: Cattura pacchetti** |
| Ping, Traceroute | **Interfacce: Diagnostica: Ping** e **Interfacce: Diagnostica: Traceroute** |
| Startup Wizard | **Sistema: Configurazione: Procedura guidata** |
| Apply | **Applica le modifiche**, ma dura 60 secondi |
| Save Running Configuration to Flash | **Conferma** |
| Reset | **Scarta** |
| Failover, contesti multipli, modalità trasparente | Manca |
| Il plugin Java | Manca, e nessuno ha chiesto di riaverlo |

## Lobby

La prima cosa che si vede, più tre pagine che non cambiano niente.

### Lobby: Cruscotto

Mostra insieme porte, sistema, traffico, interfacce, sessioni VPN, connessioni, registro e allarmi. I riquadri si aggiornano da soli e il titolo di ognuno porta alla pagina intera.

1. Guarda la luce in alto a destra: se non dice «Tutto acceso», aprila.
2. Guarda le leve: dicono che cosa fa la configurazione in funzione, non la bozza.

Da qui non si accende e non si spegne niente. Annunci e recensioni sono inventati.

### Lobby: Slop Score

Un voto da 0 a 100 a quanto è sloppato questo firewall, con il certificato da stampare. È uno scherzo: non misura la sicurezza. Per quella c'è **Sistema: Conformità ISO 27001**.

### Lobby: Modalità Congress

Decide quando la GUI si veste da Congress: da sola dal 26 al 31 dicembre, sempre o mai. Cambia solo l'aspetto. Per spegnerla scegli «mai», poi applica e conferma.

### Lobby: Licenza

La licenza vera (MIT), le cose di altri che stanno dentro e una licenza finta, segnalata come tale.

### Lobby: Password

Spiega perché la GUI non ha una password: chi sei lo dice SSH. Per cambiare qualcosa davvero si cambia la chiave SSH o la password di Linux, e la pagina dice come.

## Monitoraggio

Tutto quello che si muove, senza saltare da una pagina all'altra.

### Monitoraggio: Dal vivo

Processore, memoria, interfacce con indirizzo, link e kbit al secondo, connessioni aperte e nuove al secondo, sessioni WireGuard, tunnel IPsec se ce n'è uno acceso e ultimi messaggi.

1. La rete è lenta: guarda se il processore è al massimo e quale interfaccia è piena.
2. Un'interfaccia dice «Scollegata»: controlla cavo e switch prima delle regole.
3. Un peer dice «silenzioso»: senza traffico è normale. «Mai visto» invece vuol dire chiavi, porta o indirizzo sbagliati.
4. Troppe connessioni nuove al secondo: in **Firewall: Diagnostica: Stati** c'è chi ne apre di più.

I grafici coprono cinque minuti e ripartono da zero con il servizio. Le connessioni nuove sono contate una volta sola e solo se passano: per i tentativi bloccati c'è il registro.

### Monitoraggio: Tutti i registri

Firewall, audit, Suricata e sistema in un elenco solo, dal più recente, con origine, gravità, indirizzi e porte.

1. Scegli la gravità: «4 Avviso o peggio» toglie il rumore.
2. Restringi con un indirizzo o una parola. Con un indirizzo il log di sistema non compare, perché lì gli indirizzi sono solo testo.
3. Premi **Dettagli** per vedere tutto di una riga.
4. Su un pacchetto bloccato premi **Crea regola**: si apre il modulo già compilato, per quella sorgente, quella destinazione e quella porta. Controllalo, poi salva.

Finché non salvi non succede niente. La regola nuova finisce in fondo: se a bloccare è stata un'altra regola, spostala sopra quella. Pensaci due volte prima di far passare qualcosa che arriva dalla WAN.

«Tradotto» è un port forward che ha cambiato la destinazione: se poi passa, lo dicono le regole. La gravità di Suricata e del firewall la decide slopwall, e la pagina dice come. Un server syslog remoto riceve invece le righe del firewall sempre con gravità 6. Il registro del firewall sta in memoria: al riavvio sparisce.

## Rapporti

Che cosa è successo nelle ultime ore. I numeri stanno in memoria.

### Rapporti: Salute

Processore, memoria, disco, carico, temperature, connessioni e pacchetti nelle ultime 24 ore, un campione al minuto.

1. Cerca il momento del problema in tutti i grafici: se due salgono insieme, hai già mezza risposta.

I grafici ripartono da zero quando il servizio riparte. Se manca la temperatura, il kernel non mostra nessun sensore.

### Rapporti: Traffico

I bit al secondo di ogni interfaccia e chi parla di più.

1. La linea è piena: guarda il primo della classifica.
2. Per metterlo a dieta crea un tubo in **Firewall: Shaper: Tubi**.

La classifica conta solo le connessioni aperte adesso: quando una finisce, i suoi byte spariscono.

### Rapporti: DNS

Quali domini vengono chiesti, da chi, e quanti sono bloccati.

1. Accendi «Registra le domande» in **Servizi: DNS e DHCP: Generale**.
2. Applica, conferma e aspetta che qualcuno navighi.

Questo elenco dice chi visita che cosa. Avvisa chi usa la rete prima di accenderlo.

## Sistema

L'apparecchio, chi lo amministra e la sua storia.

### Sistema: Accesso

Chi può entrare e la regola dei quattro occhi: chi applica non può confermare.

1. Controlla l'elenco: chi è nel gruppo `wheel` può tutto.
2. Prima di accendere «Quattro occhi» assicurati che ci siano due amministratori veri.
3. Per aggiungere o togliere qualcuno segui i comandi della pagina.

Con un solo amministratore e «Quattro occhi» acceso non si conferma più niente. Contro un collega che ha `sudo` non serve.

### Sistema: Configurazione: Backup

Scarica la configurazione confermata, o ne riporta una nella bozza.

1. Premi **Scarica la copia** e mettila su un'altra macchina.
2. Per ripristinare, incolla il file e premi **Riporta in bozza**.
3. Leggi che cosa cambia, applica e conferma.

La copia non contiene le chiavi private di WireGuard, quelle precondivise di IPsec, le password di BGP, le chiavi di OSPF, la chiave dell'agente, i token delle notifiche e la password della copia esterna: su una macchina nuova vanno rimesse a mano. Contiene invece nomi e indirizzi della tua rete.

### Sistema: Configurazione: Copia esterna

Manda la configurazione confermata su un tuo server WebDAV, per esempio Nextcloud, cifrata con `age`. Parte dopo ogni conferma e una volta al giorno. Senza una chiave pubblica non esce niente.

1. Su un altro computer crea la coppia di chiavi con `age-keygen -o chiave.txt` e tieni al sicuro quel file.
2. Copia qui solo la chiave pubblica, che inizia con `age1`, con l'indirizzo della cartella e l'utente. La cartella deve esistere già.
3. Applica e conferma, poi scrivi la password nel riquadro sotto.
4. Premi **Esegui adesso** e guarda l'esito.

Chi perde la chiave privata perde le copie: non si aprono in nessun altro modo. Le copie vecchie sul server non vengono cancellate. Prova un ripristino prima di averne bisogno.

### Sistema: Configurazione: Storico

Ogni configurazione confermata, con autore, motivo e hash. È la SlopChain: una blockchain con un nodo solo.

1. Trova la configurazione che funzionava.
2. Premi **Confronta** per vedere le differenze.
3. Premi **Riporta in bozza**, poi applica e conferma.

La catena mostra se un blocco vecchio è stato cambiato, ma non lo impedisce.

### Sistema: Configurazione: Valori di fabbrica

Mette nella bozza la configurazione di partenza e mostra che cosa sparirebbe. Storico, registro di audit e chiavi restano.

1. Scarica prima una copia da **Sistema: Configurazione: Backup**.
2. Leggi l'elenco, poi conferma nella pagina.

### Sistema: Configurazione: Procedura guidata

Le poche domande che servono all'inizio: uscita della LAN, caos, intrusioni, DNS, DHCP e blocklist.

1. Rispondi e premi **Prepara la bozza**.
2. Controlla, applica e conferma.

Se scegli «Passa solo quello che una regola permette», senza regole dalla LAN non si naviga.

### Sistema: Firmware

Le versioni installate e i comandi per aggiornare, su NixOS o su Arch. Si danno via SSH: da qui non si aggiorna niente. Prima di aggiornare fai un backup e tieni a portata di mano la console.

### Sistema: Gateway

Misura ogni 10 secondi il gateway e i server DNS.

1. Internet non va: se risponde il gateway ma non i DNS, il guasto è oltre il tuo router.
2. Se non risponde nessuno, guarda cavo e indirizzo della WAN in **Interfacce: Panoramica**.

Alcuni gateway non rispondono mai al ping. Se i DNS rispondono, va tutto bene.

### Sistema: Rotte: Configurazione

Dice da che parte sta una rete che non è collegata direttamente.

1. Aggiungi una rotta con la rete, per esempio `10.20.0.0/16`.
2. Come gateway scrivi un router che sta in una rete collegata.
3. Applica e guarda il risultato in **Sistema: Rotte: Stato**.

Una rotta porta i pacchetti, non li fa passare: serve anche una regola. Il router dall'altra parte deve conoscere la strada del ritorno.

### Sistema: Rotte: Stato

Le rotte che il kernel usa adesso e da dove arrivano. Vince la rete più piccola che contiene la destinazione, poi la metrica più bassa.

### Sistema: Impostazioni: Log remoto

Manda il registro a un server syslog, in UDP o TCP.

1. Aggiungi il server con la sua porta, di solito 514.
2. Scegli se mandare solo l'audit o anche il firewall.
3. Applica e controlla sul server che le righe arrivino.

Viaggia in chiaro: usa una rete fidata o un tunnel. È l'unica difesa contro chi cancella i registri da qui.

### Sistema: Impostazioni: Notifiche

Avvisa su ntfy o in una stanza Matrix quando c'è un problema, quando le regole vengono applicate o tornano indietro, quando un indirizzo viene bannato e quando la WAN cade o torna.

1. Aggiungi una destinazione e scegli cosa mandare.
2. Se il server chiede un token, scrivilo sotto l'elenco: non finisce nella configurazione né nei backup.
3. Manda il messaggio di prova.
4. Applica e conferma: solo le righe confermate mandano avvisi.

Parte al massimo un messaggio al minuto. Su un server ntfy pubblico il nome dell'argomento vale come una password: sceglilo difficile. Se cade la linea, gli avvisi partono quando torna, o appena si esce dalla WAN di riserva.

### Sistema: Impostazioni: Pianificazioni

Lavori che partono da soli: aggiornare le liste, riavviare DNS e DHCP, riavviare il firewall.

1. Aggiungi una riga con giorni, ora e lavoro.
2. Per provarlo subito usa «Esegui ora».
3. Com'è andata si legge in «Ultime esecuzioni».

Vale l'ora locale del firewall. Un riavvio pianificato ferma la rete per tutti, anche se è domenica.

### Sistema: Impostazioni: Parametri del kernel

Pochi parametri di Linux, scelti da un elenco, con il valore che hanno adesso. Se non sai perché cambiarne uno, non cambiarlo: quelli di fabbrica vanno bene. L'elenco è chiuso apposta, così una proposta non può spegnere una protezione.

### Sistema: Conformità ISO 27001

Controlli automatici, revisioni da firmare e un rapporto da scaricare per chi fa l'audit.

1. Parti dalle righe «non conforme».
2. Dai un motivo a ogni modifica quando applichi: è il controllo che si dimentica più spesso.
3. Scarica il rapporto e conservalo fuori da qui.

slopwall non è certificato, e nessun prodotto può esserlo. I controlli dicono com'è questo apparecchio adesso, non come lavora la tua organizzazione.

### Sistema: File di log: Audit

Chi ha fatto che cosa e quando. Ogni riga porta l'hash di quella prima, quindi una riga cambiata si nota.

1. Cerca un nome, una parola o una data.
2. Se in cima c'è scritto «Registro alterato», qualcuno ha toccato il file.

Le righe tolte dalla fine non si notano. Per quello serve **Sistema: Impostazioni: Log remoto**.

### Sistema: File di log: Generale

I messaggi di Linux e dei servizi, le ultime 200 righe. Scegli un servizio e cerca una parola. La ricerca guarda le ultime 10.000 righe.

### Sistema: File di log: Avvio

Le prime righe dall'ultima accensione, in ordine. Si apre quando qualcosa non è partito: cerca il nome del servizio.

### Sistema: Diagnostica: Attività

I processi che usano più processore e memoria. La misura dura un attimo: rifalla un paio di volte prima di accusare qualcuno.

### Sistema: Diagnostica: Servizi

Lo stato di ogni servizio, con i pulsanti per riavviarlo.

1. Se uno è fermo, riavvialo.
2. Se cade di nuovo, leggi il suo log in **Sistema: File di log: Generale**.

Riavviare `slopwall-gui` butta la bozza e le regole in prova. DNS e DHCP ripartono da soli se la configurazione li vuole accesi: per spegnerli usa **Servizi: DNS e DHCP: Generale**.

## Interfacce

Le porte, le reti e gli strumenti per capire dove si ferma un pacchetto.

### Interfacce: Panoramica

Una scheda per ogni interfaccia: ruolo, stato, indirizzi, MAC, traffico ed errori. Errori in ricezione che crescono di solito vogliono dire un cavo da cambiare.

### Interfacce: Reti

Le reti interne oltre alla LAN: una porta fisica intera o una VLAN.

1. Aggiungi la rete con un nome breve, la porta e, se è una VLAN, il tag.
2. Scrivi l'indirizzo del firewall in quella rete, per esempio `192.168.20.1/24`.
3. Aggiungi un intervallo in **Servizi: DNS e DHCP: Intervalli DHCP**.
4. Applica e configura lo stesso tag sullo switch.

Una rete nuova esce su Internet ma non vede le altre, finché una regola non lo dice. La colonna «Dove è usato» mostra che cosa dipende da lei: una rete in uso non si può eliminare.

### Interfacce: WAN di riserva

Una seconda linea che subentra quando la prima non risponde. Non divide il traffico tra le due.

1. Dai alla seconda porta un indirizzo e un gateway dal sistema: su NixOS con l'opzione `wan2`, su Omarchy con i passi della guida.
2. Accendi la riserva qui e scegli la porta.
3. Applica, stacca il cavo della prima WAN e guarda che si continui a navigare. Poi conferma.

Al cambio le connessioni aperte cadono e ripartono. I port forward valgono su tutte e due le linee, anche mentre la riserva aspetta. Il NAT uno a uno resta sulla prima. Per capire se una linea funziona il firewall fa un ping agli indirizzi di controllo ogni 5 secondi.

### Interfacce: IPv6

Porta IPv6 dalle reti interne a Internet, se il provider lo dà. È spento di fabbrica. Da Internet non entra niente, nemmeno con una regola WAN o un port forward.

1. Controlla che la WAN abbia già un indirizzo IPv6. Su NixOS serve anche l'opzione `ipv6`.
2. Accendi qui. Lascia vuoto il prefisso se lo dà il provider, scrivilo solo se te l'hanno comunicato a mano.
3. Applica e guarda nella pagina quale indirizzo ha preso ogni rete, poi conferma.

Una regola che blocca un IPv4 ferma l'IPv6 di tutta la rete da cui parte, perché non può riconoscere lo stesso dispositivo: la pagina elenca quali sono. Con la WAN di riserva in uso IPv6 si ferma e i dispositivi tornano a IPv4.

### Interfacce: Vicini

Lega per sempre un indirizzo IP a un MAC. Serve quando un dispositivo non risponde alle domande ARP, o per non farsi rubare un indirizzo. Se cambi la scheda di rete di quel dispositivo, ricordati di questa riga.

### Interfacce: IP virtuali

Altri indirizzi per il firewall, di solito quelli pubblici in più che ti ha dato il provider.

1. Aggiungi l'indirizzo sulla WAN, per esempio `203.0.113.10/32`.
2. Usalo in **Firewall: NAT: Uno a uno** o in **Firewall: NAT: In uscita**.

### Interfacce: Diagnostica: Tabella ARP

Quali indirizzi IP e MAC si sono visti e su quale interfaccia. Se un dispositivo non c'è, il problema è prima del firewall. I nomi li scelgono i dispositivi: non provano niente.

### Interfacce: Diagnostica: Ricerca DNS

Chiede un nome a un server DNS e mostra la risposta.

1. Scrivi il nome e lascia vuoto il server per usare quello del firewall.
2. Rifai la domanda a `9.9.9.9`: se le risposte sono diverse, guarda le blocklist.

### Interfacce: Diagnostica: Netstat

Le porte su cui il firewall stesso ascolta, e con quale programma. Che una porta sia in ascolto non vuol dire che si raggiunga da fuori: prima ci sono le regole.

### Interfacce: Diagnostica: Cattura pacchetti

Registra i pacchetti di un'interfaccia, da leggere qui o da aprire con Wireshark.

1. Scegli l'interfaccia e, se puoi, un indirizzo e una porta.
2. Premi **Cattura e mostra**, poi ripeti quello che non funziona.
3. Cattura sulla LAN e poi sulla WAN: se il pacchetto si vede solo sulla prima, lo ha fermato il firewall.

Dura al massimo 20 secondi e 1000 pacchetti. Contiene traffico di altre persone: cancella il file quando hai finito. Ogni cattura finisce nell'audit.

### Interfacce: Diagnostica: Ping

Prova se un indirizzo risponde al firewall. Molti dispositivi non rispondono mai al ping: un silenzio da solo non prova niente.

### Interfacce: Diagnostica: Prova porta

Prova ad aprire una porta TCP partendo dal firewall. Dice se il server risponde al firewall, non se le regole lasciano passare gli altri.

### Interfacce: Diagnostica: Traceroute

I router attraversati fino a una destinazione. Gli asterischi sono router che non rispondono: conta solo se si ferma tutto lì. Può durare mezzo minuto.

## Firewall

Le regole, le traduzioni di indirizzi e quello che ne è uscito.

### Firewall: Alias

Un nome per un gruppo di indirizzi, reti, porte o MAC, oppure per una lista scaricata da Internet.

1. Aggiungi l'alias e scrivi una voce per riga.
2. Usa il suo nome al posto dell'indirizzo o della porta in una regola.
3. Quando cambi l'alias, cambiano tutte le regole che lo usano.

«Dove è usato» porta alle righe che lo nominano. Un alias in uso non si può eliminare né rinominare: l'errore dice dove. Una lista da URL è vuota finché non è stata scaricata la prima volta.

### Firewall: Categorie

Etichette colorate per ritrovare le righe di regole e port forward. Per i pacchetti non cambiano niente. Se una categoria è in uso, prima toglila dalle righe indicate in «Dove è usato».

### Firewall: Regole

Chi può parlare con chi. Si leggono dall'alto e vale la prima che corrisponde.

1. Premi **Aggiungi regola** e scegli l'azione.
2. L'interfaccia è quella da cui la connessione arriva: per fermare un PC della LAN è LAN.
3. Scrivi sorgente, destinazione e porta. Vuoto vuol dire tutti, e per una regola che fa passare la destinazione vuota è Internet.
4. Salva e mettila al posto giusto con le frecce: un blocco sotto un permesso più largo non serve.
5. Applica, prova, conferma.

Un blocco nuovo non chiude le connessioni già aperte: si tagliano in **Firewall: Diagnostica: Stati**. Con il caos sopra 0 un blocco non è una garanzia. Da WAN una regola che fa passare deve dire verso chi.

### Firewall: NAT: Tutte in ordine

Port forward, uno a uno e in uscita in una pagina sola, nell'ordine in cui li guarda il kernel, con le righe implicite. A sinistra com'è il pacchetto, a destra come diventa.

1. Cerca dall'alto la prima riga che corrisponde alla tua connessione: vale quella.
2. Premi il nome nell'ultima colonna per cambiarla.

Mostra le regole in funzione, non la bozza. Se una riga è già cambiata nella bozza, la pagina lo dice. Le righe spente non ci sono.

### Firewall: NAT: Port forward

Mette un server interno su Internet: chi chiama una porta della WAN arriva a lui.

1. Dai sempre lo stesso indirizzo al server, in **Servizi: DNS e DHCP: Host**.
2. Aggiungi la riga con porta WAN, server interno e, se è diversa, porta del server.
3. Se puoi, scrivi una sorgente: lasciarla vuota vuol dire tutta Internet.
4. Applica e prova da fuori, per esempio dal telefono senza Wi-Fi.

Dall'interno l'indirizzo pubblico funziona solo con la NAT reflection di **Firewall: Impostazioni**. Una regola di blocco sulla WAN vale prima del port forward.

### Firewall: NAT: Uno a uno

Lega un indirizzo pubblico intero a un host interno, in entrata e in uscita.

1. Aggiungi l'indirizzo pubblico in **Interfacce: IP virtuali**.
2. Aggiungi qui la coppia.
3. Aggiungi in **Firewall: Regole** una regola sulla WAN verso l'host interno, solo per le porte che servono.

Senza la regola non entra nessuno: qui si traduce e basta.

### Firewall: NAT: In uscita

Sceglie con quale indirizzo si esce. Senza righe tutti escono con quello della WAN.

1. Aggiungi una riga con la sorgente e l'indirizzo con cui deve uscire, che sia un IP virtuale.
2. Per non tradurre, accendi «Non tradurre»: ha senso solo se dall'altra parte conoscono la strada per tornare.

Vale la prima riga che corrisponde. Quella implicita viene sempre per ultima.

### Firewall: Shaper: Tubi

Un tubo è un limite di banda, in download e in upload, diviso tra tutto quello che ci passa. Crea il tubo, poi mandaci il traffico da **Firewall: Shaper: Regole**. Un tubo usato da una regola non si può eliminare.

### Firewall: Shaper: Regole

Quale traffico va in quale tubo.

1. Scegli la rete interna e il tubo.
2. Se serve, restringi con sorgente, protocollo e porta remota.
3. Controlla i contatori in **Firewall: Shaper: Stato**.

Quello che nessuna regola cattura non ha limiti.

### Firewall: Shaper: Stato

Quanto passa in ogni tubo e quanto viene scartato. Qualche pacchetto scartato è normale: è così che chi spedisce capisce di rallentare.

### Firewall: Caos

La percentuale di connessioni nuove che riceve il verdetto opposto, da 0 a 5. Di fabbrica è 1.

1. Scegli il livello e salva.
2. Se un blocco ti serve davvero, o se qualcuno verrà a fare un audit, scegli 0.

Non apre mai niente da Internet, non tocca Management e non perdona i ban. Può far passare qualcosa che avevi bloccato dalla rete interna verso Internet, e chi riprova ha più probabilità di riuscirci.

### Firewall: Impostazioni

La regola finale della LAN, che cosa registrare, NAT reflection, reti private dalla WAN e numero massimo di connessioni.

1. Per una rete chiusa metti la regola finale su «Blocca», dopo aver scritto le regole che servono.
2. Accendi «Blocca reti private dalla WAN» solo se la WAN ha un indirizzo pubblico.

Dietro il router del provider quel blocco può chiudere fuori te.

### Firewall: Orari

Fasce orarie da usare nelle regole.

1. Crea l'orario con giorni, inizio e fine. Se la fine viene prima dell'inizio, passa la mezzanotte.
2. Sceglilo nel campo «Orario» di una regola.

Fuori orario la regola non esiste, quindi decidono quelle sotto. Le connessioni già aperte non si chiudono allo scadere.

### Firewall: File di log: Dal vivo

I pacchetti registrati, uno per riga, con filtri per esito, interfaccia, indirizzo e porta.

1. Scrivi l'indirizzo di chi non riesce a collegarsi e rifai la prova.
2. La colonna «Regola» dice chi ha deciso.

Una regola compare solo se ha «Registra» acceso. In memoria restano 2.000 righe. Il «motivo di fantasia» è di fantasia.

### Firewall: File di log: Panoramica

I blocchi dell'ultima ora e le classifiche di chi bussa e su quali porte. Premi un indirizzo per vedere le sue righe. Sotto un diluvio i numeri veri sono più alti, perché il registro scrive al massimo 50 righe al secondo per regola.

### Firewall: File di log: Oracolo

Spiega perché un pacchetto è stato bloccato, in parole semplici, e che cosa di solito passa da quella porta. Poi gli fa l'oroscopo, che non conta niente. Ci arrivi dal pulsante **Perché?** accanto a un pacchetto bloccato.

Usa le regole di adesso: se nel frattempo sono cambiate, lo dice. I blocchi che non vengono registrati qui non compaiono.

### Firewall: Diagnostica: Alias

Che cosa c'è davvero in un alias nel kernel, e quali alias contengono un indirizzo. Utile quando una lista da URL blocca chi non dovrebbe.

### Firewall: Diagnostica: Stati

Le connessioni aperte, con il NAT di ognuna.

1. Cerca un indirizzo o una porta.
2. Premi **Questa** per chiudere una connessione, o **Tutte da** per tutte quelle di un dispositivo.

Azzerare la tabella interrompe per un momento la rete a tutti, compreso il tuo tunnel.

### Firewall: Diagnostica: Statistiche

Quanti pacchetti ha contato ogni regola da quando è stata caricata. Una regola ferma a zero da un mese forse non serve, oppure sta sotto un'altra che prende tutto.

### Firewall: Diagnostica: Packet Tracer

Dice che strada farebbe un pacchetto e chi lo fermerebbe: port forward, rotta, regole, caos, NAT e uscita. Non manda niente in rete.

1. Scegli da quale porta entra, il protocollo, gli indirizzi e le porte.
2. Scegli se provare le regole in funzione o la bozza, prima ancora di applicarla.
3. Leggi le tappe: ognuna dice il motivo e porta alla riga che ha deciso.

Vale per le connessioni nuove, solo in IPv4: quelle già aperte seguono la loro strada. Con il caos acceso la risposta può essere «Dipende dal dado». Che cosa farebbe Suricata non si può sapere prima.

## VPN

I collegamenti cifrati con telefoni, portatili e altre sedi. WireGuard va bene per tutti e tre, IPsec serve quando l'altra sede ha un apparato che parla solo quello.

### VPN: WireGuard: Istanze

Un'istanza è un'interfaccia WireGuard di questo firewall, con la sua porta e la sua rete.

1. Aggiungi l'istanza: nome, porta UDP e indirizzo nel tunnel, per esempio `10.40.3.1/24`.
2. In «Nome pubblico» scrivi come si raggiunge questo firewall da Internet.
3. Applica e conferma: la chiave nasce adesso.
4. Per telefoni e portatili usa **VPN: WireGuard: Generatore di peer**. Per un'altra sede usa **VPN: WireGuard: Peer**.

La porta si apre da sola sulla WAN. Chi entra nel tunnel può uscire su Internet, ma per arrivare alla LAN serve una regola. Se rinomini l'istanza cambia la chiave, e tutti i client vanno rifatti.

### VPN: WireGuard: Peer

Chi sta dall'altra parte del tunnel. Per unire due sedi:

1. Copia la chiave pubblica dell'altra sede in un peer.
2. In «Indirizzi permessi» scrivi il suo indirizzo nel tunnel e la rete dell'altra sede, per esempio `192.168.50.0/24`.
3. In «Endpoint» scrivi il suo nome pubblico, se deve essere questo firewall a chiamare.
4. Fai lo stesso dall'altra parte, con i dati di qui.
5. In **Firewall: Regole** aggiungi le regole: dall'istanza verso la LAN e dalla LAN verso l'altra sede.

Gli indirizzi permessi sono anche le rotte. La stessa rete non può stare in due peer.

### VPN: WireGuard: Generatore di peer

Crea chiavi e configurazione per un dispositivo, con il codice QR.

1. Scegli l'istanza e scrivi di chi è il dispositivo.
2. Premi **Genera** e inquadra il codice con l'app WireGuard.
3. Applica e conferma: solo allora il dispositivo può entrare.

La chiave privata si vede una volta sola. Se chiudi la pagina troppo presto, rigenera.

### VPN: WireGuard: Stato

Le sessioni: chi è collegato, da dove, l'ultimo handshake e quanto ha trasferito. «Silenzioso» senza traffico è normale. «Mai visto» vuol dire che non ci siete ancora parlati: controlla chiavi, porta UDP e nome pubblico.

### VPN: IPsec: Site-to-Site

Unisce la tua rete a quella di un'altra sede, con IKEv2 e una chiave precondivisa. L'altro apparato può essere uno slopwall, un router o un Cisco ASA. Con un ASA vero non è mai stato provato: la configurazione da mettere di là è in `docs/ipsec.md`.

1. Aggiungi un tunnel: nome, indirizzo dell'altra sede, chiave, reti di qua e reti di là. Le reti non devono sovrapporsi.
2. In **Firewall: Regole** apri il traffico. Senza righe non passa niente: serve una riga sulla LAN per andare di là, e una riga sull'interfaccia del tunnel per far entrare.
3. Applica, guarda **VPN: IPsec: Stato** e poi conferma.

La cifratura deve essere la stessa sulle due sedi. La chiave non si rilegge più e non finisce nei backup: conservala altrove. Se il tunnel cade, il traffico per l'altra sede si ferma e non esce in chiaro. Ogni modifica a un tunnel li fa ripartire tutti, un paio di secondi.

### VPN: IPsec: Stato

Dice quali tunnel sono collegati, da quanto, quanto è passato e l'ultimo errore. **Collega** prova subito, **Scollega** chiude. «Collegato» con «nessuna rete collegata» vuol dire che la chiave va bene ma le reti scritte sulle due sedi non sono uguali.

## Routing

Le rotte che si imparano da altri router, con BGP e OSPF, solo in IPv4. Di fabbrica è spento. Se hai un router solo e una linea sola non ti serve: per una rete in più dietro un altro router basta **Sistema: Rotte: Configurazione**.

### Routing: Generale

L'interruttore. Da spento non gira niente e non si apre niente.

1. Scrivi le righe: **Routing: BGP: Vicini** per BGP, **Routing: OSPF: Interfacce** per OSPF.
2. Accendi qui.
3. In **Firewall: Regole** apri il traffico: una rotta imparata non apre niente da sola.
4. Applica, guarda **Routing: Stato** e poi conferma.

Quello che dice un vicino entra solo se una riga nomina quella rete. Management, le reti interne, gli indirizzi del firewall, le VPN, le rotte scritte a mano e quelle del sistema non si possono sostituire, coprire o spezzare. Ogni modifica fa ripartire tutte le sessioni per qualche secondo. Metti il router vicino su una rete sua, in **Interfacce: Reti**: se sta in mezzo ai computer della LAN, le risposte saltano il firewall e le connessioni si chiudono. Un esempio completo, anche con un Cisco, è in `docs/routing.md`.

### Routing: BGP: Generale

Il tuo numero di AS e le reti che puoi annunciare. Da sole non escono: ogni vicino riceve solo quelle scritte nella sua riga. Vengono annunciate sempre, anche se in quel momento la rete è scollegata.

### Routing: BGP: Vicini

Un router con cui parlare, per riga.

1. Scegli l'interfaccia da cui risponde e scrivi il suo indirizzo e il suo AS.
2. In «Reti accettate» scrivi cosa può dirti, in «Reti annunciate» cosa dirgli. Vuoto vuol dire niente.
3. Se avete concordato una password, scrivila: poi non si rivede più.
4. Fai configurare di là anche `ttl-security hops 1`. Se il vicino non è sullo stesso cavo, o non la vuole, spunta «Non è collegato direttamente».

`0.0.0.0/0` tra le reti accettate vuol dire solo la rotta predefinita. Vale da un vicino sulla WAN, non con la WAN di riserva accesa, e serve solo se il sistema non ne ha già una, per esempio dal DHCP. Se un vicino manda più rotte del massimo la sessione si chiude e resta chiusa.

### Routing: OSPF: Generale

Quali reti prendere da OSPF e quali aggiungere. Le reti delle interfacce accese in OSPF escono da sole. Le altre escono solo se in **Sistema: Rotte: Stato** c'è una rotta scritta uguale. `0.0.0.0/0` tra quelle da annunciare dice agli altri che per Internet si passa da qui.

### Routing: OSPF: Interfacce

Dove parlare OSPF. Le altre interfacce restano mute, e Management non si può scegliere.

1. Aggiungi l'interfaccia che ha un altro router OSPF, con la stessa area che c'è di là.
2. Metti la stessa chiave su tutti i router di quella rete, al massimo 16 caratteri.
3. Per far conoscere una rete interna senza parlarci, aggiungi una riga «Passiva».

Un'interfaccia accesa senza nessun router vicino diventa un problema nel cruscotto dopo un minuto: rendila passiva.

### Routing: Stato

I vicini, da quanto sono collegati, quante rotte arrivano, quante ne partono, l'ultimo problema a parole e le rotte imparate che il firewall sta usando. **Riavvia la sessione** la chiude e la riapre: serve anche dopo «ha mandato più rotte del massimo». Il resto è in **Sistema: File di log: Generale**, servizio `slopwall-routing`.

## Servizi

Quello che il firewall fa oltre a filtrare.

### Servizi: Rilevamento intrusioni

Conta chi da Internet tocca le porte trappola o bussa a troppe porte chiuse. In modalità IPS lo mette fuori per un po'.

1. Lascia IDS per qualche giorno e guarda gli allarmi.
2. Scrivi in «Mai bannati» gli indirizzi da cui lavori.
3. Passa a IPS.
4. Per perdonare o bannare qualcuno a mano usa l'elenco nella pagina: vale subito.

Non guarda dentro i pacchetti. Un indirizzo sorgente si può falsificare, quindi un ban può colpire un innocente. Le connessioni già aperte non si interrompono.

### Servizi: Suricata: Amministrazione

Accende Suricata, che confronta il traffico già passato dal firewall con le firme di attacchi noti.

1. Con tutte le raccolte vuole circa 3 GB di RAM, e fino a 4,3 mentre le aggiorna. Se non li hai, spegnine qualcuna.
2. Accendilo in modalità IDS, applica e conferma.
3. Guarda per qualche giorno **Servizi: Suricata: Avvisi**.
4. Se vuoi che blocchi, scegli IPS e metti su «Blocca» una raccolta alla volta.

Non legge il traffico cifrato. Se si ferma, la rete va avanti senza ispezione.

### Servizi: Suricata: Raccolte

Le collezioni di firme, con licenza, età e numero di regole.

1. Spegni quelle che non ti servono: meno RAM e meno falsi allarmi.
2. Metti su «Blocca in IPS» solo quelle che hai già provato con «Avvisa».

Chi scrive una raccolta decide che cosa viene fermato nella tua rete: aggiungi solo indirizzi di cui ti fidi.

### Servizi: Suricata: Regole personali

Firme scritte da te, una per riga. Nella pagina ci sono due esempi da copiare. Usa un `sid` tra 4030100 e 4039999. Una riga spenta con il `sid` di una regola delle raccolte spegne quella regola.

### Servizi: Suricata: Avvisi

Che cosa ha riconosciuto Suricata, con filtri per priorità, indirizzo e testo.

1. Parti dalla priorità alta.
2. Se una regola sbaglia sempre, premi **Spegni**: diventa una riga in **Servizi: Suricata: Regole personali**, da applicare.

«Avvisato» vuol dire che il traffico è passato. Un avviso non è una condanna.

### Servizi: DNS e DHCP: Generale

Il server che dà nomi e indirizzi alla rete interna.

1. Scrivi i server DNS a cui girare le domande, uno per riga.
2. Se una blocklist blocca un sito che ti serve, aggiungilo ai domini sempre permessi.

Se lo spegni, la rete interna resta senza DNS e senza indirizzi automatici.

### Servizi: DNS e DHCP: Host

Nomi interni, e indirizzi fissi per chi li deve avere.

1. Aggiungi nome e indirizzo.
2. Aggiungi il MAC se vuoi che il DHCP gli dia sempre quell'indirizzo.

Un dispositivo che ha già un indirizzo lo cambia quando rinnova: riavvialo se hai fretta.

### Servizi: DNS e DHCP: Domini

Manda le domande su un dominio a un server preciso, o fa sparire il dominio.

1. Per il dominio di un'azienda scrivi il suo server DNS, di solito raggiungibile da una VPN.
2. Per bloccare un dominio lascia vuoto il server.

Vale anche per i sottodomini.

### Servizi: DNS e DHCP: Intervalli DHCP

Quali indirizzi distribuire e in quale rete.

1. Scegli l'interfaccia, il primo e l'ultimo indirizzo.
2. Lascia fuori quelli che hai scritto a mano sui dispositivi.

Prima di accenderlo assicurati che in quella rete non ci sia già un altro server DHCP. Al Congress è vietato.

### Servizi: DNS e DHCP: Blocklist

Elenchi di domini che per la rete interna non esistono: pubblicità, tracciatori, siti falsi.

1. Aggiungi l'indirizzo di una lista e applica.
2. Quando un sito si rompe, cercalo con **Interfacce: Diagnostica: Ricerca DNS** e, se serve, permettilo in **Servizi: DNS e DHCP: Generale**.

Chi usa un DNS cifrato dentro il browser passa accanto alle liste.

### Servizi: DNS e DHCP: Lease

Gli indirizzi assegnati adesso. Premi **Rendi fisso** per riservarne uno. I nomi li scrivono i dispositivi e possono mentire. Il punteggio del cittadino modello è uno scherzo.

### Servizi: Ora di rete

Se l'orologio è giusto e chi lo tiene giusto. Orari, pianificazioni e registri usano quest'ora. Il server si cambia nella configurazione del sistema, e la pagina dice dove.

### Servizi: Wake on LAN

Accende una macchina spenta con un pacchetto magico.

1. Aggiungi la macchina con rete e MAC.
2. Premi il pulsante per svegliarla: non serve applicare.

Funziona solo se è attivo nel BIOS e se il cavo è attaccato.

### Servizi: Agente AI

Chiedi una modifica a parole: l'agente la scrive nella bozza.

1. Metti la chiave API sul firewall con i comandi della pagina.
2. Scrivi che cosa vuoi.
3. Leggi la proposta riga per riga, poi decidi tu.

Non può applicare né confermare. La configurazione e i nomi dei dispositivi vengono mandati all'API di Claude. Un nome di dispositivo può contenere istruzioni per ingannarlo: per questo la proposta si legge.

### Servizi: MCP

Collega un client come Claude Code: può leggere lo stato e proporre una bozza, mai applicarla.

1. Crea una chiave SSH solo per lui e limitala come dice la pagina.
2. Copia il comando sul tuo computer.

Con la chiave di un amministratore potrebbe aprire una shell e fare tutto.

## Alimentazione

I due pulsanti che tutti hanno premuto per sbaglio almeno una volta.

### Alimentazione: Riavvia

Riavvia l'apparecchio. La rete si ferma per qualche minuto. Le regole confermate tornano da sole, la bozza si perde. Assicurati che qualcuno possa arrivare alla console.

### Alimentazione: Spegni

Spegne l'apparecchio. Da qui non si riaccende: serve qualcuno che prema il pulsante. Fino ad allora niente Internet, DNS, DHCP e VPN.

## Aiuto

Quando le altre pagine non bastano.

### Aiuto: Documentazione

Come funzionano bozza, prova e conferma, dove trovare le cose comuni e che cosa fare se sei rimasto chiuso fuori. Leggi quell'ultima parte prima di averne bisogno.

### Aiuto: Manuale

Queste pagine. Il nome di una pagina in un capitolo è un collegamento.

### Aiuto: Supporto commerciale

Il contratto è finto, i collegamenti a log e servizi sono veri. In fondo c'è che cosa raccogliere prima di chiedere aiuto a qualcuno.

### Aiuto: Cosa manca

Quello che altri firewall hanno e questo no, detto chiaramente. Guardala prima di promettere qualcosa a qualcuno.
