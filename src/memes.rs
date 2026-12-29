//! Original jokes, picked at random. None of them may read like a true statement about the firewall.

use std::hash::{BuildHasher, Hasher, RandomState};

pub const DROP: &[&str] = &[
    "Pacchetto respinto: TTL in retrogrado",
    "La regola 3 ha ventisette anni e vive ancora con i genitori",
    "Questa connessione è stata vista parlare con un hub",
    "Pacchetto respinto: checksum corretto, ma il tono no",
    "Pacchetto respinto: dichiarava 64 byte, ne dimostrava almeno 80",
    "Pacchetto respinto: frammento 3 di 2",
    "Pacchetto respinto: due VLAN se ne contendono la custodia",
    "Pacchetto respinto: ha detto \"faccio solo una domanda\" ed erano 1500 byte",
    "Pacchetto respinto: diceva di conoscere il gateway, il gateway ha guardato altrove",
    "Pacchetto respinto: manca la marca da bollo sul retro dell'header",
    "Pacchetto respinto: ha compilato il modulo B7 con la penna del modulo B8",
    "Pacchetto respinto: si è dichiarato urgente senza allegare l'urgenza",
    "Pacchetto respinto: voleva solo cinque minuti per mostrarci una slide",
    "Pacchetto respinto: trasportava una bicicletta nell'androne",
];

pub const BAN: &[&str] = &[
    "Bandito con 612 millesimi favorevoli e un astenuto che cercava il bagno",
    "Il ricorso va presentato via UDP, che non garantisce di averlo mai visto",
    "Si può fare ricorso in triplice copia presso uno sportello murato nel 1994",
    "Il presente bando va esposto in bacheca, sopra l'avviso del gatto smarrito",
    "Il timbro è storto, il provvedimento no",
    "Rilasciato in carta semplice per uso rancore",
    "L'indirizzo perde il diritto di parola alla voce \"varie ed eventuali\"",
    "Reo di aver arrotolato un cavo attorno al gomito davanti a testimoni",
    "Bandito per aver chiamato \"ecosistema\" una ciabatta con sei prese",
    "Conservare questo certificato: serve per ritirare il cappotto",
    "Giurava di essere in lista. Adesso è vero",
    "Accompagnato all'uscita da due jumbo frame con l'auricolare",
    "Lasciava le connessioni mezze aperte e usciva il caldo",
    "Al citofono ha chiesto del signor Root. Il signor Root non riceve",
    "Si difende dicendo \"stavo solo guardando\". Anche noi",
    "Il bando è nominativo, l'indirizzo è dinamico: condoglianze al prossimo inquilino",
    "Effetti personali restituiti: una porta effimera, mezzo handshake, un accendino",
    "Gli è stato concesso un ultimo ping. Senza risposta",
    "Bussava alle porte dicendo \"ho visto la luce accesa\"",
    "Si è presentato con un mazzo di fiori e una wordlist",
    "Consegnare all'uscita il braccialetto, la borraccia e i quattro byte dell'indirizzo",
    "In fede firmano tre testimoni, tutti residenti in 127.0.0.0/8",
    "Ha chiesto di parlare con il responsabile. Il responsabile è un set di nftables",
];

pub const AGENT: &[&str] = &[
    "Sto chiedendo un parere al cavo giallo",
    "Leggo la documentazione con la faccia di chi l'ha già letta",
    "Aspetto il numero legale: siamo in due e uno è il ventilatore",
    "Chiedo un parere all'ufficio accanto, che mi rimanda all'ufficio accanto",
    "Conto fino a dieci in esadecimale, poi ricomincio perché sembrava poco",
    "Cerco un sinonimo di \"timeout\" che non ferisca nessuno",
    "Sto seguendo un cavo, per ora mi ha riportato qui",
    "Valuto tre ipotesi, due delle quali sono la stessa col cappello",
    "Allineo gli stakeholder: due ventole e una vite",
    "Metto a verbale che stavo pensando",
    "Porto l'acqua a chi è in coda. La coda è FIFO, la sete no",
    "Faccio la guardia a una porta che nessuno usa dal 2019. Stanotte ha cigolato",
    "Al DECT mi chiedono \"dove sei?\". Per un processo è una domanda molto intima",
    "Volevo chiedere agli altri angeli, ma loro stanno aiutando davvero",
    "Cerco la scala. Chi l'aveva presa è in cima a un'altra scala",
    "Ho etichettato tutti i cavi \"non staccare\". Ora ne devo staccare uno",
    "Mi sto facendo il briefing da solo. Alla prima domanda non ho saputo rispondere",
    "Bevo un mate immaginario. Penso alla stessa velocità, ma con più convinzione",
    "Ho il badge e nessuna chiave: io propongo, la conferma è roba tua",
    "Sposto un tavolo di tre metri. Il prossimo turno lo rimetterà dov'era",
    "Cerco il nastro buono. Ce l'ha sempre qualcuno che è appena uscito",
    "Faccio una cosa alla volta. La prima è capire quale",
];

// Shown in any empty list (rules, forwards, devices, alerts), so no line may name one of them.
pub const EMPTY: &[&str] = &[
    "Qui non c'è niente, e UDP giura di averlo spedito",
    "Qui non c'è niente, e ha già raccolto due milioni",
    "Qui non c'è niente, protocollato regolarmente in data odierna",
    "Elenco vuoto: il modulo per riempirlo è terminato a marzo",
    "Elenco vuoto, ma qualcuno ha lasciato un ombrello",
    "Elenco vuoto: la pratica è ferma sotto una pianta grassa",
    "Elenco vuoto, con una roadmap molto ambiziosa",
    "Niente da mostrare, solo quattro puntine e un rancore",
    "Niente da mostrare: uno sgabello e una rivista di caravan del 2003",
    "Niente da mostrare: l'assemblea si è sciolta sul verbale precedente",
    "È così vuoto che il ping fa davvero l'eco",
    "È passato il robot aspirapolvere ed è stato fin troppo bravo",
    "Tutte intestazioni e nessuna riga, come certe riunioni",
    "Abbiamo fatto SELECT * e non si è presentato nessuno",
    "Arredamento di /dev/null, stile scandinavo",
    "Vuoto, ma ci sono tre prese libere. Restiamo qui",
    "Come una stazione a Ferragosto: un neon che ronza e il distributore che ha finito tutto",
    "Vuoto come il cassetto delle pile quando servono due stilo",
    "Non c'è niente, però è un niente con il gradiente",
    "Il contenuto è su un portatile scarico, dentro un treno fermo fuori Hannover",
    "Zero righe. Le abbiamo contate due volte, la seconda con le dita",
    "Passa rotolando un jumbo frame, poi più niente",
    "Vuoto come l'album fotografico di un Congress",
];

pub const BLOCK: &[&str] = &[
    "Il blocco precedente nega di conoscere questo blocco",
    "Questo blocco attesta l'esistenza di questo blocco, in duplice copia",
    "Validato da un solo nodo, che si è dato ragione",
    "Immutabile, decentralizzato e con un errore di batitura",
    "Consenso raggiunto alle 23:50, per sonno",
    "Allegato C: vedi allegato B. Allegato B: smarrito",
    "Consumata l'energia di un tostapane per scrivere \"prova\"",
    "Nonce trovato sotto il divano, insieme a due viti",
    "L'inquilino dell'interno 6 chiede che il suo disappunto resti immutabile",
    "Si mette agli atti che l'ascensore ha fatto un rumore",
    "Transazione unica: un cavo prestato, zero cavi restituiti",
    "Ricompensa del blocco: una graffetta, da restituire",
    "Inciso per sempre: il cavo buono era nell'altra borsa",
    "Minato in orario di sportello, pausa caffè inclusa nell'hash",
];

pub const TESTIMONIALS: &[&str] = &[
    "\"Mi ha chiesto la delega. Sono il proprietario.\" Tullio, custode di sé stesso",
    "\"Pensavo fosse la caldaia.\" Pina, vicepresidente del pianerottolo",
    "\"Cinque stelle, una persa in transito.\" Fulvia, postina UDP",
    "\"L'ho acceso e il gatto ha cambiato stanza.\" Ivo, sommelier di cavi di rete",
    "\"Ha sostituito tre colleghi e una pianta.\" Dario, Chief Prolunga Officer",
    "\"Ho votato contro per abitudine.\" Gualtiero, dissidente della scala B",
    "\"La demo è fallita benissimo.\" Tea, curatrice di silenzi dopo le domande",
    "\"Da quando c'è, il DHCP mi dà del lei.\" Oreste, affittacamere di sottoreti",
    "\"Mai stata così concentrata sulla carta inceppata.\" Stampante, vittima della regola 1",
    "\"Ho chiesto un firewall, mi hanno dato un gradiente. Rinnoviamo.\" Responsabile Sinergie, azienda di tre",
    "\"Respinto tre volte, ogni volta con un viola diverso.\" Pacchetto SYN, viaggiatore, 60 byte",
];

pub const MARQUEE: &[&str] = &[
    "Siamo pre-revenue, pre-prodotto e pre-colazione",
    "Scaliamo in verticale, l'ascensore è guasto",
    "Disruption in triplice copia",
    "Permalosità as a Service, con rinnovo tacito e offeso",
    "Trasformiamo cavi in sinergie, e viceversa entro 14 giorni",
    "Agenti autonomi che chiedono il permesso di chiedere il permesso",
    "Il primo unicorno con obbligo di guinzaglio nelle parti comuni",
    "Broadcast-first: diciamo a tutti ciò che riguardava uno solo",
    "Settanta miliardi di parametri, di cui uno utile",
    "Dal faldone al data lake, passando per la cantina allagata",
    "Ora con il 300 % di AI in più",
    "Rete neurale: un cavo e tanta fiducia",
    "Potenziato da un sacco di if",
    "SYN premium, serviti a temperatura ambiente",
];

pub const BADGES: &[&str] = &[
    "Quantum-Ready*",
    "Zero Trust, zero amici",
    "Cloud-Native (è in cantina)",
    "Certificato da mio cugino",
    "SOC 2 (paia di calzini)",
    "Senza lattosio",
    "Miglior firewall di questa stanza",
    "Badge che dice «badge»",
    "*non pronto",
];

pub const ASSISTANT: &[&str] = &[
    "Ho guardato tutto ed è bellissimo. Non ho controllato cosa fa",
    "Ottima domanda! Non era una domanda, ma ottima",
    "Posso riassumere questa pagina: è viola",
    "Ho aggiunto valore. Non chiedermi dove",
    "Vuoi che lo riscriva in tono più entusiasta? L'ho già fatto",
    "Ho contato i cavi: sono più di uno, meno di tutti",
];

/// Dashboard, "Annunci".
pub const ANNOUNCEMENTS: &[&str] = &[
    "Sul sito del Congress c'era scritto \"portate un firewall\". Abbiamo esagerato",
    "C'è un divano libero. È una race condition",
    "C'è una coda di quaranta persone. In testa c'è uno che si stava allacciando una scarpa",
    "Qualcuno ha chiesto \"questa spina serve?\" dopo averla staccata. Rispondono da tre continenti",
    "Il cacciavite che cerchi dal giorno 0 è in tasca a chi ti sta aiutando a cercarlo",
    "Il mate nel frigo di sinistra è finito. Quello di destra non è un frigo, è un rack: richiudetelo",
    "6 ore di sonno, 2 pasti, 1 doccia, ogni giorno. Il sonno è UDP: se lo perdi, nessuno lo ritrasmette",
    "Trovato portatile nero coperto di adesivi. I diciottomila proprietari si mettano in fila",
    "Dal tavolo accanto chiedono se i nostri pacchetti possono togliersi i tacchi dopo le 23:00",
    "Sulla WLAN del Congress va bene qualsiasi password. Nessuno ci aveva mai capiti così",
    "Sotto la montagna di cappotti squilla un DECT. Qualcuno vuole sapere dove sei",
    "Cercasi adattatore da spina italiana a Schuko. Astenersi chi propone di limare la spina",
    "Il fix da cinque minuti iniziato al 37C3 è al suo quarto Congress. Auguri",
    "Il razzo è ancora fermo: dice che aspetta la propagazione del DNS",
    "Due access point sullo stesso canale non si parlano più. Chiediamo rispetto per la famiglia",
    "Il talk delle 11:00 è alle 11:00 del mattino. Abbiamo controllato, quell'ora esiste",
    "Dopo le 3:00 la frase \"ho quasi finito\" non ha più valore legale",
    "Giorno e notte sono stati accorpati per esigenze di servizio. Tornano separati il 31",
    "Il premio \"cittadino modello\" va al cavo grigio: collegato dal giorno 0, mai una lamentela",
    "Al Congress la rete via cavo non ha firewall: ognuno porta il suo. Il nostro ha una papera",
    "Prima regola del campo: porta quello che vorresti vedere. Volevamo una crostata, abbiamo portato un firewall",
    "Le lucine di questa scatola sono la più piccola installazione luminosa del mondo, dicono le lucine",
    "Regola 6-2-1: sei ore di sonno, due pasti, una doccia. È in ultima posizione e nessun pacchetto ci arriva",
    "Asta di fine evento: un cavo giallo, un solo proprietario, sempre tenuto in garage",
    "Il mondo di fuori si chiama mondo di default. La rotta di default ci porta lì, senza chiedere",
    "La paperella sul pannello è reperibile 24 ore su 4 giorni. Risponde sempre uguale e di solito ha ragione",
    "Porta 23: due più tre fa cinque, e telnet fa ancora domande. (fnord)",
    "Il round di finanziamento si è chiuso con una prolunga, due adattatori e una stretta di mano",
    "Rilasciata la versione 0.1 della tabella di marcia: ora c'è il tavolo, manca la marcia",
];

/// Next to a random score for a LAN device. The page must say that the score is a dice roll.
pub const CITIZEN: &[&str] = &[
    "Punteggio tirato a caso. Il dispositivo però ci è rimasto male",
    "Punteggio non valido fuori da questa pagina, su questa pagina e nei giorni festivi",
    "Cittadino modello 730: conserva lo scontrino di ogni handshake",
    "\"Salutava sempre\", raccontano i vicini di subnet",
    "Ha denunciato un broadcast per schiamazzi notturni",
    "Guarda i lavori in corso sullo switch con le mani dietro la schiena e scuote la testa",
    "Si è costituito per un guasto DNS del 2009. Sta coprendo qualcuno",
    "Teneva il posto in coda a un amico. L'amico era il suo indirizzo IPv6",
    "Rinnova il lease con tre giorni di anticipo e si porta la penna da casa",
    "Vota ogni cinque secondi. Gli abbiamo spiegato che è polling, lui insiste",
    "Trovato alle 3 di notte a parlare da solo su 127.0.0.1. Lasciato in pace",
    "Separa il multicast dall'umido, ma il giovedì sbaglia bidone",
    "Difficile da modellare: abbiamo provato con la plastilina",
];

/// Next to a traffic graph. No line gives a figure or explains a spike.
pub const NOC: &[&str] = &[
    "Finisci la banda, che domani non è più buona",
    "Byte che entrano, byte che escono e uno fermo sulla porta a salutare da venti minuti",
    "La banda avanzata non si porta a casa: in aeroporto la considerano un liquido",
    "Se il grafico è piatto le ipotesi sono due: pace interiore o cavo staccato",
    "Se nella curva riconosci il profilo di tuo zio, è solo traffico",
    "Ai pacchetti in viaggio: partenze intelligenti, acqua a bordo e niente soste nel buffer",
    "Il sogno del NOC: mille persone che guardano in 4K un talk sul risparmio di banda",
    "Usa più banda. Fallo per il grafico, ci tiene",
    "Usa più banda: sotto il tavolo ci scaldiamo i piedi con questo firewall",
    "Un aggiornamento da 4 GB è il modo in cui un telefono dice \"mi annoio\"",
    "Guardare il grafico non lo fa salire. Ci abbiamo provato in sei, per un'ora",
];

/// Index = chaos percent: a real congress motto, and a line whose odds are the real ones.
pub const LEVELS: [(&str, &str); 6] = [
    ("40C3: Model Citizens", "Nessun dado: ogni pacchetto rispetta le regole e alza la mano prima di parlare"),
    ("33C3: Works For Me", "Da me funziona. Cioè, 99 volte su 100"),
    ("29C3: Not my department", "Due tentativi su cento finiscono nel reparto sbagliato, che decide il contrario"),
    ("26C3: Here be dragons", "Qui finisce la mappa di rete. L'aveva disegnata uno che poi ha cambiato lavoro"),
    ("38C3: Illegal Instructions", "La regola dice sì, il dado dice no, il ticket dice \"intermittente\""),
    ("24C3: Volldampf voraus!", "Ogni connessione nuova tira un dado da venti. Con l'1 naturale la regola fa il contrario"),
];

/// Page title and its slogan, one for every page of the menu.
pub const TAGLINES: &[(&str, &str)] = &[
    ("Lobby: Cruscotto", "Single pane of glass, come da brochure. Il vetraio ha detto giovedì"),
    ("Lobby: Slop Score", "Il KPI che mancava alla riunione del lunedì, e anche la riunione"),
    ("Lobby: Licenza", "L'unica licenza che a dicembre non ti telefona per il rinnovo"),
    ("Lobby: Password", "Nel rispetto della policy: addio Autunno2026!, benvenuto Inverno2026!"),
    ("Rapporti: Salute", "Abbiamo chiesto alla ventola di dire trentatré. Non ha ancora smesso"),
    ("Rapporti: Traffico", "Il bollettino della rete, con le code per curiosi all'altezza del NAT"),
    ("Rapporti: DNS", "Scopri con chi parla il televisore quando dici che vai a dormire"),
    ("Sistema: Accesso", "Chi entra, chi esce e chi è admin dal 2019 perché \"serviva solo un attimo\""),
    ("Sistema: Configurazione: Backup", "Un backup mai ripristinato è una preghiera in formato JSON"),
    ("Sistema: Configurazione: Storico", "Blockchain enterprise: un nodo, zero clienti, tutte le tue sviste in ordine cronologico"),
    ("Sistema: Configurazione: Valori di fabbrica", "Di nuovo come il primo giorno, quando ci credevamo ancora"),
    ("Sistema: Configurazione: Procedura guidata", "Avanti, Avanti, Avanti, Fine. Al terzo Avanti hai firmato qualcosa"),
    ("Sistema: Firmware", "Aggiornare di venerdì alle 18 è un diritto, non un consiglio"),
    ("Sistema: Gateway", "Due linee, due operatori, una sola ruspa"),
    ("Sistema: Rotte: Configurazione", "Sempre dritto fino alla /16, poi alla /24 chiedi di Franco"),
    ("Sistema: Rotte: Stato", "Le strade che il kernel prende davvero, non quelle che gli hai consigliato"),
    ("Sistema: Impostazioni: Log remoto", "Una copia dei log su un altro server, così siete in due a non leggerli"),
    ("Sistema: Impostazioni: Pianificazioni", "Cinque asterischi: o è una password, o gira ogni minuto"),
    ("Sistema: Impostazioni: Parametri del kernel", "Per ogni valore c'è un forum che lo consiglia dal 2011 e uno che da allora chiede scusa"),
    ("Sistema: Conformità ISO 27001", "Il certificato riguarda l'organizzazione. Al firewall restano le prove e la polvere"),
    ("Sistema: File di log: Audit", "Chi è stato, a che ora e per quale motivo. Il motivo, di solito, è \"prova\""),
    ("Sistema: File di log: Generale", "Migliaia di righe tranquille e una colpevole, che fischietta"),
    ("Sistema: File di log: Avvio", "Tutto quello che è passato sullo schermo mentre guardavi il telefono"),
    ("Sistema: Diagnostica: Attività", "Scopri chi sta usando la CPU. Spesso è questa pagina"),
    ("Sistema: Diagnostica: Servizi", "Attivo vuol dire che gira. Se serva a qualcosa è un'altra domanda"),
    ("Interfacce: Panoramica", "Prima di aprire un ticket, guarda il cavo. No, l'altro capo"),
    ("Interfacce: Reti", "LAN, VLAN e quella porta che nessuno tocca dal giorno in cui ha funzionato"),
    ("Interfacce: Vicini", "Il citofono del segmento: dodici cifre esadecimali e nessun cognome"),
    ("Interfacce: IP virtuali", "Tanti indirizzi e una porta sola, come sulla targa del commercialista"),
    ("Interfacce: Diagnostica: Tabella ARP", "Uno alza la mano e tutti gli credono: ARP, dal 1982"),
    ("Interfacce: Diagnostica: Ricerca DNS", "Da aprire prima di chiamare il provider, non dopo avergli urlato"),
    ("Interfacce: Diagnostica: Netstat", "L'elenco di chi è in ascolto. Chi origlia si registra a parte"),
    ("Interfacce: Diagnostica: Cattura pacchetti", "Dieci secondi di cattura, sei ore di analisi. Era il cavo"),
    ("Interfacce: Diagnostica: Ping", "Ci sei? Ci sei? Ci sei? Ci sei? 4 richieste inviate, 1 ansia ricevuta"),
    ("Interfacce: Diagnostica: Prova porta", "Suonare il campanello e scappare, in edizione Enterprise"),
    ("Interfacce: Diagnostica: Traceroute", "Tre asterischi: il router ti ha visto e ha cambiato marciapiede"),
    ("Firewall: Alias", "Chiamalo \"server_nuovo\". Fra otto anni si chiamerà ancora così"),
    ("Firewall: Categorie", "Quattro etichette ben pensate e 212 regole sotto \"Varie\""),
    ("Firewall: Regole", "Vince la prima che corrisponde. La regola 48 aspetta il suo turno dal 2017"),
    ("Firewall: NAT: Port forward", "Un buco nel muro, però con il numero civico"),
    ("Firewall: NAT: Uno a uno", "Un indirizzo pubblico tutto suo. Gli altri host hanno smesso di salutarlo"),
    ("Firewall: NAT: In uscita", "Quaranta dispositivi dentro un solo cappotto, convinti di sembrare un adulto"),
    ("Firewall: Shaper: Tubi", "Acqua calda alle videochiamate, acqua fredda agli aggiornamenti delle 9"),
    ("Firewall: Shaper: Regole", "Precedenza a chi ha fretta. Alla prima riunione avevano fretta tutti"),
    ("Firewall: Shaper: Stato", "L'unica coda in cui nessuno dice \"c'ero prima io\""),
    ("Firewall: Caos", "Sopra lo 0 un blocco non è garantito. Altrove lo scrivono a pagina 84, noi qui"),
    ("Firewall: Impostazioni", "Si entra, si guarda, si esce senza toccare niente. Procedura collaudata"),
    ("Firewall: Orari", "Regole con il cartellino: alle 18:00:01 non è più un problema loro"),
    ("Firewall: File di log: Dal vivo", "In diretta dal muro: chi bussa, chi insiste, chi dice che era per sbaglio"),
    ("Firewall: File di log: Panoramica", "Le stesse bussate di prima, riassunte per chi arriva tardi in riunione"),
    ("Firewall: Diagnostica: Alias", "Cosa c'è davvero dentro \"server_nuovo\". Forse è meglio sedersi"),
    ("Firewall: Diagnostica: Stati", "Tutte le conversazioni in corso, comprese quelle che nessuno sa chiudere"),
    ("Firewall: Diagnostica: Statistiche", "L'infrastructure review di casa tua: tanti numeri e nessuno che applaude"),
    ("VPN: WireGuard: Istanze", "Una VPN senza il client da 400 MB che si apre da solo ogni mattina"),
    ("VPN: WireGuard: Peer", "\"Peer\" vuol dire che siamo tutti pari. Poi però uno fa il gateway"),
    ("VPN: WireGuard: Generatore di peer", "Un minuto per creare il peer, un pomeriggio per spiegarlo al collega"),
    ("VPN: WireGuard: Stato", "Dall'ultimo handshake si capisce chi ha chiuso il portatile e chi finge"),
    ("VPN: IPsec: Site-to-Site", "Due uffici, una chiave e un foglio Excel con scritto \"definitivo_3\""),
    ("VPN: IPsec: Stato", "Fase 1 sì, fase 2 no: come i lavori in bagno"),
    ("Servizi: Rilevamento intrusioni", "Esche e contatori sul lato WAN. Dentro i pacchetti non guarda: per i pettegolezzi c'è il suricato"),
    ("Servizi: Suricata: Amministrazione", "Un suricato in piedi, di vedetta. Lui i pacchetti li annusa davvero"),
    ("Servizi: Suricata: Raccolte", "Figurine rare di malware, ne mancano sempre trecento"),
    ("Servizi: Suricata: Regole personali", "Come il diario segreto, ma con il sid"),
    ("Servizi: Suricata: Avvisi", "Al lupo, al lupo, e ogni tanto il lupo"),
    ("Servizi: DNS e DHCP: Generale", "Dà un nome e un indirizzo a tutti, come l'anagrafe ma senza appuntamento"),
    ("Servizi: DNS e DHCP: Host", "Battezza un indirizzo \"stampante\" e guardalo cambiare carattere"),
    ("Servizi: DNS e DHCP: Domini", "Per questo dominio non chiedere in giro: c'è uno che conosco io"),
    ("Servizi: DNS e DHCP: Intervalli DHCP", "Da .100 a .200 gli indirizzi sono 101. Chi ha detto cento paga da bere"),
    ("Servizi: DNS e DHCP: Blocklist", "L'elenco dei nomi che in questa casa non si fanno più"),
    ("Servizi: DNS e DHCP: Lease", "Affitti brevi. La stampante è qui dal 2014 e si rifiuta di uscire"),
    ("Servizi: Ora di rete", "Da qualche parte un orologio atomico lavora per la tua lampadina"),
    ("Servizi: Wake on LAN", "Sei byte FF e poi il suo nome sedici volte. Con gli adolescenti non basta"),
    ("Servizi: Agente AI", "Scrive proposte e non tocca niente. In azienda si chiama consulente"),
    ("Servizi: MCP", "Una ciabatta per assistenti: si attaccano in tanti, nessuno può accendere niente"),
    ("Alimentazione: Riavvia", "La soluzione che l'assistenza ti avrebbe dato dopo quaranta minuti di attesa"),
    ("Alimentazione: Spegni", "Sicurezza totale: nessun pacchetto entra, nessuno esce, nessuno ringrazia"),
    ("Aiuto: Documentazione", "Contiene la risposta. La leggerai dopo aver risolto in un altro modo"),
    ("Aiuto: Supporto commerciale", "In questo momento tutti i nostri operatori sono questa pagina"),
    ("Aiuto: Cosa manca", "La pagina che un commerciale non ti avrebbe mai fatto vedere"),
];

/// Parody of modules sold one by one. No line may promise a function.
pub const BLADES: &[&str] = &[
    "Lame Software. Sì, abbiamo controllato cosa vuol dire in inglese",
    "Lama di base inclusa. Per tagliare serve il modulo Taglio",
    "Lama Zero Trust: non si fida del manico",
    "Lama Reportistica: non taglia, però racconta benissimo di aver tagliato",
    "Set da dodici lame con ceppo in omaggio. Il ceppo occupa 42 unità rack",
    "Un coltellino svizzero ne ha undici e non ha mai chiesto un rinnovo",
    "Lama Predittiva: ha già tagliato, ma lo sapremo nel prossimo trimestre",
    "Siamo nel quadrante in alto a destra. È bastato girare il foglio",
    "Si affilano una volta all'anno, a mano, dentro un foglio Excel",
    "Porgere sempre la lama dalla parte del manico, e il preventivo da lontano",
];

/// Help: commercial support.
pub const SUPPORT: &[&str] = &[
    "Il supporto commerciale non esiste. Quello morale sì, ma solo di persona",
    "Abbiamo riprodotto il problema. Adesso lo abbiamo anche noi",
    "Il reparto competente è stato individuato. Nega",
    "Caso chiuso per inattività. La nostra",
    "Livello Oro: risponde la stessa persona, ma si è messa la giacca",
    "Entro quattro ore un tecnico certificato le dirà che non dipende da noi",
    "Per l'assistenza in italiano prema 1. Per quella sincera resti in linea",
    "Caso passato al livello superiore: ora non lo sa nemmeno il direttore",
    "Musica d'attesa: ventola da 40 mm, registrata dal vivo",
    "La correzione è prevista nella prossima versione. La prossima versione è prevista",
    "Questionario finale: ci dica, da 9 a 10, quanto è soddisfatto",
];

/// Setup wizard, any step.
pub const WIZARD: &[&str] = &[
    "Procedura guidata. Da chi? Avanti",
    "Fin qui è solo una bozza. Puoi ancora andartene fischiettando",
    "Si consiglia di chiudere tutte le altre applicazioni e almeno una finestra",
    "Qual è la WAN? \"Quella col cavo blu\" è una risposta, finché non cambi cavo",
    "192.168.1.0/24 è già la rete di casa tua, del bar e dell'albergo. Pensaci",
    "Niente barra di avanzamento: al 99 % si fermava sempre a salutare tutti",
    "Indirizzo, maschera, gateway. Se ti chiede l'ascendente, hai sbagliato procedura",
    "L'ultimo passo si fa con la faccia di chi aveva capito tutto dall'inizio",
];

/// ISO 27001 page. Every line is true as written.
pub const COMPLIANCE: &[&str] = &[
    "slopwall non è certificato ISO 27001: si certificano le organizzazioni, non le scatole con le ventole",
    "Tutto verde vuol dire che questi controlli sono passati adesso. Non vuol dire \"siamo a posto\"",
    "L'analisi dei rischi la fate voi. Il firewall può al massimo fare da esempio",
    "Con il caos sopra 0 questa pagina segna non conforme, e non accetta regali",
    "La catena di hash scopre le righe ritoccate. Non ferma chi è root e ha tutta la notte",
    "Due utenze della stessa persona non sono quattro occhi. Sono due paia di occhiali",
    "Il backup va conservato altrove. L'altra cartella non è altrove",
    "L'Allegato A è un elenco da cui scegliere con criterio, non un album di figurine",
    "I log vanno anche letti. Da una persona. Sveglia",
    "La revisione degli accessi la fa una persona. Questa pagina può solo indicare col dito",
    "La SlopChain controlla l'integrità dello storico. Non è un notaio, e infatti non ha la cravatta",
    "Se l'hardware è fuori supporto va scritto tra i rischi, non sussurrato in corridoio",
];

/// Next to a firewall log row. No line says whether the packet passed.
pub const LOG: &[&str] = &[
    "A vent'anni si è tatuato \"Don't Fragment\". Poi ha conosciuto la PPPoE",
    "Contratto a termine di 64 hop, rinnovabile solo dal mittente",
    "Parla di due hop come altri parlano della Transiberiana",
    "Ha visto una coda e si è messo in coda. Non ha chiesto per cosa",
    "Quaranta byte di intestazione per dire \"ok\": da grande vuole fare il ministero",
    "Si era scritto l'indirizzo sulla mano. L'ultimo ottetto se l'è sudato",
    "Chiede se si cambia a Bologna. Si cambia sempre a Bologna",
    "Fuori sembra intero. Dentro è frammentato da anni",
    "Quello non è padding, è un riporto",
    "Ci tiene a precisare che lui è un datagramma. Nessuno glielo aveva chiesto",
    "Racconta ancora di quando gli indirizzi pubblici si trovavano nel fustino del detersivo",
    "Cresciuto in un dominio di broadcast: saluta anche chi sta dormendo",
    "Dice che lo stanno aspettando. Lo dicono tutti, dal settembre 1981",
    "Arriva fischiettando la portante di un modem a 56k",
    "Anche lui stava solo cercando una presa libera vicino al muro",
    "Si è messo in doppia fila con le quattro frecce. \"Un millisecondo\", ha detto",
    "Cerca gli spiccioli nel campo opzioni mentre dietro suonano",
    "Da qualche parte un frigo ha scritto al suo cloud, che ha visualizzato e non risponde",
    "Ha le occhiaie di chi viene lanciato da un cron alle tre di notte",
    "A ogni router il TTL cala di uno e lui pretende la torta",
    "Si è presentato con l'header plastificato e due fototessere",
];

/// Fits both reboot and power off.
pub const POWER: &[&str] = &[
    "Le ventole chiedono se è per qualcosa che hanno detto",
    "La stampante lo verrà a sapere da un timeout. Non è il modo",
    "Avvisa il gatto: il ripiano caldo chiude",
    "Nella stanza accanto qualcuno sta per perdere una partita e non saprà mai perché",
    "Le sue ultime parole saranno \"A stop job is running (4s / 1min 30s)\"",
    "L'uptime era la cosa più stabile di questa casa, divano compreso",
    "Quando le ventole tacciono si sente il frigo, e il frigo ha molte cose da dire",
    "Tra poco una voce dal corridoio dirà \"non va internet\". Prepara un alibi",
    "La laurea serve per quei dieci secondi tra spegnere e riaccendere",
];

/// Three lines per tool, in this order.
pub const DIAG: &[&str] = &[
    // ping
    "Il ping è un pappagallo con il cronometro",
    "Chi non risponde al ping può essere spento, timido oppure Windows",
    "Se risponde al ping in meno di un millisecondo non è amore, è lo stesso switch",
    // traceroute
    "Traceroute: l'elenco completo di chi dirà \"da noi funziona\"",
    "Il traceroute mostra l'andata. Il ritorno fa spesso un'altra strada e non vuole parlarne",
    "Nel traceroute a ogni hop un pacchetto muore solo per dirti dove. Potresti almeno ringraziare",
    // ARP
    "Gratuitous ARP: entra al bar e annuncia il proprio indirizzo senza che nessuno l'abbia chiesto",
    "STALE, FAILED, INCOMPLETE: sono i vicini nella tabella ARP, non la tua pagella",
    "Due MAC sullo stesso IP: conflitto di indirizzi, ARP spoofing oppure un divorzio",
    // DNS lookup
    "Il DNS è innocente fino a prova contraria. Di solito la prova arriva in giornata",
    "Quando un nome non esiste, le tredici radici del DNS si guardano e una ride",
    "Un record DNS scaduto è come lo yogurt: qualcuno lo annusa e dice che va ancora bene",
    // capture
    "Origliare dietro la porta è maleducazione. In formato pcap è diagnostica",
    "Come per le foto al Congress: prima di catturare, chiedi a tutti quelli nell'inquadratura",
    "Senza \"not port 22\" catturi te stesso mentre catturi. Quella è terapia, non debug",
];

/// Leases and DHCP ranges.
pub const DHCP: &[&str] = &[
    "Affittasi indirizzo da 32 bit, vista gateway, no perditempo",
    "La lampadina ha chiesto un indirizzo fisso. Dice che vuole mettere su famiglia",
    "DISCOVER, OFFER, REQUEST, ACK: quattro messaggi e già convivono",
    "A metà del lease ogni telefono chiede il rinnovo. È ansia, ma lo prescrive l'RFC",
    "169.254 è quando nessuno ti ha aperto e dormi in macchina",
    "Due server DHCP nella stessa rete: due genitori, due risposte diverse, niente cena",
    "In ogni rete c'è un ESP_4C11AE che nessuno ricorda di aver comprato",
    "Il telefono usa un MAC diverso per ogni rete, e le reti cominciano a parlarsi",
    "Quando l'intervallo è pieno si viaggia in piedi vicino alla porta, come sul regionale",
    "Dopo le feste la bilancia ha rilasciato il lease e ha chiesto di non essere cercata",
    "Il DHCP non è superstizioso, però il .17 lo dà sempre al microonde",
];

/// IPsec pages.
pub const IPSEC: &[&str] = &[
    "IPsec ha due fasi: nella prima si litiga sulle cifrature, nella seconda sulle reti",
    "La chiave precondivisa è precondivisa con te, con l'altra sede e con il post-it sul monitor",
    "L'altra sede dice che da loro è tutto a posto. Lo dice anche l'altra altra sede",
    "Un tunnel unisce due uffici che si parlavano benissimo via piccione",
    "Il gruppo 5 di Diffie-Hellman si è sciolto anni fa, ma in provincia suona ancora",
];

/// WireGuard pages.
pub const WIREGUARD: &[&str] = &[
    "Un pacchetto cifrato è come la scatola dei biscotti danesi: speri, poi dentro c'è il cucito",
    "WireGuard non risponde agli sconosciuti. Nemmeno per dire che non risponde",
    "WireGuard sta in circa quattromila righe di codice, meno delle condizioni d'uso della lavatrice",
    "La chiave privata si chiama privata. La chat di famiglia si chiama chat di famiglia",
    "AllowedIPs 0.0.0.0/0: lo inviti a cena e si porta dietro tutta internet",
    "PersistentKeepalive 25: ogni 25 secondi ti chiede se lo pensi ancora",
    "Ogni tunnel ha due capi: quello che funziona e quello che hai configurato tu",
    "Due peer si stringono la mano ogni due minuti, come chi non sa mai come congedarsi",
    "MTU 1420: gli altri 80 byte sono il travestimento",
    "Un QR con dentro una chiave privata non è il menù: non lasciarlo sul tavolo",
];

/// Wake on LAN.
pub const WOL: &[&str] = &[
    "Con il Wake on LAN il computer dorme con un occhio aperto: il LED della scheda di rete",
    "Svegliare gli altri senza alzarsi dal divano: ci è voluto uno standard",
    "Un computer svegliato di notte non saluta: prima vuole installare gli aggiornamenti",
    "Il Wake on LAN non ha conferma di lettura: urla \"sveglia!\" e torna a letto",
    "L'opzione nel BIOS esiste, ma ogni produttore le ha dato il nome del proprio cane",
];

/// Gateways and routes.
pub const GATEWAY: &[&str] = &[
    "Sul profilo scrive 1500 byte. In PPPoE, senza scarpe, sono 1492",
    "Il gateway predefinito è l'amico con la macchina: passano tutti da lui, nessuno paga la benzina",
    "La linea di riserva si alza dalla panchina ogni volta che l'altra tossisce",
    "La rotta predefinita porta nel mondo predefinito, che ha ancora la password predefinita",
    "Il numero verde del provider ha più hop di qualsiasi traceroute",
    "Dietro un CGNAT tutto il quartiere ha lo stesso citofono e non è mai in casa nessuno",
    "Vince la metrica più bassa, come nel limbo",
    "Un gateway può essere raggiungibile a livello 3 e irraggiungibile a livello affettivo",
];

/// Shaper pages.
pub const SHAPER: &[&str] = &[
    "Bufferbloat: il cameriere prende tutte le ordinazioni, sorride e non torna più",
    "fq_codel è il numerino del banco salumi, ma con la matematica",
    "Il backup sta in corsia centrale a ottanta all'ora e si chiede perché suonate",
    "Venti megabit al secondo per guardare un caminetto acceso in 4K",
    "Qui si stringono tubi, non amicizie",
    "Il televisore non ascolta le prediche, ma con cinque megabit riflette",
    "Dai la precedenza alla videochiamata: qualcuno deve pur dire \"mi sentite?\"",
    "Bastano tre pacchetti in ritardo e tuo cugino al telefono diventa un robot subacqueo",
];

/// Next to a real config block. No line describes the change.
pub const HISTORY: &[&str] = &[
    "\"Provvisorio, fino a Pasqua\". Nessuno ha mai scritto quale",
    "Per tre zeri si scartano migliaia di hash sani. Nessuno pensa mai ad adottarli",
    "Una blockchain con un nodo solo si chiama portachiavi",
    "Gratta l'hash con una moneta: potresti aver vinto un altro hash",
    "Ogni blocco ha l'hash del padre e il naso della madre",
    "Tocca un blocco vecchio e si offendono tutti quelli dopo, come al pranzo di Natale",
    "Vale zero, ma lo vale per sempre",
    "Se riconosci questo hash a memoria, vai a dormire",
];

/// End Summer Camp. Each line rests on a page of the camp's own site or wiki.
pub const ESC: &[&str] = &[
    "L'E$C è ancorato alla birra, uno a uno. Nessuna banca centrale, un solo frigo centrale",
    "All'asta della domenica vai per liberarti di uno switch e torni con due switch e un fax",
    "In valigia per l'ESC: sacco a pelo, ciabatta, altra ciabatta. Nessuna delle due è per i piedi",
    "Al campo: piazzola tre per tre e una /24 a testa. 254 indirizzi, zero posti per le scarpe",
    "\"Lascia qualcosa a chi viene dopo\": regola del frigo dell'ESC 2008, mai applicata a IPv4",
    "La crostata cioccolato e nocciole ha fatto due mandati da colazione ufficiale, 2013 e 2014",
    "Capannello: riunione a cui la gente va volentieri",
    "Nel 2019 al campo c'era l'FTP a Carbonella: lento, ma il file resta morbido dentro",
    "Nel 2024 al campo c'era Nix 101. Da una tenda si sente ancora compilare",
    "Anni di campo in un'ex polveriera, accanto alla pista di un aeroporto. Il rumore era il tuo NAS",
    "La prima regola dell'ESC è portare ciò che vorresti vedere. Infatti nessuno porta la stampante",
    "L'estate non finisce il 22 settembre. Finisce quando al campo staccano l'ultimo access point",
];

pub const SURICATA: &[&str] = &[
    "Il suricato sta in piedi per vedere lontano. Il sistemista perché hanno preso la sedia",
    "Sessantamila regole e quella che ti serve l'ha scritta uno alle quattro di notte, con un refuso",
    "Falso positivo: l'aggiornamento della stampante, che in effetti si comporta da malware",
    "Turno di vedetta: uno guarda il cielo, uno guarda il log, uno guarda se è avanzata pizza",
    "Nel deserto i suricati fischiano. Qui scrivono JSON, che si sente meno",
    "Priorità 3, categoria \"varie\": il cassetto delle pile scariche di ogni IDS",
    "Il primo giorno leggi tutti gli avvisi. Il terzo saluti solo quelli con il nome buffo",
    "Le firme si aggiornano ogni giorno. La nostra, sul contratto, è ancora quella del 2009",
    "Collezionista cerca sid 2100498, tenuto bene, anche senza scatola",
    "Al campo la vedetta si fa a turni di due ore, con torcia e biscotti",
];

/// What the useless assistant has to say, by the start of the page title.
const NOTES: &[(&str, &[&str])] = &[
    ("Interfacce: Diagnostica", DIAG), ("Alimentazione", POWER), ("VPN: IPsec", IPSEC), ("VPN", WIREGUARD), ("Servizi: DNS e DHCP", DHCP), ("Servizi: Suricata", SURICATA), ("Servizi: Wake on LAN", WOL),
    ("Sistema: Gateway", GATEWAY), ("Sistema: Rotte", GATEWAY), ("Firewall: Shaper", SHAPER), ("Sistema: Configurazione: Storico", HISTORY),
    ("Sistema: Configurazione: Procedura guidata", WIZARD), ("Sistema: Conformità", COMPLIANCE), ("Rapporti: Traffico", NOC), ("Aiuto: Supporto", SUPPORT),
    ("Lobby", ESC), ("Aiuto", ESC), ("", ASSISTANT),
];

pub fn note(title: &str) -> &'static str {
    pick(NOTES.iter().find(|n| title.starts_with(n.0)).unwrap().1)
}

pub fn pick(list: &[&'static str]) -> &'static str {
    list[RandomState::new().build_hasher().finish() as usize % list.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_filled_and_lines_are_short() {
        for list in [DROP, BAN, AGENT, EMPTY, BLOCK, TESTIMONIALS, MARQUEE, BADGES, ASSISTANT, ANNOUNCEMENTS, CITIZEN, NOC, BLADES, SUPPORT, WIZARD, COMPLIANCE, LOG, POWER, DIAG, DHCP, IPSEC, WIREGUARD, WOL, GATEWAY, SHAPER, HISTORY, ESC, SURICATA] {
            assert!(!list.is_empty());
            assert!(list.contains(&pick(list)));
            for line in list {
                assert!(line.chars().count() <= 110, "{line}");
            }
        }
        // The GUI splits them there.
        assert!(TESTIMONIALS.iter().all(|t| t.starts_with('"') && t.contains("\" ") && t.contains(", ")));
    }
}
