//! Licenza, Password, Aiuto.
use crate::{engine, gui::{Ctx, table}, pages::system::{read, tunnel}};
use maud::{Html, html};

pub fn license(_cx: &Ctx) -> Html {
    let credits: &[(&str, &str, &str)] = &[
        ("Kit grafico del 40C3 «Model Citizens»", "CC0", "https://events.ccc.de/congress/2026/infos/styleguide/"),
        ("Carattere Jersey 10", "SIL Open Font License 1.1", "https://fonts.google.com/specimen/Jersey+10"),
        ("Carattere Hack", "MIT, con parti sotto Bitstream Vera License", "https://github.com/source-foundry/Hack"),
        ("Struttura dei menu", "Ispirata a OPNsense (BSD 2-Clause), senza copiarne codice, grafica o testi", "https://opnsense.org"),
        ("Librerie Rust", "Ognuna con la sua licenza: l'elenco è in Cargo.lock", "https://crates.io"),
        ("nftables, dnsmasq, WireGuard, strongSwan, Suricata, systemd, age", "Programmi separati, con le loro licenze libere", "https://wiki.nftables.org"),
    ];
    html! {
        section.box {
            h2 { "La licenza vera" }
            p { b { "MIT. " } "Puoi usare, copiare, modificare e ridistribuire slopwall, anche per lavoro. Devi solo lasciare questo testo, con il nome di chi l'ha scritto. Garanzie: nessuna." }
            pre.output tabindex="0" { (include_str!("../../LICENSE")) }
        }
        section.box {
            h2 { "Cose di altri, con grazie" }
            (table(&["Cosa", "Licenza", "Dove"], &credits.iter().map(|(what, how, url)| vec![html! { b { (what) } }, html! { (how) }, html! { a href=(url) rel="noreferrer" { (url) } }]).collect::<Vec<_>>()))
            p.hint { "OPNsense, Cisco e gli altri nomi sono marchi dei rispettivi proprietari, che con questo firewall non c'entrano niente e si sente." }
        }
        section.box {
            h2 { "La licenza finta" }
            p { "Qui sotto è tutto uno scherzo. Nessun articolo vale, nemmeno quello che ti piace." }
            ol {
                li { "Il contratto si intende accettato passando davanti al rack con aria competente." }
                li { "La licenza copre un (1) firewall, due (2) ventole e nessun (0) rimpianto." }
                li { "È vietato decompilare il software a tavola." }
                li { "Se due articoli si contraddicono, vince quello scritto più in grande." }
                li { "Il foro competente è quello sul pannello posteriore, in basso a destra." }
                li { "Nessuno ha mai letto fin qui. Se c'è qualcuno, tossisca." }
            }
        }
    }
}

pub fn password(cx: &Ctx) -> Html {
    html! {
        section.box {
            h2 { "Non c'è niente da cambiare" }
            p { b { "Questa GUI non ha una password, apposta. " } "Sei " b { (cx.who) } " perché l'ha detto SSH, e puoi stare qui perché il tuo utente può aprire il socket. L'elenco di chi può è in " a href="/system/access" { "Sistema: Accesso" } "." }
            p.hint { "Requisiti della password: almeno zero caratteri, di cui uno speciale." }
        }
        section.box {
            h2 { "Quello che si cambia davvero" }
            p { "La chiave SSH, che apre il tunnel. Su NixOS è nella configurazione (" code { "openssh.authorizedKeys.keys" } "), su Arch in " code { "~/.ssh/authorized_keys" } "." }
            p { "La password di Linux, che serve per la console e per sudo:" }
            pre.output tabindex="0" { "passwd" }
            p { "Tienine una che ricordi: se SSH non risponde, la console è l'unica porta rimasta." }
        }
    }
}

pub fn docs(cx: &Ctx) -> Html {
    let config = engine::state_dir().join("config.json");
    let kernel = read("/proc/cmdline");
    let baud = kernel.split_whitespace().find_map(|w| w.strip_prefix("console=ttyS0,")).map(|b| b.trim_end_matches("n8"));
    let find: &[(&str, &str, &str)] = &[
        ("Aprire una porta verso un server", "/firewall/nat/forward", "Firewall: NAT: Port forward"),
        ("Bloccare un dispositivo o un sito", "/firewall/rules", "Firewall: Regole"),
        ("Dare sempre lo stesso indirizzo a una macchina", "/services/dns/hosts", "Servizi: DNS e DHCP: Host"),
        ("Togliere pubblicità e domini noiosi", "/services/dns/blocklists", "Servizi: DNS e DHCP: Blocklist"),
        ("Entrare da fuori", "/vpn/wireguard/instances", "VPN: WireGuard: Istanze"),
        ("Unire due sedi, anche con un apparato IPsec", "/vpn/ipsec/tunnels", "VPN: IPsec: Site-to-Site"),
        ("Imparare le rotte da un altro router, con BGP o OSPF", "/routing/general", "Routing: Generale"),
        ("Capire perché qualcosa è bloccato", "/firewall/log/oracle", "Firewall: File di log: Oracolo"),
        ("Sapere prima se un pacchetto passerebbe", "/firewall/diag/tracer", "Firewall: Diagnostica: Packet Tracer"),
        ("Tutto quello che è successo, in un elenco solo", "/monitoring/log", "Monitoraggio: Tutti i registri"),
        ("Le istruzioni pagina per pagina, e dove sono le cose per chi viene da ASDM", "/help/manual", "Aiuto: Manuale"),
        ("Tornare a una configurazione vecchia", "/system/config/history", "Sistema: Configurazione: Storico"),
        ("Salvare una copia prima di fare danni", "/system/config/backup", "Sistema: Configurazione: Backup"),
        ("Mandare da sola una copia cifrata su un altro server", "/system/config/offsite", "Sistema: Configurazione: Copia esterna"),
    ];
    html! {
        section.box {
            h2 { "Cambiare qualcosa" }
            ol {
                li { b { "Bozza. " } "Righe e moduli cambiano solo la bozza: il firewall non la usa. È una sola, la vedono tutti gli amministratori, e se il servizio si riavvia si perde." }
                li { b { "Controlla. " } "In cima a ogni pagina c'è l'elenco di cosa cambierebbe. Le righe con «Controlla bene» aprono qualcosa o spengono una protezione." }
                li { b { "Applica. " } "Le regole nuove entrano tutte insieme e subito, in prova." }
                li { b { "Hai 60 secondi. " } "Prova ad aprire una nuova sessione SSH e a usare quello che ti serve. Quella già aperta funziona comunque, quindi non dimostra niente." }
                li { b { "Conferma. " } "Solo adesso la configurazione è salvata. Senza conferma tornano le regole di prima, anche se hai chiuso il browser, è caduto il tunnel o si è fermato il servizio." }
            }
            p.hint { "In breve: scrivere non rompe niente, applicare rompe per 60 secondi, confermare rompe sul serio." }
        }
        section.box {
            h2 { "Dove si trova" }
            (table(&["Vorrei", "Pagina"], &find.iter().map(|(what, path, title)| vec![html! { (what) }, html! { a href=(path) { (title) } }]).collect::<Vec<_>>()))
        }
        section.box {
            h2 { "Sono rimasto chiuso fuori" }
            ol {
                li { "Aspetta 60 secondi: se non avevi confermato, si sistema da solo." }
                li { "Riapri il tunnel dalla rete di management:" pre.output tabindex="0" { (tunnel(cx)) } }
                li { "Se SSH non risponde, attacca monitor e tastiera" @if let Some(b) = baud { " oppure la console seriale (" (b) " baud, 8N1)" } " ed entra con il tuo utente." }
                li { "Guarda le regole in vigore:" pre.output tabindex="0" { "sudo nft list table inet slopwall" } }
                li { "Ricarica le regole salvate, buttando quelle in prova:" pre.output tabindex="0" { "sudo systemctl restart slopwall-gui" } }
                li { "Se il problema è proprio la configurazione salvata, mettila da parte e riparti da quella di fabbrica:" pre.output tabindex="0" { "sudo mv " (config.display()) " " (config.display()) ".vecchia\nsudo systemctl restart slopwall-gui" } }
            }
            p { "Con le regole di fabbrica la LAN esce, da Internet non entra nessuno e SSH risponde solo sull'interfaccia di management." }
        }
        section.box {
            h2 { "Da sapere prima di fidarsi" }
            ul {
                li { b { "Caos. " } "Sopra lo 0 un blocco non è una garanzia: ogni tanto una connessione vietata passa. Se il blocco conta, metti " a href="/firewall/chaos" { "il caos a 0" } "." }
                li { b { "Intrusioni. " } "Il rilevamento guarda indirizzi, porte e frequenza sulla WAN. Dentro i pacchetti guarda solo " a href="/services/suricata" { "Suricata" } ", se lo accendi: con tutte le raccolte vuole circa 3 GB di RAM, e non legge il traffico cifrato." }
                li { b { "Agente e MCP. " } "Possono solo scrivere nella bozza. Applicare e confermare tocca a una persona: tu." }
                li { b { "LAN. " } "slopwall distribuisce indirizzi con DHCP. Non collegare la sua porta LAN a una rete che ha già un server DHCP, quella del Congress compresa: lì è vietato e lasceresti a piedi i vicini." }
            }
            p { "Quello che non c'è, detto chiaramente, è in " a href="/help/missing" { "Cosa manca" } "." }
        }
    }
}

pub fn support(_cx: &Ctx) -> Html {
    let levels: &[(&str, &str, Html)] = &[
        ("Bronzo", "Le leggiamo la documentazione con voce calma", html! { a href="/help/docs" { "Documentazione" } }),
        ("Argento", "Le diciamo di guardare i log, ma con un ticket", html! { a href="/system/log/general?unit=slopwall-gui" { "Log di slopwall" } " e " a href="/system/diag/services" { "stato dei servizi" } }),
        ("Oro", "Come Argento, però chi risponde si è messo la giacca", html! { a href="/firewall/log/live" { "Registro dal vivo del firewall" } }),
        ("Platino", "Chiediamo chi è stato, davanti a tutti", html! { a href="/system/log/audit" { "Registro di audit" } }),
        ("Diamante", "Torniamo a quando funzionava e neghiamo tutto", html! { a href="/system/config/history" { "Storico delle configurazioni" } }),
    ];
    html! {
        section.box {
            h2 { "Contratto di supporto Enterprise Premium Plus" }
            p { b { "È uno scherzo: " } "non esiste un contratto, un numero da chiamare o qualcuno pagato per rispondere. I collegamenti a destra invece sono veri." }
            (table(&["Livello", "Cosa promettiamo", "Cosa funziona davvero"], &levels.iter().map(|(name, what, real)| vec![html! { b { (name) } }, html! { (what) }, real.clone()]).collect::<Vec<_>>()))
            ul {
                li { "Tempo di risposta garantito: entro quattro ore le diremo che non dipende da noi." }
                li { "Abbiamo riprodotto il problema. Adesso lo abbiamo anche noi." }
                li { "Musica d'attesa: ventola da 40 mm, registrata dal vivo." }
            }
        }
        section.box {
            h2 { "Se vuoi davvero aiuto" }
            ol {
                li { "Le istruzioni per quando non si entra più sono nella " a href="/help/docs" { "Documentazione" } "." }
                li { "Per descrivere un problema servono le versioni (" a href="/system/firmware" { "Firmware" } "), cosa hai cambiato e le ultime righe dei log:" pre.output tabindex="0" { "sudo journalctl -u slopwall-gui -n 100 --no-pager" } }
                li { "Prima di mandare un log o un backup a qualcuno, leggilo: contiene nomi, indirizzi e configurazione della tua rete." }
                li { "Per quello che sta sotto ci sono i manuali di " a href="https://wiki.nftables.org" rel="noreferrer" { "nftables" } ", " a href="https://nixos.org/manual/nixos/stable/" rel="noreferrer" { "NixOS" } " e " a href="https://wiki.archlinux.org" rel="noreferrer" { "Arch" } "." }
                li { "Al 40C3 slopwall è nato all'assembly End Summer Camp: portare il problema di persona, e un cavo." }
            }
        }
    }
}

/// What it is, the truth, the joke.
const MISSING: &[(&str, &str, &str)] = &[
    ("IPsec completo", "C'è solo tra due sedi: IKEv2 e chiave precondivisa. Niente IKEv1, certificati o client in viaggio, e non è mai stato provato con un Cisco vero.", "Chi ce l'ha non ricorda più cosa ha scritto nella fase 2."),
    ("OpenVPN", "Non c'è. Per telefoni e portatili c'è WireGuard.", "Ha meno opzioni di un tostapane."),
    ("Captive portal", "Non c'è. Chi si collega alla LAN è in rete, secondo le regole che hai scritto.", "Gli ospiti entrano senza giurare di aver letto le condizioni."),
    ("Alta affidabilità (CARP)", "Non c'è un secondo firewall che subentra: se questo si ferma, si ferma la rete.", "E finalmente si pranza."),
    ("Bilanciamento tra più WAN", "Non c'è. Una seconda WAN può fare solo da riserva: si usa una linea per volta.", "La seconda linea è pagata per guardare."),
    ("IPv6 completo", "Di fabbrica è spento. Acceso, le reti interne escono e basta: non si possono scrivere regole con indirizzi IPv6, aprire porte verso un server, parlare tra reti interne, usare una VPN o la WAN di riserva. Una regola che blocca un IPv4 ferma l'IPv6 di tutta la sua rete.", "Gli IPv4 stanno finendo dal 2011, uno in più lo troviamo."),
    ("Ispezione del traffico cifrato", "Non c'è. Suricata c'è, ma non decifra niente: di HTTPS vede gli indirizzi, di solito il nome del sito e poco altro.", "Si legge la busta, non la lettera."),
    ("Proxy web e antivirus", "Non ci sono: nessuno controlla file e allegati. Si possono bloccare i domini dal DNS, e Suricata riconosce il traffico già noto, se non è cifrato.", "Se l'allegato si chiama fattura.pdf.exe, tocca ancora a te."),
    ("Certificati", "Nessuna autorità di certificazione. La GUI non usa HTTPS: viaggia dentro SSH.", "In compenso niente scade di domenica mattina."),
    ("NetFlow", "Non c'è. Restano contatori, connessioni aperte e registro del firewall.", "Un report settimanale in meno da non aprire."),
    ("Ruoli, LDAP, secondo fattore", "Non ci sono: chi entra nella GUI può tutto. Chi entra lo decide SSH.", "Come chi ha le chiavi del furgone."),
    ("Routing dinamico completo", "Ci sono BGP e OSPFv2, solo in IPv4, con i filtri obbligatori. Niente RIP, EIGRP, IS-IS, OSPFv3, BFD, route reflector, community, confederazioni, aree stub, rotta predefinita da OSPF, tabella intera di Internet, sessioni dentro IPsec. Le rotte imparate da un vicino non si raccontano a un altro. Mai provato con un Cisco vero.", "Il primo giorno di BGP ce lo ricordiamo tutti. Anche gli altri operatori."),
    ("DNS dinamico", "Non c'è. Se il provider ti cambia indirizzo, nessuno aggiorna il nome.", "Lo scopri a colazione."),
    ("Plugin", "Non ci sono. Quello che manca si aggiunge al programma.", "Quello che vedi è tutto, viola compreso."),
];

pub fn missing(_cx: &Ctx) -> Html {
    html! {
        section.box {
            p { "OPNsense è un prodotto maturo, questo è nato in quattro giorni di Congress. Se ti serve una di queste cose, usa OPNsense: " a href="https://opnsense.org" rel="noreferrer" { "opnsense.org" } "." }
            (table(&["Funzione", "Come stanno le cose", "Commento"], &MISSING.iter().map(|(what, truth, joke)| vec![html! { b { (what) } }, html! { (truth) }, html! { i { (joke) } }]).collect::<Vec<_>>()))
        }
    }
}
