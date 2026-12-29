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

/// Chaos from 0 to 5 %: a congress motto and what it feels like.
pub const LEVELS: [(&str, &str); 6] = [("Gated Communities", "Nessuna sorpresa"), ("Works for me", "Una su cento"), ("Unlocked", ""), ("Illegal Instructions", ""), ("Power Cycles", ""), ("Resource Exhaustion", "")];

/// Page title and its slogan.
pub const TAGLINES: &[(&str, &str)] = &[("Lobby: Cruscotto", "Tutto sotto controllo. Di chi, non si sa")];

pub fn pick(list: &[&'static str]) -> &'static str {
    list[RandomState::new().build_hasher().finish() as usize % list.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_filled_and_lines_are_short() {
        for list in [DROP, BAN, AGENT, EMPTY, BLOCK, TESTIMONIALS, MARQUEE, BADGES, ASSISTANT] {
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
