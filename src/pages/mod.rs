//! The menu. Every page is one line here: title (its place in the menu), address, what it shows.
use crate::gui::{Frame, Item, Show::{Form, Grid, Page}};

mod ai;
mod aliases;
mod compliance;
pub mod congress;
mod diag;
mod dns;
mod firewall;
pub mod fwlog;
mod help;
mod history;
mod interfaces;
mod ipsec;
mod lobby;
mod offsite;
mod oracle;
mod notify;
pub mod manual;
mod monitor;
mod nat;
mod reporting;
mod routing;
mod shaper;
mod slop;
mod suricata;
mod system;
mod tracer;
mod vpn;

pub const MENU: &[Item] = &[
    Item { path: "/", title: "Lobby: Cruscotto", icon: "💻", show: Page, more: Some(lobby::dashboard), post: None },
    Item { path: "/lobby/slop", title: "Lobby: Slop Score", icon: "", show: Page, more: Some(slop::page), post: None },
    Item { path: "/lobby/congress", title: "Lobby: Modalità Congress", icon: "", show: Form("", &["congress"]), more: Some(congress::page), post: None },
    Item { path: "/lobby/license", title: "Lobby: Licenza", icon: "", show: Page, more: Some(help::license), post: None },
    Item { path: "/lobby/password", title: "Lobby: Password", icon: "", show: Page, more: Some(help::password), post: None },
    Item { path: "/monitoring", title: "Monitoraggio: Dal vivo", icon: "📟", show: Page, more: Some(monitor::live), post: None },
    Item { path: "/monitoring/log", title: "Monitoraggio: Tutti i registri", icon: "", show: Page, more: Some(monitor::log), post: None },
    Item { path: "/reporting/health", title: "Rapporti: Salute", icon: "📈", show: Page, more: Some(reporting::health), post: None },
    Item { path: "/reporting/traffic", title: "Rapporti: Traffico", icon: "", show: Page, more: Some(reporting::traffic), post: None },
    Item { path: "/reporting/dns", title: "Rapporti: DNS", icon: "", show: Page, more: Some(dns::report), post: None },
    Item { path: "/system/access", title: "Sistema: Accesso", icon: "🗄️", show: Form("", &["four_eyes"]), more: Some(system::access), post: None },
    Item { path: "/system/config/backup", title: "Sistema: Configurazione: Backup", icon: "", show: Page, more: Some(history::backup), post: Some(history::backup_post) },
    Item { path: "/system/config/offsite", title: "Sistema: Configurazione: Copia esterna", icon: "", show: Form("offsite", &[]), more: Some(offsite::page), post: Some(offsite::post) },
    Item { path: "/system/config/history", title: "Sistema: Configurazione: Storico", icon: "", show: Page, more: Some(history::history), post: Some(history::history_post) },
    Item { path: "/system/config/defaults", title: "Sistema: Configurazione: Valori di fabbrica", icon: "", show: Page, more: Some(history::defaults), post: Some(history::defaults_post) },
    Item { path: "/system/config/wizard", title: "Sistema: Configurazione: Procedura guidata", icon: "", show: Page, more: Some(history::wizard), post: Some(history::wizard_post) },
    Item { path: "/system/firmware", title: "Sistema: Firmware", icon: "", show: Page, more: Some(system::firmware), post: None },
    Item { path: "/system/gateways", title: "Sistema: Gateway", icon: "", show: Page, more: Some(interfaces::gateways), post: None },
    Item { path: "/system/routes", title: "Sistema: Rotte: Configurazione", icon: "", show: Grid("routes"), more: None, post: None },
    Item { path: "/system/routes/status", title: "Sistema: Rotte: Stato", icon: "", show: Page, more: Some(interfaces::routes), post: None },
    Item { path: "/system/settings/syslog", title: "Sistema: Impostazioni: Log remoto", icon: "", show: Grid("syslog"), more: None, post: None },
    Item { path: "/system/settings/notify", title: "Sistema: Impostazioni: Notifiche", icon: "", show: Grid("notify"), more: Some(notify::page), post: Some(notify::post) },
    Item { path: "/system/settings/cron", title: "Sistema: Impostazioni: Pianificazioni", icon: "", show: Grid("cron"), more: Some(aliases::cron), post: Some(aliases::cron_post) },
    Item { path: "/system/settings/sysctl", title: "Sistema: Impostazioni: Parametri del kernel", icon: "", show: Grid("sysctl"), more: Some(system::sysctl), post: None },
    Item { path: "/system/compliance", title: "Sistema: Conformità ISO 27001", icon: "", show: Page, more: Some(compliance::page), post: Some(compliance::post) },
    Item { path: "/system/log/audit", title: "Sistema: File di log: Audit", icon: "", show: Page, more: Some(history::audit), post: None },
    Item { path: "/system/log/general", title: "Sistema: File di log: Generale", icon: "", show: Page, more: Some(system::log_general), post: None },
    Item { path: "/system/log/boot", title: "Sistema: File di log: Avvio", icon: "", show: Page, more: Some(system::log_boot), post: None },
    Item { path: "/system/diag/activity", title: "Sistema: Diagnostica: Attività", icon: "", show: Page, more: Some(system::activity), post: None },
    Item { path: "/system/diag/services", title: "Sistema: Diagnostica: Servizi", icon: "", show: Page, more: Some(system::services), post: Some(system::services_post) },
    Item { path: "/interfaces/overview", title: "Interfacce: Panoramica", icon: "🔌", show: Page, more: Some(interfaces::overview), post: None },
    Item { path: "/interfaces/networks", title: "Interfacce: Reti", icon: "", show: Grid("networks"), more: Some(interfaces::networks), post: None },
    Item { path: "/interfaces/wan2", title: "Interfacce: WAN di riserva", icon: "", show: Form("wan2", &[]), more: Some(interfaces::wan2), post: None },
    Item { path: "/interfaces/ipv6", title: "Interfacce: IPv6", icon: "", show: Form("ipv6", &[]), more: Some(interfaces::ipv6), post: None },
    Item { path: "/interfaces/neighbors", title: "Interfacce: Vicini", icon: "", show: Grid("neighbors"), more: None, post: None },
    Item { path: "/interfaces/vips", title: "Interfacce: IP virtuali", icon: "", show: Grid("vips"), more: None, post: None },
    Item { path: "/interfaces/diag/arp", title: "Interfacce: Diagnostica: Tabella ARP", icon: "", show: Page, more: Some(diag::arp), post: None },
    Item { path: "/interfaces/diag/dns", title: "Interfacce: Diagnostica: Ricerca DNS", icon: "", show: Page, more: Some(diag::dns), post: Some(diag::dns_post) },
    Item { path: "/interfaces/diag/netstat", title: "Interfacce: Diagnostica: Netstat", icon: "", show: Page, more: Some(diag::netstat), post: None },
    Item { path: "/interfaces/diag/capture", title: "Interfacce: Diagnostica: Cattura pacchetti", icon: "", show: Page, more: Some(diag::capture), post: Some(diag::capture_post) },
    Item { path: "/interfaces/diag/ping", title: "Interfacce: Diagnostica: Ping", icon: "", show: Page, more: Some(diag::ping), post: Some(diag::ping_post) },
    Item { path: "/interfaces/diag/port", title: "Interfacce: Diagnostica: Prova porta", icon: "", show: Page, more: Some(diag::port), post: Some(diag::port_post) },
    Item { path: "/interfaces/diag/trace", title: "Interfacce: Diagnostica: Traceroute", icon: "", show: Page, more: Some(diag::trace), post: Some(diag::trace_post) },
    Item { path: "/firewall/aliases", title: "Firewall: Alias", icon: "🔥", show: Grid("aliases"), more: Some(aliases::lists), post: Some(aliases::lists_post) },
    Item { path: "/firewall/categories", title: "Firewall: Categorie", icon: "", show: Grid("categories"), more: None, post: None },
    Item { path: "/firewall/rules", title: "Firewall: Regole", icon: "", show: Grid("rules"), more: Some(firewall::rules), post: None },
    Item { path: "/firewall/nat", title: "Firewall: NAT: Tutte in ordine", icon: "", show: Page, more: Some(nat::page), post: None },
    Item { path: "/firewall/nat/forward", title: "Firewall: NAT: Port forward", icon: "", show: Grid("forwards"), more: Some(firewall::forwards), post: None },
    Item { path: "/firewall/nat/onetoone", title: "Firewall: NAT: Uno a uno", icon: "", show: Grid("onetoone"), more: None, post: None },
    Item { path: "/firewall/nat/outbound", title: "Firewall: NAT: In uscita", icon: "", show: Grid("outbound"), more: Some(firewall::outbound), post: None },
    Item { path: "/firewall/shaper/pipes", title: "Firewall: Shaper: Tubi", icon: "", show: Grid("pipes"), more: None, post: None },
    Item { path: "/firewall/shaper/rules", title: "Firewall: Shaper: Regole", icon: "", show: Grid("shaper"), more: None, post: None },
    Item { path: "/firewall/shaper/status", title: "Firewall: Shaper: Stato", icon: "", show: Page, more: Some(shaper::status), post: None },
    Item { path: "/firewall/chaos", title: "Firewall: Caos", icon: "", show: Page, more: Some(firewall::chaos), post: Some(firewall::chaos_post) },
    Item { path: "/firewall/settings", title: "Firewall: Impostazioni", icon: "", show: Form("", &["lan_default", "log_default", "block_bogons", "reflection", "mss_clamp", "max_states"]), more: None, post: None },
    Item { path: "/firewall/schedules", title: "Firewall: Orari", icon: "", show: Grid("schedules"), more: None, post: None },
    Item { path: "/firewall/log/live", title: "Firewall: File di log: Dal vivo", icon: "", show: Page, more: Some(fwlog::live), post: None },
    Item { path: "/firewall/log/overview", title: "Firewall: File di log: Panoramica", icon: "", show: Page, more: Some(fwlog::overview), post: None },
    Item { path: "/firewall/log/oracle", title: "Firewall: File di log: Oracolo", icon: "", show: Page, more: Some(oracle::page), post: None },
    Item { path: "/firewall/diag/aliases", title: "Firewall: Diagnostica: Alias", icon: "", show: Page, more: Some(aliases::diag), post: None },
    Item { path: "/firewall/diag/states", title: "Firewall: Diagnostica: Stati", icon: "", show: Page, more: Some(fwlog::states), post: Some(fwlog::states_post) },
    Item { path: "/firewall/diag/stats", title: "Firewall: Diagnostica: Statistiche", icon: "", show: Page, more: Some(firewall::stats), post: None },
    Item { path: "/firewall/diag/tracer", title: "Firewall: Diagnostica: Packet Tracer", icon: "", show: Page, more: Some(tracer::page), post: None },
    Item { path: "/vpn/wireguard/instances", title: "VPN: WireGuard: Istanze", icon: "🌍", show: Grid("wg"), more: Some(vpn::instances), post: None },
    Item { path: "/vpn/wireguard/peers", title: "VPN: WireGuard: Peer", icon: "", show: Grid("peers"), more: None, post: None },
    Item { path: "/vpn/wireguard/generator", title: "VPN: WireGuard: Generatore di peer", icon: "", show: Page, more: Some(vpn::generator), post: Some(vpn::generator_post) },
    Item { path: "/vpn/wireguard/status", title: "VPN: WireGuard: Stato", icon: "", show: Page, more: Some(vpn::status), post: None },
    Item { path: "/vpn/ipsec/tunnels", title: "VPN: IPsec: Site-to-Site", icon: "", show: Grid("ipsec"), more: Some(ipsec::tunnels), post: None },
    Item { path: "/vpn/ipsec/status", title: "VPN: IPsec: Stato", icon: "", show: Page, more: Some(ipsec::status), post: Some(ipsec::status_post) },
    Item { path: "/routing/general", title: "Routing: Generale", icon: "🧭", show: Form("routing", &[]), more: Some(routing::general), post: None },
    Item { path: "/routing/bgp", title: "Routing: BGP: Generale", icon: "", show: Form("bgp", &[]), more: None, post: None },
    Item { path: "/routing/bgp/neighbors", title: "Routing: BGP: Vicini", icon: "", show: Grid("bgp_peers"), more: Some(routing::neighbors), post: None },
    Item { path: "/routing/ospf", title: "Routing: OSPF: Generale", icon: "", show: Form("ospf", &[]), more: Some(routing::ospf), post: None },
    Item { path: "/routing/ospf/interfaces", title: "Routing: OSPF: Interfacce", icon: "", show: Grid("ospf_ifaces"), more: None, post: None },
    Item { path: "/routing/status", title: "Routing: Stato", icon: "", show: Page, more: Some(routing::status), post: Some(routing::status_post) },
    Item { path: "/services/ids", title: "Servizi: Rilevamento intrusioni", icon: "⚙️", show: Form("", &["ids", "trap_ports", "scan_rate", "ban_minutes", "trusted"]), more: Some(firewall::ids), post: Some(firewall::ids_post) },
    Item { path: "/services/suricata", title: "Servizi: Suricata: Amministrazione", icon: "", show: Form("suricata", &[]), more: Some(suricata::admin), post: Some(suricata::admin_post) },
    Item { path: "/services/suricata/rulesets", title: "Servizi: Suricata: Raccolte", icon: "", show: Grid("rulesets"), more: Some(suricata::rulesets), post: Some(suricata::rulesets_post) },
    Item { path: "/services/suricata/sigs", title: "Servizi: Suricata: Regole personali", icon: "", show: Grid("sigs"), more: Some(suricata::sigs), post: None },
    Item { path: "/services/suricata/alerts", title: "Servizi: Suricata: Avvisi", icon: "", show: Page, more: Some(suricata::alerts), post: Some(suricata::alerts_post) },
    Item { path: "/services/dns/general", title: "Servizi: DNS e DHCP: Generale", icon: "", show: Form("dns", &[]), more: Some(dns::general), post: Some(dns::general_post) },
    Item { path: "/services/dns/hosts", title: "Servizi: DNS e DHCP: Host", icon: "", show: Grid("hosts"), more: None, post: None },
    Item { path: "/services/dns/domains", title: "Servizi: DNS e DHCP: Domini", icon: "", show: Grid("domains"), more: None, post: None },
    Item { path: "/services/dns/dhcp", title: "Servizi: DNS e DHCP: Intervalli DHCP", icon: "", show: Grid("dhcp"), more: None, post: None },
    Item { path: "/services/dns/blocklists", title: "Servizi: DNS e DHCP: Blocklist", icon: "", show: Grid("blocklists"), more: Some(dns::blocklists), post: Some(dns::blocklists_post) },
    Item { path: "/services/dns/leases", title: "Servizi: DNS e DHCP: Lease", icon: "", show: Page, more: Some(dns::leases), post: None },
    Item { path: "/services/ntp", title: "Servizi: Ora di rete", icon: "", show: Page, more: Some(system::ntp), post: None },
    Item { path: "/services/wol", title: "Servizi: Wake on LAN", icon: "", show: Grid("wol"), more: Some(diag::wol), post: Some(diag::wol_post) },
    Item { path: "/services/agent", title: "Servizi: Agente AI", icon: "", show: Page, more: Some(ai::agent), post: Some(ai::agent_post) },
    Item { path: "/services/mcp", title: "Servizi: MCP", icon: "", show: Page, more: Some(ai::mcp), post: None },
    Item { path: "/power/reboot", title: "Alimentazione: Riavvia", icon: "🔋", show: Page, more: Some(system::reboot), post: Some(system::reboot_post) },
    Item { path: "/power/off", title: "Alimentazione: Spegni", icon: "", show: Page, more: Some(system::off), post: Some(system::off_post) },
    Item { path: "/help/docs", title: "Aiuto: Documentazione", icon: "🛟", show: Page, more: Some(help::docs), post: None },
    Item { path: "/help/manual", title: "Aiuto: Manuale", icon: "", show: Page, more: Some(manual::page), post: None },
    Item { path: "/help/support", title: "Aiuto: Supporto commerciale", icon: "", show: Page, more: Some(help::support), post: None },
    Item { path: "/help/missing", title: "Aiuto: Cosa manca", icon: "", show: Page, more: Some(help::missing), post: None },
];

pub const FRAMES: &[Frame] = &[
    Frame { name: "load", title: "Processore e memoria", every: 2, body: monitor::load },
    Frame { name: "opened", title: "Connessioni nuove", every: 5, body: monitor::opened },
    Frame { name: "links", title: "Interfacce", every: 2, body: monitor::links },
    Frame { name: "vpn", title: "Sessioni VPN", every: 5, body: vpn::sessions },
    Frame { name: "messages", title: "Tutti i registri", every: 5, body: monitor::messages_live },
    Frame { name: "suricata", title: "Avvisi di Suricata", every: 5, body: suricata::alerts_live },
    Frame { name: "ports", title: "Porte", every: 2, body: lobby::ports },
    Frame { name: "system", title: "Sistema", every: 10, body: lobby::system },
    Frame { name: "traffic", title: "Traffico", every: 3, body: reporting::traffic_live },
    Frame { name: "log", title: "Registro del firewall", every: 3, body: fwlog::live_rows },
    Frame { name: "alerts", title: "Allarmi", every: 10, body: firewall::alerts },
    Frame { name: "states", title: "Connessioni", every: 5, body: fwlog::states_live },
    Frame { name: "services", title: "Servizi", every: 10, body: system::services_live },
    Frame { name: "gateway", title: "Gateway", every: 10, body: interfaces::gateway_live },
    Frame { name: "wan2", title: "WAN di riserva", every: 5, body: interfaces::wan2_live },
    Frame { name: "ipsec", title: "Tunnel IPsec", every: 5, body: ipsec::status_live },
    Frame { name: "routing", title: "Vicini e rotte imparate", every: 5, body: routing::status_live },
    Frame { name: "agent", title: "Agente", every: 2, body: ai::agent_live },
    Frame { name: "hits", title: "Contatori", every: 5, body: firewall::hits },
];
