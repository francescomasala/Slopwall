# slopwall

_Agentic Firewall with random chaos agent / Done at 40C3_

Un firewall tipo OPNsense su NixOS, sloppato al Congress. Con una piccola percentuale di caos, un agente e una blockchain di cui nessuno aveva bisogno.

**Stato:** la versione Rust non esiste ancora. In `prototype/` c'è la v0 in Python, funzionante, provata solo su reti virtuali. Non è mai stata avviata su un NixOS vero.

- Cosa costruire e come: `CLAUDE.md`
- Provare il prototipo: `sudo prototype/test.sh` (servono python3, nftables, curl, netcat-openbsd)
- Installarlo su NixOS: commenti in `prototype/host.nix`

Non metterlo davanti a niente che ti serva.

![La GUI del prototipo](prototype/gui.png)
