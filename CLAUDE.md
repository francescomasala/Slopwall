# slopwall

Joke firewall with a real engine: OPNsense-style, on NixOS, for old x86 hardware (first target: a Cisco ASA 5525-X, Xeon X3430, 8 GB RAM, probably legacy BIOS, 9600 baud console). The jokes are in the features and the copy. The packet filtering has to work.

UI text and memes in Italian. Code and comments in English.

## State

- `prototype/`: Python v0. Works, 30 end-to-end checks in `prototype/test.sh`. GUI checked in Chrome through an SSH tunnel. The NixOS module evaluates on 26.11 but was never built or booted.
- Rust version: nothing written yet. Port the prototype, keep its behaviour and its tests, then delete `prototype/`.

## What to build

One Rust binary, `slopwall`, with subcommands:

- `load SETTINGS`: load the saved rules at boot, and after the daemon stops.
- `gui SETTINGS`: the daemon. Serves GUI and JSON API on a Unix socket.
- `mcp`: MCP server on stdio. Talks to the daemon over the socket.

Suggested crates: axum (serves on a `UnixListener`), tokio, serde, serde_json, maud, ureq. Nix: `rustPlatform.buildRustPackage` with `cargoLock.lockFile`, so commit `Cargo.lock`.

### 1. Engine
Port `clean`, `render`, `apply`, `confirm`, `rollback`, `load`, `status` from `prototype/slopwall.py`.

### 2. GUI, strictly Rust, no JavaScript
Server-rendered HTML with maud, plain forms, CSP without `script-src`. The draft config lives in the daemon. Every button is a form submit (`do=apply`, `do=add_rule`, `do=up:3`...). Live data (traffic, hits, countdown, alerts) goes in small iframes that refresh themselves, so a refresh never eats what the user is typing.
Look: as sloppy as possible, on purpose. A parody of AI-generated design: purple gradients, sparkles, rocket emoji, fake testimonials, a marquee. Controls must stay readable and usable, and motion must respect `prefers-reduced-motion`.

### 3. Chaos
A percentage, 0 to 5, default 1. For each LAN rule and for the final LAN rule, put this line before the real one, with the opposite verdict:

    <same match> numgen random mod 100 < 1 counter accept comment "chaos"

Forwarded ports may only be dropped by chaos. Known effect: only new connections roll the dice, and a dropped SYN is retried, so a chaos drop is mostly a one second delay, while repeated attempts raise the odds of getting through a block. Say so in the GUI: with chaos above 0 a block is not a guarantee.

### 4. IDS / IPS
nftables only, WAN side. Dynamic sets with timeouts: honeypot ports (23, 445, 3389, 5900, skipping any port the user forwards) and a rate meter on packets that reach closed ports. IDS mode records, IPS mode also bans for an hour. This syntax passes `nft -c`:

    set banned     { type ipv4_addr; flags dynamic,timeout; timeout 1h; size 65536; }
    set scan_meter { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65536; }
    iifname "wan0" ip saddr @banned counter drop
    iifname "wan0" tcp dport { 23, 445 } add @banned { ip saddr } counter drop
    iifname "wan0" update @scan_meter { ip saddr limit rate over 20/minute burst 20 packets } add @banned { ip saddr } counter drop

Check bans after `ct state established,related accept`: source addresses can be spoofed, and otherwise anyone could get 9.9.9.9 banned and kill DNS. Replacing the table empties the sets, so carry the bans over on apply. This does not look inside packets. Do not call it a Suricata replacement.

### 5. MCP
Tools: `get_status`, `get_config`, `propose_config`. Use over SSH:

    claude mcp add slopwall -- ssh admin@192.168.99.1 slopwall mcp

Newline-delimited JSON-RPC. Support both protocol generations (checked against the spec in December 2026):
- 2026-07-28: no handshake. `server/discover` is mandatory. Version arrives in `params._meta["io.modelcontextprotocol/protocolVersion"]`. Every result needs `resultType: "complete"`. `server/discover` and `tools/list` results also need `ttlMs` and `cacheScope`. Unsupported version: error `-32022` with `data: {supported, requested}`.
- 2025-11-25 and older: `initialize`, `notifications/initialized`, `ping`.

Spec: https://modelcontextprotocol.io/specification/2026-07-28

### 6. Agent field
A text box in the GUI. The daemon calls the Claude Messages API with the same three tools as the MCP server, and the result lands in the draft. Key from a file through systemd `LoadCredential`, never in the Nix store, never in the repo. No key: the field says how to add one. Model configurable, default `claude-sonnet-5-6`. Tell the user that the config and LAN device names are sent to the API. Allow a base URL override so tests can use a fake server.

### 7. SlopChain
The stupid blockchain. Every confirmed config becomes a block: index, time, previous hash, SHA-256 of the config, nonce, a random meme. Proof of work: hash starts with `000`. Local file, one node, no coin, no network, no wallet. The GUI shows the last blocks and whether the chain is intact, and can call this "Web3". Mining runs after the config is saved and must never delay or block an apply.

### 8. Memes
Original and absurd, in one `memes.rs`. Drop reasons, ban certificates, agent status, empty states. No existing characters, no lyrics, no real people. Seeds: "Pacchetto respinto: TTL in retrogrado", "La regola 3 ha ventisette anni e vive ancora con i genitori", "Questa connessione è stata vista parlare con un hub".

## Rules that jokes do not override

1. Only a human confirms. MCP and the agent can propose a draft. They get no tool to apply, confirm or roll back. Host names on the LAN are attacker-controlled text that reaches the model.
2. Chaos never touches management SSH, never opens anything from the WAN, and never applies to the ban check.
3. Apply is atomic. Unconfirmed rules roll back after 60 seconds, and after a crash.
4. Never boot without rules: if the saved config is unusable, load the defaults. Enable `ip_forward` only after the rules are in.
5. The GUI has no login, so it listens only on a Unix socket (mode 0770, group wheel) reached through SSH. No TCP port.
6. Forms can be posted cross-site: check `Host` is localhost and `Origin` matches it.
7. Every value is parsed into a typed value before it reaches nft. Never paste user strings into the ruleset.
8. Escape everything shown in the GUI. Device names come from DHCP.

## Testing

Keep `test.sh` style: throwaway network namespaces, real packets. Add checks for:
- chaos at 0 is deterministic; chaos never opens WAN or MGMT, even with a test-only value of 100
- a honeypot hit bans in IPS mode and only records in IDS mode; established traffic from a banned address still works
- MCP answers both protocol generations and offers no apply tool
- the agent works against a fake API server and cannot apply
- editing any old block breaks the chain check

Then build the NixOS module for real and boot it in a VM (`nixos-rebuild build-vm`) before touching hardware.

## Order

Engine with tests, GUI, chaos, IDS/IPS, MCP, agent, SlopChain. Commit after each one.
