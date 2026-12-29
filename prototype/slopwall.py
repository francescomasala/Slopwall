#!/usr/bin/env python3
"""slopwall: nftables firewall with a web GUI on a Unix socket.

  slopwall.py load SETTINGS   load the saved rules (boot, and after the GUI stops)
  slopwall.py gui  SETTINGS   serve the GUI on $RUNTIME_DIRECTORY/gui.sock

There is no login: whoever can open the socket is an admin. Reach it over SSH only.
"""
import ipaddress, json, os, re, socketserver, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATE = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/slopwall")) / "config.json"
SOCK = Path(os.environ.get("RUNTIME_DIRECTORY", "/run/slopwall")) / "gui.sock"
CONFIRM = int(os.environ.get("SLOPWALL_CONFIRM_SECONDS", "60"))
DEFAULT = {"lan_default": "accept", "rules": [], "forwards": []}


# --- config -> nftables ---------------------------------------------------

def one_of(value, allowed, what):
    if value not in allowed:
        raise ValueError(f"{what}: valore non valido")
    return value

def port(value, what):
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise ValueError(f"{what}: la porta deve essere tra 1 e 65535")
    return int(value)

def net(value, what):
    if value in ("", None):
        return ""
    try:
        return str(ipaddress.IPv4Network(str(value).strip(), strict=False)).removesuffix("/32")
    except ValueError:
        raise ValueError(f"{what}: '{value}' non è un IPv4 o una rete tipo 10.0.0.0/24") from None

def clean(cfg):
    """Everything that reaches nft goes through here: rebuild the config from checked values only."""
    if not isinstance(cfg, dict) or not all(isinstance(cfg.get(k), list) for k in ("rules", "forwards")):
        raise ValueError("Configurazione non leggibile")
    if len(cfg["rules"]) + len(cfg["forwards"]) > 500:
        raise ValueError("Troppe regole (massimo 500)")
    out = {"lan_default": one_of(cfg.get("lan_default"), ("accept", "drop"), "Regola finale"), "rules": [], "forwards": []}
    for n, r in enumerate(cfg["rules"], 1):
        w = f"Regola {n}"
        if not isinstance(r, dict):
            raise ValueError(f"{w}: non leggibile")
        proto = one_of(r.get("proto"), ("any", "tcp", "udp", "icmp"), f"{w}, protocollo")
        has_port = r.get("port") not in ("", None)
        if has_port and proto not in ("tcp", "udp"):
            raise ValueError(f"{w}: per indicare una porta scegli TCP o UDP")
        out["rules"].append({
            "on": bool(r.get("on")), "name": str(r.get("name", ""))[:60],
            "action": one_of(r.get("action"), ("accept", "drop"), f"{w}, azione"),
            "src": net(r.get("src"), f"{w}, sorgente"), "dst": net(r.get("dst"), f"{w}, destinazione"),
            "proto": proto, "port": port(r["port"], w) if has_port else ""})
    seen = set()
    for n, f in enumerate(cfg["forwards"], 1):
        w = f"Port forward {n}"
        if not isinstance(f, dict):
            raise ValueError(f"{w}: non leggibile")
        try:
            to = str(ipaddress.IPv4Address(str(f.get("to", "")).strip()))
        except ValueError:
            raise ValueError(f"{w}: indica l'IPv4 del server interno") from None
        row = {"on": bool(f.get("on")), "name": str(f.get("name", ""))[:60],
               "proto": one_of(f.get("proto"), ("tcp", "udp"), f"{w}, protocollo"),
               "port": port(f.get("port"), w), "to": to, "to_port": port(f.get("to_port"), w)}
        if row["on"] and (row["proto"], row["port"]) in seen:
            raise ValueError(f"{w}: {row['proto'].upper()} {row['port']} è già inoltrata")
        if row["on"]:
            seen.add((row["proto"], row["port"]))
        out["forwards"].append(row)
    return out

def render(cfg, s):
    wan, lan, mgmt = (f'"{s[k]}"' for k in ("wan", "lan", "mgmt"))
    rules, dnat = [], []
    for n, r in enumerate(cfg["rules"]):
        if not r["on"]:
            continue
        m = f"iifname {lan} oifname {wan}"
        m += f" ip saddr {r['src']}" if r["src"] else ""
        m += f" ip daddr {r['dst']}" if r["dst"] else ""
        if r["port"]:
            m += f" {r['proto']} dport {r['port']}"
        elif r["proto"] != "any":
            m += f" meta l4proto {r['proto']}"
        rules.append(f'{m} counter {r["action"]} comment "r{n}"')
    for n, f in enumerate(cfg["forwards"]):
        if f["on"]:
            dnat.append(f'iifname {wan} {f["proto"]} dport {f["port"]} counter dnat ip to {f["to"]}:{f["to_port"]} comment "f{n}"')
    nl = "\n    "
    return f"""table inet slopwall
delete table inet slopwall
table inet slopwall {{
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto {{ icmp, ipv6-icmp }} accept
    iifname {mgmt} tcp dport 22 accept
    iifname {lan} meta l4proto {{ tcp, udp }} th dport 53 accept
    iifname {lan} udp dport 67 accept
    iifname {wan} counter comment "wan_drop"
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iifname {wan} oifname {lan} ct status dnat accept
    {nl.join(rules)}
    iifname {lan} oifname {wan} counter {cfg["lan_default"]} comment "default"
    iifname {wan} counter comment "wan_drop"
  }}
  chain prerouting {{
    type nat hook prerouting priority dstnat;
    {nl.join(dnat)}
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat;
    meta nfproto ipv4 iifname {lan} oifname {wan} masquerade
  }}
}}
"""


# --- apply / confirm / roll back ------------------------------------------

lock = threading.RLock()
pending = None  # {"cfg", "until", "timer"} while new rules wait for confirmation

def activate(cfg, s):
    p = subprocess.run(["nft", "-f", "-"], input=render(cfg, s), text=True, capture_output=True)  # atomic: all or nothing
    if p.returncode:
        raise ValueError("nftables ha rifiutato le regole: " + p.stderr.strip()[:300])
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")  # only once the rules are in place

def saved():
    return clean(json.loads(STATE.read_text())) if STATE.exists() else DEFAULT

def load(s):
    try:
        activate(saved(), s)
    except (ValueError, OSError) as e:  # never boot without a firewall
        print(f"saved config unusable, loading the defaults: {e}", file=sys.stderr)
        activate(DEFAULT, s)

def apply(raw, s):
    global pending
    cfg = clean(raw)
    with lock:
        activate(cfg, s)
        if pending:
            pending["timer"].cancel()
        mine = {"cfg": cfg, "until": time.monotonic() + CONFIRM}
        mine["timer"] = threading.Timer(CONFIRM, rollback, (s, mine))
        mine["timer"].daemon = True
        pending = mine
        mine["timer"].start()

def confirm():
    global pending
    with lock:
        if not pending:
            raise ValueError("Tempo scaduto: sono tornate le regole di prima")
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps(pending["cfg"], indent=2))
        os.replace(tmp, STATE)
        pending["timer"].cancel()
        pending = None

def rollback(s, only=None):
    global pending
    with lock:
        if pending and only in (None, pending):
            pending["timer"].cancel()
            pending = None
            load(s)


# --- live status ----------------------------------------------------------

def run_json(*cmd):
    return json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout or "[]")

def status(s):
    ifaces = []
    for i in run_json("ip", "-j", "-s", "addr"):
        if i["ifname"] == "lo":
            continue
        ifaces.append({"name": i["ifname"], "up": i.get("operstate") == "UP",
                       "role": next((k for k in ("wan", "lan", "mgmt") if s[k] == i["ifname"]), ""),
                       "addr": [f'{a["local"]}/{a["prefixlen"]}' for a in i["addr_info"] if a["family"] == "inet"],
                       "rx": i["stats64"]["rx"]["bytes"], "tx": i["stats64"]["tx"]["bytes"]})
    hits = {}
    for x in run_json("nft", "-j", "list", "table", "inet", "slopwall")["nftables"]:
        rule = x.get("rule", {})
        for e in rule.get("expr", []):
            if "comment" in rule and "counter" in e:
                hits[rule["comment"]] = hits.get(rule["comment"], 0) + e["counter"]["packets"]
    leases = []
    try:
        for line in Path(s["leases"]).read_text().splitlines():
            f = line.split()
            if len(f) >= 4 and f[0] != "duid":
                leases.append({"mac": f[1], "ip": f[2], "name": "" if f[3] == "*" else f[3]})
    except OSError:
        pass
    try:
        conns = int(Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text())
    except OSError:
        conns = 0
    with lock:
        cfg = pending["cfg"] if pending else saved()
        left = max(0, round(pending["until"] - time.monotonic())) if pending else None
    return {"config": cfg, "pending": left, "ifaces": ifaces, "hits": hits, "leases": leases, "conns": conns}


# --- HTTP on a Unix socket ------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def address_string(self):
        return "socket"

    def log_message(self, fmt, *args):
        if self.command == "POST":
            super().log_message(fmt, *args)

    def reply(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:")
        self.end_headers()
        self.wfile.write(data)

    def handle_api(self, routes):
        # The browser reaches us at localhost:PORT. Other hosts mean DNS rebinding from a hostile page.
        if (self.headers.get("Host") or "").rsplit(":", 1)[0] not in ("localhost", "127.0.0.1"):
            return self.reply(403, {"error": "Apri la GUI da localhost"})
        if self.path not in routes:
            return self.reply(404, {"error": "Non trovato"})
        try:
            self.reply(200, routes[self.path]() or {"ok": True})
        except ValueError as e:
            self.reply(400, {"error": str(e)})
        except (OSError, subprocess.SubprocessError) as e:
            print(f"{self.path}: {e}", file=sys.stderr)
            self.reply(500, {"error": f"Errore di sistema: {e}"})

    def do_GET(self):
        if self.path == "/":
            return self.reply(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        self.handle_api({"/api/state": lambda: status(self.server.settings)})

    def do_POST(self):
        s = self.server.settings
        # A JSON content type forces a CORS preflight, which we never answer: no cross-site POSTs.
        if self.headers.get("Content-Type") != "application/json":
            return self.reply(415, {"error": "Serve JSON"})
        size = int(self.headers.get("Content-Length") or 0)
        if not 0 <= size <= 1_000_000:
            return self.reply(413, {"error": "Troppo grande"})
        body = self.rfile.read(size)
        self.handle_api({"/api/apply": lambda: apply(json.loads(body), s),
                         "/api/confirm": confirm, "/api/rollback": lambda: rollback(s)})

class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("load", "gui"):
        sys.exit(__doc__)
    s = json.loads(Path(sys.argv[2]).read_text())
    load(s)  # also when the GUI starts, so unconfirmed rules never survive a crash
    if sys.argv[1] == "gui":
        SOCK.unlink(missing_ok=True)
        with Server(str(SOCK), Handler) as server:
            server.settings = s
            server.serve_forever()

if __name__ == "__main__":
    main()
