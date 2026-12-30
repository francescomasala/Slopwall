# The packet tracer against the kernel: random configs and packets, the answer of the page and where the packet really goes.
# Longer, or something else: TRACER_CONFIGS=200 TRACER_PACKETS=40 TRACER_SEED=7 ./test.sh tracer
T=/firewall/diag/tracer
ask() { code -G "$U$T" "$@" >/dev/null; grep -o 'id="esito" value="[^"]*' "$tmp/out" | cut -d'"' -f4; }
export SLOPWALL_CHAOS_MAX=100 SLOPWALL_CONFIRM_SECONDS=900
for x in d:4 2:5; do
  ip link add "f${x%:*}" netns "$f" type veth peer name "e${x%:*}" netns "$w"
  ip -n "$f" link set "f${x%:*}" up; ip -n "$w" link set "e${x%:*}" up
done
ip -n "$f" addr add 10.95.0.1/24 dev f2
ip -n "$f" route add default via 10.91.0.2 dev fw; ip -n "$f" route add default via 10.95.0.2 dev f2 metric 2048
# To nftables and to the routes a VLAN is a name with a dot. Not every kernel that runs this has the real ones.
ip link add fl.20 netns "$f" type veth peer name e0.20 netns "$l"; ip -n "$f" link set fl.20 up; ip -n "$l" link set e0.20 up
wireguard; xfrm force
P0=psk-0123456789abcdef0123456789abcdef; mkdir -m 700 "$tmp/ipsec-keys"; printf %s 'Segreto-{40C3}#%' > "$tmp/ipsec-keys/$P0"
gui

LAN=(-d iface=lan -d proto=tcp -d src=10.92.0.2 -d sport=40000)
apply "${C/\"chaos\":0/\"chaos\":1}"
is "a rule blocks, unless the dice" "$(ask "${LAN[@]}" -d dst=10.91.0.2 -d dport=443)" "1 fw 10.91.0.1 10.91.0.2 443 r0"
has "chaos is a number, not a promise" "$(cat "$tmp/out")" "1 volta su 100"
has "the reason names the rule and leads to its row" "$(cat "$tmp/out")" 'href="/firewall/rules#r0"'
is "a port forward" "$(ask -d iface=wan -d proto=tcp -d src=8.8.8.8 -d sport=40000 -d dst=10.91.0.1 -d dport=8080)" "99 fl 8.8.8.8 10.92.0.2 80 forwarded"
api propose "${J[@]}" -d '{"chaos":0,"rules":[]}' >/dev/null
is "the draft has its own answer" "$(ask "${LAN[@]}" -d dst=10.91.0.2 -d dport=443 -d rules=draft)" "100 fw 10.91.0.1 10.91.0.2 443 default"
is "and the running rules theirs" "$(ask "${LAN[@]}" -d dst=10.91.0.2 -d dport=443 -d rules=running)" "1 fw 10.91.0.1 10.91.0.2 443 r0"
for x in "src=1.1.1.1 drop" "dst=<b>x</b>" "dport=0" "iface=lo" "proto=arp" "mac=;id" "rules=altre" "dst=10.92.0.255" "dst=224.0.0.1"; do
  is "refused: $x" "$(ask --data-urlencode "$x" "${LAN[@]}" -d dst=10.91.0.2 -d dport=443)" "" # the first of two counts
done
hasnt "what was typed is escaped" "$(ask -d iface=lan --data-urlencode 'src=<b>x</b>'; cat "$tmp/out")" "<b>x</b>"
apply '{"chaos":0,"aliases":[{"name":"tv","kind":"mac","content":"02:00:00:00:00:01"}],"rules":[{"action":"drop","src":"tv"}]}'
is "a MAC the firewall does not know is no answer" "$(ask "${LAN[@]/10.92.0.2/10.92.0.66}" -d dst=10.91.0.2 -d dport=80)" ""
has "and it asks for it" "$(cat "$tmp/out")" "scrivilo nel campo MAC"
can "$l" 10.91.0.2 80 || true
is "a MAC that it has seen" "$(ask "${LAN[@]}" -d dst=10.91.0.2 -d dport=80)" "100 fw 10.91.0.1 10.91.0.2 80 default"
is "a MAC that was typed" "$(ask "${LAN[@]}" -d dst=10.91.0.2 -d dport=80 -d mac=02-00-00-00-00-01)" "0 fw 10.91.0.1 10.91.0.2 80 r0"

# The other end of a tunnel, on the firewall itself: there nothing can come between the two.
private=$(wg genkey); PEER="{\"wg\":\"casa\",\"key\":\"$(wg pubkey <<<"$private")\",\"ips\":\"10.40.3.2\n192.168.50.0/24\"}"
apply "{\"chaos\":0,\"wg\":[{\"name\":\"casa\"}],\"peers\":[$PEER]}"
ip netns exec "$f" ip link add dev "wgt$$" type wireguard
printf '[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 1\n' "$private" "$(wg pubkey < "$tmp/wg/casa.key")" | ip netns exec "$f" wg setconf "wgt$$" /dev/stdin
ip -n "$f" link set "wgt$$" up
is "a tunnel leads only to its peers" "$(ask "${LAN[@]}" -d dst=10.40.3.9 -d dport=80)" "0 wg-casa 10.92.0.2 10.40.3.9 80 inside_drop"
apply "{\"chaos\":0,\"wg\":[{\"name\":\"casa\"}],\"peers\":[$PEER],\"rules\":[{\"action\":\"accept\",\"dst\":\"10.40.3.0/24\"}]}"
is "also when a rule opens the way" "$(ask "${LAN[@]}" -d dst=10.40.3.9 -d dport=80)" "0 wg-casa 10.92.0.2 10.40.3.9 80 r0"
has "and the page says who drops it" "$(cat "$tmp/out")" "nessun peer ha l'indirizzo"
is "a peer gets it" "$(ask "${LAN[@]}" -d dst=10.40.3.2 -d dport=80)" "100 wg-casa 10.92.0.2 10.40.3.2 80 r0"
ask -d iface=casa -d proto=tcp -d src=10.40.3.9 -d sport=1 -d dst=10.91.0.2 -d dport=80 >/dev/null
has "a sender that is no peer never comes out of the tunnel" "$(cat "$tmp/out")" "nessun peer può avere l'indirizzo"
for _ in $(seq 50); do [ "$(ip netns exec "$f" wg show wg-casa latest-handshakes | cut -f2)" = 0 ] || break; sleep .1; done

# Where a packet really goes: another table notes what is left after our filter and our NAT, by the number in the IP header.
ip netns exec "$f" nft -f - <<N
table inet probe {
  set seen { typeof ip id; size 65535; flags dynamic; }
  set here { typeof ip id . ip saddr . ip daddr; size 65535; flags dynamic; }
  set out { typeof ip id . oifname . ip saddr . ip daddr; size 65535; flags dynamic; }
  set port { typeof ip id . th dport; size 65535; flags dynamic; }
  set tunnel { typeof ip id; size 65535; flags dynamic; }
  chain other { type filter hook prerouting priority -500; iifname "wgt$$" add @tunnel { ip id } drop; }
  chain pre { type filter hook prerouting priority -500; iifname { "fw", "f2", "fl", "fd", "fm", "fl.20", "wg-casa", "xf-torino" } jump ours; }
  # The kernel of this machine talks too, and that would move the counters. Ours have a class of their own.
  chain ours { meta nfproto ipv6 drop; ip dscp != 10 drop; add @seen { ip id }; }
  chain in { type filter hook input priority 300; iifname { "fw", "f2", "fl", "fd", "fm", "fl.20", "wg-casa", "xf-torino" } add @here { ip id . ip saddr . ip daddr } jump ports; }
  chain post { type filter hook postrouting priority 300; iifname { "fw", "f2", "fl", "fd", "fm", "fl.20", "wg-casa", "xf-torino" } add @out { ip id . oifname . ip saddr . ip daddr } jump ports; }
  chain ports { meta l4proto { tcp, udp } add @port { ip id . th dport }; }
}
N
# Nobody answers: an answer would open connections that the page knows nothing about.
for n in "$w" "$l" "$m"; do printf 'table inet mute { chain o { type filter hook output priority 0; policy drop; }; }\n' | ip netns exec "$n" nft -f -; done
cat > "$tmp/tracer.py" <<'P'
import collections, concurrent.futures, ctypes, fcntl, http.client, ipaddress, json, os, random, re, socket, struct, subprocess, sys, time, urllib.parse
tmp, F, W, L, M, tunnel, peer, psk = sys.argv[1:9]
configs, packets, seed = (int(os.environ.get(k, d)) for k, d in (("TRACER_CONFIGS", 20), ("TRACER_PACKETS", 40), ("TRACER_SEED", 40)))
R = random.Random(seed)
libc = ctypes.CDLL(None, use_errno=True)

def sock(ns, dev):
    home = os.open("/proc/self/ns/net", os.O_RDONLY); there = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    assert libc.setns(there, 0) == 0
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((dev, 0x800))
    assert libc.setns(home, 0) == 0
    return s
def fw(*cmd, text=None): return subprocess.run(["ip", "netns", "exec", F, *cmd], input=text, capture_output=True, text=True)
macs = {i["ifname"]: i.get("address", "") for i in json.loads(fw("ip", "-j", "link").stdout)}
raw = lambda mac: bytes.fromhex(mac.replace(":", ""))
socks = {"wan": (sock(W, "e0"), "fw"), "wan 2": (sock(W, "e2"), "f2"), "lan": (sock(L, "e0"), "fl"), "dmz": (sock(W, "ed"), "fd"), "vlan": (sock(L, "e0.20"), "fl.20"), "casa": (sock(F, tunnel), None), "mgmt": (sock(M, "e0"), "fm")}

class Site:
    """What comes out of the IPsec tunnel: it is a TUN interface here, and this is the program behind it."""
    def __init__(self):
        home = os.open("/proc/self/ns/net", os.O_RDONLY); there = os.open(f"/run/netns/{F}", os.O_RDONLY)
        assert libc.setns(there, 0) == 0
        self.f = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK); fcntl.ioctl(self.f, 0x400454ca, struct.pack("16sH22x", b"xf-torino", 0x1001))
        assert libc.setns(home, 0) == 0
    def __del__(self): os.close(self.f)
    def send(self, packet): os.write(self.f, packet)

class Unix(http.client.HTTPConnection):
    def connect(self): self.sock = socket.socket(socket.AF_UNIX); self.sock.connect(tmp + "/gui.sock")
def http_(method, path, body=None):
    c = Unix("localhost", timeout=60); c.request(method, path, body, {"Content-Type": "application/json"}); r = c.getresponse(); return r.status, r.read().decode()

MAC = ["02:00:00:00:00:01", "02:00:00:00:00:ab", "02:00:00:00:00:03"]
PORTS = [1, 22, 500, 4500, 23, 53, 67, 80, 81, 443, 445, 2222, 3389, 5000, 8080, 8081, 51820, 65535]
SERVERS = ["10.92.0.2", "10.92.0.9", "10.94.0.2", "172.30.4.4", "10.97.0.2", "192.168.50.7", "10.66.0.7"]
OUTSIDE = ["8.8.8.8", "9.9.9.9", "1.1.1.1", "203.0.114.5", "10.91.0.2", "10.95.0.2"]
CALLER = "9.9.9.10"
OURS = ["10.91.0.1", "10.91.0.10", "10.92.0.1", "10.93.0.1", "10.94.0.1", "10.95.0.1", "10.97.0.1", "10.40.3.1"]
ALIASES = [{"name": "reti", "content": "8.8.8.0/24\n10.92.0.9/25\n1.1.1.1"}, {"name": "server", "content": "\n".join(SERVERS)}, {"name": "porte", "kind": "port", "content": "80\n440-450\n8080"},
    {"name": "alcune", "kind": "port", "content": "22-23\n3389"}, {"name": "tv", "kind": "mac", "content": MAC[0] + "\n" + MAC[1].upper()}]
def some(p, x, other=""): return x if R.random() < p else other
def addr(): return R.choice([""] * 12 + [ "reti", "server", "10.92.0.0/24", "8.8.0.0/16", "10.0.0.0/8", *SERVERS, *OUTSIDE])
def port(): return R.choice(["", "1-60000", "20-9000", "porte", "alcune", "80", "443", "20-90", "53,443,8000-9000"])

def config(day):
    site = R.random() < .6
    nets = some(.7, [{"name": "dmz", "port": "fd", "addr": "10.94.0.1/24", "verdict": R.choice(["accept", "drop"])}], []) + some(.5, [{"name": "vlan", "port": "fl.20", "addr": "10.97.0.1/24", "verdict": R.choice(["accept", "drop"])}], [])
    zones = ["lan", "lan", "lan", "wan", "wan", "any"] + [n["name"] for n in nets] * 2 + ["casa"] + ["torino"] * 2 * site
    rules = []
    for _ in range(R.randrange(0, 9)):
        r = {"iface": R.choice(zones), "action": R.choice(["accept", "drop", "reject"]), "proto": R.choice(["any", "any", "tcp", "udp", "both", "icmp"]), "src": R.choice([addr(), addr(), "tv"]), "dst": R.choice([addr(), addr(), addr(), "firewall"]),
             "on": R.random() < .9, "log": R.random() < .3, "schedule": R.choice(["", "", "", "sempreverde", "altrogiorno"])}
        if r["proto"] in ("tcp", "udp", "both"): r["port"] = port()
        if r["src"] and R.random() < .4: r["src_not"] = True
        if r["dst"] not in ("", "firewall") and R.random() < .4: r["dst_not"] = True
        if r["iface"] == "wan" and r["action"] == "accept" and (not r["dst"] or r.get("dst_not")): r["dst"], r["dst_not"] = R.choice(SERVERS + ["firewall"]), False
        rules.append(r)
    forwards = []
    for p in R.sample(["80", "443", "8080", "5000", "alcune", "2222", "8000-8081"], R.randrange(0, 7)):
        f = {"port": p, "to": R.choice(SERVERS + ["10.91.0.2", "10.92.0.1", "10.40.3.9"]), "proto": R.choice(["tcp", "udp", "both"]), "src": R.choice(["", "", "reti", "5.0.0.0/8"]), "log": R.random() < .2}
        if p.isdigit() and R.random() < .5: f["to_port"] = R.choice([80, 81, 22])
        forwards.append(f)
    outbound = []
    for _ in range(R.randrange(0, 3)):
        o = {"src": R.choice([addr(), "tv"]), "dst": addr(), "proto": R.choice(["any", "tcp", "both"])}
        if o["proto"] != "any": o["port"] = port()
        if R.random() < .3: o["nonat"] = True
        elif R.random() < .5: o["to"] = R.choice(["10.91.0.10", "10.91.0.77"])
        outbound.append(o)
    c = {"chaos": R.choice([0, 0, 100, 50]), "ids": R.choice(["off", "ids", "ips", "ips"]), "lan_default": R.choice(["accept", "accept", "drop"]), "block_bogons": R.random() < .4, "reflection": R.random() < .5,
         "log_default": R.random() < .3, "mss_clamp": R.random() < .3, "trusted": R.choice(["", "", "9.9.9.0/24", "reti"]), "trap_ports": R.choice(["23,445,3389", "alcune"]), "aliases": ALIASES, "networks": nets, "wg": [{"name": "casa", "verdict": R.choice(["accept", "drop"])}], "peers": [json.loads(peer)], "rules": rules, "forwards": forwards, "outbound": outbound,
         "vips": [{"iface": "wan", "addr": "10.91.0.10/32"}, {"iface": "lan", "addr": "10.92.0.200/24"}], "pipes": [{"name": "tubo"}], "shaper": [{"pipe": "tubo", "src": R.choice(["", "tv", "reti"])}], "onetoone": some(.5, [{"ext": "10.91.0.10", "int": R.choice(["10.92.0.2", "10.92.0.9"])}], []),
         "schedules": [{"name": "sempreverde", "days": "mon,tue,wed,thu,fri,sat,sun", "from": "00:00", "to": "23:59"}, {"name": "altrogiorno", "days": day, "from": "00:00", "to": "23:59"}],
         "routes": some(.7, [{"net": "172.30.0.0/16", "via": "10.92.0.7"}], []) + some(.5, [{"net": "203.0.114.0/24", "via": "10.95.0.2"}], []),
         "dns": {"on": False}, "blocklists": [], "rulesets": []}
    if site: c["ipsec"] = [{"name": "torino", "peer": CALLER, "psk": psk, "local": "10.92.0.0/24\n10.94.0.0/24" + R.choice(["", "\n1.1.1.0/24"]), "remote": "10.66.0.0/24\n10.67.0.0/25"}]
    if R.random() < .4: c["wan2"] = {"on": True, "iface": "f2", "probe": "192.0.2.254"}
    return c

used = set()
def within(x):
    """An address that this field of a rule names."""
    return {"reti": "10.92.0.2", "server": R.choice(SERVERS), "8.8.0.0/16": "8.8.8.8"}.get(x, x.replace(".0.0/24", ".0.9").replace(".0/24", ".9").replace("0.0.0/8", "94.0.2") if x and x[0].isdigit() else "")
def aimed(c, zones):
    """A packet for a row: pure chance rarely meets an inverted address or a port forward seen from inside."""
    p = packet([z for z in zones if not z.startswith("wan") and z != "mgmt"])
    if c["forwards"] and R.random() < .5:
        p.update(dst=R.choice(OURS[:3]), proto="tcp", dport=int({"alcune": "22", "8000-8081": "8080"}.get(f := R.choice(c["forwards"])["port"], f)))
    elif rows := [x for x in c["rules"] if x["on"] and x["iface"] != "wan"]:
        x = R.choice([x for x in rows if x.get("src_not") or x.get("dst_not")] or rows)
        p["dst"] = within(x["dst"]) or R.choice(OUTSIDE)
        if x["src"].startswith("10.92") or x["src"] == "reti": p.update(iface="lan", src=within(x["src"]))
        if x["proto"] in ("tcp", "udp", "icmp"): p["proto"] = x["proto"]
    return p
def packet(zones):
    zone = R.choice(zones)
    if zone.startswith("wan"):
        # Never the same one twice: a trap that one packet touches would ban the next.
        while True:
            net = R.choice(["8.8.8.", "9.9.9.", "5.5.5.", "5.5.5.", "10.77.0.", "192.0.2.", "10.92.0.", "10.91.0." if zone == "wan" else "10.95.0.", "240.1.1.", "203.0.114."])
            src = CALLER if R.random() < .1 else net + str(R.randrange(20, 250))
            if src not in used: break
        used.add(src)
    else:
        near = {"lan": "10.92.0.", "dmz": "10.94.0.", "mgmt": "10.93.0.", "vlan": "10.97.0.", "casa": "10.40.3.", "torino": "10.66.0."}[zone]
        src = R.choice([near + str(R.choice([2, 9, 40, 200]))] * 30 + ["172.30.1.1", "8.8.8.8", "10.94.0.5", "127.0.0.1", near + "1", "224.0.0.9"] + ["192.168.50.7"] * 9 * (zone == "casa") + ["10.67.0.5"] * 9 * (zone == "torino"))
    dst = R.choice(OURS * 2 + SERVERS * 2 + OUTSIDE * 5 + ["10.93.0.2", "10.40.3.2", "10.40.3.9", "10.96.0.1", "127.0.0.1"] + ["10.66.0.7", "10.67.0.5", "10.67.0.200"] * 2 if not zone.startswith("wan") else OURS[:2] * 9 + OURS + SERVERS * 3 + ["8.8.8.8", "10.93.0.2"])
    if src == CALLER: return {"iface": zone, "proto": "udp", "src": src, "dst": R.choice(["10.91.0.1", "10.95.0.1"]), "dport": R.choice([500, 4500, 501]), "mac": MAC[2]}
    return {"iface": zone, "proto": R.choice(["tcp", "tcp", "tcp", "udp", "icmp"]), "src": src, "dst": dst, "dport": R.choice(PORTS + [80, 443, 8080, 5000] * 3), "mac": R.choice(MAC)}

number = 0
def send(p):
    """One more of these, with its own port and its own number."""
    global number
    number += 1
    s, dev = socks[p["iface"]]
    ip = lambda proto, n: struct.pack("!BBHHHBBH4s4s", 0x45, 10 << 2, 20 + n, number, 0, 64, proto, 0, socket.inet_aton(p["src"]), socket.inet_aton(p["dst"]))
    def total(b): 
        n = sum(struct.unpack(f"!{len(b) // 2}H", b)); n = (n & 0xffff) + (n >> 16); return ~(n + (n >> 16)) & 0xffff
    sport = 10000 + number
    if p["proto"] == "icmp": proto, body, at = 1, struct.pack("!BBHHH", 8, 0, 0, sport, 1), 2
    elif p["proto"] == "udp": proto, body, at = 17, struct.pack("!HHHH", sport, p["dport"], 8, 0), 6
    else: proto, body, at = 6, struct.pack("!HHIIBBHHH", sport, p["dport"], number, 0, 5 << 4, 2, 64000, 0, 0), 16
    pseudo = b"" if proto == 1 else socket.inet_aton(p["src"]) + socket.inet_aton(p["dst"]) + struct.pack("!HH", proto, len(body))
    body = body[:at] + struct.pack("!H", total(pseudo + body)) + body[at + 2:]
    head = ip(proto, len(body)); head = head[:10] + struct.pack("!H", total(head)) + head[12:]
    s.send((raw(macs[dev]) + raw(p["mac"]) + b"\x08\x00" if dev else b"") + head + body)
    return number

def page(p):
    code, text = http_("GET", "/firewall/diag/tracer?" + urllib.parse.urlencode({**p, "sport": 40000}))
    found = re.search(r'id="esito" value="([^"]*)', text)
    return found[1].split() if found else ["?", re.sub("<[^>]*>", " ", text.split("Traccia non fatta", 1)[-1])[:300]]

def noted(name):
    sets = json.loads(fw("nft", "-j", "list", "set", "inet", "probe", name).stdout)["nftables"]
    return [e["concat"] if isinstance(e, dict) else [e] for x in sets if "set" in x for e in x["set"].get("elem", [])]

cases = wrong = dice = passed = moved = 0; reasons = {}
today = int(time.strftime("%w")); other = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"][(today + 3) % 7]
for turn in range(configs):
    c = config(other); used.clear(); number = 0
    fw("sysctl", "-qw", *(f"net.ipv4.conf.{dev}.rp_filter={R.choice([0, 1, 2])}" for dev in ("fl", "fw")))
    if os.path.exists(tmp + "/noroute"): os.remove(tmp + "/noroute")
    socks.pop("torino", None)
    code, text = http_("POST", "/api/apply", json.dumps(c)); assert code == 200, text
    if "ipsec" in c:
        # Without its route: what is for the other site may not go out in the clear.
        if R.random() < .3: open(tmp + "/noroute", "w").close(); fw("ip", "route", "del", "10.66.0.0/24"); fw("ip", "route", "del", "10.67.0.0/25")
        socks["torino"] = (Site(), None)
    zones = ["lan"] * 4 + ["wan"] * 4 + ["wan 2"] * ("wan2" in c) * 3 + [n["name"] for n in c["networks"]] * 2 + ["casa"] * 2 + ["mgmt"] + ["torino"] * 3 * ("ipsec" in c)
    todo = [aimed(c, zones) if R.random() < .3 else packet(zones) for _ in range(packets)]
    banned = [p["src"] for p in todo if p["iface"].startswith("wan") and R.random() < .15]
    script = "flush set inet slopwall banned\nflush set inet probe seen\nflush set inet probe here\nflush set inet probe out\nflush set inet probe port\nflush set inet probe tunnel\n" + (f"add element inet slopwall banned {{ {', '.join(banned)} }}\n" if banned else "")
    r = fw("nft", "-f", "-", text=script); assert r.returncode == 0, r.stderr
    fw("conntrack", "-F")
    with concurrent.futures.ThreadPoolExecutor(4) as pool: answers = list(pool.map(page, todo))
    # IPsec takes only what is agreed, and the interface that stands in for it takes everything: what would not come out of the tunnel stays at home.
    inside = lambda ip, nets: any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in nets.split())
    agreed = lambda far, near: inside(far, c["ipsec"][0]["remote"]) and inside(near, c["ipsec"][0]["local"])
    # Only a real chance needs many throws.
    ids = [[send(p) for _ in range(0 if p["iface"] == "torino" and not agreed(p["src"], p["dst"]) else 24 if a[0] not in ("0", "100") else 1)] for p, a in zip(todo, answers)]
    # WireGuard itself refuses a sender that is not of the peer.
    known = lambda ip: ip == "10.40.3.2" or ip.startswith("192.168.50.")
    due = {n for p, mine in zip(todo, ids) if p["iface"] != "casa" or known(p["src"]) for n in mine}
    for _ in range(50):
        seen = {e[0] for e in noted("seen")}
        if due <= seen: break
        time.sleep(.1)
    else: sys.exit(f"packets lost on the way in: {len(due - seen)} of {len(due)}")
    # WireGuard had to refuse the rest.
    if odd := [p for p, mine in zip(todo, ids) if set(mine) & (seen - due)]: sys.exit(f"config {turn}, came out of the tunnel: {odd}")
    time.sleep(.2)
    ports = dict(noted("port")); real = {}
    for n, dev, src, dst in noted("out"): real[n] = [dev, src, dst, str(ports.get(n, 0))]
    through = {e[0] for e in noted("tunnel")}
    for n in [n for n, r in real.items() if r[0] == "wg-casa" and n not in through]: del real[n]
    for n in [n for n, r in real.items() if r[0] == "xf-torino" and not agreed(r[2], r[1])]: del real[n]
    for n, src, dst in noted("here"): real[n] = ["firewall", src, dst, str(ports.get(n, 0))]
    if c["chaos"] == 0:
        # And whoever decided, by the counters.
        have = collections.Counter()
        for rule in (x["rule"] for x in json.loads(fw("nft", "-j", "list", "table", "inet", "slopwall").stdout)["nftables"] if "rule" in x):
            name = rule.get("comment", "").replace("scan", "wan_drop")
            for e in rule["expr"]:
                if isinstance(e.get("counter"), dict) and not re.match(r"[fobs]\d", name): have[name] += e["counter"]["packets"]
        want = collections.Counter(a[5] for a in answers if len(a) == 6 and a[5] in have)
        if +have != want: wrong += 1; print(f"config {turn}, who decided: page {want - have}, kernel {have - want}\n  not counted: {[(p, a) for p, a in zip(todo, answers) if len(a) != 6 or a[5] not in have]}\n  {json.dumps(c)}", file=sys.stderr)
    for p, a, mine in zip(todo, answers, ids):
        cases += 1
        went = [real[n] for n in mine if n in real]
        if p["proto"] == "icmp" and len(a) > 4: a[4] = "0"
        good = {"0": not went, "100": len(went) == len(mine)}.get(a[0], a[0] == "50" and 0 < len(went) < len(mine)) and all(x == a[1:5] for x in went)
        dice += a[0] not in ("0", "100"); passed += bool(went); moved += any(x[1:3] != [p["src"], p["dst"]] for x in went)
        why = re.sub(r"\d+$", "", a[5]) if len(a) == 6 else "?"; reasons[why] = reasons.get(why, 0) + 1
        if not good:
            wrong += 1
            if wrong < 6: print(f"config {turn}, {p}\n  page   {a}\n  kernel {len(went)} of {len(mine)}, {went[:1]}\n  {json.dumps({k: v for k, v in c.items() if k not in ('aliases', 'schedules')})}", file=sys.stderr)
print(f"{cases} packets in {configs} configs, {passed} got through ({moved} with another address), {dice} up to the dice, {wrong} disagreements. Decided by: {dict(sorted(reasons.items()))}")
sys.exit(wrong > 0)
P
if said=$(python3 "$tmp/tracer.py" "$tmp" "$f" "$w" "$l" "$m" "wgt$$" "$PEER" "$P0" 2>"$tmp/differences"); then ok "page and kernel agree: $said"; else cat "$tmp/differences"; bad "page and kernel agree: $said"; fi

# Last, because it takes the address of the WAN away.
apply '{"chaos":0}'
ip -n "$f" addr flush dev fw; ip -n "$f" route add 10.91.0.0/24 dev fw
ip netns exec "$f" nft flush set inet probe out; ip netns exec "$f" nft flush chain inet probe ours
is "a WAN without an address borrows one" "$(ask "${LAN[@]}" -d dst=10.91.0.2 -d dport=80)" "100 fw 10.92.0.1 10.91.0.2 80 default"
ip netns exec "$l" nft delete table inet mute; can "$l" 10.91.0.2 80 || true
has "and the kernel does the same" "$(ip netns exec "$f" nft list set inet probe out)" '"fw" . 10.92.0.1 . 10.91.0.2'
