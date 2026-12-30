"""Installs slopwall in QEMU as a person would: the ISO on a USB stick, only the serial console, no Internet, no KVM.
Then starts the disk with legacy BIOS and with UEFI. Usage: iso-test.py ISO UEFI_FIRMWARE, with qemu and openssh in PATH."""
import atexit, os, re, select, subprocess, sys, tempfile, time, urllib.request

iso, uefi = sys.argv[1:3]
tmp = tempfile.mkdtemp()
port = 20000 + os.getpid() % 10000 * 2  # two runs side by side
password = "nonelapasswordvera"
began = time.time()


def note(text):
    print(f"\n=== {time.time() - began:5.0f} s  {text}", flush=True)


class Machine:
    def __init__(self, *args):
        command = "qemu-system-x86_64 -accel tcg,thread=multi -cpu Nehalem -machine q35 -smp 4 -m 3072 -display none -serial stdio -monitor none -no-reboot".split()
        command += ["-drive", f"file={tmp}/disk,if=none,id=ssd,format=qcow2,cache=unsafe", "-device", "ide-hd,drive=ssd,serial=SSD404,model=Discobolo,bootindex=2"]
        mgmt = f"user,restrict=on,net=192.168.99.0/24,host=192.168.99.2,hostfwd=tcp:127.0.0.1:{port}-192.168.99.1:22"
        for n, net in enumerate(["user,restrict=on", "user,restrict=on", mgmt], 1):
            command += ["-netdev", f"{net},id=n{n}", "-device", f"e1000e,netdev=n{n},mac=52:54:00:00:00:0{n}"]
        self.process = subprocess.Popen(command + list(args), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        atexit.register(self.process.kill)
        self.seen = ""

    def expect(self, text, timeout=1800, never=None):
        """Waits for the text and returns what came before it. The rest stays for the next call."""
        end = time.time() + timeout
        while text not in self.seen:
            assert time.time() < end, f"no {text!r} in {timeout} s"
            assert not never or never not in self.seen, f"{never!r} instead of {text!r}"
            if select.select([self.process.stdout], [], [], 5)[0]:
                chunk = os.read(self.process.stdout.fileno(), 65536)
                assert chunk, f"the machine is off, and never said {text!r}"
                chunk = chunk.decode(errors="replace").replace("\r", "")
                sys.stdout.write(chunk); sys.stdout.flush()
                self.seen = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b\[[0-9;?]*[A-Za-z]", "", self.seen + chunk)
        before, self.seen = self.seen.split(text, 1)
        return before

    def type(self, text):
        self.process.stdin.write(text.encode() + b"\n"); self.process.stdin.flush()

    def answer(self, question, *answers):
        for text in answers:
            self.expect(question); self.expect(": "); self.type(text)

    def off(self):
        self.process.wait(600)

    def login(self):
        self.expect("login: "); self.type("admin"); self.expect("Password: "); self.type(password); self.expect("$ ")

    def run(self, command):
        self.type(command + "; echo fine:$?"); output = self.expect("fine:0"); self.expect("$ "); return output


subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", f"{tmp}/disk", "20G"], check=True)
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", 'chi "legge" ${questo}', "-f", f"{tmp}/key"], check=True)
key = open(f"{tmp}/key.pub").read().strip()

m = Machine("-drive", f"file={iso},if=none,id=stick,format=raw,readonly=on", "-device", "qemu-xhci", "-device", "usb-storage,drive=stick,bootindex=1")
m.expect("$ ")
note("the ISO is up, on the serial console, with the first entry of the menu")
m.run("! systemctl is-active sshd; ! ss -Hltn | grep .")
m.type("slopwall-installa")
while (table := m.expect("WAN, verso Internet")).count("collegato") < 3:  # the emulated cards take their time to see the cable
    time.sleep(3); m.type("")
wan, lan, mgmt = (re.search(rf"(\S+) +52:54:00:00:00:0{n} +collegato", table)[1] for n in (1, 2, 3))
m.type("eth99")
m.answer("WAN, verso Internet", "", wan)
m.answer("LAN, la tua rete", wan, lan)
m.answer("MGMT, l'unica", mgmt)
m.answer("slopwall sulla LAN", "192.168.10.0/24", "300.1.1.1/24", "10.40.3.1/24")
m.answer("Primo indirizzo", "10.40.4.1", "")
m.answer("Ultimo indirizzo", "10.40.3.99", "")
m.answer("slopwall su MGMT", "10.40.3.9/24", "")
m.answer("Chiave SSH", "ssh-ed25519 AAAAboh", key[:60], key)
m.answer("Password di admin", "corta", password); m.answer("Di nuovo", "diversa"); m.answer("Password di admin", password); m.answer("Di nuovo", password)
disks = m.expect("Nome del disco")
assert "Discobolo" in disks and "20G" in disks and "QEMU" not in disks, "the SSD is in the list, the stick is not"
m.type("sdz"); m.answer("Nome del disco", re.search(r"(\S+) +20G", disks)[1])
m.answer("scrivi di nuovo", "si"); m.expect("Non ho toccato nessun disco"); m.expect("$ ")
note("a wrong name at the last question erases nothing")
m.run("[ -z \"$(lsblk -no FSTYPE /dev/disk/by-id/ata-*SSD404)\" ]")

disk = re.search(r"(\S+) +20G", disks)[1]
m.run(f"sudo sh -ec 'parted -s /dev/{disk} mklabel gpt mkpart old 1MiB 100%; udevadm settle; vgcreate -qy old /dev/{disk}1; lvcreate -qy -L 1G -n root old; udevadm settle'")
note("the disk now holds an LVM volume in use, as the installer of another distribution leaves it")
m.type("slopwall-installa")
for question, text in {"WAN, verso": wan, "LAN, la": lan, "MGMT, l'unica": mgmt, "sulla LAN": "10.40.3.1/24", "Primo": "", "Ultimo": "", "su MGMT": "", "Chiave": key, "Password di": password, "Di nuovo": password, "Nome del disco": disk, "scrivi di nuovo": disk}.items():
    m.answer(question, text)
note("installing")
m.expect("Fatto. Togli la chiavetta", timeout=5400, never="Installazione interrotta"); m.expect("$ ")
note("installed")
m.type("sudo reboot"); m.off()

for name, firmware in {"legacy BIOS": [], "UEFI": ["-bios", uefi]}.items():
    m = Machine(*firmware)
    m.login()
    note(f"{name}: started from the disk, admin is in from the console")
    m.run("systemctl is-active slopwall-load slopwall-gui sshd")
    m.run(f"until ip -br addr show {lan} | grep -F 10.40.3.1/24; do sleep 2; done")  # without KVM the login comes before the cards
    m.run("systemctl is-system-running --wait >/dev/null; ! systemctl --failed --no-legend --plain | grep .")
    ssh = subprocess.Popen(f"ssh -N -i {tmp}/key -p {port} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=60 -o ExitOnForwardFailure=yes -L {port + 1}:/run/slopwall/gui.sock admin@127.0.0.1".split())
    for attempt in range(60):
        try:
            page = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://localhost:{port + 1}/", timeout=60).read().decode()
            break
        except OSError:
            assert ssh.poll() is None, "SSH with the key does not work"
            time.sleep(3)
    ssh.kill()
    assert "slopwall" in page
    note(f"{name}: slopwall-load and slopwall-gui active, nothing failed, the GUI answers over SSH with the key")
    m.type("sudo poweroff"); m.expect("password for admin: "); m.type(password); m.off()
note("all passed")
