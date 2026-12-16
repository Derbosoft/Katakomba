"""Banc du pont : pont_wg.py contre pont-wg (Rust), sans Tor ni compte.

Vrai WireGuard noyau des deux côtés, le pont entre les deux, un faux
fournisseur rapide (serveur.py) dans un second espace réseau.  Pour chaque
emballage et chaque pont : débit maximal montant et descendant (iperf3,
TCP dans le tunnel), puis CPU à 5 Mo/s (un débit de Tor élevé), mémoire,
démarrage, latence à vide.

    NS_HOTE=$(readlink /proc/self/ns/net) \
        unshare -rnm python3 outils/banc_pont/banc.py "$PWD" BINAIRE sortie.jsonl [TOURS]
    python3 outils/banc_pont/resume.py sortie.jsonl

Sans root : espaces utilisateur et réseau (unshare -rnm).  Il faut wg,
iperf3 et python3-cryptography.  Résultats du 2026-12-16 : banc.jsonl,
BENCHMARKS.md.
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time

RACINE, BINAIRE, SORTIE = sys.argv[1:4]
TOURS = int(sys.argv[4]) if len(sys.argv) > 4 else 3
UUID = "27de860d-5601-412d-8b71-baa048a94b98"
TICK = os.sysconf("SC_CLK_TCK")
PONTS = {"python": [sys.executable, "-I", f"{RACINE}/pont_wg.py"], "rust": [BINAIRE]}
OPTIONS = {
    "mullvad": [],
    "proton": [],
    "ivpn": ["--cible", "95.211.198.167:15351", "--uuid", UUID],
}
ESSAIS = {
    "montant max": ["-t", "8"],
    "descendant max": ["-t", "8", "-R"],
    "montant 5 Mo/s": ["-t", "8", "-b", "40M"],
}


def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"{cmd} : {r.stderr.strip()}")
    return r.stdout


def cpu(pid):
    with open(f"/proc/{pid}/stat") as f:
        champs = f.read().rsplit(")", 1)[1].split()
    return (int(champs[11]) + int(champs[12])) / TICK


def memoire(pid):
    d = {}
    with open(f"/proc/{pid}/status") as f:
        for ligne in f:
            if ligne.startswith(("VmRSS", "VmHWM")):
                k, v = ligne.split(":")
                d[k] = int(v.split()[0])
    return d


assert os.readlink("/proc/self/ns/net") != os.environ.get("NS_HOTE"), "pas isolé"
B = subprocess.Popen(["unshare", "-n", "sleep", "7200"])
for _ in range(200):
    if os.readlink(f"/proc/{B.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
        break
    time.sleep(0.01)
NSB = ["nsenter", "-t", str(B.pid), "-n"]


def dans_b(cmd):
    return sh(f"nsenter -t {B.pid} -n sh -c '{cmd}'")


# Profil AppArmor de wg (Ubuntu) : il ne lit ses clés que dans
# /etc/wireguard.  Espace de montage propre (unshare -m) : un tmpfs à soi.
sh("mount -t tmpfs -o mode=700 none /etc/wireguard")
tmp = "/etc/wireguard"
cles = {}
for c in "ab":
    priv = sh("wg genkey").strip()
    open(f"{tmp}/{c}", "w").write(priv + "\n")
    cles[c] = sh(f"echo {priv} | wg pubkey").strip()

sh("ip link set lo up")
sh(f"ip link add veth0 type veth peer name veth0 netns {B.pid}")
sh("ip addr add 192.168.77.1/24 dev veth0 && ip link set veth0 up")
dans_b("ip link set lo up && ip addr add 192.168.77.2/24 dev veth0 && ip link set veth0 up")
dans_b(f"ip link add wg-b type wireguard && wg set wg-b listen-port 51820 private-key {tmp}/b "
       f"peer {cles['a']} allowed-ips 10.9.0.1/32 && ip addr add 10.9.0.2/24 dev wg-b "
       f"&& ip link set wg-b mtu 1320 up")
sh(f"ip link add wg-a type wireguard && wg set wg-a listen-port 51820 private-key {tmp}/a "
   f"peer {cles['b']} allowed-ips 10.9.0.2/32 endpoint 127.0.0.1:51871 "
   f"&& ip addr add 10.9.0.1/24 dev wg-a && ip link set wg-a mtu 1320 up")
iperf = subprocess.Popen(NSB + ["iperf3", "-s", "-B", "10.9.0.2"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.5)

sortie = open(SORTIE, "a")


def lancer_pont(genre, emballage):
    t0 = time.monotonic()
    p = subprocess.Popen(PONTS[genre] + ["--emballage", emballage, "--serveur", "192.168.77.2:443",
                                         "--socks", "aucun", "--ecoute", "127.0.0.1:51871",
                                         "--wireguard", "51820"] + OPTIONS[emballage],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for ligne in p.stdout:
        if "Écoute UDP" in ligne:
            break
    demarrage = time.monotonic() - t0
    # Le reste du journal : lu en fond, pour ne pas bloquer le pont.
    journal = []
    threading.Thread(target=lambda: journal.extend(p.stdout), daemon=True).start()
    return p, demarrage, journal


def tunnel_pret():
    for _ in range(60):
        if subprocess.run(["ping", "-c1", "-W1", "10.9.0.2"], capture_output=True).returncode == 0:
            return True
    return False


for emballage in ("mullvad", "ivpn", "proton"):
    serveur = subprocess.Popen(NSB + [sys.executable, "-I",
                                      os.path.join(os.path.dirname(__file__), "serveur.py"),
                                      RACINE, emballage, UUID],
                               stdout=subprocess.PIPE, text=True)
    assert serveur.stdout.readline().strip() == "prêt"
    for tour in range(TOURS):
        ordre = ["python", "rust"] if tour % 2 == 0 else ["rust", "python"]
        for genre in ordre:
            pont, demarrage, journal = lancer_pont(genre, emballage)
            assert tunnel_pret(), f"{emballage}/{genre} : pas de tunnel ({journal})"
            ping = subprocess.run(["ping", "-c", "20", "-i", "0.1", "-q", "10.9.0.2"],
                                  capture_output=True, text=True).stdout
            rtt = float(ping.rsplit("=", 1)[1].split("/")[1])
            r = {"emballage": emballage, "pont": genre, "tour": tour,
                 "demarrage_s": round(demarrage, 3), "rtt_ms": rtt}
            for nom, args in ESSAIS.items():
                c0, s0 = cpu(pont.pid), cpu(serveur.pid)
                j = json.loads(subprocess.run(["iperf3", "-c", "10.9.0.2", "-J"] + args,
                                              capture_output=True, text=True).stdout)
                c1, s1 = cpu(pont.pid), cpu(serveur.pid)
                debit = j["end"]["sum_received"]["bytes"] / j["end"]["sum_received"]["seconds"]
                duree = j["end"]["sum_received"]["seconds"]
                r[nom] = {"Mo_s": round(debit / 1e6, 2),
                          "cpu_pont_pct": round(100 * (c1 - c0) / duree, 1),
                          "cpu_serveur_pct": round(100 * (s1 - s0) / duree, 1),
                          "cpu_s_par_Go": round((c1 - c0) / (debit * duree / 1e9), 2),
                          "retrans": j["end"].get("sum_sent", {}).get("retransmits")}
            r.update(memoire(pont.pid))
            pont.send_signal(signal.SIGTERM)
            pont.wait(5)
            sortie.write(json.dumps(r, ensure_ascii=False) + "\n")
            sortie.flush()
            print(emballage, genre, tour, {k: (v["Mo_s"], v["cpu_pont_pct"]) if isinstance(v, dict)
                                           else v for k, v in r.items()
                                           if k not in ("emballage", "pont", "tour")}, flush=True)
    serveur.kill()

iperf.kill()
B.kill()
print("fini")
