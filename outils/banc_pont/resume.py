"""Médianes par emballage et par pont, et rapports Rust / Python, d'un
fichier écrit par banc.py.

    python3 outils/banc_pont/resume.py outils/banc_pont/banc.jsonl
"""
import json
import statistics
import sys
from collections import defaultdict

ESSAIS = ("montant max", "descendant max", "montant 5 Mo/s")

mesures = defaultdict(list)
with open(sys.argv[1]) as f:
    for ligne in f:
        r = json.loads(ligne)
        mesures[(r["emballage"], r["pont"])].append(r)


def med(rs, cle, sous=None):
    return statistics.median(r[cle][sous] if sous else r[cle] for r in rs)


for emballage in ("mullvad", "ivpn", "proton"):
    print(f"== {emballage}")
    for pont in ("python", "rust"):
        rs = mesures[(emballage, pont)]
        if not rs:
            continue
        print(f"  {pont:6} {len(rs)} tours | démarrage {1000 * med(rs, 'demarrage_s'):.0f} ms"
              f" | rtt {med(rs, 'rtt_ms'):.2f} ms | mémoire {med(rs, 'VmHWM') / 1024:.1f} Mo")
        for e in ESSAIS:
            print(f"    {e:15} {med(rs, e, 'Mo_s'):6.1f} Mo/s  pont {med(rs, e, 'cpu_pont_pct'):4.0f} %"
                  f"  serveur {med(rs, e, 'cpu_serveur_pct'):4.0f} %"
                  f"  {med(rs, e, 'cpu_s_par_Go'):5.1f} s CPU/Go")
    py, rust = mesures[(emballage, "python")], mesures[(emballage, "rust")]
    if py and rust:
        for e in ESSAIS:
            print(f"  CPU/Go Rust / Python, {e} : "
                  f"{med(rust, e, 'cpu_s_par_Go') / med(py, e, 'cpu_s_par_Go'):.2f}")
