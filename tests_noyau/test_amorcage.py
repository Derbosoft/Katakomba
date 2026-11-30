"""Image Packer : katakomba-amorcage, lancé pour de vrai (en root, comme au
premier démarrage d'une instance) sur un répertoire d'amorçage temporaire.
La commande katakomba et systemctl sont remplacées par des doublures qui
notent leurs arguments et leur entrée standard : on vérifie ce que le script
leur demande, dans quel ordre, et que les secrets ne passent jamais en
argument (ils seraient visibles dans la liste des processus)."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests_noyau.noyau import DANS_LE_BAC, RAISON

SCRIPT = Path(__file__).resolve().parents[1] / "packer" / "image" / "katakomba-amorcage"

DOUBLURE = """#!{python}
import json, os, sys
entree = "" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read()
with open(os.environ["AMORCAGE_JOURNAL"], "a") as f:
    f.write(json.dumps({{"cmd": os.path.basename(sys.argv[0]), "argv": sys.argv[1:],
                        "stdin": entree}}) + "\\n")
echec = os.environ.get("AMORCAGE_ECHEC")
sys.exit(1 if echec and echec in " ".join(sys.argv[1:]) else 0)
"""

SECRETS = ("ident-1", "mot de passe #1", "ident-2", "mdp2", "1234123412341234",
           "5678567856785678")


@unittest.skipUnless(DANS_LE_BAC and not RAISON, RAISON or "hors du bac")
class AmorcageTest(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for nom in ("katakomba", "systemctl"):
            f = self.bin / nom
            f.write_text(DOUBLURE.format(python=sys.executable))
            f.chmod(0o755)
        self.journal = self.tmp / "journal"
        self.rep = self.tmp / "amorcage"

    def ecrire(self, chemin, contenu):
        f = self.rep / chemin
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(contenu)
        f.chmod(0o644)     # comme déposé sans précaution : le script doit resserrer
        return f

    def remplir(self):
        self.ecrire("fournisseurs/10-proton/nl-1.conf", "[Interface]\n")
        self.ecrire("fournisseurs/10-proton/ch-2.conf", "[Interface]\n")
        self.ecrire("fournisseurs/20-ivpn/ivpn.ovpn", "client\n")
        self.ecrire("fournisseurs/20-ivpn/identifiants",
                    "ident-1\r\nmot de passe #1\r\n\nident-2\nmdp2\n")
        self.ecrire("fournisseurs/20-ivpn/gere", "ivpn   # WireGuard géré aussi\n")
        self.ecrire("fournisseurs/30-mullvad/gere", "mullvad\n")
        self.ecrire("fournisseurs/30-mullvad/numeros", "1234123412341234\n5678567856785678\n")
        self.ecrire("fournisseurs/30-mullvad/pays", "  NL,DE  # proches\n")
        self.ecrire("reglages", "# réglages\nkill-switch on\n\n  lan-share off  # commentaire\n")
        self.ecrire("exclusions", "192.168.1.0/24\nexample.org\n")
        self.ecrire("systeme", "blocage-permanent on\nvsock on 51875\n")

    def lancer(self, echec=None):
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}",
                   AMORCAGE_JOURNAL=str(self.journal))
        if echec:
            env["AMORCAGE_ECHEC"] = echec
        return subprocess.run(["bash", str(SCRIPT), str(self.rep)], env=env,
                              stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=60)

    def appels(self, cmd="katakomba"):
        if not self.journal.exists():
            return []
        lignes = [json.loads(l) for l in self.journal.read_text().splitlines()]
        return [l for l in lignes if l["cmd"] == cmd]

    def test_tout_est_applique_dans_l_ordre(self):
        self.remplir()
        r = self.lancer()
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = str(self.rep)
        attendu = [
            (["fournisseur", "ajouter", f"{rep}/fournisseurs/10-proton/ch-2.conf",
              f"{rep}/fournisseurs/10-proton/nl-1.conf", "--name", "proton"], ""),
            (["fournisseur", "ajouter", f"{rep}/fournisseurs/20-ivpn/ivpn.ovpn",
              "--name", "ivpn", "--stdin"], "ident-1\nmot de passe #1\n"),
            (["compte", "ajouter", "ivpn", "--stdin"], "ident-2\nmdp2\n"),
            (["fournisseur", "wg-auto", "ivpn", "on"], ""),
            (["fournisseur", "managed", "mullvad", "--name", "mullvad", "--stdin"],
             "1234123412341234\n5678567856785678\n"),
            (["fournisseur", "wg-auto", "mullvad", "countries", "NL,DE"], ""),
            (["reglage", "kill-switch", "on", "lan-share", "off"], ""),
            (["exclusion", "ajouter", "192.168.1.0/24"], ""),
            (["exclusion", "ajouter", "example.org"], ""),
            (["blocage-permanent", "on"], ""),
            (["vsock", "on", "51875"], ""),
        ]
        self.assertEqual([(a["argv"], a["stdin"]) for a in self.appels()], attendu)
        self.assertEqual([a["argv"] for a in self.appels("systemctl")],
                         [["restart", "katakomba.service"]])
        self.assertFalse(self.rep.exists(), "le répertoire d'amorçage est resté")

    def test_secrets_jamais_en_argument_ni_au_journal(self):
        self.remplir()
        r = self.lancer()
        self.assertEqual(r.returncode, 0, r.stderr)
        for appel in self.appels():
            for secret in SECRETS:
                self.assertNotIn(secret, " ".join(appel["argv"]))
        for secret in SECRETS:
            self.assertNotIn(secret, r.stdout + r.stderr)

    def test_une_erreur_arrete_et_la_reprise_continue(self):
        self.remplir()
        r = self.lancer(echec="managed")
        self.assertNotEqual(r.returncode, 0)
        # Ce qui est appliqué est effacé ; le reste attend, resserré à root seul.
        self.assertFalse((self.rep / "fournisseurs/10-proton").exists())
        self.assertFalse((self.rep / "fournisseurs/20-ivpn").exists())
        numeros = self.rep / "fournisseurs/30-mullvad/numeros"
        self.assertTrue(numeros.exists())
        self.assertEqual(stat.S_IMODE(numeros.stat().st_mode) & 0o077, 0)
        self.assertEqual(stat.S_IMODE(self.rep.stat().st_mode) & 0o077, 0)
        self.assertTrue((self.rep / "reglages").exists())
        self.assertEqual(self.appels("systemctl"), [], "service relancé malgré l'erreur")
        # Fichier corrigé (ici : l'échec levé), nouveau lancement : il reprend là.
        self.journal.unlink()
        r = self.lancer()
        self.assertEqual(r.returncode, 0, r.stderr)
        premiers = [a["argv"][:2] for a in self.appels()][:2]
        self.assertEqual(premiers, [["fournisseur", "managed"], ["fournisseur", "wg-auto"]])
        self.assertFalse(self.rep.exists())

    def test_systeme_liste_fermee(self):
        self.ecrire("systeme", "provider remove ivpn\n")
        r = self.lancer()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.appels(), [])
        self.assertTrue((self.rep / "systeme").exists())

    def test_fichier_inconnu_laisse_en_place(self):
        self.ecrire("reglages", "kill-switch on\n")
        self.ecrire("notes.txt", "à moi\n")
        r = self.lancer()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("notes.txt", r.stderr)
        self.assertTrue((self.rep / "notes.txt").exists())
        self.assertEqual(self.appels("systemctl"), [])

    def test_fournisseur_sans_rien_d_utilisable(self):
        self.ecrire("fournisseurs/10-vide/lisez-moi", "rien\n")
        r = self.lancer()
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue((self.rep / "fournisseurs/10-vide").exists())

    def test_ovpn_sans_identifiants(self):
        self.ecrire("fournisseurs/10-ivpn/ivpn.ovpn", "client\n")
        r = self.lancer()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.appels(), [])

    def test_identifiants_impairs(self):
        self.ecrire("fournisseurs/10-ivpn/ivpn.ovpn", "client\n")
        self.ecrire("fournisseurs/10-ivpn/identifiants", "ident-1\nmot de passe #1\nident-2\n")
        r = self.lancer()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.appels(), [])

    def test_lien_symbolique_refuse(self):
        cible = self.tmp / "ailleurs"
        cible.mkdir()
        (cible / "reglages").write_text("kill-switch on\n")
        self.rep.symlink_to(cible)
        r = self.lancer()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.appels(), [])
        self.assertTrue((cible / "reglages").exists())

    def test_rien_a_faire(self):
        r = self.lancer()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.appels() + self.appels("systemctl"), [])
