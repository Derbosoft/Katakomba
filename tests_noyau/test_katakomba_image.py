"""Paquet katakomba-image : la commande katakomba-image, lancée pour de vrai
comme une fois installée (recette et paquet embarqué dans un dossier
« partagé »), avec des doublures de packer et de qemu qui notent ce qu'on leur
demande.  Aucune vraie construction : Packer n'est pas installé ici."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests_noyau.noyau import DANS_LE_BAC, RAISON

PACKER = Path(__file__).resolve().parents[1] / "packer"

DOUBLURE = """#!{python}
import json, os, sys
with open(os.environ["IMAGE_JOURNAL"], "a") as f:
    f.write(json.dumps({{"cmd": os.path.basename(sys.argv[0]), "argv": sys.argv[1:],
                        "cache": os.environ.get("PACKER_CACHE_DIR", ""),
                        "recette": os.path.isfile(sys.argv[-1] + "/katakomba.pkr.hcl")
                                   if len(sys.argv) > 1 else False}}) + "\\n")
sys.exit(int(os.environ.get("PACKER_CODE", "0")))
"""


@unittest.skipUnless(DANS_LE_BAC and not RAISON, RAISON or "hors du bac")
class KatakombaImageTest(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        # Comme installé : /usr/bin/katakomba-image et /usr/share/katakomba-image.
        self.partage = self.tmp / "partage"
        recette = self.partage / "recette"
        shutil.copytree(PACKER, recette, ignore=shutil.ignore_patterns(
            "README*.md", "katakomba-image", "sortie"))
        (self.partage / "katakomba-headless_9.8.7_all.deb").write_bytes(b"!<arch>\n")
        self.usr_bin = self.tmp / "usr-bin"
        self.usr_bin.mkdir()
        shutil.copy(PACKER / "katakomba-image", self.usr_bin / "katakomba-image")
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for nom in ("packer", "qemu-system-x86_64", "qemu-img"):
            f = self.bin / nom
            f.write_text(DOUBLURE.format(python=sys.executable))
            f.chmod(0o755)
        self.journal = self.tmp / "journal"
        self.cwd = self.tmp / "ici"
        self.cwd.mkdir()

    def lancer(self, *args, outils=True, depot=False, **env_en_plus):
        chemin = f"{self.bin}:{os.environ['PATH']}" if outils else "/usr/bin:/bin"
        env = dict(os.environ, PATH=chemin, IMAGE_JOURNAL=str(self.journal),
                   KATAKOMBA_IMAGE_PARTAGE=str(self.partage),
                   XDG_CACHE_HOME=str(self.tmp / "cache"), **env_en_plus)
        env.pop("PACKER_CACHE_DIR", None)
        commande = PACKER / "katakomba-image" if depot else self.usr_bin / "katakomba-image"
        return subprocess.run(["bash", str(commande), *args], env=env, cwd=self.cwd,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=60)

    def appels(self):
        if not self.journal.exists():
            return []
        return [json.loads(l) for l in self.journal.read_text().splitlines()
                if json.loads(l)["cmd"] == "packer"]

    @staticmethod
    def variables(argv):
        return {argv[i + 1].split("=", 1)[0]: argv[i + 1].split("=", 1)[1]
                for i, a in enumerate(argv) if a == "-var"}

    def test_construction_depuis_le_paquet(self):
        r = self.lancer("construire", "ubuntu2404", "passerelle")
        self.assertEqual(r.returncode, 0, r.stderr)
        init, build = self.appels()
        self.assertEqual(init["argv"][0], "init")
        self.assertEqual(build["argv"][0], "build")
        # Une copie de la recette, pas le dossier du paquet (non modifiable).
        copie = build["argv"][-1]
        self.assertTrue(build["recette"])
        self.assertNotIn(str(self.partage), copie)
        self.assertEqual(init["argv"][-1], copie)
        self.assertFalse(Path(copie).exists(), "copie de travail laissée derrière")
        self.assertIn(f"-var-file={copie}/distributions/ubuntu2404.pkrvars.hcl", build["argv"])
        self.assertEqual(self.variables(build["argv"]), {
            "mode": "passerelle",
            "dossier_sortie": str(self.cwd),
            "katakomba_deb": str(self.partage / "katakomba-headless_9.8.7_all.deb"),
            "version_katakomba": "9.8.7",
        })
        # Images de base gardées d'une construction à l'autre.
        self.assertEqual(build["cache"], str(self.tmp / "cache" / "katakomba-image"))

    def test_mode_serveur_par_defaut_et_options(self):
        sortie = self.tmp / "images"
        r = self.lancer("construire", "debian13", "--sortie", str(sortie), "--", "-force")
        self.assertEqual(r.returncode, 0, r.stderr)
        build = self.appels()[1]["argv"]
        self.assertEqual(self.variables(build)["mode"], "serveur")
        self.assertEqual(self.variables(build)["dossier_sortie"], str(sortie))
        self.assertTrue(sortie.is_dir())
        self.assertEqual(build[-2], "-force", "options de packer non transmises")

    def test_depuis_le_depot(self):
        """Lancée depuis packer/ : la recette du dépôt, sur place, et le
        paquet construit depuis le code (ni katakomba_deb ni version)."""
        r = self.lancer("construire", "debian13", depot=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        build = self.appels()[1]["argv"]
        self.assertEqual(build[-1], str(PACKER))
        self.assertNotIn("katakomba_deb", self.variables(build))
        self.assertNotIn("version_katakomba", self.variables(build))

    def test_refus(self):
        for args, attendu in ((("construire", "fedora"), "distribution inconnue"),
                              (("construire", "../../etc/x"), "distribution inconnue"),
                              (("construire", "debian13", "routeur"), "mode inconnu"),
                              (("construire", "debian13", "--rapide"), "option inconnue"),
                              (("construire",), "distribution manquante")):
            r = self.lancer(*args)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn(attendu, r.stderr, args)
        self.assertEqual(self.appels(), [])

    def test_sans_packer_message_clair(self):
        if shutil.which("packer", path="/usr/bin:/bin"):
            self.skipTest("Packer installé sur cette machine (runners GitHub)")
        r = self.lancer("construire", "debian13", outils=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Packer introuvable", r.stderr)
        self.assertIn("developer.hashicorp.com/packer/install", r.stderr)

    def test_echec_de_packer_remonte_et_nettoie(self):
        r = self.lancer("construire", "debian13", PACKER_CODE="1")
        self.assertNotEqual(r.returncode, 0)
        copie = self.appels()[0]["argv"][-1]
        self.assertFalse(Path(copie).exists())

    def test_paquet_embarque_manquant(self):
        (self.partage / "katakomba-headless_9.8.7_all.deb").unlink()
        r = self.lancer("construire", "debian13")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("katakomba-headless embarqué introuvable", r.stderr)

    def test_distributions_et_version(self):
        r = self.lancer("distributions")
        self.assertEqual(r.stdout.split(), ["debian13", "ubuntu2404", "ubuntu2604"])
        self.assertEqual(self.lancer("version").stdout.strip(), "9.8.7")

    def test_exemples(self):
        dest = self.tmp / "mes-exemples"
        r = self.lancer("exemples", str(dest))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((dest / "serveur" / "user-data").is_file())
        self.assertTrue((dest / "passerelle" / "network-config").is_file())
        r = self.lancer("exemples", str(dest))
        self.assertNotEqual(r.returncode, 0, "exemples écrits par-dessus un dossier non vide")

    def test_user_data(self):
        amorcage = self.tmp / "amorcage"
        (amorcage / "fournisseurs" / "10-proton").mkdir(parents=True)
        (amorcage / "fournisseurs" / "10-proton" / "nl.conf").write_text("[Interface]\n")
        cle = self.tmp / "cle.pub"
        cle.write_text("ssh-ed25519 AAAAtest moi@bureau\n")
        r = self.lancer("user-data", "-k", str(cle), "-n", "kk-1", str(amorcage))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("#cloud-config\n"))
        self.assertIn("/etc/katakomba-amorcage/fournisseurs/10-proton/nl.conf", r.stdout)
        self.assertIn("'ssh-ed25519 AAAAtest moi@bureau'", r.stdout)

    def test_commande_inconnue(self):
        r = self.lancer("detruire")
        self.assertEqual(r.returncode, 2)
