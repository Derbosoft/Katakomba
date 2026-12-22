"""Correctifs de l'audit du 2026-12-22 (v5.0.1) : erreur imprévue dans la
boucle VPN, sortie hors UTF-8, saut d'heure, serveur DHCP mort, tube à la
place de config.json, signal pendant une écriture du journal."""

import contextlib
import ipaddress
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import daemon.core as m_core
import daemon.firewall as m_firewall
import daemon.openvpn as m_openvpn
import daemon.retour as m_retour
import daemon.session as m_session
import daemon.watchdog as m_watchdog
import daemon.wireguard as m_wireguard
import pont_wg
from tests.helpers import (FakeDaemon, FakeProc, Recorder, fausse_horloge, no_sleep,
                           patched_run, provider)


class ProcVivant(FakeProc):
    """Processus qui tourne jusqu'à ce qu'on l'arrête."""

    def poll(self):
        return 0 if self.terminated or self.killed else None


class BoucleVpnTest(unittest.TestCase):
    """Une exception tuait la boucle, tunnel annoncé actif : plus rien ne le
    suivait, et le filet anti-inertie ne se déclenchait pas."""

    def _daemon(self, **cfg):
        d = FakeDaemon(config={"providers": [provider("X", 2)], **cfg})
        d.appels = []
        d.attentes = []
        d._attendre = lambda s: d.attentes.append(s) or True
        d._revert_vpn_dns = lambda: d.appels.append("dns")
        d._demonter_tunnel = lambda: d.appels.append("demonter")
        d._ipv6_block_off = lambda: d.appels.append("ipv6")
        return d

    def test_reprise_apres_une_erreur(self):
        d = self._daemon()
        pont = d.pont_process = ProcVivant()
        ovpn = d.openvpn_process = ProcVivant()
        departs = []

        def corps(*depart):
            departs.append(depart)
            if len(departs) == 1:
                d._current_provider_idx, d._current_account_idx = 0, 1
                d._transport, d._tunnel_up = "openvpn", True
                raise BlockingIOError(11, "Resource temporarily unavailable")
        d._vpn_loop_body = corps
        d._vpn_loop()
        self.assertEqual(departs, [(0, None, None), (0, 1, "openvpn")])
        self.assertFalse(d._tunnel_up)
        self.assertTrue(pont.terminated and ovpn.terminated, "processus orphelin")
        self.assertEqual(d.appels, ["dns", "demonter"])
        self.assertEqual(d.attentes, [m_core.RECONNECT_DELAY])
        self.assertTrue(d.has_log("BlockingIOError : Resource temporarily", "ERROR"))
        self.assertFalse(d._vpn_loop_active)

    def test_abandon_borne(self):
        d = self._daemon()
        n = []

        def corps(*a):
            n.append(1)
            raise KeyError("mot-de-passe")
        d._vpn_loop_body = corps
        d._vpn_loop()
        self.assertEqual(len(n), m_core.RECONNECT_MAX + 1)
        self.assertFalse(d._vpn_loop_active or d._tunnel_up)
        self.assertFalse(d.has_log("mot-de-passe"), "valeur citée au journal")

    def test_tunnel_qui_a_tenu_solde_les_incidents(self):
        d = self._daemon()
        n = []

        def corps(*a):
            n.append(1)
            if len(n) > 20:
                return
            d._tunnel_up = True
            d._tunnel_up_time = m_core.horloge() - 3600
            raise ValueError
        d._vpn_loop_body = corps
        d._vpn_loop()
        self.assertEqual(len(n), 21)

    def test_nettoyage_qui_echoue_aussi(self):
        """La cause (plus de processus disponible) dure encore."""
        d = self._daemon(auto_reconnect=False)

        def refus(*a):
            raise BlockingIOError(11, "x")
        d._vpn_loop_body = d._revert_vpn_dns = d._liberer_compte = refus
        d._vpn_loop()
        self.assertEqual(d.appels, ["demonter", "ipv6"])
        self.assertFalse(d._vpn_loop_active, "le filet anti-inertie serait aveugle")

    def test_arret_demande_pendant_l_incident(self):
        d = self._daemon()
        n = []

        def corps(*a):
            n.append(1)
            d._stop_vpn = True
            raise ValueError
        d._vpn_loop_body = corps
        d._vpn_loop()
        self.assertEqual((len(n), d._stop_vpn), (1, True), "arrêt effacé")

    def test_filet_meme_tunnel_annonce_actif(self):
        d = FakeDaemon(config={"auto_reconnect": True})
        d._tunnel_up, d._vpn_loop_active = True, False
        d._tunnel_up_time = m_core.horloge()
        for nom in ("_verifier_blocage", "_verifier_dhcp", "_entretien_routage",
                    "_ensure_dns_config"):
            setattr(d, nom, lambda: None)
        d._compteurs_tun = lambda: (0, 0)
        d._check_connectivity = lambda: True
        with no_sleep(m_watchdog), mock.patch.object(m_watchdog, "_sd_notify"):
            with self.assertRaises(SystemExit) as ctx:
                d._monitor_loop()
        self.assertEqual(ctx.exception.code, 1)


class SortieHorsUtf8Test(unittest.TestCase):
    """Un vrai processus écrit un octet Latin-1, comme OpenVPN recopie une
    option choisie par le serveur."""

    @staticmethod
    def _popen(script):
        vrai = subprocess.Popen

        def popen(cmd, **kw):
            for cle in ("user", "group", "extra_groups"):
                kw.pop(cle, None)
            return vrai([sys.executable, "-c", script], **kw)
        return mock.patch.object(subprocess, "Popen", popen)

    def _session(self, script, **remplace):
        d = FakeDaemon(config={"providers": [provider("X")]})
        d.appels = []
        d._prepare_ovpn = lambda *a: "/dev/null"
        d._write_auth_tmp = lambda *a: None
        d._creer_tun = lambda u: True
        d._ovpn_texte = ""
        d._monter_tunnel = lambda r: True

        def monte():
            d._tunnel_up, d._reconnect_reason = True, ""
        d._tunnel_monte = monte
        d._revert_vpn_dns = lambda: d.appels.append("dns")
        d._demonter_tunnel = lambda: d.appels.append("demonter")
        for nom, f in remplace.items():
            setattr(d, nom, f)
        with self._popen(script):
            issue = d._session_openvpn(("x.ovpn", "u", "p"), os.getuid(), os.getgid())
        return d, issue

    def test_openvpn_lu_jusqu_au_bout(self):
        d, issue = self._session(
            "import os; os.write(1, b\"PUSH: Received control message: "
            "'PUSH_REPLY,dhcp-option DOMAIN caf\\xe9'\\n"
            "Initialization Sequence Completed\\nfin normale\\n\")")
        self.assertEqual(issue, "coupure")
        self.assertTrue(d.has_log("fin normale"), d.log_dump())
        self.assertEqual(d._reconnect_reason, "connexion VPN interrompue")
        self.assertFalse(d._tunnel_up)

    def test_erreur_en_session_n_abandonne_pas_openvpn(self):
        def echec():
            raise RuntimeError("panne")
        debut = time.monotonic()
        d, issue = self._session(
            "import time; print('Initialization Sequence Completed', flush=True); "
            "time.sleep(60)", _tunnel_monte=echec)
        self.assertEqual(issue, "coupure")
        self.assertIsNotNone(d.openvpn_process.poll(), "OpenVPN laissé orphelin")
        self.assertLess(time.monotonic() - debut, 20)
        self.assertEqual(d.appels, ["dns", "demonter"])
        self.assertFalse(d._tunnel_up)

    def test_openvpn_absent(self):
        d = FakeDaemon(config={"providers": [provider("X")]})
        d._prepare_ovpn = lambda *a: "/dev/null"
        d._write_auth_tmp = lambda *a: None
        d._creer_tun = lambda u: True

        def absent(*a, **k):
            raise FileNotFoundError("openvpn")
        with mock.patch.object(m_openvpn.subprocess, "Popen", absent):
            self.assertEqual(d._session_openvpn(("x", "u", "p"), 0, 0), "absent")

    def test_tor_lu_jusqu_au_bout(self):
        d = FakeDaemon(config={"auto_reconnect": False})
        d._prepare_tor_data_dir = lambda: "debian-tor"
        d._tor_command = lambda u: ["tor"]
        faux_socket = types.SimpleNamespace(
            socket=lambda: types.SimpleNamespace(
                settimeout=lambda s: None, connect_ex=lambda a: 1, close=lambda: None))
        import daemon.tor as m_tor
        with self._popen("import os; os.write(1, b'[warn] caf\\xe9\\nsuite\\n')"), \
                mock.patch.object(m_tor, "socket", faux_socket), \
                mock.patch.object(m_tor.shutil, "which", lambda n: "/usr/bin/tor"), \
                patched_run(Recorder()):
            d._start_tor()
            d._tor_thread.join(10)
        self.assertFalse(d._tor_thread.is_alive())
        self.assertTrue(d.has_log("[tor] suite"), d.log_dump())


class SautDHeureTest(unittest.TestCase):
    """L'heure de la machine saute ; les durées n'en savent rien."""

    def test_horloge_compte_la_veille(self):
        self.assertAlmostEqual(m_core.horloge(), time.clock_gettime(time.CLOCK_BOOTTIME),
                               delta=1)

    def _ages(self, etapes):
        """etapes : (date rendue par wg, heure murale, horloge des durées)."""
        d, ages = FakeDaemon(_tun_iface="tun-katakomba"), []
        for date, mur, duree in etapes:
            faux = types.SimpleNamespace(time=lambda m=mur: m)
            with patched_run(Recorder({"latest-handshakes": (0, f"CLE\t{date}\n")})), \
                    mock.patch.object(m_wireguard, "time", faux), \
                    fausse_horloge(lambda v=duree: v, m_wireguard):
                ages.append(d._poignee_age())
        return ages

    def test_poignee_heure_avancee(self):
        T = 1_700_000_000
        self.assertEqual(self._ages([(T, T + 10, 500), (T, T + 3612, 502),
                                     (T, T + 3700, 590)]), [10, 12, 100])

    def test_poignee_heure_reculee(self):
        """Une poignée de main vraiment ancienne reste reconnue."""
        T = 1_700_000_000
        self.assertEqual(self._ages([(T, T + 10, 500), (T, T - 3500, 800)]), [10, 310])

    def test_poignee_nouvelle_bornee_par_le_releve_precedent(self):
        T = 1_700_000_000
        self.assertEqual(self._ages([(0, T, 500), (T + 1, T + 3602, 502)]), [None, 2])

    def test_attente_de_tor_bornee(self):
        d = FakeDaemon()
        t = {"duree": 100.0}

        def attendre(s):
            t["duree"] += s
            return False
        d._tor_ready = types.SimpleNamespace(wait=attendre, is_set=lambda: False)
        d._tor_bootstrap_progress = lambda: 5
        # Heure murale figée : l'ancienne attente n'en finissait pas.
        with fausse_horloge(lambda: t["duree"], m_core), \
                mock.patch.object(m_core.time, "time", lambda: 0.0):
            self.assertFalse(d._wait_tor_ready(90))
        self.assertAlmostEqual(t["duree"], 190, delta=2)

    def test_aucun_delai_a_l_heure_murale(self):
        """time.time() ne sert qu'aux dates : disque, API, affichage."""
        permis = {"session.py": 2, "watchdog.py": 4, "retour.py": 1, "status.py": 1,
                  "wireguard.py": 1, "gestion_wg.py": 7}
        racine = pathlib.Path(m_core.__file__).parent
        for f in sorted(racine.glob("*.py")):
            n = sum(l.split("#")[0].count("time.time()") for l in f.read_text().splitlines()
                    if "time.time() saute" not in l and "time.time() reste" not in l)
            self.assertEqual(n, permis.get(f.name, 0),
                             f"{f.name} : un délai se compte avec horloge()")

    def test_statut_secours_en_dates(self):
        d = FakeDaemon()
        with fausse_horloge(lambda: 1000.0, m_retour), \
                mock.patch.object(m_retour, "time",
                                  types.SimpleNamespace(time=lambda: 1_700_000_000.0)):
            d._secours_depuis = 400.0
            s = d._statut_secours()
            self.assertEqual((s["since"], s["next_try"]), (1_700_000_000 - 600, 0))
            d._retour_prochain = 1060.0
            self.assertEqual(d._statut_secours()["next_try"], 1_700_000_060)

    def test_reprises_au_dela_d_un_redemarrage_de_la_machine(self):
        """Sur disque, des dates : l'horloge des durées repart de zéro."""
        m_watchdog.REPRISES_FILE.unlink(missing_ok=True)
        self.addCleanup(lambda: m_watchdog.REPRISES_FILE.unlink(missing_ok=True))
        with fausse_horloge(lambda: 900_000.0, m_watchdog):
            FakeDaemon()._noter_reprise()
        with fausse_horloge(lambda: 20.0, m_watchdog):
            d = FakeDaemon()
            d._charger_reprises()
            self.assertTrue(d._reprise_differee())
            self.assertAlmostEqual(d._reprise_pas_avant, 50, delta=2)


class DhcpTest(unittest.TestCase):
    """dnsmasq mort : jamais relancé, les clients perdaient leur adresse."""

    @contextlib.contextmanager
    def _partage(self):
        d, t, lances = FakeDaemon(), [1000.0], []

        def popen(cmd, **kw):
            lances.append(ProcVivant())
            return lances[-1]
        fil = types.SimpleNamespace(
            Thread=lambda target, daemon: types.SimpleNamespace(start=lambda: None))
        with mock.patch.object(m_firewall.shutil, "which", lambda n: "/usr/sbin/dnsmasq"), \
                mock.patch.object(m_firewall.subprocess, "Popen", popen), \
                mock.patch.object(m_firewall, "threading", fil), \
                fausse_horloge(lambda: t[0], m_firewall):
            d._start_lan_dnsmasq("ens19", "10.0.0.1", ipaddress.ip_network("10.0.0.0/24"))
            yield d, t, lances

    def test_relance(self):
        with self._partage() as (d, t, lances):
            d._verifier_dhcp()
            self.assertEqual(len(lances), 1, "relancé alors qu'il tourne")
            lances[0].killed = True
            t[0] += 30
            d._verifier_dhcp()
            self.assertEqual(len(lances), 2)
            self.assertTrue(d.has_log("serveur DHCP arrêté", "WARN"))

    def test_delai_croissant_s_il_ne_tient_pas(self):
        with self._partage() as (d, t, lances):
            for _ in range(120):                       # une heure
                lances[-1].killed = True
                t[0] += 30
                d._verifier_dhcp()
            self.assertLess(len(lances), 12)
            self.assertGreater(len(lances), 5)

    def test_pas_de_relance_apres_l_arret_du_partage(self):
        with self._partage() as (d, t, lances):
            d._stop_lan_dnsmasq()
            self.assertTrue(lances[0].terminated)
            t[0] += 600
            d._verifier_dhcp()
            self.assertEqual(len(lances), 1)

    def test_lancement_impossible_reessaye(self):
        with self._partage() as (d, t, lances):
            lances[0].killed = True
            with mock.patch.object(m_firewall.subprocess, "Popen",
                                   mock.Mock(side_effect=BlockingIOError(11, "x"))):
                t[0] += 30
                d._verifier_dhcp()
            t[0] += 60
            d._verifier_dhcp()
            self.assertEqual(len(lances), 2)


class ConfigTubeTest(unittest.TestCase):

    def _charger(self, preparer):
        d = FakeDaemon()
        with tempfile.TemporaryDirectory() as tmp:
            rep = pathlib.Path(tmp)
            f = rep / "config.json"
            preparer(rep, f)
            with mock.patch.object(m_core, "CONFIG_FILE", f), \
                    mock.patch.object(m_core, "CONFIG_DIR", rep):
                r = []
                fil = threading.Thread(
                    target=lambda: r.append(m_core.DaemonCore._load_config(d)), daemon=True)
                fil.start()
                fil.join(5)
                bloque = fil.is_alive()
                if bloque:
                    # Débloque le lecteur du tube et attend sa fin AVANT de
                    # rendre les vrais chemins : il va renommer CONFIG_FILE.
                    os.close(os.open(f, os.O_WRONLY | os.O_NONBLOCK))
                    fil.join()
                self.assertFalse(bloque, "démarrage bloqué par un tube")
        return d, r[0]

    def test_tube_refuse(self):
        d, cfg = self._charger(lambda rep, f: os.mkfifo(f))
        self.assertEqual(cfg["providers"], [])
        self.assertTrue(d.has_log("config.json illisible", "ERROR"))

    def test_lien_suivi_comme_avant(self):
        def lien(rep, f):
            (rep / "vrai.json").write_text('{"block_ipv6": false}')
            f.symlink_to(rep / "vrai.json")
        _, cfg = self._charger(lien)
        self.assertFalse(cfg["block_ipv6"])


class ConfigReelleTest(unittest.TestCase):

    def test_hors_d_atteinte_de_la_suite(self):
        import constants
        import gui.modele as modele
        from tests import CONFIG_REELLE
        for m in (constants, m_core, modele):
            for nom in ("CONFIG_DIR", "CONFIG_FILE", "TORRC_FILE"):
                chemin = getattr(m, nom, None)
                if chemin is not None:
                    self.assertFalse(chemin.is_relative_to(CONFIG_REELLE),
                                     f"{m.__name__}.{nom} : {chemin}")


class SignalTest(unittest.TestCase):

    def test_journal_reentrant(self):
        """Le signal interrompt une écriture : print() lève RuntimeError."""
        ecrits = []
        with mock.patch("builtins.print", side_effect=RuntimeError("reentrant call")), \
                mock.patch.object(m_core.os, "write", lambda fd, b: ecrits.append((fd, b))):
            m_core.DaemonCore._log(FakeDaemon(), "arrêt")
        self.assertEqual(ecrits[0][0], 1)
        self.assertIn("arrêt\n".encode(), ecrits[0][1])


class RaisonDuPontTest(unittest.TestCase):

    def test_delai_en_clair(self):
        self.assertEqual(pont_wg.raison(TimeoutError("timed out")),
                         "délai dépassé, pas de réponse")
        self.assertEqual(pont_wg.raison(pont_wg.ErreurPont("refus")), "refus")


if __name__ == "__main__":
    unittest.main()
