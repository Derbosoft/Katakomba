"""Watchdog : lecture des compteurs, test de connectivité, filet anti-inertie."""

import time
import unittest

import daemon.watchdog as m_watchdog
from daemon.core import horloge
from tests.helpers import FakeDaemon, FakeProc, Recorder, fausse_horloge, patched_run


PROC_NET_DEV = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   12345     100    0    0    0     0          0         0    12345     100    0    0    0     0       0          0
  eth0: 999888     500    0    0    0     0          0         0   777666     400    0    0    0     0       0          0
   tun0: 4242424    3000    0    0    0     0          0         0      512       8    0    0    0     0       0          0
"""


class ReadRxTest(unittest.TestCase):

    def _read(self, iface, content=PROC_NET_DEV):
        from unittest.mock import mock_open, patch
        d = FakeDaemon(_tun_iface=iface)
        with patch("builtins.open", mock_open(read_data=content)):
            return d._read_tun0_rx()

    def test_lit_les_octets_recus_de_la_bonne_interface(self):
        self.assertEqual(self._read("tun0"), 4242424)

    def test_ne_confond_pas_les_interfaces(self):
        self.assertEqual(self._read("eth0"), 999888)

    def test_interface_absente_renvoie_zero(self):
        self.assertEqual(self._read("tun9"), 0)

    def test_octets_emis(self):
        from unittest.mock import mock_open, patch
        d = FakeDaemon(_tun_iface="tun0")
        with patch("builtins.open", mock_open(read_data=PROC_NET_DEV)):
            self.assertEqual(d._compteurs_tun(), (4242424, 512))
        d = FakeDaemon(_tun_iface="tun9")
        with patch("builtins.open", mock_open(read_data=PROC_NET_DEV)):
            self.assertEqual(d._compteurs_tun(), (0, 0))

    def test_fichier_illisible_renvoie_zero(self):
        from unittest.mock import patch
        d = FakeDaemon(_tun_iface="tun0")
        with patch("builtins.open", side_effect=OSError("pas de /proc")):
            self.assertEqual(d._read_tun0_rx(), 0)

    def test_sur_le_vrai_proc_net_dev(self):
        """Intégration (lecture seule) : le parseur doit tenir sur la sortie
        réelle du noyau, pas seulement sur un échantillon figé."""
        import pathlib
        proc = pathlib.Path("/proc/net/dev")
        if not proc.exists():
            self.skipTest("/proc/net/dev absent")
        ifaces = [ln.split(":", 1)[0].strip()
                  for ln in proc.read_text().splitlines() if ":" in ln]
        self.assertIn("lo", ifaces, "format de /proc/net/dev inattendu")
        d = FakeDaemon(_tun_iface="lo")
        octets = d._read_tun0_rx()
        self.assertIsInstance(octets, int)
        self.assertGreater(octets, 0, "loopback à 0 octet reçu : parsing suspect")


class VpnIsActiveTest(unittest.TestCase):

    def test_process_vivant(self):
        d = FakeDaemon()
        p = FakeProc(returncode=None)
        p._rc = None
        d.openvpn_process = p
        with patched_run(Recorder({"pgrep": (1, "")})):
            self.assertTrue(d._vpn_is_active())

    def test_un_autre_openvpn_ne_compte_pas(self):
        """L'ancien repli « pgrep -x openvpn » prenait n'importe quel OpenVPN
        de la machine (autre VPN, test manuel) pour le tunnel du daemon."""
        d = FakeDaemon()
        d.openvpn_process = None
        r = Recorder({"pgrep": (0, "1234")})
        with patched_run(r):
            self.assertFalse(d._vpn_is_active())
        self.assertFalse(r.ran("pgrep"), r.dump())

    def test_aucun_openvpn(self):
        d = FakeDaemon()
        d.openvpn_process = None
        with patched_run(Recorder({"pgrep": (1, "")})):
            self.assertFalse(d._vpn_is_active())


class ConnectivityTest(unittest.TestCase):
    """Deux endpoints, testés EN PARALLÈLE : une panne ponctuelle de l'un ne
    déclenche rien, et un tunnel mort ne coûte qu'un seul délai d'attente."""

    def _check(self, link_rc=0, echecs=(), grace=False, muets=(), attente=0.0, d=None):
        """`echecs` : endpoints qui refusent ; `muets` : qui ne répondent
        jamais (délai d'attente)."""
        import errno
        d = d or FakeDaemon(_tun_iface="tun0")
        temps = [1_000_000.0]
        d._tunnel_up_time = horloge() if grace else horloge() - 3600
        tentes, selects = [], []

        class FakeSock:
            def __init__(self, *a, **k):
                self.idx = None
                self.ferme = False

            def setsockopt(self, *a):
                pass

            def setblocking(self, b):
                pass

            def connect_ex(self, addr):
                self.idx = len(tentes)
                tentes.append(addr)
                return errno.EINPROGRESS

            def getsockopt(self, *a):
                return errno.ECONNREFUSED if self.idx in echecs else 0

            def close(self):
                self.ferme = True

        def fake_select(r, w, x, t):
            selects.append(t)
            temps[0] += attente            # durée d'ouverture simulée
            prets = [s for s in w if s.idx not in muets]
            return [], prets, []

        saved = (m_watchdog.socket.socket, m_watchdog.select.select)
        m_watchdog.socket.socket = FakeSock
        m_watchdog.select.select = fake_select
        try:
            with patched_run(Recorder({"ip link show": (link_rc, "")})), \
                    fausse_horloge(lambda: temps[0], m_watchdog):
                return d._check_connectivity(), tentes, selects
        finally:
            m_watchdog.socket.socket, m_watchdog.select.select = saved

    def test_sonde_lente_notee(self):
        """v4.9.1 : un circuit lent à répondre passait la sonde sans trace."""
        d = FakeDaemon(_tun_iface="tun0")
        ok, _, _ = self._check(attente=2.5, d=d)
        self.assertTrue(ok)
        self.assertTrue(d.has_log("sonde lente (2.5 s", "WARN"))
        d = FakeDaemon(_tun_iface="tun0")
        self._check(attente=0.4, d=d)
        self.assertFalse(d.has_log("sonde lente"))

    def test_interface_absente(self):
        ok, tentes, _ = self._check(link_rc=1)
        self.assertFalse(ok)
        self.assertEqual(tentes, [], "connexion tentée sans interface")

    def test_la_grace_n_est_jamais_un_succes(self):
        """La grâce est l'affaire de la boucle : compter un tunnel tout juste
        monté comme sain réarmait la relance légère sans fin (23/10)."""
        ok, tentes, _ = self._check(grace=True, muets=(0, 1))
        self.assertFalse(ok)
        self.assertEqual(len(tentes), 2)

    def test_les_deux_endpoints_lances_ensemble(self):
        ok, tentes, selects = self._check()
        self.assertTrue(ok)
        self.assertEqual([a[0] for a in tentes], ["1.1.1.1", "9.9.9.9"])
        self.assertEqual(len(selects), 1, "attente séquentielle des endpoints")

    def test_un_endpoint_en_panne_suffit_pas(self):
        ok, _, _ = self._check(echecs=(0,))
        self.assertTrue(ok, "un endpoint en panne suffit à déclarer la panne")

    def test_les_deux_endpoints_en_panne(self):
        ok, tentes, _ = self._check(echecs=(0, 1))
        self.assertFalse(ok)
        self.assertEqual(len(tentes), 2)

    def test_tunnel_muet_un_seul_delai(self):
        """Tunnel mort : les deux délais courent en même temps (5 s, pas 10)."""
        ok, _, selects = self._check(muets=(0, 1))
        self.assertFalse(ok)
        self.assertEqual(len(selects), 1)
        self.assertLessEqual(selects[0], m_watchdog.WatchdogMixin._CONN_TIMEOUT)

    def test_endpoints_independants(self):
        """Deux opérateurs distincts : pas deux résolveurs du même fournisseur."""
        hotes = [h for h, _ in m_watchdog.WatchdogMixin._CONN_ENDPOINTS]
        self.assertEqual(len(set(hotes)), 2)
        self.assertNotIn("1.0.0.1", hotes, "1.0.0.1 est le même opérateur que 1.1.1.1")


class GraduatedRecoveryTest(unittest.TestCase):
    """Relance d'OpenVPN seul d'abord ; redémarrage complet en second."""

    def _daemon(self, tor_sain=True):
        d = FakeDaemon(config={"auto_reconnect": True})
        d.appels = []
        d._tor_is_healthy = lambda: tor_sain
        d._restart_vpn = lambda: d.appels.append("leger")
        d._full_restart = lambda: d.appels.append("complet")
        return d

    def test_tor_sain_relance_legere(self):
        d = self._daemon()
        d._recover()
        self.assertEqual(d.appels, ["leger"])
        self.assertTrue(d._light_restart_done)
        self.assertGreater(d._light_restart_at, 0)

    def test_tor_malade_redemarrage_complet(self):
        d = self._daemon(tor_sain=False)
        d._recover()
        self.assertEqual(d.appels, ["complet"])

    def test_seconde_panne_escalade(self):
        d = self._daemon()
        d._recover()
        d._recover()
        self.assertEqual(d.appels, ["leger", "complet"])
        self.assertTrue(d.has_log("n'a pas suffi", "ERROR"))

    def test_relance_legere_reelle(self):
        """NEWNYM, reconnexion sans failover, processus arrêté."""
        d = FakeDaemon()
        p = FakeProc(returncode=None)
        p._rc = None
        d.openvpn_process = p
        d._new_tor_circuit = lambda: d.logs.append(("OK", "newnym"))
        d._restart_vpn()
        self.assertTrue(p.terminated)
        self.assertTrue(d._circuit_retry, "la boucle ferait un failover")
        self.assertFalse(d._stop_vpn, "la boucle ne reconnecterait pas")
        self.assertTrue(d.has_log("newnym"))

    def test_tor_sain_selon_le_controlport(self):
        d = FakeDaemon()
        p = FakeProc(returncode=None)
        p._rc = None
        d.tor_process = p
        d._tor_ctrl = lambda *c, **k: "250-status/circuit-established=1\r\n250 OK"
        self.assertTrue(d._tor_is_healthy())
        d._tor_ctrl = lambda *c, **k: "250-status/circuit-established=0\r\n250 OK"
        self.assertFalse(d._tor_is_healthy())

        def muet(*c, **k):
            raise OSError("timeout")
        d._tor_ctrl = muet
        self.assertFalse(d._tor_is_healthy())

    def test_tor_arrete_jamais_sain(self):
        d = FakeDaemon()
        d.tor_process = None
        self.assertFalse(d._tor_is_healthy())


class MonitorLoopTest(unittest.TestCase):
    """Boucle de surveillance, sur une horloge simulée."""

    def _boucle(self, d, ticks, verifs=(), verifier=None):
        import types
        horloge = [1_000_000.0]
        n = [0]
        resultats = list(verifs)
        d.verifs = []

        def dormir(s):
            horloge[0] += s
            n[0] += 1
            if n[0] > ticks:
                d._stop_flag = True

        def par_defaut():
            return resultats.pop(0) if resultats else True

        def verifier_note(f=verifier or par_defaut):
            d.verifs.append(horloge[0])
            return f()

        d._check_connectivity = verifier_note
        if not hasattr(d, "compteurs"):
            d._compteurs_tun = lambda: (0, 0)
        if not hasattr(d, "entretiens"):
            d._entretien_routage = lambda: False
        d._ensure_dns_config = lambda: None
        d._vpn_is_active = lambda: True
        m_watchdog.time = types.SimpleNamespace(sleep=dormir,
                                                time=lambda: horloge[0])
        saved = m_watchdog._sd_notify
        m_watchdog._sd_notify = lambda m: None
        try:
            with fausse_horloge(lambda: horloge[0], m_watchdog):
                d._monitor_loop()
        finally:
            m_watchdog.time = time
            m_watchdog._sd_notify = saved
        return horloge

    def _daemon(self):
        d = FakeDaemon(config={"auto_reconnect": True})
        d._tunnel_up = True
        d._vpn_loop_active = True
        d.appels = []
        d._recover = lambda: d.appels.append("recover")
        d._full_restart = lambda: d.appels.append("complet")
        return d

    def test_confirmation_trois_secondes_apres_le_premier_echec(self):
        d = self._daemon()
        self._boucle(d, ticks=8, verifs=[False, False])
        self.assertEqual(d.appels, ["recover"])
        self.assertEqual(d.verifs[1] - d.verifs[0], 3,
                         "le second avis attend encore un cycle de 9 s")

    def test_echec_isole_sans_suite(self):
        d = self._daemon()
        self._boucle(d, ticks=12, verifs=[False, True, True])
        self.assertEqual(d.appels, [])

    def test_succes_rearme_la_relance_legere(self):
        d = self._daemon()
        d._light_restart_done = True
        self._boucle(d, ticks=4, verifs=[True])
        self.assertFalse(d._light_restart_done)

    def test_tunnel_absent_trop_longtemps_apres_relance_legere(self):
        d = self._daemon()
        d._tunnel_up = False
        d._light_restart_at = 1_000_000.0 - 60
        self._boucle(d, ticks=4)
        self.assertEqual(d.appels, ["complet"])
        self.assertTrue(d.has_log("après la relance", "ERROR"))

    def test_pas_de_verification_pendant_la_grace(self):
        d = self._daemon()
        d._light_restart_done = True
        d._tunnel_up_time = 1_000_000.0          # tunnel tout juste monté
        self._boucle(d, ticks=9)                  # 27 s
        self.assertEqual(d.verifs, [])
        self.assertTrue(d._light_restart_done, "grâce prise pour un succès")

    def test_canal_muet_abrege_la_grace(self):
        """Le tunnel émet sans rien recevoir : vérifié sans attendre 30 s."""
        d = self._daemon()
        d.compteurs = True
        tx = [0]

        def compteurs():
            tx[0] += 1000
            return 0, tx[0]
        d._compteurs_tun = compteurs
        d._tunnel_up_time = 1_000_000.0
        self._boucle(d, ticks=9, verifs=[False, False])
        self.assertTrue(d.verifs, "aucune vérification pendant la grâce")
        self.assertLess(d.verifs[0] - 1_000_000.0, 30)
        self.assertEqual(d.appels, ["recover"])
        self.assertTrue(d.has_log("émet sans rien recevoir", "WARN"))

    def test_pas_de_verdict_pendant_la_mesure_du_debit(self):
        """La mesure sature le circuit, qui peut se taire plusieurs secondes :
        ni canal muet ni panne tant qu'elle dure (v4.4.1)."""
        d = self._daemon()
        d.compteurs = True
        tx = [0]

        def compteurs():
            tx[0] += 1000
            return 0, tx[0]
        d._compteurs_tun = compteurs
        d._mesure_en_cours = True
        self._boucle(d, ticks=12, verifs=[False] * 5)
        self.assertEqual((d.verifs, d.appels), ([], []))
        self.assertFalse(d.has_log("émet sans rien recevoir"))

    def test_trafic_recu_pas_de_canal_muet(self):
        d = self._daemon()
        d.compteurs = True
        n = [0]

        def compteurs():
            n[0] += 1000
            return n[0], n[0]
        d._compteurs_tun = compteurs
        d._tunnel_up_time = 1_000_000.0
        self._boucle(d, ticks=9)
        self.assertEqual(d.verifs, [])
        self.assertEqual(d._tx_sans_rx, 0)

    def test_routage_repose_sans_reprise(self):
        """Routes effacées par un tiers puis reposées : pas de reprise, qui
        coûterait une session chez le fournisseur."""
        d = self._daemon()
        d.entretiens = True
        faits = []

        def entretien():
            faits.append(1)
            return len(faits) == 1               # reposé la première fois
        d._entretien_routage = entretien
        self._boucle(d, ticks=6, verifs=[False, True])
        self.assertEqual(d.appels, [])
        self.assertEqual(d._conn_fail_count, 0)
        self.assertEqual(d.verifs[1] - d.verifs[0], 3)

    def test_reprise_differee(self):
        d = self._daemon()
        d._reprise_pas_avant = 1_000_000.0 + 3600
        d._reprises_sans_succes = 2
        self._boucle(d, ticks=30, verifs=[False] * 20)
        self.assertEqual(d.appels, [])
        self.assertEqual(len(d.logged("reprise différée", "WARN")), 1,
                         "délai annoncé à chaque tour")

    def test_succes_verifie_solde_la_panne(self):
        d = self._daemon()
        d._reprises_sans_succes, d._reprise_pas_avant = 3, 1_000_000.0 + 3600
        d._full_restart_count = 2
        self._boucle(d, ticks=4, verifs=[True])
        self.assertEqual((d._reprises_sans_succes, d._reprise_pas_avant,
                          d._full_restart_count), (0, 0.0, 0))

    def test_relance_legere_aboutie_pas_d_escalade(self):
        d = self._daemon()
        d._light_restart_at = 1_000_000.0 - 60     # tunnel revenu entre-temps
        self._boucle(d, ticks=4)
        self.assertEqual(d.appels, [])
        self.assertEqual(d._light_restart_at, 0.0)


class PreuveParLeTraficTest(unittest.TestCase):
    """v4.9.0 : un tunnel qui reçoit du trafic n'est plus sondé ; on ne sonde
    que dans le doute, et au repos une fois toutes les 5 min."""

    _boucle = MonitorLoopTest._boucle
    _daemon = MonitorLoopTest._daemon

    def _trafic(self, d, rx_tick, tx_tick):
        d.compteurs = True
        n = [0]

        def compteurs():
            n[0] += 1
            return n[0] * rx_tick, n[0] * tx_tick
        d._compteurs_tun = compteurs

    def test_trafic_recu_dispense_de_sonde(self):
        d = self._daemon()
        self._trafic(d, 1500, 1000)
        d._reprises_sans_succes, d._full_restart_count = 2, 1
        self._boucle(d, ticks=60)                         # 3 min
        self.assertEqual(d.verifs, [], "sondé malgré le trafic reçu")
        self.assertGreater(d._derniere_preuve, 0)
        self.assertEqual((d._reprises_sans_succes, d._full_restart_count), (0, 0),
                         "le trafic reçu n'a pas soldé la panne")

    def test_repos_une_sonde_toutes_les_cinq_minutes(self):
        d = self._daemon()
        self._boucle(d, ticks=210)                        # 10 min 30
        self.assertEqual(len(d.verifs), 3, d.verifs)
        self.assertGreaterEqual(d.verifs[1] - d.verifs[0], d._CONN_REPOS)
        self.assertLess(d.verifs[1] - d.verifs[0], d._CONN_REPOS + 9)

    def test_premiere_verification_du_tunnel_sondee(self):
        """Rien de prouvé pour ce tunnel : on sonde, même au repos."""
        d = self._daemon()
        d._derniere_preuve = 999_000.0
        d._tunnel_up_time = 999_500.0                     # tunnel plus récent
        self._boucle(d, ticks=4)
        self.assertEqual(len(d.verifs), 1)

    def test_envoi_sans_reponse_sonde_aussitot(self):
        d = self._daemon()
        d._derniere_preuve = 1_000_000.0                  # vient d'être prouvé
        self._trafic(d, 10, 1000)                         # pas un canal muet
        self._boucle(d, ticks=12)
        self.assertGreaterEqual(len(d.verifs), 3)

    def test_une_sonde_n_en_appelle_pas_une_autre(self):
        """Le trafic d'une sonde (SYN, SYN-ACK, FIN) reste sous les seuils."""
        d = self._daemon()
        d._derniere_preuve = 1_000_000.0
        self._trafic(d, 100, 150)
        self._boucle(d, ticks=60)
        self.assertEqual(d.verifs, [])

    def test_panne_ouverte_seule_une_sonde_la_clot(self):
        d = self._daemon()
        d._conn_fail_count = 1
        self._trafic(d, 1000, 1000)
        self._boucle(d, ticks=4, verifs=[True])
        self.assertEqual(len(d.verifs), 1)
        self.assertEqual(d._conn_fail_count, 0)

    def _paquets(self, d, motif):
        """motif : par tick, 't' (émis seul), 'r' (reçu), '.' (silence)."""
        d.compteurs = True
        etat = {"i": 0, "rx": 0, "tx": 0}

        def compteurs():
            c = motif[etat["i"] % len(motif)]
            etat["i"] += 1
            etat["tx"] += 100 if c in "tr" else 0
            etat["rx"] += 100 if c == "r" else 0
            return etat["rx"], etat["tx"]
        d._compteurs_tun = compteurs

    def test_paquets_isoles_pas_de_canal_muet(self):
        """v4.9.1 : un paquet sans réponse toutes les minutes, tunnel au repos.
        Les silences entre eux remettent le compteur à zéro (635 fausses
        alertes en une journée en 4.9.0)."""
        d = self._daemon()
        d._derniere_preuve = 1_000_000.0
        self._paquets(d, "t" + "." * 19)
        self._boucle(d, ticks=200)
        self.assertFalse(d.has_log("émet sans rien recevoir"))

    def test_canal_muet_tolere_un_silence(self):
        """Renvois de SYN (1, 2, 4 s) : un tick vide entre deux envois ne
        masque pas un tunnel mort."""
        d = self._daemon()
        d._derniere_preuve = 1_000_000.0
        self._paquets(d, "rt.tt" + "." * 40)   # « r » : premier relevé, sans écart
        self._boucle(d, ticks=6)
        self.assertTrue(d.has_log("émet sans rien recevoir", "WARN"))

    def test_keepalive_wireguard_ne_prouve_rien(self):
        """32 octets toutes les 10 s : pas une preuve."""
        d = self._daemon()
        self._trafic(d, 32, 0)
        self._boucle(d, ticks=4)
        self.assertEqual(len(d.verifs), 1)


class BoucleDu23OctobreTest(unittest.TestCase):
    """Relais d'entrée routé dans le tunnel (routes effacées par networkd) :
    chaque relance légère remontait le tunnel, la grâce passait pour un
    succès, et la relance légère se réarmait — 130 tours en deux heures."""

    def test_escalade_au_redemarrage_complet(self):
        d = FakeDaemon(config={"auto_reconnect": True})
        d._tunnel_up, d._vpn_loop_active = True, True
        d.appels = []
        d._tor_is_healthy = lambda: True

        def relance_legere():
            d.appels.append("leger")
            d._tunnel_up_time = m_watchdog.horloge()   # le tunnel remonte

        def complet():
            d.appels.append("complet")
            d._conn_restart_pending = False
        d._restart_vpn = relance_legere
        d._full_restart = complet

        def ancien_test_reseau():
            # Comme la 3.12.0 : « sain » pendant la grâce, en panne ensuite.
            return m_watchdog.horloge() - d._tunnel_up_time < 30

        MonitorLoopTest._boucle(self, d, ticks=200,           # 10 min de panne
                                verifier=ancien_test_reseau)
        self.assertEqual(d.appels[:2], ["leger", "complet"])
        self.assertEqual(d.appels.count("leger"), 1, d.appels)
        self.assertLessEqual(len(d.appels), 5, "reprises en rafale")


class DelaiDeRepriseTest(unittest.TestCase):

    def test_delai_croissant_et_plafonne(self):
        d = FakeDaemon()
        delais = []
        for _ in range(7):
            avant = horloge()
            d._noter_reprise()
            delais.append(round(d._reprise_pas_avant - avant))
        self.assertEqual(delais, [30, 60, 120, 240, 300, 300, 300])

    def test_recover_note_la_reprise(self):
        d = FakeDaemon(config={"auto_reconnect": True})
        d._tor_is_healthy = lambda: True
        d._restart_vpn = lambda: None
        d._recover()
        self.assertEqual(d._reprises_sans_succes, 1)
        self.assertTrue(d._reprise_differee())

    def test_entretien_relais_d_abord(self):
        d = FakeDaemon()
        ordre = []
        d._protect_tor_routes = lambda: ordre.append("tor") or 0
        d._verifier_routage = lambda: ordre.append("routage") or []
        d._verifier_lan = lambda: ordre.append("lan") or False
        self.assertFalse(d._entretien_routage())
        self.assertEqual(ordre, ["tor", "routage", "lan"])
        d._verifier_lan = lambda: True
        self.assertTrue(d._entretien_routage())


class ReprisesConserveesTest(unittest.TestCase):
    """La série de reprises survit à la relance du daemon par systemd."""

    def setUp(self):
        m_watchdog.REPRISES_FILE.unlink(missing_ok=True)

    tearDown = setUp

    def test_ecrite_puis_reprise(self):
        d = FakeDaemon()
        for _ in range(3):
            d._noter_reprise()
        self.assertTrue(m_watchdog.REPRISES_FILE.exists())
        neuf = FakeDaemon()
        neuf._charger_reprises()
        self.assertEqual(neuf._reprises_sans_succes, 3)
        self.assertAlmostEqual(neuf._reprise_pas_avant, d._reprise_pas_avant, delta=1)
        self.assertTrue(neuf.has_log("délai entre reprises conservé", "WARN"))
        neuf._noter_reprise()
        self.assertAlmostEqual(neuf._reprise_pas_avant - horloge(), 240, delta=2)

    def test_succes_efface_le_fichier(self):
        d = FakeDaemon()
        d._noter_reprise()
        d._solder_reprises()
        self.assertFalse(m_watchdog.REPRISES_FILE.exists())
        self.assertEqual((d._reprises_sans_succes, d._reprise_pas_avant), (0, 0.0))

    def test_ancienne_panne_ignoree(self):
        import json
        m_watchdog.REPRISES_FILE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        m_watchdog.REPRISES_FILE.write_text(json.dumps(
            {"n": 4, "pas_avant": time.time() - 3000, "le": time.time() - 3600}))
        d = FakeDaemon()
        d._charger_reprises()
        self.assertEqual(d._reprises_sans_succes, 0)

    def test_fichier_illisible_ou_absurde(self):
        m_watchdog.REPRISES_FILE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        for contenu in ("", "{", '{"n": "x"}', '[1, 2]',
                        '{"n": -1, "pas_avant": 0, "le": %f}' % time.time(),
                        '{"n": 2, "pas_avant": 1e18, "le": %f}' % time.time()):
            m_watchdog.REPRISES_FILE.write_text(contenu)
            d = FakeDaemon()
            d._charger_reprises()
            self.assertLessEqual(d._reprise_pas_avant, horloge() + 300, contenu)
            self.assertIn(d._reprises_sans_succes, (0, 2), contenu)

    def test_lien_symbolique_jamais_suivi(self):
        import os
        cible = m_watchdog.REPRISES_FILE.with_name("cible")
        cible.write_text('{"n": 3, "pas_avant": 0, "le": %f}' % time.time())
        os.symlink(cible, m_watchdog.REPRISES_FILE)
        try:
            d = FakeDaemon()
            d._charger_reprises()
            self.assertEqual(d._reprises_sans_succes, 0)
        finally:
            m_watchdog.REPRISES_FILE.unlink(missing_ok=True)
            cible.unlink()


class InertNetTest(unittest.TestCase):
    """Filet anti-inertie : aucune impasse ne doit être définitive."""

    def test_seuils_coherents(self):
        W = m_watchdog.WatchdogMixin
        self.assertLess(W._INERT_WARN_TICKS, W._INERT_EXIT_TICKS)
        self.assertEqual(W._INERT_EXIT_TICKS * 3, 120, "le seuil de sortie doit rester à 2 min")

    def test_rafraichissement_des_guards_toutes_les_30s(self):
        self.assertEqual(m_watchdog.WatchdogMixin._GUARD_REFRESH_TICKS * 3, 30)

    def test_delai_de_grace_de_30s(self):
        self.assertEqual(m_watchdog.WatchdogMixin._CONN_GRACE, 30)


class FullRestartTest(unittest.TestCase):

    def test_plus_d_attente_fixe_de_6_secondes(self):
        import types
        d = self._daemon()
        pauses = []
        m_watchdog.time = types.SimpleNamespace(sleep=pauses.append, time=time.time)
        try:
            d._full_restart()
        finally:
            m_watchdog.time = time
        self.assertLessEqual(sum(pauses), 1, f"pauses : {pauses}")

    def _daemon(self):
        d = FakeDaemon(config={"auto_reconnect": True})
        d._tunnel_up, d._tun_iface = True, "tun0"
        d.appels = []
        for nom in ("_stop_openvpn", "_stop_tor", "_cleanup_tor_routes",
                    "_ipv6_block_off"):
            setattr(d, nom, (lambda n: lambda: d.appels.append(n))(nom))
        d._wait_vpn_loop_exit = lambda timeout=15.0: d.appels.append("_wait") or True
        d._check_socks_port = lambda: False
        d._start_services = lambda: d.appels.append("_start") or True
        return d

    def test_sequence_d_arret_puis_relance(self):
        import types
        d = self._daemon()
        m_watchdog.time = types.SimpleNamespace(sleep=lambda s: None, time=time.time)
        try:
            d._full_restart()
        finally:
            m_watchdog.time = time
        for attendu in ("_stop_openvpn", "_stop_tor", "_wait",
                        "_cleanup_tor_routes", "_ipv6_block_off", "_start"):
            self.assertIn(attendu, d.appels, f"{attendu} non appelé")
        self.assertLess(d.appels.index("_stop_openvpn"), d.appels.index("_start"))

    def test_blocage_garde_pendant_le_redemarrage(self):
        """Le redémarrage complet est une reconnexion : rien ne doit fuir."""
        import types
        d = self._daemon()
        d._kill_active = True
        d._kill_switch_off = lambda force=False: d.appels.append("_kill_switch_off")
        m_watchdog.time = types.SimpleNamespace(sleep=lambda s: None, time=time.time)
        try:
            d._full_restart()
        finally:
            m_watchdog.time = time
        self.assertNotIn("_kill_switch_off", d.appels)
        self.assertTrue(d._kill_active)

    def test_etat_reinitialise(self):
        import types
        d = self._daemon()
        d._conn_fail_count, d._reconnect_vpn_count = 5, 4
        d._conn_restart_pending = True
        m_watchdog.time = types.SimpleNamespace(sleep=lambda s: None, time=time.time)
        try:
            d._full_restart()
        finally:
            m_watchdog.time = time
        self.assertEqual(d._conn_fail_count, 0)
        self.assertEqual(d._reconnect_vpn_count, 0)
        self.assertFalse(d._conn_restart_pending)
        self.assertFalse(d._tunnel_up)
        self.assertFalse(d._stop_vpn, "_stop_vpn resté armé : la boucle ne repartirait pas")
        self.assertFalse(d._stop_tor_flag)

    def test_la_panne_reste_ouverte(self):
        """Un redémarrage complet ne réarme pas la relance légère : sans
        connectivité vérifiée, la suivante est encore un redémarrage complet."""
        import types
        d = self._daemon()
        d._light_restart_done = True
        m_watchdog.time = types.SimpleNamespace(sleep=lambda s: None, time=time.time)
        try:
            d._full_restart()
        finally:
            m_watchdog.time = time
        self.assertTrue(d._light_restart_done)

    def test_reparation_d_urgence_au_seuil(self):
        import types
        d = self._daemon()
        d._full_restart_count = m_watchdog.REPAIR_THRESHOLD - 1
        appele = []
        d._emergency_repair = lambda: appele.append(1)
        m_watchdog.time = types.SimpleNamespace(sleep=lambda s: None, time=time.time)
        try:
            d._full_restart()
        finally:
            m_watchdog.time = time
        self.assertEqual(appele, [1], "réparation d'urgence non déclenchée au seuil")


if __name__ == "__main__":
    unittest.main()


class RaisonDeReconnexionTest(unittest.TestCase):
    """La relance légère se déclare : `doctor` y voit une reconnexion voulue."""

    def test_relance_legere_nommee(self):
        d = FakeDaemon()
        p = FakeProc(returncode=None)
        p._rc = None
        d.openvpn_process = p
        d._new_tor_circuit = lambda: None
        d._restart_vpn()
        self.assertIn("relance du VPN", d._reconnect_reason)
