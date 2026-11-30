"""Réseau : passerelle, réseaux connectés, routes exclues, protection des guards."""

import types
import unittest

from tests.helpers import FakeDaemon, Recorder, patched_run, provider  # noqa: F401
import daemon.network as m_network


SCOPE_LINK = (
    "192.168.50.0/24 dev eth0 proto kernel scope link src 192.168.50.20 metric 100\n"
    "10.20.20.0/22 dev tun0 proto kernel scope link src 10.20.20.19\n"
)


class GatewayTest(unittest.TestCase):
    """_get_default_gateway : c'est le déclencheur du correctif #6."""

    def _gw(self, route_output):
        d = FakeDaemon()
        with patched_run(Recorder({"route show default": (0, route_output)})):
            return d._get_default_gateway()

    def test_route_normale(self):
        self.assertEqual(
            self._gw("default via 192.168.50.1 dev eth0 proto dhcp src 192.168.50.20 metric 100"),
            ("192.168.50.1", "eth0"))

    def test_point_a_point_sans_via(self):
        """« default dev ppp0 » : pas de passerelle -> protection /32 impossible."""
        self.assertEqual(self._gw("default dev ppp0 scope link"), (None, None))

    def test_aucune_route(self):
        self.assertEqual(self._gw(""), (None, None))

    def test_ligne_tronquee(self):
        """Moins de 5 champs : ne doit pas lever d'exception."""
        self.assertEqual(self._gw("default via"), (None, None))

    def test_plusieurs_routes_prend_la_premiere(self):
        out = ("default via 10.0.0.1 dev eth0 metric 100\n"
               "default via 10.0.0.2 dev eth1 metric 200\n")
        self.assertEqual(self._gw(out), ("10.0.0.1", "eth0"))


class ConnectedNetworksTest(unittest.TestCase):

    def test_parse_scope_link(self):
        d = FakeDaemon()
        with patched_run(Recorder({"scope link": (0, SCOPE_LINK)})):
            nets = [str(n) for n in d._connected_networks()]
        self.assertEqual(nets, ["192.168.50.0/24", "10.20.20.0/22"])

    def test_lignes_invalides_ignorees(self):
        bad = "pas-un-reseau dev x\n999.1.1.0/24 dev y\n10.1.0.0/16 dev z scope link\n"
        d = FakeDaemon()
        with patched_run(Recorder({"scope link": (0, bad)})):
            nets = [str(n) for n in d._connected_networks()]
        self.assertEqual(nets, ["10.1.0.0/16"])


class BuildRouteArgsTest(unittest.TestCase):
    """Correctif #1 (IPv6) et correctif du piège scope-link."""

    def _args(self, excluded, scope_link=SCOPE_LINK):
        d = FakeDaemon(config={"excluded_ips": excluded})
        with patched_run(Recorder({"scope link": (0, scope_link)})):
            return d._build_route_args(), d

    def test_reseau_route_via_routeur(self):
        args, _ = self._args(["10.0.20.0/24"])
        self.assertEqual(args, ["--route", "10.0.20.0", "255.255.255.0", "net_gateway"])

    def test_ip_seule_devient_slash_32(self):
        args, _ = self._args(["192.168.1.7"])
        self.assertEqual(args, ["--route", "192.168.1.7", "255.255.255.255", "net_gateway"])

    def test_ipv6_rejete(self):
        """#1 : --route est IPv4 ; une entrée v6 doit être écartée AVEC un avertissement."""
        args, d = self._args(["2001:db8::/32"])
        self.assertEqual(args, [], "une option --route IPv6 a été générée")
        self.assertTrue(d.has_log("ne gère que l'IPv4", "WARN"), d.log_dump())

    def test_entree_invalide_rejetee(self):
        args, d = self._args(["pas-une-ip"])
        self.assertEqual(args, [])
        self.assertTrue(d.has_log("Exclusion ignorée", "WARN"))

    def test_exclusion_trop_large_vers_internet_refusee(self):
        """Quatre /2, plus précis que les routes du tunnel, faisaient sortir
        tout Internet hors du tunnel — avec l'adresse réelle."""
        args, d = self._args(["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2",
                              "8.0.0.0/8"])
        self.assertEqual(args, [])
        self.assertTrue(d.has_log("trop large", "WARN"))

    def test_exclusion_publique_etroite_admise(self):
        args, _ = self._args(["203.0.113.0/24"])
        self.assertEqual(args, ["--route", "203.0.113.0", "255.255.255.0", "net_gateway"])

    def test_reseau_directement_connecte_ignore(self):
        """Le piège scope-link : exclure son propre LAN casse le routage local."""
        args, d = self._args(["192.168.50.0/24"])
        self.assertEqual(args, [], "le réseau local a été routé via net_gateway")
        self.assertTrue(d.has_log("directement connecté"))

    def test_sous_reseau_d_un_reseau_connecte_ignore(self):
        args, _ = self._args(["192.168.50.128/25"])
        self.assertEqual(args, [])

    def test_surensemble_d_un_reseau_connecte_conserve(self):
        """10.0.0.0/8 n'est PAS un sous-réseau de 192.168.50.0/24 : à conserver."""
        args, _ = self._args(["10.0.0.0/8"])
        self.assertEqual(args, ["--route", "10.0.0.0", "255.0.0.0", "net_gateway"])

    def test_melange_conserve_l_ordre_et_filtre(self):
        args, _ = self._args(["10.0.20.0/24", "2001:db8::/32", "192.168.50.0/24",
                              "bidon", "10.0.10.0/24"])
        self.assertEqual(args, ["--route", "10.0.20.0", "255.255.255.0", "net_gateway",
                                "--route", "10.0.10.0", "255.255.255.0", "net_gateway"])

    def test_aucune_exclusion(self):
        self.assertEqual(self._args([])[0], [])


class ProtectedRoutesTest(unittest.TestCase):

    def _daemon(self, tmp):
        d = FakeDaemon()
        d._orig_gw, d._orig_iface = "192.168.50.1", "eth0"
        m_network.TOR_ROUTES_FILE = tmp
        return d

    def setUp(self):
        import tempfile
        self._tmpdir = tempfile.TemporaryDirectory()
        self.routes_file = __import__("pathlib").Path(self._tmpdir.name) / "routes.txt"
        self._saved = m_network.TOR_ROUTES_FILE

    def tearDown(self):
        m_network.TOR_ROUTES_FILE = self._saved
        self._tmpdir.cleanup()

    def test_ajoute_et_persiste(self):
        d = self._daemon(self.routes_file)
        r = Recorder()
        with patched_run(r):
            d._add_protected_routes({"1.2.3.4", "5.6.7.8"}, "test")
        self.assertEqual(r.count("route replace", "1.2.3.4/32", "via 192.168.50.1"), 1)
        self.assertEqual(r.count("route replace", "5.6.7.8/32"), 1)
        self.assertEqual(d._protected_routes, {"1.2.3.4", "5.6.7.8"})
        self.assertEqual(set(self.routes_file.read_text().split()), {"1.2.3.4", "5.6.7.8"})

    def test_ne_reajoute_pas_une_ip_connue_et_en_place(self):
        d = self._daemon(self.routes_file)
        with patched_run(Recorder()):
            d._add_protected_routes({"1.2.3.4"}, "a")
        r = Recorder({"route show": (0, b"default via 192.168.50.1 dev eth0 proto dhcp\n"
                                        b"1.2.3.4 via 192.168.50.1 dev eth0 \n")})
        with patched_run(r):
            self.assertEqual(d._add_protected_routes({"1.2.3.4"}, "b"), 0)
        self.assertEqual(r.count("route replace"), 0, "route ajoutée deux fois")

    def test_repose_une_ip_connue_effacee_par_un_tiers(self):
        """systemd-networkd, à son redémarrage, retire les routes qu'il n'a pas
        posées : se fier à l'ensemble en mémoire laissait le relais d'entrée
        dans le tunnel qui dépend de lui (boucle infinie, 23/10)."""
        d = self._daemon(self.routes_file)
        with patched_run(Recorder()):
            d._add_protected_routes({"1.2.3.4", "5.6.7.8"}, "a")
        # 1.2.3.4 effacée ; 5.6.7.8 encore là
        r = Recorder({"route show": (0, b"5.6.7.8 via 192.168.50.1 dev eth0\n"
                                        b"0.0.0.0/1 dev tun-katakomba scope link\n")})
        with patched_run(r):
            self.assertEqual(d._add_protected_routes({"1.2.3.4", "5.6.7.8"}, "b"), 1)
        self.assertEqual(r.count("route replace", "1.2.3.4/32", "via 192.168.50.1 dev eth0"), 1)
        self.assertEqual(r.count("route replace", "5.6.7.8/32"), 0)
        self.assertTrue(d.has_log("effacée(s) par un tiers", "WARN"))
        self.assertTrue(d.has_log("1.2.3.4", "WARN"))

    def test_route_d_un_relais_dans_le_tunnel_reposee(self):
        """La /32 existe, mais par une autre interface : à reposer."""
        d = self._daemon(self.routes_file)
        with patched_run(Recorder()):
            d._add_protected_routes({"1.2.3.4"}, "a")
        r = Recorder({"route show": (0, b"1.2.3.4 dev tun-katakomba scope link\n")})
        with patched_run(r):
            self.assertEqual(d._add_protected_routes({"1.2.3.4"}, "b"), 1)

    def test_table_lue_seulement_pour_les_ip_connues(self):
        d = self._daemon(self.routes_file)
        r = Recorder()
        with patched_run(r):
            d._add_protected_routes({"1.2.3.4"}, "a")
        self.assertFalse(r.ran("route show"), r.dump())

    def test_filtre_loopback_nul_et_ipv6(self):
        d = self._daemon(self.routes_file)
        r = Recorder()
        with patched_run(r):
            d._add_protected_routes(
                {"127.0.0.1", "0.0.0.0", "2001:db8::1", "pas-une-ip", "8.8.8.8"}, "t")
        self.assertEqual(r.count("route replace"), 1, r.dump())
        self.assertEqual(d._protected_routes, {"8.8.8.8"})

    def test_protect_sans_passerelle_ne_fait_rien(self):
        """#6 : sans passerelle, aucune route n'est posée (d'où l'alerte ajoutée)."""
        d = FakeDaemon()
        d._orig_gw, d.tor_process = None, object()
        r = Recorder()
        with patched_run(r):
            d._protect_tor_routes()
        self.assertEqual(r.calls, [])

    def test_protect_utilise_le_controlport_en_priorite(self):
        d = self._daemon(self.routes_file)
        d.tor_process = type("P", (), {"pid": 99})()
        d._tor_relay_ips = lambda: {"77.1.1.1"}
        r = Recorder()
        with patched_run(r):
            d._protect_tor_routes()
        self.assertTrue(r.ran("route replace", "77.1.1.1/32"))
        self.assertEqual(r.count("ss -tnp"), 0, "repli ss utilisé alors que ControlPort a répondu")
        self.assertTrue(d.has_log("via ControlPort"))

    def test_protect_repli_sur_ss(self):
        d = self._daemon(self.routes_file)
        d.tor_process = type("P", (), {"pid": 99})()
        d._tor_relay_ips = lambda: set()
        # Format RÉEL de « ss -tnp state established » : le filtre par état
        # supprime la colonne State, il ne reste que 4 champs et le pair est
        # en index 3 (vérifié sur la machine, cf. commentaire de _protect_tor_routes).
        ss = ("Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
              "0 0 192.168.50.20:41234 88.1.1.1:9001 users:((\"tor\",pid=99,fd=9))\n"
              "0 0 192.168.50.20:41235 [2001:db8::5]:443 users:((\"tor\",pid=99,fd=10))\n"
              "0 0 192.168.50.20:41236 99.9.9.9:443 users:((\"autre\",pid=7,fd=3))\n")
        d._uid_processus = lambda pid: 0          # Tor resté root
        r = Recorder({"ss -tnpe": (0, ss)})
        with patched_run(r):
            d._protect_tor_routes()
        self.assertTrue(r.ran("route replace", "88.1.1.1/32"))
        self.assertFalse(r.ran("route replace", "99.9.9.9"), "socket d'un autre process pris")
        self.assertFalse(any("2001" in c for c in r.calls), "pair IPv6 pris en compte")

    def test_repli_sur_ss_sans_cap_sys_ptrace(self):
        """Tor sous debian-tor : sans CAP_SYS_PTRACE, ss n'affiche pas son
        pid ; ses sockets sont reconnus à leur propriétaire."""
        d = self._daemon(self.routes_file)
        d.tor_process = type("P", (), {"pid": 99})()
        d._tor_relay_ips = lambda: set()
        d._uid_processus = lambda pid: 113
        ss = ("Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
              "0 0 192.168.50.20:41234 88.1.1.1:9001 timer:(keepalive,1min,0) uid:113 ino:1 sk:1 <->\n"
              "0 0 192.168.50.20:41236 99.9.9.9:443 uid:1130 ino:2 sk:2 <->\n"
              "0 0 192.168.50.20:41237 77.7.7.7:443 users:((\"x\",pid=990,fd=3)) uid:0 ino:3 <->\n")
        r = Recorder({"ss -tnpe": (0, ss)})
        with patched_run(r):
            d._protect_tor_routes()
        self.assertTrue(r.ran("route replace", "88.1.1.1/32"))
        self.assertFalse(r.ran("route replace", "99.9.9.9"), "uid voisin pris")
        self.assertFalse(r.ran("route replace", "77.7.7.7"), "pid=990 pris pour pid=99")

    def test_uid_d_un_processus(self):
        import os
        self.assertEqual(m_network.NetworkMixin._uid_processus(os.getpid()), os.geteuid())
        self.assertEqual(m_network.NetworkMixin._uid_processus(10 ** 9), 0)

    def test_cleanup_supprime_courantes_et_persistees(self):
        d = self._daemon(self.routes_file)
        self.routes_file.write_text("11.11.11.11\n22.22.22.22\n")
        d._protected_routes = {"33.33.33.33"}
        r = Recorder()
        with patched_run(r):
            d._cleanup_tor_routes()
        for ip in ("11.11.11.11", "22.22.22.22", "33.33.33.33"):
            self.assertTrue(r.ran("route del", f"{ip}/32"), f"{ip} non supprimée")
        self.assertFalse(self.routes_file.exists())
        self.assertEqual(d._protected_routes, set())
        self.assertTrue(d.has_log("3 route(s) /32 Tor supprimée(s)", "INFO"))

    def test_cleanup_ne_compte_que_les_routes_otees(self):
        # Après un redémarrage, le fichier liste encore les relais mais le
        # noyau n'a plus leurs routes : « ip route del » échoue.
        d = self._daemon(self.routes_file)
        self.routes_file.write_text("11.11.11.11\n22.22.22.22\n33.33.33.33\n")
        r = Recorder({"route del 22.22.22.22": (0, b"")}, default=(2, b""))
        with patched_run(r):
            d._cleanup_tor_routes()
        self.assertTrue(d.has_log("1 route(s) /32 Tor supprimée(s)", "INFO"))
        self.assertFalse(self.routes_file.exists())

    def test_cleanup_silencieux_si_rien_n_est_ote(self):
        d = self._daemon(self.routes_file)
        self.routes_file.write_text("11.11.11.11\n")
        r = Recorder(default=(2, b""))
        with patched_run(r):
            d._cleanup_tor_routes()
        self.assertFalse(any("supprimée" in m for _, m in d.logs))
        self.assertFalse(self.routes_file.exists())


class MontageTunnelTest(unittest.TestCase):
    """OpenVPN ne touche plus au réseau : le daemon pose adresse et routes."""

    REGLAGES = {"ifconfig": ("10.8.0.2", "255.255.255.0"), "topology": "subnet",
                "tun_mtu": None, "routes": [], "dns": [], "refus": []}

    def _monter(self, reglages=None, rec=None, **cfg):
        import ipaddress
        d = FakeDaemon(config=cfg, _tun_iface="tun-katakomba",
                       _orig_gw="192.168.1.1", _orig_iface="eth0")
        d.ordre = []
        d._protect_tor_routes = lambda: d.ordre.append("guards")
        d._connected_networks = lambda: [ipaddress.ip_network("192.168.1.0/24")]
        r = rec or Recorder()
        vrai = r.__call__

        def espion(*cmd, **kw):
            d.ordre.append(" ".join(cmd))
            return vrai(*cmd, **kw)
        with patched_run(espion):
            ok = d._monter_tunnel({**self.REGLAGES, **(reglages or {})})
        return d, r, ok

    def test_guards_proteges_avant_toute_route_du_tunnel(self):
        """Sinon Tor joindrait ses relais par le tunnel qui dépend d'eux."""
        d, r, ok = self._monter()
        self.assertTrue(ok)
        self.assertEqual(d.ordre[0], "guards")
        self.assertTrue(r.ran("ip addr add 10.8.0.2/24 dev tun-katakomba"))
        self.assertTrue(r.ran("ip link set dev tun-katakomba up"))
        for moitie in ("0.0.0.0/1", "128.0.0.0/1"):
            # Portée globale : sinon elles passeraient pour des réseaux locaux.
            self.assertTrue(r.ran(f"ip route replace {moitie} dev tun-katakomba scope global"),
                            moitie)

    def test_point_a_point(self):
        _, r, _ = self._monter({"ifconfig": ("10.8.0.6", "10.8.0.5"), "topology": "net30"})
        self.assertTrue(r.ran("ip addr add 10.8.0.6 peer 10.8.0.5 dev tun-katakomba"))

    def test_exclusions_via_la_passerelle_d_origine(self):
        d, r, _ = self._monter(excluded_ips=["203.0.113.0/24"])
        self.assertTrue(r.ran("ip route replace 203.0.113.0/24 via 192.168.1.1 dev eth0"))
        self.assertEqual(d._routes_exclues, ["203.0.113.0/24"])

    def test_route_poussee_vers_le_lan_ignoree(self):
        """Elle détournerait le trafic du réseau local vers le fournisseur VPN."""
        import ipaddress
        d, r, _ = self._monter({"routes": [ipaddress.ip_network("192.168.1.0/24"),
                                           ipaddress.ip_network("10.9.0.0/16")]})
        self.assertFalse(r.ran("192.168.1.0/24 dev tun-katakomba"))
        self.assertTrue(r.ran("ip route replace 10.9.0.0/16 dev tun-katakomba"))
        self.assertTrue(d.has_log("recouvre un réseau local", "WARN"))

    def test_refus_journalises(self):
        d, _, _ = self._monter({"refus": ["route poussée refusée : x via net_gateway"]})
        self.assertTrue(d.has_log("via net_gateway", "WARN"))

    def test_sans_adresse_rien_n_est_monte(self):
        d, r, ok = self._monter({"ifconfig": None})
        self.assertFalse(ok)
        self.assertEqual(r.calls, [])
        self.assertTrue(d.has_log("aucune adresse", "ERROR"))

    def test_echec_de_l_adresse_arrete_le_montage(self):
        d, r, ok = self._monter(rec=Recorder({"addr add": (1, "")}))
        self.assertFalse(ok)
        self.assertFalse(r.ran("0.0.0.0/1"), "routes posées sur un tunnel sans adresse")

    def test_creation_et_suppression_de_l_interface(self):
        d = FakeDaemon(_tun_iface="tun-katakomba")
        r = Recorder()
        with patched_run(r):
            self.assertTrue(d._creer_tun("katakomba-vpn"))
            d._routes_exclues = ["203.0.113.0/24"]
            d._demonter_tunnel()
        self.assertTrue(r.ran("ip tuntap add dev tun-katakomba mode tun user katakomba-vpn "
                              "group katakomba-vpn"))
        self.assertTrue(r.ran("ip route del 203.0.113.0/24"))
        self.assertEqual(r.calls[-1], "ip link del dev tun-katakomba")
        self.assertEqual(d._routes_exclues, [])


class RoutesPrincipalesTest(unittest.TestCase):

    def test_lecture_de_la_table(self):
        sortie = (b"default via 192.168.1.1 dev wlp2s0 proto dhcp src 192.168.1.20 metric 600\n"
                  b"0.0.0.0/1 dev tun-katakomba scope link\n"
                  b"10.0.0.0/8 via 192.168.1.1 dev wlp2s0\n"
                  b"85.1.1.1 via 192.168.1.1 dev wlp2s0\n"
                  b"192.168.1.0/24 dev wlp2s0 proto kernel scope link src 192.168.1.20\n"
                  b"unreachable 203.0.113.0/24\n")
        with patched_run(Recorder({"route show": (0, sortie)})):
            routes = m_network.NetworkMixin._routes_principales()
        self.assertEqual(routes["0.0.0.0/0"], {"wlp2s0"})
        self.assertEqual(routes["0.0.0.0/1"], {"tun-katakomba"})
        self.assertEqual(routes["85.1.1.1/32"], {"wlp2s0"})
        self.assertEqual(routes["10.0.0.0/8"], {"wlp2s0"})
        self.assertNotIn("203.0.113.0/24", routes)

    def test_table_illisible(self):
        with patched_run(Recorder({"route show": (1, b"")})):
            self.assertEqual(m_network.NetworkMixin._routes_principales(), {})


class VerifierRoutageTest(unittest.TestCase):
    """Ce que systemd-networkd retire à son redémarrage (ManageForeignRoutes=,
    ManageForeignRoutingPolicyRules=), reposé pendant que le tunnel tourne."""

    TABLE = (b"default via 192.168.1.1 dev eth0 proto dhcp\n"
             b"0.0.0.0/1 dev tun-katakomba scope link\n"
             b"128.0.0.0/1 dev tun-katakomba scope link\n"
             b"10.20.0.0/16 via 192.168.1.1 dev eth0\n")
    REGLES = (b"0:\tfrom all lookup local\n"
              b"30300:\tfrom all fwmark 0x1000000/0x1000000 lookup main suppress_prefixlength 1\n"
              b"30301:\tfrom all fwmark 0x1000000/0x1000000 lookup 19265\n"
              b"32766:\tfrom all lookup main\n")

    def _daemon(self):
        d = FakeDaemon(_tun_iface="tun-katakomba", _orig_gw="192.168.1.1",
                       _orig_iface="eth0", _retour_actif=True, _retour_voulu=True,
                       _retour_local="10.8.0.2")
        d._routes_exclues = ["10.20.0.0/16"]
        d.retour = []
        d._retour_entrant_on = lambda local: d.retour.append(local) or True
        return d

    def test_rien_a_faire(self):
        d = self._daemon()
        r = Recorder({"route show table main": (0, self.TABLE), "rule show": (0, self.REGLES),
                      "table 19265": (0, b"default via 192.168.1.1 dev eth0\n")})
        with patched_run(r):
            self.assertEqual(d._verifier_routage(), [])
        self.assertFalse(r.ran("replace"), r.dump())
        self.assertEqual(d.retour, [])
        self.assertFalse(d.logged("", "WARN"))

    def test_tout_efface(self):
        d = self._daemon()
        r = Recorder({"route show table main": (0, b"default via 192.168.1.1 dev eth0\n"),
                      "rule show": (0, b"0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"),
                      "table 19265": (0, b"")})
        with patched_run(r):
            reposes = d._verifier_routage()
        self.assertEqual(reposes, ["10.20.0.0/16", "0.0.0.0/1", "128.0.0.0/1",
                                   "retour des connexions entrantes"])
        self.assertTrue(r.ran("ip route replace 10.20.0.0/16 via 192.168.1.1 dev eth0"))
        self.assertTrue(r.ran("ip route replace 0.0.0.0/1 dev tun-katakomba scope global"))
        self.assertEqual(d.retour, ["10.8.0.2"])
        self.assertTrue(d.has_log("systemd-networkd", "WARN"))

    def test_table_du_retour_videe_seule(self):
        d = self._daemon()
        r = Recorder({"route show table main": (0, self.TABLE), "rule show": (0, self.REGLES),
                      "table 19265": (0, b"")})
        with patched_run(r):
            self.assertEqual(d._verifier_routage(), ["retour des connexions entrantes"])

    def test_priorite_voisine_non_confondue(self):
        d = self._daemon()
        regles = self.REGLES.replace(b"30301:", b"130301:")
        r = Recorder({"route show table main": (0, self.TABLE), "rule show": (0, regles),
                      "table 19265": (0, b"default via 192.168.1.1 dev eth0\n")})
        with patched_run(r):
            self.assertEqual(d._verifier_routage(), ["retour des connexions entrantes"])

    def test_retour_jamais_pose_non_verifie(self):
        """Sans passerelle d'origine, il n'a jamais été posé : rien à tenir."""
        d = self._daemon()
        d._retour_actif = d._retour_voulu = False
        r = Recorder({"route show table main": (0, self.TABLE)})
        with patched_run(r):
            self.assertEqual(d._verifier_routage(), [])
        self.assertFalse(r.ran("rule show"))

    def test_retour_reessaye_apres_un_echec(self):
        """Un échec à le reposer le désactive : il doit être retenté au
        passage suivant, pas oublié jusqu'au prochain tunnel."""
        d = self._daemon()
        essais = []

        def poser(local):
            essais.append(local)
            d._retour_actif = len(essais) > 1        # échoue la première fois
            return d._retour_actif
        d._retour_entrant_on = poser
        r = Recorder({"route show table main": (0, self.TABLE),
                      "rule show": (0, b"32766:\tfrom all lookup main\n")})
        with patched_run(r):
            self.assertEqual(d._verifier_routage(), [])
            self.assertEqual(d._verifier_routage(), ["retour des connexions entrantes"])
        self.assertEqual(essais, ["10.8.0.2", "10.8.0.2"])

    def test_oublie_au_demontage(self):
        d = self._daemon()
        with patched_run(Recorder()):
            d._demonter_tunnel()
        self.assertFalse(d._retour_voulu)

    def test_echec_signale_et_non_compte(self):
        d = self._daemon()
        d._retour_actif = d._retour_voulu = False
        r = Recorder({"route show table main": (0, b""),
                      "route replace": (2, b"")})
        with patched_run(r):
            self.assertEqual(d._verifier_routage(), [])
        self.assertTrue(d.has_log("impossible à reposer", "ERROR"))

    def test_retour_memorise_son_adresse(self):
        d = FakeDaemon(_tun_iface="tun-katakomba", _orig_gw="192.168.1.1", _orig_iface="eth0")
        m_network.SRC_VALID_MARK.write_text("1\n")
        with patched_run(Recorder()):
            self.assertTrue(d._retour_entrant_on("10.8.0.2"))
        self.assertEqual(d._retour_local, "10.8.0.2")
        self.assertTrue(d._retour_voulu)


class RetourEntrantTest(unittest.TestCase):
    """Réponses aux connexions entrantes (SSH…) par la carte d'origine.

    Le comportement réel (session SSH ouverte avant le tunnel qui survit,
    nouvelle connexion acceptée, trafic émis par la machine toujours dans le
    tunnel, filtrage de chemin inverse strict) a été vérifié sur un noyau,
    avec un vrai OpenVPN, dans un espace réseau isolé ; ces tests en gardent
    la forme et l'ordre."""

    REGLAGES = MontageTunnelTest.REGLAGES

    def setUp(self):
        m_network.SRC_VALID_MARK.write_text("0\n")

    def _monter(self, rec=None, gw="192.168.1.1"):
        import ipaddress
        d = FakeDaemon(_tun_iface="tun-katakomba", _orig_gw=gw,
                       _orig_iface="eth0" if gw else None)
        d._protect_tor_routes = lambda: None
        d._connected_networks = lambda: [ipaddress.ip_network("192.168.1.0/24")]
        r = rec or Recorder()
        with patched_run(r):
            ok = d._monter_tunnel(dict(self.REGLAGES))
        return d, r, ok

    def test_pose_avant_les_routes_du_tunnel(self):
        """Pas une seule réponse d'une session SSH ouverte dans le tunnel."""
        d, r, ok = self._monter()
        self.assertTrue(ok)
        self.assertTrue(d._retour_actif)
        regle = r.calls.index(next(c for c in r.calls if "lookup 19265" in c))
        moitie = r.calls.index("ip route replace 0.0.0.0/1 dev tun-katakomba scope global")
        self.assertLess(regle, moitie)
        self.assertLess(r.calls.index(next(c for c in r.calls if "-I OUTPUT -j KATAKOMBA_RETOUR_OUT" in c)),
                        moitie)

    def test_marquage_des_seules_connexions_entrantes(self):
        _, r, _ = self._monter()
        avant = [c.split(" -A KATAKOMBA_RETOUR ", 1)[1] for c in r.calls
                 if " -A KATAKOMBA_RETOUR " in c]
        sortie = [c.split(" -A KATAKOMBA_RETOUR_OUT ", 1)[1] for c in r.calls
                  if " -A KATAKOMBA_RETOUR_OUT " in c]
        # Reçu de l'extérieur, sens « aller », vers la machine : ouverte par
        # le correspondant.  Venue du tunnel : y répondre, donc exclue.
        self.assertEqual(avant[:2], ["-i lo -j RETURN", "-i tun-katakomba -j RETURN"])
        self.assertIn("--ctdir ORIGINAL -m addrtype --dst-type LOCAL -j CONNMARK", avant[2])
        # Émis dans le sens « retour », sauf vers l'adresse du tunnel ; les
        # vraies réponses seulement, pas les erreurs ICMP liées (v4.15.1).
        self.assertIn("--ctstate ESTABLISHED --ctdir REPLY ! --ctorigdst 10.8.0.2 -j CONNMARK",
                      sortie[1])
        for chaine in (avant, sortie):
            self.assertIn("-m connmark --mark 0x1000000/0x1000000 -j MARK", chaine[-1])
        self.assertTrue(r.ran("iptables -t mangle -I PREROUTING -j KATAKOMBA_RETOUR"))

    def _dns_lan(self, **config):
        d = FakeDaemon(config=config, _tun_iface="tun-katakomba", _orig_iface="eth0")
        return d._retour_regles("10.8.0.2")["KATAKOMBA_RETOUR"]

    def test_dns_du_partage_lan_jamais_marque(self):
        """v4.10.0 : la requête DNS d'un client du partage vise la passerelle
        (locale) et n'est redirigée vers le DNS du VPN qu'APRÈS ce marquage.
        Marquée, elle partait vers la passerelle d'origine au lieu du tunnel
        (vérifié sur un noyau : tests_noyau/test_partage_lan.py)."""
        regles = [" ".join(r) for r in self._dns_lan(
            lan_auto=True, lan_iface="ens19", lan_gateway="10.0.0.1")]
        self.assertEqual(regles[2:4], [
            "-i ens19 -d 10.0.0.1 -p udp --dport 53 -j RETURN",
            "-i ens19 -d 10.0.0.1 -p tcp --dport 53 -j RETURN"])
        self.assertIn("CONNMARK", regles[4])

    def test_dns_du_partage_lan_exception_bornee(self):
        cas = {"partage non monté avec le tunnel": {"lan_auto": False, "lan_iface": "ens19"},
               "carte de la passerelle d'origine": {"lan_auto": True, "lan_iface": "eth0"},
               "boucle locale": {"lan_auto": True, "lan_iface": "lo"},
               "passerelle illisible": {"lan_auto": True, "lan_iface": "ens19",
                                        "lan_gateway": "x -j ACCEPT"}}
        for nom, config in cas.items():
            self.assertFalse([r for r in self._dns_lan(**config) if "--dport" in r], nom)

    def test_routage_des_paquets_marques(self):
        _, r, _ = self._monter()
        # Table principale sans ses routes /0 et /1 (défaut, moitiés du
        # tunnel) : réseaux locaux, exclusions et relais Tor restent valables.
        self.assertTrue(r.ran("ip rule add priority 30300 fwmark 0x1000000/0x1000000 "
                              "lookup main suppress_prefixlength 1"))
        self.assertTrue(r.ran("ip rule add priority 30301 fwmark 0x1000000/0x1000000 "
                              "lookup 19265"))
        self.assertTrue(r.ran("ip route replace default via 192.168.1.1 dev eth0 table 19265"))

    def test_filtrage_de_chemin_inverse_strict(self):
        d, _, _ = self._monter()
        self.assertEqual(m_network.SRC_VALID_MARK.read_text().strip(), "1")
        with patched_run(Recorder()):
            d._demonter_tunnel()
        self.assertEqual(m_network.SRC_VALID_MARK.read_text().strip(), "0", "valeur non rendue")

    def test_retire_au_demontage(self):
        d, _, _ = self._monter()
        r = Recorder({" -D ": (1, ""), "rule del": (1, "")})
        with patched_run(r):
            d._demonter_tunnel()
        self.assertFalse(d._retour_actif)
        for attendu in ("iptables -t mangle -D PREROUTING -j KATAKOMBA_RETOUR",
                        "iptables -t mangle -X KATAKOMBA_RETOUR_OUT",
                        "ip rule del priority 30300", "ip rule del priority 30301",
                        "ip route flush table 19265"):
            self.assertTrue(r.ran(attendu), attendu)
        self.assertLess(r.calls.index("ip link del dev tun-katakomba"),
                        r.calls.index("ip route flush table 19265"))

    def test_sans_passerelle_le_tunnel_monte_quand_meme(self):
        """Un poste de travail n'en a pas besoin : erreur visible, pas de panne."""
        d, r, ok = self._monter(gw=None)
        self.assertTrue(ok)
        self.assertFalse(d._retour_actif)
        self.assertTrue(d.has_log("session distante serait coupée", "ERROR"))
        self.assertFalse(r.ran("lookup 19265"))

    def test_echec_tout_ou_rien(self):
        """Module noyau absent (connmark…) : rien ne reste à moitié posé."""
        d, r, ok = self._monter(rec=Recorder({"CONNMARK": (1, "")}))
        self.assertTrue(ok, "le tunnel doit monter malgré tout")
        self.assertFalse(d._retour_actif)
        self.assertTrue(d.has_log("Retour des connexions entrantes impossible", "ERROR"))
        self.assertFalse(r.ran("ip rule add"))
        self.assertTrue(r.ran("iptables -t mangle -X KATAKOMBA_RETOUR"))
        self.assertEqual(m_network.SRC_VALID_MARK.read_text().strip(), "0")

    def test_reconnexion_sans_doublon(self):
        """Chaque montage repart d'un état propre (adresse du tunnel changée)."""
        d, _, _ = self._monter()
        r = Recorder()
        with patched_run(r):
            d._monter_tunnel(dict(self.REGLAGES, ifconfig=("10.8.0.7", "255.255.255.0")))
        nettoyage = r.calls.index("ip rule del priority 30300")
        self.assertLess(nettoyage, r.calls.index(next(c for c in r.calls if "ip rule add" in c)))
        self.assertTrue(r.ran("! --ctorigdst 10.8.0.7"))

    def test_nettoye_au_demarrage_du_service(self):
        d = FakeDaemon()
        r = Recorder({" -D ": (1, ""), "rule del": (1, "")})
        with patched_run(r):
            d.cleanup_stale_rules()
        self.assertTrue(r.ran("iptables -t mangle -X KATAKOMBA_RETOUR"))
        self.assertTrue(r.ran("ip route flush table 19265"))

    def test_expose_au_statut(self):
        d, _, _ = self._monter()
        self.assertTrue(d._status_snapshot()["incoming_return"])


class TorHorsTunnelTest(unittest.TestCase):
    """Tout Tor sort par la carte réseau, sans attendre sa route /32.

    Le comportement réel (source et sortie choisies dès la connexion, autres
    utilisateurs toujours dans le tunnel, réponses acceptées par un filtrage
    de chemin inverse strict) a été vérifié sur un noyau, dans un espace
    réseau isolé ; ces tests en gardent la forme et l'ordre."""

    TOR_UID = 112
    REGLE = "lookup main suppress_prefixlength 1"

    def setUp(self):
        m_network.SRC_VALID_MARK.write_text("0\n")
        self._pwd = m_network.pwd
        m_network.pwd = types.SimpleNamespace(
            getpwnam=lambda n: types.SimpleNamespace(pw_uid=self.TOR_UID))

    def tearDown(self):
        m_network.pwd = self._pwd

    def _monter(self, rec=None, gw="192.168.1.1"):
        return RetourEntrantTest._monter(self, rec, gw)

    REGLAGES = MontageTunnelTest.REGLAGES

    def test_pose_avant_les_routes_du_tunnel(self):
        """Aucune connexion de Tor ne doit pouvoir partir dans le tunnel."""
        d, r, ok = self._monter()
        self.assertTrue(ok)
        self.assertTrue(d._tor_hors_tunnel)
        moitie = r.calls.index("ip route replace 0.0.0.0/1 dev tun-katakomba scope global")
        for regle in (f"ip rule add priority 30302 uidrange 112-112 {self.REGLE}",
                      "ip rule add priority 30303 uidrange 112-112 lookup 19265"):
            self.assertLess(r.calls.index(regle), moitie, regle)

    def test_seul_l_utilisateur_de_tor(self):
        _, r, _ = self._monter()
        regles = [c for c in r.calls if "uidrange" in c]
        self.assertEqual(len(regles), 2)
        self.assertTrue(all("uidrange 112-112 " in c for c in regles))

    def test_reponses_marquees_pour_le_chemin_inverse(self):
        """Inséré après le RETURN de la boucle locale, avant la restauration
        de la marque : le premier paquet est marqué, pas le trafic local."""
        _, r, _ = self._monter()
        marque = ("iptables -t mangle -I KATAKOMBA_RETOUR_OUT 2 -m owner --uid-owner 112 "
                  "-j CONNMARK --set-xmark 0x1000000/0x1000000")
        self.assertTrue(r.ran(marque))
        chaine = [i for i, c in enumerate(r.calls) if " -A KATAKOMBA_RETOUR_OUT " in c]
        self.assertGreater(r.calls.index(marque), chaine[-1], "chaîne encore vide")

    def test_retire_au_demontage(self):
        d, _, _ = self._monter()
        r = Recorder({" -D ": (1, ""), "rule del": (1, "")})
        with patched_run(r):
            d._demonter_tunnel()
        self.assertFalse(d._tor_hors_tunnel)
        self.assertTrue(r.ran("ip rule del priority 30302"))
        self.assertTrue(r.ran("ip rule del priority 30303"))

    def test_sans_utilisateur_tor_rien_n_est_pose(self):
        """Tor resté root : une règle sur root sortirait toute la machine."""
        def absent(_n):
            raise KeyError(_n)
        m_network.pwd = types.SimpleNamespace(getpwnam=absent)
        d, r, ok = self._monter()
        self.assertTrue(ok)
        self.assertTrue(d._retour_actif)
        self.assertFalse(d._tor_hors_tunnel)
        self.assertFalse(r.ran("uidrange"))
        self.assertFalse(r.ran("--uid-owner"))

    def test_echec_sans_toucher_au_retour(self):
        """Une session SSH distante ne dépend pas de ces règles."""
        d, r, ok = self._monter(rec=Recorder({"uid-owner": (1, "")}))
        self.assertTrue(ok)
        self.assertTrue(d._retour_actif, "retour retiré à cause de Tor")
        self.assertFalse(d._tor_hors_tunnel)
        self.assertTrue(d.has_log("Tor hors du tunnel impossible", "WARN"))
        self.assertTrue(r.ran("ip rule del priority 30302"))
        self.assertTrue(r.ran("ip rule del priority 30303"))

    def test_sans_retour_rien_n_est_pose(self):
        """Sa table n'existe pas : les règles n'auraient nulle part où mener."""
        d, r, ok = self._monter(gw=None)
        self.assertTrue(ok)
        self.assertFalse(d._tor_hors_tunnel)
        self.assertFalse(r.ran("uidrange"))

    def test_regle_effacee_reposee(self):
        """systemd-networkd retire les règles qu'il n'a pas posées."""
        d = FakeDaemon(_tun_iface="tun-katakomba", _orig_gw="192.168.1.1",
                       _orig_iface="eth0", _retour_actif=True, _tor_hors_tunnel=True)
        complet = (b"30300:\tx\n30301:\tx\n30302:\tx\n30303:\tx\n")
        table = {"table 19265": (0, b"default via 192.168.1.1 dev eth0\n")}
        with patched_run(Recorder({"rule show": (0, complet), **table})):
            self.assertTrue(d._retour_en_place())
        with patched_run(Recorder({"rule show": (0, b"30300:\tx\n30301:\tx\n"), **table})):
            self.assertFalse(d._retour_en_place())

    def test_echec_passe_sans_boucle_de_reparation(self):
        """Règles refusées : le contrôle des 30 s ne les réclame pas."""
        d = FakeDaemon(_retour_actif=True, _tor_hors_tunnel=False)
        table = {"table 19265": (0, b"default via 192.168.1.1 dev eth0\n")}
        with patched_run(Recorder({"rule show": (0, b"30300:\tx\n30301:\tx\n"), **table})):
            self.assertTrue(d._retour_en_place())

    def test_expose_au_statut(self):
        d, _, _ = self._monter()
        self.assertTrue(d._status_snapshot()["tor_outside_tunnel"])


if __name__ == "__main__":
    unittest.main()
