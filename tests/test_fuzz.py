"""Fuzzing des analyseurs exposés à un tiers : le .ovpn et le .conf WireGuard
(fournisseur, fichier importé, sauvegarde), les options poussées par le
serveur VPN, le torrc, les réglages de config.json.  Bibliothèque standard seulement, graines fixes : un échec se
rejoue à l'identique.

Le .ovpn est confronté à un MODÈLE de la lecture d'OpenVPN 2.7 (vérifié sur
le vrai binaire, voir tests_noyau/test_openvpn_lecture.py) : si validation.py
accepte un fichier, OpenVPN ne doit y lire aucune directive hors liste
blanche.  C'est ainsi qu'ont été trouvées les fins de bloc par préfixe et les
lignes découpées par morceaux de 255 octets (v3.13.0).

Le .conf est lu par le daemon en root.  Propriétés vérifiées sur des
fichiers aléatoires : jamais d'exception ; aucun message ne recopie une
valeur (clé privée en tête) ; un fichier accepté donne des réglages bien
formés, et le fichier que le daemon remet à wg n'en contient pas d'autres —
ni script, ni adresse autre que le pont local.

Le pont WireGuard → Tor (pont_wg.py) lit ce que renvoie un serveur à travers
un relais de sortie Tor, qui peut l'écrire à sa guise : trames TunSafe et TLS
(Proton), réponse HTTP et en-tête VMess (IVPN), tailles d'udp-over-tcp
(Mullvad), réponse du proxy SOCKS.  Propriétés : un lecteur ne lève que ce
que le pont rattrape (sinon le fil meurt et une trace de plusieurs lignes
part au journal que lit le daemon) ; il rend ce que rend un modèle écrit
d'après le format ; il ne lit pas au-delà de ses limites."""

import base64
import ipaddress
import os
import random
import socket
import ssl
import struct
import tempfile
import threading
import unittest

import pont_wg
import validation
from validation import (OVPN_AUTORISEES, OVPN_BLOCS, _RAISONS, _TORRC_RAISONS,
                        analyser_ovpn, analyser_push, analyser_torrc, analyser_wg,
                        conf_wg_noyau)

GRAINES = range(8)
PAR_GRAINE = 400


# ── Modèle de la lecture d'OpenVPN 2.7 (options.c) ───────────────────────────

_ESPACES_C = b" \t\n\v\f\r"     # isspace() en locale C
_TAMPON = 255                    # OPTION_LINE_SIZE - 1


def _morceaux(donnees: bytes):
    """fgets(ligne, 256) : jusqu'au « \\n » inclus, 255 octets au plus."""
    i = 0
    while i < len(donnees):
        j = donnees.find(b"\n", i)
        fin = len(donnees) if j < 0 else j + 1
        fin = min(fin, i + _TAMPON)
        yield donnees[i:fin]
        i = fin


def _jetons_openvpn(ligne: bytes) -> list:
    """parse_line() : espaces, guillemets " et ' en début de jeton seulement
    (ailleurs, ce sont des caractères ordinaires), barre oblique inverse
    (sauf entre '), commentaire # ou ; en début de jeton seulement."""
    jetons, cour, i, n = [], None, 0, len(ligne)
    while i < n:
        c = ligne[i:i + 1]
        if cour is None:
            if c in (b" ", b"\t", b"\n", b"\v", b"\f", b"\r"):
                i += 1
                continue
            if c in (b"#", b";"):
                break
            cour = b""
        if c in (b" ", b"\t", b"\n", b"\v", b"\f", b"\r"):
            jetons.append(cour)
            cour = None
        elif c in (b'"', b"'") and cour == b"":
            fin = ligne.find(c, i + 1)
            if fin < 0:
                return None                 # guillemet non fermé : erreur
            morceau = ligne[i + 1:fin]
            if c == b'"':
                morceau = morceau.replace(b"\\\\", b"\\").replace(b'\\"', b'"')
            cour += morceau
            i = fin
        elif c == b"\\" and i + 1 < n:
            cour += ligne[i + 1:i + 2]
            i += 1
        else:
            cour += c
        i += 1
    if cour is not None:
        jetons.append(cour)
    return jetons


def lecture_openvpn(texte: str):
    """Ce qu'OpenVPN fait du fichier, dans l'ordre : ("directive", nom) pour
    chaque directive lue, ("fatal", raison) s'il s'arrête sur une erreur."""
    bloc = None
    for m in _morceaux(texte.encode("utf-8", "replace")):
        if bloc is not None:
            if m.lstrip(_ESPACES_C).startswith(b"</" + bloc + b">"):
                bloc = None
            continue
        if len(m) == _TAMPON and not m.endswith(b"\n"):
            yield "fatal", "Maximum option line length"
            return
        p = _jetons_openvpn(m)
        if p is None:
            yield "fatal", "No closing quotation"
            return
        if not p:
            continue
        if len(p) == 1 and p[0][:1] == b"<" and p[0][-1:] == b">":
            tag = p[0][1:-1]
            if tag not in (b"connection", b"/connection"):
                bloc = tag
            continue
        nom = p[0][2:] if p[0].startswith(b"--") else p[0]
        if nom == b"setenv" and len(p) >= 3 and p[1] == b"opt":
            nom = p[2][2:] if p[2].startswith(b"--") else p[2]
        yield "directive", nom.decode("utf-8", "replace")
    if bloc is not None:
        yield "fatal", "Endtag missing"


def directives_vues_par_openvpn(texte: str):
    """Noms des directives qu'OpenVPN lirait, ou None s'il refuserait le
    fichier avant d'en appliquer aucune (ligne trop longue, guillemet…)."""
    noms = []
    for genre, valeur in lecture_openvpn(texte):
        if genre == "fatal":
            return None
        noms.append(valeur)
    return noms


# ── Générateurs ───────────────────────────────────────────────────────────────

_PERMISES = sorted(OVPN_AUTORISEES - {"script-security"})
_DANGEREUSES = sorted(_RAISONS)
_ESPACES = [" ", "\t", "  ", "\v", "\f", "\xa0", " ", "\x85", "\r"]


def _ligne_de_bloc(rng, bloc):
    choix = rng.random()
    if choix < 0.5:
        return "".join(rng.choice("ABCDEFabcdef0123456789+/=") for _ in range(rng.choice((4, 64, 76))))
    if choix < 0.65:
        return "b" * rng.choice((200, 250, 253, 254, 255, 256, 300, 509, 510))
    if choix < 0.75:
        return f"</{bloc}>" + rng.choice(("x", " x", "\t", "</ca>", " # z", "\r"))
    if choix < 0.85:
        return "b" * rng.randint(150, 300) + rng.choice(("\r", "\x85", "\v", "")) + \
            "c" * rng.randint(0, 120) + f"</{bloc}>"
    return rng.choice(_ESPACES) + f"</{bloc}>" + rng.choice(("", " ", "\r"))


def _directive(rng):
    nom = rng.choice(_DANGEREUSES if rng.random() < 0.3 else _PERMISES)
    if rng.random() < 0.15:
        nom = "--" + nom
    if rng.random() < 0.1:
        nom = f'"{nom}"'
    if rng.random() < 0.08:
        nom = "setenv opt " + nom
    arg = rng.choice(("", " 1", " /tmp/x.so", ' "a b"', " a#b", " x;y", " \\x"))
    return rng.choice(["", " ", "\t", "\v"]) + nom + arg


def ovpn_aleatoire(rng) -> str:
    lignes = ["client"]
    for _ in range(rng.randint(1, 14)):
        tirage = rng.random()
        if tirage < 0.45:
            lignes.append(_directive(rng))
        elif tirage < 0.55:
            lignes.append(rng.choice(("# commentaire", "; plugin /x.so", "", "   ")))
        elif tirage < 0.65:
            lignes += ["<connection>", _directive(rng), "</connection>"]
        else:
            bloc = rng.choice(sorted(OVPN_BLOCS))
            lignes.append(f"<{bloc}>")
            lignes += [_ligne_de_bloc(rng, bloc) for _ in range(rng.randint(0, 4))]
            if rng.random() < 0.9:
                lignes.append(f"</{bloc}>")
    sep = rng.choice(("\n", "\n", "\r\n"))
    return sep.join(lignes) + sep


class OvpnFuzzTest(unittest.TestCase):

    def test_rien_n_echappe_a_la_validation(self):
        vus = acceptes = 0
        for graine in GRAINES:
            rng = random.Random(graine)
            for k in range(PAR_GRAINE):
                texte = ovpn_aleatoire(rng)
                refus, avert = analyser_ovpn(texte)
                self.assertIsInstance(refus, list)
                self.assertTrue(all(isinstance(m, str) for m in refus + avert))
                noms = directives_vues_par_openvpn(texte)
                if noms is None:
                    continue
                vus += 1
                hors_liste = [n for n in noms if n not in OVPN_AUTORISEES]
                if not refus:
                    acceptes += 1
                    self.assertEqual(hors_liste, [], f"graine {graine}, fichier {k} :\n{texte!r}")
        # Le générateur doit produire des cas des deux sortes, sinon il ne
        # prouve rien.
        self.assertGreater(vus, 500)
        self.assertGreater(acceptes, 100)

    def test_le_modele_reconnait_les_failles_corrigees(self):
        """Le modèle lit bien comme OpenVPN 2.7 : il voit la directive cachée
        des trois formes corrigées en v3.13.0."""
        for texte in ("client\n<ca>\n</ca>x\nplugin /x.so\n",
                      "client\n<ca>\n" + "b" * 255 + "</ca>\nplugin /x.so\n",
                      "client\n<ca>\n" + "b" * 200 + "\r" + "c" * 54 + "</ca>\nplugin /x.so\n"):
            self.assertIn("plugin", directives_vues_par_openvpn(texte))
            self.assertTrue(analyser_ovpn(texte)[0])

    def test_copie_lue_comme_le_texte_valide(self):
        """OpenVPN lit la copie, pas l'original : mêmes directives."""
        rng = random.Random(99)
        for _ in range(500):
            texte = ovpn_aleatoire(rng)
            if analyser_ovpn(texte)[0]:
                continue
            avant = directives_vues_par_openvpn(texte)
            apres = directives_vues_par_openvpn(validation.preparer_copie_ovpn(texte))
            if avant is None:
                continue
            neutralisees = (set(validation.OVPN_GEREES_PAR_LE_DAEMON)
                            | set(validation.OVPN_IMPOSEES_PAR_LE_DAEMON))
            en_tete = [ligne.split()[0] for ligne in validation.OVPN_EN_TETE]
            self.assertEqual(en_tete + [n for n in avant if n not in neutralisees], apres)

    def test_le_passage_par_tor_precede_toute_directive(self):
        """Un bloc <connection> ignore ce qui le suit : le proxy est donc en
        tête de la copie, et aucun autre n'y survit."""
        rng = random.Random(4700)
        for _ in range(500):
            texte = ovpn_aleatoire(rng)
            if analyser_ovpn(texte)[0]:
                continue
            copie = validation.preparer_copie_ovpn(texte)
            vues = directives_vues_par_openvpn(copie)
            if vues is None:
                continue
            self.assertEqual(vues[0], "socks-proxy")
            self.assertEqual(vues.count("socks-proxy"), 1, repr(texte))


# ── Options poussées par le serveur ──────────────────────────────────────────

_NOMBRES = ["0", "1", "576", "1500", "65535", "65536", "-1", "²", "١٤٠٠", "1e3", "0x10", ""]
_ADRESSES = ["10.8.0.2", "10.8.0.1", "0.0.0.0", "255.255.255.255", "255.255.255.0",
             "128.0.0.0", "1.2.3.4", "::1", "10.8.0", "999.1.1.1", "vpn_gateway",
             "net_gateway", "remote_host", "default", "10.8.0.2:53", "[::1]:53"]


def push_aleatoire(rng) -> list:
    options = []
    for _ in range(rng.randint(0, 12)):
        nom = rng.choice(("ifconfig", "topology", "tun-mtu", "route", "route-gateway",
                          "dhcp-option", "dns", "redirect-gateway", "ping", "", "route"))
        args = [rng.choice(_ADRESSES + _NOMBRES + ["subnet", "net30", "p2p", "DNS",
                                                    "server", "address"])
                for _ in range(rng.randint(0, 4))]
        options.append(" ".join([nom] + args))
    return options


class PushFuzzTest(unittest.TestCase):

    def test_jamais_d_exception_et_resultat_borne(self):
        for graine in GRAINES:
            rng = random.Random(1000 + graine)
            for _ in range(PAR_GRAINE):
                options = push_aleatoire(rng)
                r = analyser_push(options, rng.choice(("", "tun-mtu ²\n", "topology subnet\n")))
                self.assertIn(r["topology"], ("net30", "p2p", "subnet"))
                self.assertTrue(r["tun_mtu"] is None or 576 <= r["tun_mtu"] <= 65535, options)
                if r["ifconfig"]:
                    for a in r["ifconfig"]:
                        ipaddress.IPv4Address(a)
                    if r["topology"] == "subnet":
                        net = ipaddress.IPv4Network("/".join(r["ifconfig"]), strict=False)
                        self.assertGreaterEqual(net.prefixlen, validation.TUNNEL_PREFIXE_MIN)
                for net in r["routes"]:
                    self.assertIsInstance(net, ipaddress.IPv4Network)
                    self.assertGreater(net.prefixlen, 0)
                for d in r["dns"]:
                    ipaddress.IPv4Address(d)
                self.assertTrue(all(isinstance(m, str) for m in r["refus"]))

    def test_aucune_route_hors_du_tunnel(self):
        """net_gateway, remote_host ou une passerelle étrangère : jamais."""
        rng = random.Random(7)
        for _ in range(2000):
            options = push_aleatoire(rng)
            passerelle = rng.choice(("net_gateway", "remote_host", "203.0.113.9"))
            options.append(f"route 198.51.100.0 255.255.255.0 {passerelle}")
            r = analyser_push(options)
            gw = [o.split()[1] for o in options
                  if o.startswith("route-gateway ") and len(o.split()) > 1]
            if passerelle == "203.0.113.9" and "203.0.113.9" in gw:
                continue            # passerelle annoncée : le daemon route par dev tun
            if r["ifconfig"] and r["topology"] == "subnet":
                net = ipaddress.IPv4Network("/".join(r["ifconfig"]), strict=False)
                if ipaddress.IPv4Address("203.0.113.9") in net:
                    continue
            self.assertNotIn(ipaddress.IPv4Network("198.51.100.0/24"), r["routes"], options)


# ── torrc et réglages ────────────────────────────────────────────────────────

# ── .conf WireGuard ───────────────────────────────────────────────────────────

SECRET = "Zm9vYmFyU0VDUkVU"          # marqueur : ne doit jamais ressortir
_CLES = [base64.b64encode(bytes(range(i, i + 32))).decode() for i in (0, 32, 64)]
_VALEURS = {
    "privatekey": _CLES + [SECRET, "", "AAAA", _CLES[0][:-1]],
    "publickey": _CLES + [SECRET + "=", " "],
    "presharedkey": _CLES + [SECRET],
    "address": ["10.2.0.2/32", "10.2.0.2/32, fd00::2/128",
                "10.66.0.2/32,fc00:bbbb:bbbb:bb01::2/128", "fd00::2/128", "x", "10.2.0.2",
                "300.1.1.1/32", ""],
    "dns": ["10.2.0.1", "10.2.0.1, 1.1.1.1", "lan", "", "fd00::1", "10.64.0.1"],
    "mtu": ["1280", "1420", "9000", "-1", "x", ""],
    "endpoint": ["185.107.56.211:51820", "[2001:db8::1]:443", "vpn.example:51820",
                 "1.2.3.4", "1.2.3.4:0", "1.2.3.4:70000", ":443"],
    "allowedips": ["0.0.0.0/0", "0.0.0.0/0, ::/0", "10.0.0.0/8"],
    "persistentkeepalive": ["25", "x"],
    "postup": ["rm -rf /", SECRET], "predown": ["sh -c x"],
    "listenport": ["51820"], "table": ["off"], "inconnue": [SECRET],
}
_KATAKOMBA = {
    "Emballage": ["proton", "ivpn", "IVPN", "mullvad", "autre", ""],
    "Serveur": ["95.211.198.169:80", "nom:80", "1.2.3.4", SECRET],
    "Cible": ["95.211.198.167:15351", "x:1", ""],
    "UUID": ["27de860d-5601-412d-8b71-baa048a94b98", "27DE860D-5601-412D-8B71-BAA048A94B98",
             SECRET],
    "Session": [SECRET],
}
_SECTIONS = ["[Interface]", "[Peer]", "[peer]", "[ Interface ]", "[Autre]", "[Peer"]
_FINS = ["\n", "\r\n", "\n\n"]


_REQUIS = {"[Interface]": ("privatekey", "address"), "[Peer]": ("publickey", "endpoint")}


def _valeur(rng, nom):
    """La première valeur de la liste est valide : tirée deux fois sur trois."""
    valeurs = _VALEURS[nom]
    return valeurs[0] if rng.random() < 0.66 else rng.choice(valeurs)


def conf_aleatoire(rng) -> str:
    """Un .conf bien structuré, puis abîmé au hasard : valeurs fausses,
    champ manquant, section en trop, clés inconnues, scripts."""
    lignes = []
    if rng.random() < 0.6:
        for nom in rng.sample(sorted(_KATAKOMBA), rng.randint(0, len(_KATAKOMBA))):
            valeurs = _KATAKOMBA[nom]
            v = valeurs[0] if rng.random() < 0.7 else rng.choice(valeurs)
            lignes.append(f"# Katakomba-{nom} = {v}")
    sections = ["[Interface]", "[Peer]"]
    if rng.random() < 0.15:
        sections.append(rng.choice(_SECTIONS))
    autres = sorted(set(_VALEURS) - {n for r in _REQUIS.values() for n in r})
    for section in sections:
        lignes.append(section if rng.random() < 0.9 else rng.choice(_SECTIONS))
        noms = [n for n in _REQUIS.get(section, ()) if rng.random() < 0.95]
        noms += rng.sample(autres, rng.randint(0, 4))
        rng.shuffle(noms)
        for nom in noms:
            nom_ecrit = "".join(c.upper() if rng.random() < 0.3 else c for c in nom)
            sep = rng.choice((" = ", "=", " =", "  =  ", " = ", " : "))
            lignes.append(f"{nom_ecrit}{sep}{_valeur(rng, nom)}")
        if rng.random() < 0.2:
            lignes.append(rng.choice(("# commentaire", "", "  ", "x", SECRET)))
    fin = rng.choice(_FINS)
    return fin.join(lignes) + fin


class WgFuzzTest(unittest.TestCase):

    def test_proprietes(self):
        acceptes = 0
        for graine in GRAINES:
            rng = random.Random(graine)
            for _ in range(PAR_GRAINE):
                texte = conf_aleatoire(rng)
                r, refus, avert = analyser_wg(texte)
                for m in refus + avert:
                    self.assertNotIn(SECRET, m, f"valeur recopiée : {texte!r}")
                    for cle in _CLES:
                        self.assertNotIn(cle, m)
                self.assertEqual(r is None, bool(refus), texte)
                if r is None:
                    continue
                acceptes += 1
                self._bien_forme(r, texte)
        self.assertGreater(acceptes, 50, "fuzzing trop peu productif : rien n'est accepté")

    def _bien_forme(self, r, texte):
        for cle in ("cle_privee", "cle_publique"):
            self.assertTrue(validation.cle_wg_valide(r[cle]), texte)
        self.assertEqual(ipaddress.ip_address(r["adresse"]).version, 4)
        for d in r["dns"]:
            self.assertEqual(ipaddress.ip_address(d).version, 4)
        self.assertIn(r["emballage"], validation.WG_EMBALLAGES)
        hote, _, port = r["serveur"].rpartition(":")
        ipaddress.ip_address(hote.strip("[]"))
        self.assertTrue(0 < int(port) < 65536)
        if r["emballage"] == "ivpn":
            self.assertTrue(r["cible"] and r["uuid"], texte)
        noyau = conf_wg_noyau(r, "127.0.0.1:51871")
        self.assertNotIn(SECRET, noyau)
        lignes = [l for l in noyau.splitlines() if "=" in l]
        self.assertEqual({l.split("=")[0].strip() for l in lignes} - {"PresharedKey"},
                         {"PrivateKey", "PublicKey", "AllowedIPs", "Endpoint",
                          "PersistentKeepalive"})
        self.assertIn("Endpoint = 127.0.0.1:51871", noyau)

    def test_jamais_d_exception_sur_n_importe_quoi(self):
        rng = random.Random(9)
        alphabet = "[]=#\n\r\t\x00éKatakomba-PrivateKey/+0123456789.: "
        for _ in range(4000):
            texte = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
            r, refus, avert = analyser_wg(texte)
            self.assertIsInstance(refus, list)
            self.assertIsInstance(avert, list)


class TorrcFuzzTest(unittest.TestCase):

    def test_option_dangereuse_toujours_refusee(self):
        rng = random.Random(3)
        sures = sorted(validation.TORRC_AUTORISEES)
        for _ in range(3000):
            lignes = [rng.choice(sures) + " 1" for _ in range(rng.randint(0, 5))]
            cle = rng.choice(sorted(_TORRC_RAISONS))
            cle = "".join(c.upper() if rng.random() < 0.5 else c for c in cle)
            cle = rng.choice(("", "+", "/")) + cle
            lignes.insert(rng.randint(0, len(lignes)),
                          rng.choice(("", " ", "\t")) + cle + rng.choice((" x", "\tx", "")))
            self.assertTrue(analyser_torrc("\n".join(lignes)), lignes)

    def test_jamais_d_exception(self):
        rng = random.Random(4)
        alphabet = "SocksPort Log #\\\n\r\t\x00é+/ 9050"
        for _ in range(3000):
            texte = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
            self.assertIsInstance(analyser_torrc(texte), list)


class ReglagesFuzzTest(unittest.TestCase):

    def test_jamais_d_exception(self):
        rng = random.Random(5)
        alphabet = "0123456789./:abcdefx-\n\x00 \t%[]é"
        for _ in range(4000):
            saisie = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
            for f in (validation.verifier_exclusion, validation.verifier_dns,
                      validation.verifier_domaine):
                valeur, erreur = f(saisie)
                self.assertIsInstance(valeur, str)
                self.assertIsInstance(erreur, str)
            self.assertIsInstance(validation.composant_sur(saisie), bool)
            self.assertIsInstance(validation.chemin_fournisseur_sur(saisie), bool)
            self.assertIsInstance(validation.interface_lan_admissible(saisie), bool)

    def test_valeurs_admises_bien_formees(self):
        rng = random.Random(6)
        alphabet = "0123456789./:abcdef-\n "
        for _ in range(4000):
            saisie = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 25)))
            valeur, erreur = validation.verifier_exclusion(saisie)
            if valeur:
                net = ipaddress.ip_network(valeur)
                self.assertEqual(net.version, 4)
                self.assertTrue(net.prefixlen >= validation.PREFIXE_PUBLIC_MIN
                                or validation.exclusion_locale(net), saisie)
            valeur, _ = validation.verifier_domaine(saisie)
            if valeur:
                self.assertNotIn("\n", valeur)
                self.assertNotIn(" ", valeur)
            if validation.composant_sur(saisie):
                self.assertNotIn("/", saisie)
                self.assertNotIn(saisie, (".", ".."))


# ── Pont WireGuard → Tor ─────────────────────────────────────────────────────

DESCENTE = (OSError, pont_wg.ErreurPont, struct.error)   # rattrapé par Pont._descendre
OUVERTURE = (OSError, pont_wg.ErreurPont)                # rattrapé par Pont._connexion


class _FauxFlux:
    """Le côté réseau : rend les octets par morceaux de taille aléatoire,
    puis b"" (fin de connexion).  Garde ce qu'on lui envoie."""

    def __init__(self, donnees: bytes, rng):
        self.donnees, self.pos, self.rng = donnees, 0, rng
        self.envoye = bytearray()

    def recv(self, n):
        k = min(n, self.rng.randint(1, 64))
        m = self.donnees[self.pos:self.pos + k]
        self.pos += len(m)
        return m

    def sendall(self, d):
        self.envoye += d

    def close(self):
        pass


def _tous(recevoir, attendues=DESCENTE) -> list:
    """Les paquets lus jusqu'à la première erreur, qui doit être attendue :
    toute autre exception remonte et fait échouer l'essai."""
    paquets = []
    try:
        while True:
            paquets.append(recevoir())
    except attendues:
        return paquets


def _octets(rng, n):
    return bytes(rng.getrandbits(8) for _ in range(n))


def flux_tunsafe(rng) -> bytes:
    """Trames TunSafe valides et invalides, mêlées : normales (paquet de
    données WireGuard ou non), « données » (en-tête retiré), types 0b01 et
    0b11, taille nulle, octets bruts, fin tronquée."""
    flux = b""
    for _ in range(rng.randint(0, 12)):
        tirage = rng.random()
        if tirage < 0.35:
            if rng.random() < 0.6:
                # Paquet de données ; compteur parfois au bord de 2**64.
                compteur = rng.choice((rng.getrandbits(64), 2 ** 64 - 1, 2 ** 64 - 2))
                corps = (b"\x04\x00\x00\x00" + _octets(rng, 4)
                         + compteur.to_bytes(8, "little") + _octets(rng, rng.randint(0, 28)))
            else:
                corps = _octets(rng, rng.randint(1, 40))
            flux += struct.pack(">H", len(corps)) + corps
        elif tirage < 0.65:
            corps = _octets(rng, rng.randint(1, 40))
            flux += struct.pack(">H", 0b10 << 14 | len(corps)) + corps
        elif tirage < 0.75:
            corps = _octets(rng, rng.randint(0, 20))
            flux += struct.pack(">H", rng.choice((0b01, 0b11)) << 14 | len(corps)) + corps
        elif tirage < 0.8:
            flux += rng.choice((b"\x00\x00", b"\x80\x00"))
        elif tirage < 0.9:
            flux += _octets(rng, rng.randint(1, 6))
        else:
            flux += struct.pack(">H", rng.choice((0, 0b10 << 14)) | rng.randint(1, 0x3FFF))
    return flux[:rng.randint(0, len(flux))] if rng.random() < 0.3 else flux


def modele_tunsafe(flux: bytes) -> list:
    """Lecture TunSafe (network_common.cpp), écrite sans le code du pont : les
    paquets rendus avant la première trame invalide ou incomplète."""
    paquets, pos, prefixe, compteur = [], 0, bytes(8), 0
    while pos + 2 <= len(flux):
        entete = flux[pos] << 8 | flux[pos + 1]
        genre, taille = entete >> 14, entete & 0x3FFF
        pos += 2
        if taille == 0 or genre in (0b01, 0b11) or pos + taille > len(flux):
            break
        corps = flux[pos:pos + taille]
        pos += taille
        if genre == 0b00:
            if taille >= 16 and corps[:4] == b"\x04\x00\x00\x00":
                prefixe, compteur = corps[:8], int.from_bytes(corps[8:16], "little")
            paquets.append(corps)
        else:
            compteur = (compteur + 1) % 2 ** 64
            paquets.append(prefixe + compteur.to_bytes(8, "little") + corps)
    return paquets


def modele_udp_tcp(flux: bytes) -> list:
    """udp-over-tcp (forward_traffic.rs) : taille sur 2 octets, puis le
    datagramme ; un datagramme vide est relayé, le pont l'ignore."""
    paquets, pos = [], 0
    while pos + 2 <= len(flux):
        taille = flux[pos] << 8 | flux[pos + 1]
        if pos + 2 + taille > len(flux):
            break
        if taille:
            paquets.append(flux[pos + 2:pos + 2 + taille])
        pos += 2 + taille
    return paquets


def entete_http_aleatoire(rng) -> bytes:
    lignes = [rng.choice((b"HTTP/1.1 200 OK", b"HTTP/1.1 404 Not Found", b"HTTP/1.0 200",
                          b"200", b"HTTP/1.1 2000 x", b"", b"HTTP/1.1  200  OK",
                          _octets(rng, rng.randint(0, 30))))]
    for _ in range(rng.randint(0, 5)):
        lignes.append(rng.choice((b"Content-Type: text/plain", b"X: " + b"y" * rng.randint(0, 3000),
                                  _octets(rng, rng.randint(0, 40)), b"\n", b"\r")))
    texte = b"\r\n".join(lignes) + rng.choice((b"\r\n\r\n", b"\r\n", b"\n\n", b""))
    if rng.random() < 0.1:
        texte = b"A" * rng.randint(8000, 8300) + b"\r\n\r\n"
    return texte + _octets(rng, rng.randint(0, 10))


def modele_http(flux: bytes) -> bool:
    """Vrai si le pont doit accepter : la ligne vide arrive dans les
    HTTP_ENTETE_MAX + 1 premiers octets et le statut contient « 200 »."""
    fin = flux.find(b"\r\n\r\n")
    if fin < 0 or fin + 4 > pont_wg.HTTP_ENTETE_MAX + 1:
        return False
    statut = flux[:fin + 4].split(b"\r\n", 1)[0]
    return b" 200 " in statut + b" "


class PontFuzzTest(unittest.TestCase):

    def test_trames_tunsafe(self):
        for graine in GRAINES:
            rng = random.Random(2000 + graine)
            for _ in range(PAR_GRAINE):
                flux = flux_tunsafe(rng)
                lecteur = pont_wg.Lecteur(pont_wg.lecture_exacte(_FauxFlux(flux, rng)))
                self.assertEqual(_tous(lecteur.paquet), modele_tunsafe(flux), flux.hex())

    def test_udp_sur_tcp(self):
        for graine in GRAINES:
            rng = random.Random(3000 + graine)
            for _ in range(PAR_GRAINE):
                flux = b""
                for _ in range(rng.randint(0, 8)):
                    corps = _octets(rng, rng.choice((0, 1, rng.randint(2, 60))))
                    flux += struct.pack(">H", len(corps)) + corps
                if rng.random() < 0.3:
                    flux = flux[:rng.randint(0, len(flux))]
                if rng.random() < 0.2:
                    flux += _octets(rng, rng.randint(1, 4))
                liaison = pont_wg.LiaisonUdpTcp(_FauxFlux(flux, rng))
                self.assertEqual(_tous(liaison.recevoir), modele_udp_tcp(flux), flux.hex())

    def test_entete_http(self):
        for graine in GRAINES:
            rng = random.Random(4000 + graine)
            for _ in range(PAR_GRAINE // 4):
                flux = entete_http_aleatoire(rng)
                source = _FauxFlux(flux, rng)
                try:
                    pont_wg.lire_entete_http(pont_wg.lecture_exacte(source))
                    accepte = True
                except pont_wg.ErreurPont:
                    accepte = False
                self.assertEqual(accepte, modele_http(flux), flux[:200])
                self.assertLessEqual(source.pos, pont_wg.HTTP_ENTETE_MAX + 1)

    def test_tls_du_serveur(self):
        """Ce qu'un relais de sortie renvoie au ClientHello : OpenSSL ne doit
        lever qu'une erreur que le pont rattrape (ssl.SSLError est un OSError)."""
        contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexte.check_hostname = False
        contexte.verify_mode = ssl.CERT_NONE
        rng = random.Random(5000)
        for _ in range(600):
            tirage = rng.random()
            if tirage < 0.4:
                corps = _octets(rng, rng.randint(0, 300))
                flux = bytes([rng.choice((0x14, 0x15, 0x16, 0x17)), 3, rng.choice((1, 3, 4))]) \
                    + struct.pack(">H", rng.choice((len(corps), rng.randint(0, 0x4800)))) + corps
            elif tirage < 0.6:
                flux = b"\x16\x03\x03" + struct.pack(">H", 4 + 40) + b"\x02\x00\x00\x28" \
                    + _octets(rng, 40)
            else:
                flux = _octets(rng, rng.randint(0, 400))
            source = _FauxFlux(flux, rng)
            with self.assertRaises(OUVERTURE):
                pont_wg.TLSMemoire(source, contexte, "github.com")
            self.assertTrue(source.envoye.startswith(b"\x16\x03"), "ClientHello")

    def test_reponse_socks(self):
        """La réponse du proxy : seules des erreurs rattrapées ; une réponse
        bien formée laisse le flux exactement après l'adresse liée."""
        with tempfile.TemporaryDirectory() as dossier:
            chemin = os.path.join(dossier, "socks")
            ecoute = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ecoute.bind(chemin)
            ecoute.listen(8)
            self.addCleanup(ecoute.close)
            rng = random.Random(6000)
            reponses = []
            for _ in range(300):
                genre = rng.choice((1, 3, 4))
                adresse = {1: _octets(rng, 4), 4: _octets(rng, 16)}.get(genre)
                if adresse is None:
                    nom = _octets(rng, rng.randint(0, 40))
                    adresse = bytes([len(nom)]) + nom
                bonne = b"\x05\x00" + b"\x05\x00\x00" + bytes([genre]) + adresse \
                    + _octets(rng, 2)
                tirage = rng.random()
                if tirage < 0.4:
                    reponses.append((bonne + b"SUITE", True))
                elif tirage < 0.7:
                    coupe = bytearray(bonne)
                    for _ in range(rng.randint(1, 3)):
                        coupe[rng.randrange(len(coupe))] = rng.getrandbits(8)
                    reponses.append((bytes(coupe)[:rng.randint(0, len(coupe))], False))
                else:
                    reponses.append((_octets(rng, rng.randint(0, 30)), False))

            def servir():
                for reponse, _ in reponses:
                    c, _ = ecoute.accept()
                    with c:
                        c.settimeout(5)
                        try:
                            c.recv(3)
                            c.sendall(reponse)
                            c.shutdown(socket.SHUT_WR)
                            c.recv(64)
                        except OSError:
                            pass
            fil = threading.Thread(target=servir, daemon=True)
            fil.start()
            for reponse, bonne in reponses:
                try:
                    s = pont_wg.ouvrir_socks("unix:" + chemin, "185.65.134.82", 443)
                except OUVERTURE:
                    self.assertFalse(bonne, reponse.hex())
                    continue
                with s:
                    if bonne:
                        self.assertEqual(pont_wg.lecture_exacte(s)(5), b"SUITE")
            fil.join(10)

    def test_journal_sur_une_ligne(self):
        """Tout message, quel qu'en soit le texte (statut HTTP cité, erreur
        d'OpenSSL…), donne une seule ligne imprimable, encodable en UTF-8."""
        lignes = []
        pont = pont_wg.Pont("127.0.0.1:0", None, "aucun", journal=lignes.append)
        self.addCleanup(pont.udp.close)
        rng = random.Random(7000)
        reserve = "aZé 200\n\r\t\x00\x1b\x7f\x85  \x1c\x1d\x1e‎\ud800﻿Connecté"
        for _ in range(3000):
            message = "".join(rng.choice(reserve) if rng.random() < 0.8
                              else chr(rng.randint(0, 0x10FFFF)) for _ in range(rng.randint(0, 30)))
            pont.journal(message)
            ligne = lignes[-1]
            self.assertLessEqual(len(ligne.splitlines()), 1, repr(message))
            self.assertTrue(ligne.isprintable(), repr(ligne))
            ligne.encode("utf-8")


try:
    from tests.test_vmess import AESGCM, UUID, ServeurVMess
except ImportError:                                    # pragma: no cover
    AESGCM = None


@unittest.skipIf(AESGCM is None, "python3-cryptography absent")
class VMessFuzzTest(unittest.TestCase):
    """Réponse du serveur V2Ray : en-tête HTTP, en-tête de réponse AEAD, puis
    morceaux.  Une réponse intacte rend le paquet ; tout octet changé dans la
    partie chiffrée est refusé (c'est le rôle de l'AEAD)."""

    def test_reponses_alterees(self):
        rng = random.Random(8000)
        for _ in range(400):
            alea = lambda n: _octets(rng, n)          # noqa: E731
            session = pont_wg.SessionVMess(UUID, "95.211.198.167:15351", alea=alea)
            requete = ServeurVMess().ouvrir_entete(
                pont_wg.lecture_exacte(_FauxFlux(session.entete(), rng)))
            http = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
            aead = ServeurVMess.reponse(requete)
            paquet = _octets(rng, rng.randint(1, 80))
            intacte = http + aead + struct.pack(">H", len(paquet)) + paquet
            tirage = rng.random()
            if tirage < 0.2:
                flux, attendu = intacte, [paquet]
            elif tirage < 0.6:
                i = len(http) + rng.randrange(len(aead))
                flux = bytearray(intacte)
                flux[i] ^= 1 << rng.randrange(8)
                flux, attendu = bytes(flux), []
            elif tirage < 0.7:
                flux, attendu = intacte[:rng.randrange(len(intacte))], None
            elif tirage < 0.8:
                # Chiffrée correctement, mais pas pour cette requête.
                autre = dict(requete, v=(requete["v"] + rng.randint(1, 255)) % 256)
                flux, attendu = http + ServeurVMess.reponse(autre) + intacte[len(http) + len(aead):], []
            else:
                flux, attendu = http + _octets(rng, rng.randint(0, 80)), []
            liaison = pont_wg.LiaisonVMess(_FauxFlux(flux, rng), session)
            recus = _tous(liaison.recevoir)
            if attendu is None:
                self.assertEqual(recus, [])
            else:
                self.assertEqual(recus, attendu, flux.hex())


if __name__ == "__main__":
    unittest.main()
