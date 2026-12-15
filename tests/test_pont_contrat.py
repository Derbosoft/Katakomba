"""
Le contrat du pont WireGuard → Tor, vu de l'extérieur.

Le pont est lancé comme le lance le daemon (daemon/wireguard.py,
_lancer_pont) : même ligne de commande, sortie et erreurs mêlées, lues ligne
à ligne en UTF-8, environnement réduit, dossier « / ».  On n'observe que ce
qu'il échange avec le réseau (faux proxy SOCKS5, faux serveurs) et ce qu'il
écrit au journal.  Aucune classe du pont n'est importée : les faux serveurs
sont écrits d'après les formats (TunSafe, VMess de v2fly/v2ray-core,
udp-over-tcp de mullvad/udp-over-tcp), pas d'après pont_wg.py.

Le contrat :
  options    --emballage {proton,ivpn,mullvad}, --serveur, --cible, --uuid,
             --sni, --socks (IP:port, unix:/chemin ou « aucun »), --ecoute,
             --wireguard PORT ; options invalides : sortie en erreur.
  journal    une ligne par message, préfixée de « HH:MM:SS », imprimable,
             en UTF-8.  Le daemon y lit « Écoute UDP » (prêt), « Connecté »
             (nouveau circuit), « Échec » et « Connexion perdue ».
  conduite   connexion ouverte au premier paquet ; reprise avec une attente
             qui double de 1 s jusqu'à 30 s, et revient à 1 s après une
             connexion réussie ; seuls les paquets du port --wireguard sont
             pris, et le retour va à ce port ; arrêt immédiat sur SIGTERM.

Pour éprouver une autre mise en œuvre du pont (binaire compilé…), donner sa
commande dans KATAKOMBA_PONT, par exemple :
  KATAKOMBA_PONT=/chemin/pont-wg bash run-tests.sh tests.test_pont_contrat
Le plafond de 30 s demande 90 s d'attente : KATAKOMBA_ESSAIS_LONGS=1.

Tout reste sur 127.0.0.1 ou une socket Unix : aucun accès au réseau, aucun
droit particulier.
"""

import hashlib
import hmac
import ipaddress
import os
import pathlib
import random
import re
import shlex
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
import zlib

RACINE = pathlib.Path(__file__).resolve().parents[1]
COMMANDE = (shlex.split(os.environ["KATAKOMBA_PONT"]) if os.environ.get("KATAKOMBA_PONT")
            else [sys.executable, "-I", str(RACINE / "pont_wg.py")])
ESSAIS_LONGS = os.environ.get("KATAKOMBA_ESSAIS_LONGS") == "1"
HORODATAGE = re.compile(r"\d\d:\d\d:\d\d ")
DELAI = 10                       # s, pour tout ce qui doit arriver

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:                                    # pragma: no cover
    AESGCM = None


def port_libre(genre=socket.SOCK_DGRAM) -> int:
    with socket.socket(socket.AF_INET, genre) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def lire_exact(sock, n: int) -> bytes:
    d = b""
    while len(d) < n:
        m = sock.recv(n - len(d))
        if not m:
            raise EOFError
        d += m
    return d


def attendre(condition, delai=DELAI) -> bool:
    fin = time.monotonic() + delai
    while time.monotonic() < fin:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


# ── Le pont, comme le lance le daemon ────────────────────────────────────────

class Pont:
    def __init__(self, *options, port_wg=True):
        self.wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.wg.bind(("127.0.0.1", 0))
        self.wg.settimeout(5)
        self.port = port_libre()
        cmd = COMMANDE + list(options) + ["--ecoute", f"127.0.0.1:{self.port}"]
        if port_wg:
            cmd += ["--wireguard", str(self.wg.getsockname()[1])]
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
        self.lignes = []           # (instant, ligne brute)
        self.illisibles = []       # lignes qui ne sont pas de l'UTF-8
        self._fil = threading.Thread(target=self._lire, daemon=True)
        self._fil.start()

    def _lire(self):
        for brute in self.proc.stdout:
            try:
                ligne = brute.decode("utf-8").rstrip("\n")
            except UnicodeDecodeError:
                self.illisibles.append(brute)
                continue
            self.lignes.append((time.monotonic(), ligne))

    def messages(self, prefixe="") -> list:
        """Les messages, horodatage retiré, comme les lit le daemon."""
        return [ligne[9:] for _, ligne in list(self.lignes)
                if ligne[9:].startswith(prefixe)]

    def attendre(self, prefixe, n=1, delai=DELAI):
        if not attendre(lambda: len(self.messages(prefixe)) >= n, delai):
            raise AssertionError(f"pas de « {prefixe} » ({n}) au journal :\n"
                                 + "\n".join(ligne for _, ligne in self.lignes))

    def envoyer(self, paquet: bytes, depuis=None):
        (depuis or self.wg).sendto(paquet, ("127.0.0.1", self.port))

    def recevoir(self) -> bytes:
        return self.wg.recvfrom(65535)[0]

    def vider(self):
        """Jette les réponses en attente (paquets envoyés pour insister)."""
        time.sleep(0.3)
        self.wg.setblocking(False)
        try:
            while True:
                self.wg.recvfrom(65535)
        except BlockingIOError:
            pass
        finally:
            self.wg.settimeout(5)

    def arreter(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._fil.join(5)
        self.proc.stdout.close()
        self.wg.close()


# ── Faux proxy SOCKS5 (Tor) ──────────────────────────────────────────────────

class FauxSocks:
    """RFC 1928, CONNECT seulement.  Note chaque demande ; refuse (code 5)
    les `refus` premières, ou toutes si `refus` vaut None."""

    def __init__(self, unix_dans=None):
        if unix_dans:
            self.chemin = os.path.join(unix_dans, "socks")
            self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.srv.bind(self.chemin)
            self.srv.listen(16)
            self.adresse = "unix:" + self.chemin
        else:
            self.srv = socket.create_server(("127.0.0.1", 0))
            self.adresse = "127.0.0.1:%d" % self.srv.getsockname()[1]
        self.demandes = []         # {"instant", "methodes", "genre", "hote", "port"}
        self.refus = 0
        self._ouvertes = []
        threading.Thread(target=self._accepter, daemon=True).start()

    def _accepter(self):
        try:
            while True:
                c, _ = self.srv.accept()
                self._ouvertes.append(c)
                threading.Thread(target=self._servir, args=(c,), daemon=True).start()
        except OSError:
            pass

    def _servir(self, c):
        try:
            c.settimeout(DELAI)
            version, n = lire_exact(c, 2)
            methodes = set(lire_exact(c, n))
            if version != 5 or 0 not in methodes:
                c.sendall(b"\x05\xff")
                return c.close()
            c.sendall(b"\x05\x00")
            version, commande, _, genre = lire_exact(c, 4)
            if genre == 1:
                hote = str(ipaddress.ip_address(lire_exact(c, 4)))
            elif genre == 4:
                hote = str(ipaddress.ip_address(lire_exact(c, 16)))
            else:
                hote = lire_exact(c, lire_exact(c, 1)[0]).decode()
            port, = struct.unpack(">H", lire_exact(c, 2))
            self.demandes.append({"instant": time.monotonic(), "methodes": methodes,
                                  "genre": genre, "hote": hote, "port": port,
                                  "commande": commande})
            if self.refus is None or len(self.demandes) <= self.refus:
                c.sendall(b"\x05\x05\x00\x01" + bytes(6))
                return c.close()
            s = socket.create_connection((hote, port), timeout=DELAI)
            self._ouvertes.append(s)
            c.sendall(b"\x05\x00\x00\x01" + bytes(6))
            c.settimeout(None)
            s.settimeout(None)
            for a, b in ((c, s), (s, c)):
                threading.Thread(target=self._relayer, args=(a, b), daemon=True).start()
        except (OSError, EOFError):
            c.close()

    @staticmethod
    def _relayer(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def fermer(self):
        for s in [self.srv] + self._ouvertes:
            s.close()


# ── Faux serveurs des fournisseurs ───────────────────────────────────────────

class FauxServeur:
    """Accepte des connexions TCP ; `servir` (par sous-classe) lit les
    paquets WireGuard emballés et répond.  `couper` ferme les connexions
    ouvertes, comme un circuit Tor coupé."""

    def __init__(self):
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.adresse = "127.0.0.1:%d" % self.srv.getsockname()[1]
        self.connexions = []
        self.paquets = []
        self.erreurs = []
        threading.Thread(target=self._accepter, daemon=True).start()

    def _accepter(self):
        try:
            while True:
                c, _ = self.srv.accept()
                self.connexions.append(c)
                threading.Thread(target=self._servir_garde, args=(c,), daemon=True).start()
        except OSError:
            pass

    def _servir_garde(self, c):
        try:
            self.servir(c)
        except (OSError, EOFError):
            pass
        except Exception as e:                       # le pont a mal parlé
            self.erreurs.append(repr(e))
        finally:
            c.close()

    def couper(self):
        for c in self.connexions:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def fermer(self):
        self.srv.close()
        for c in self.connexions:
            c.close()


class FauxMullvad(FauxServeur):
    """tcp2udp (forward_traffic.rs) : taille sur 2 octets, puis le paquet.
    Le « serveur WireGuard » derrière renvoie chaque paquet à l'envers."""

    def servir(self, c):
        while True:
            taille, = struct.unpack(">H", lire_exact(c, 2))
            paquet = lire_exact(c, taille)
            self.paquets.append(paquet)
            c.sendall(struct.pack(">H", taille) + paquet[::-1])


def paquet_donnees(index: int, compteur: int, charge: bytes) -> bytes:
    """Paquet de données WireGuard : type 4, index du destinataire, compteur."""
    return b"\x04\x00\x00\x00" + struct.pack("<IQ", index, compteur) + charge


class FauxProton(FauxServeur):
    """TLS (certificat non vérifié par le pont), puis trames TunSafe : 2
    octets, type sur 2 bits (0b00 paquet entier, 0b10 paquet de données sans
    ses 16 premiers octets), taille sur 14.  Répond à chaque paquet par un
    paquet de données de compteur 1, 2, 3… envoyé en trame 0b10 dès le
    deuxième : le pont doit le reconstruire."""

    INDEX = 7

    def __init__(self, contexte):
        self.contexte = contexte
        self.sni = []
        contexte.sni_callback = lambda _o, nom, _c: self.sni.append(nom)
        super().__init__()

    @classmethod
    def reponse(cls, rang: int, paquet: bytes) -> bytes:
        return paquet_donnees(cls.INDEX, rang, paquet[::-1])

    def servir(self, c):
        t = self.contexte.wrap_socket(c, server_side=True)
        # wrap_socket détache `c` : c'est `t` qu'il faudra couper.
        self.connexions[self.connexions.index(c)] = t
        prefixe, compteur, rang = bytes(8), 0, 0
        while True:
            entete, = struct.unpack(">H", lire_exact(t, 2))
            genre, taille = entete >> 14, entete & 0x3FFF
            if genre == 0b00:
                paquet = lire_exact(t, taille)
                if taille >= 16 and paquet[:4] == b"\x04\x00\x00\x00":
                    prefixe, compteur = paquet[:8], struct.unpack_from("<Q", paquet, 8)[0]
            elif genre == 0b10:
                compteur += 1
                paquet = prefixe + struct.pack("<Q", compteur) + lire_exact(t, taille)
            else:
                raise ValueError(f"trame de type {genre:#04b}")
            self.paquets.append(paquet)
            rang += 1
            r = self.reponse(rang, paquet)
            if rang == 1:
                t.sendall(struct.pack(">H", len(r)) + r)
            else:
                t.sendall(struct.pack(">H", 0b10 << 14 | len(r) - 16) + r[16:])


# VMess « AEAD » côté serveur, d'après v2fly/v2ray-core (proxy/vmess/aead,
# proxy/vmess/encoding/server.go).

def kdf(cle: bytes, *chemin) -> bytes:
    """proxy/vmess/aead/kdf.go : HMAC-SHA256 de clé « VMess AEAD KDF »,
    puis un HMAC par élément du chemin, chacun bâti sur le précédent."""
    def hmac_sur(parent, cle_h):
        def h(message):
            k = (parent(cle_h) if len(cle_h) > 64 else cle_h).ljust(64, b"\0")
            return parent(bytes(x ^ 0x5C for x in k)
                          + parent(bytes(x ^ 0x36 for x in k) + message))
        return h

    def h(m):
        return hmac.new(b"VMess AEAD KDF", m, hashlib.sha256).digest()
    for element in chemin:
        h = hmac_sur(h, element.encode() if isinstance(element, str) else element)
    return h(cle)


class FauxIvpn(FauxServeur):
    """V2Ray : requête HTTP de camouflage, en-tête VMess AEAD (commande UDP,
    sans chiffrement du corps, en morceaux), réponse HTTP, en-tête de
    réponse, puis morceaux de 2 octets de taille dans les deux sens."""

    def __init__(self, identifiant):
        self.cle_cmd = hashlib.md5(uuid.UUID(identifiant).bytes
                                   + b"c48619fe-8f02-49e0-b9e9-edf763e17e21").digest()
        self.statut = b"HTTP/1.1 200 OK"
        self.requetes = []
        super().__init__()

    def _entete(self, c) -> dict:
        auth_id = lire_exact(c, 16)
        d = Cipher(algorithms.AES(kdf(self.cle_cmd, "AES Auth ID Encryption")[:16]),
                   modes.ECB()).decryptor()
        clair = d.update(auth_id) + d.finalize()
        if struct.unpack(">I", clair[12:])[0] != zlib.crc32(clair[:12]):
            raise ValueError("AuthID : identifiant inconnu")
        if abs(struct.unpack(">Q", clair[:8])[0] - time.time()) > 120:
            raise ValueError("AuthID : horodatage hors fenêtre")
        longueur_chiffree, nonce = lire_exact(c, 18), lire_exact(c, 8)
        longueur, = struct.unpack(">H", AESGCM(
            kdf(self.cle_cmd, "VMess Header AEAD Key_Length", auth_id, nonce)[:16]).decrypt(
            kdf(self.cle_cmd, "VMess Header AEAD Nonce_Length", auth_id, nonce)[:12],
            longueur_chiffree, auth_id))
        e = AESGCM(kdf(self.cle_cmd, "VMess Header AEAD Key", auth_id, nonce)[:16]).decrypt(
            kdf(self.cle_cmd, "VMess Header AEAD Nonce", auth_id, nonce)[:12],
            lire_exact(c, longueur + 16), auth_id)
        h = 0x811C9DC5
        for octet in e[:-4]:
            h = ((h ^ octet) * 0x01000193) & 0xFFFFFFFF
        if struct.unpack(">I", e[-4:])[0] != h:
            raise ValueError("FNV de l'en-tête faux")
        taille = {1: 4, 3: 16}[e[40]]
        return {"version": e[0], "iv": e[1:17], "cle": e[17:33], "v": e[33],
                "option": e[34], "securite": e[35] & 0x0F, "commande": e[37],
                "port": struct.unpack(">H", e[38:40])[0],
                "hote": str(ipaddress.ip_address(e[41:41 + taille]))}

    def servir(self, c):
        http = b""
        while not http.endswith(b"\r\n\r\n"):
            http += lire_exact(c, 1)
        r = self._entete(c)
        r["http"] = http.split(b"\r\n", 1)[0]
        self.requetes.append(r)
        cle = hashlib.sha256(r["cle"]).digest()[:16]
        iv = hashlib.sha256(r["iv"]).digest()[:16]
        entete = bytes([r["v"], 0, 0, 0])
        c.sendall(self.statut + b"\r\nContent-Type: text/plain\r\n\r\n"
                  + AESGCM(kdf(cle, "AEAD Resp Header Len Key")[:16]).encrypt(
                      kdf(iv, "AEAD Resp Header Len IV")[:12],
                      struct.pack(">H", len(entete)), None)
                  + AESGCM(kdf(cle, "AEAD Resp Header Key")[:16]).encrypt(
                      kdf(iv, "AEAD Resp Header IV")[:12], entete, None))
        while True:
            taille, = struct.unpack(">H", lire_exact(c, 2))
            paquet = lire_exact(c, taille)
            self.paquets.append(paquet)
            c.sendall(struct.pack(">H", taille) + paquet[::-1])


# ── Les essais ───────────────────────────────────────────────────────────────

def paquets_aleatoires(graine, n=50):
    rng = random.Random(graine)
    return [bytes([rng.choice((1, 2, 4))]) + bytes(3)
            + bytes(rng.getrandbits(8) for _ in range(rng.randint(28, 1400)))
            for _ in range(n)]


class Contrat(unittest.TestCase):

    def lancer(self, *options, port_wg=True) -> Pont:
        pont = Pont(*options, port_wg=port_wg)
        self.addCleanup(self._verifier_journal, pont)
        self.addCleanup(pont.arreter)
        pont.attendre("Écoute UDP")
        return pont

    def _verifier_journal(self, pont):
        self.assertEqual(pont.illisibles, [], "journal hors UTF-8")
        for _, ligne in pont.lignes:
            self.assertRegex(ligne, HORODATAGE, "ligne sans horodatage")
            self.assertTrue(ligne[9:].strip(), "ligne vide")
            self.assertTrue(ligne.isprintable(), repr(ligne))

    def socks(self, unix=False) -> FauxSocks:
        dossier = None
        if unix:
            dossier = tempfile.mkdtemp()
            self.addCleanup(lambda: (os.path.exists(os.path.join(dossier, "socks"))
                                     and os.unlink(os.path.join(dossier, "socks")),
                                     os.rmdir(dossier)))
        s = FauxSocks(dossier)
        self.addCleanup(s.fermer)
        return s

    def serveur(self, genre, *args) -> FauxServeur:
        s = genre(*args)
        self.addCleanup(s.fermer)
        self.addCleanup(lambda: self.assertEqual(s.erreurs, [], "le pont a mal parlé"))
        return s

    def aller_retour(self, pont, paquets, reponse=lambda rang, p: p[::-1]):
        for rang, p in enumerate(paquets, 1):
            pont.envoyer(p)
            self.assertEqual(pont.recevoir(), reponse(rang, p))


class ContratMullvad(Contrat):
    """Ce qui ne dépend pas de l'emballage, éprouvé avec udp-over-tcp (le
    seul qui ne demande ni TLS ni python3-cryptography aux essais)."""

    def mullvad(self, socks="aucun", **k):
        self.srv = self.serveur(FauxMullvad)
        return self.lancer("--emballage", "mullvad", "--serveur", self.srv.adresse,
                           "--socks", socks, **k)

    def test_connexion_au_premier_paquet_par_socks(self):
        socks = self.socks()
        pont = self.mullvad(socks.adresse)
        time.sleep(0.5)
        self.assertEqual((socks.demandes, self.srv.connexions), ([], []),
                         "connexion ouverte avant le premier paquet")
        self.aller_retour(pont, paquets_aleatoires(1))
        pont.attendre("Connecté")
        self.assertEqual(len(socks.demandes), 1, "une seule connexion")
        d = socks.demandes[0]
        hote, port = self.srv.adresse.rsplit(":", 1)
        self.assertEqual((d["commande"], d["genre"], d["hote"], d["port"]),
                         (1, 1, hote, int(port)), "CONNECT vers --serveur, en IPv4")
        self.assertEqual(d["methodes"], {0}, "SOCKS5 sans mot de passe")

    def test_socks_par_socket_unix(self):
        socks = self.socks(unix=True)
        pont = self.mullvad(socks.adresse)
        self.aller_retour(pont, paquets_aleatoires(2, 10))
        self.assertEqual(len(socks.demandes), 1)

    def test_sans_socks(self):
        pont = self.mullvad("aucun")
        self.aller_retour(pont, paquets_aleatoires(3, 10))
        self.assertEqual(len(self.srv.connexions), 1)

    def test_seuls_les_paquets_du_port_wireguard(self):
        pont = self.mullvad()
        intrus = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(intrus.close)
        intrus.bind(("127.0.0.1", 0))
        intrus.settimeout(0.5)
        pont.envoyer(b"\x01intrus", depuis=intrus)
        time.sleep(0.5)
        self.assertEqual(self.srv.connexions, [], "paquet d'un autre port pris")
        self.aller_retour(pont, [b"\x01wireguard"])
        pont.envoyer(b"\x01intrus-2", depuis=intrus)
        self.aller_retour(pont, [b"\x01wireguard-2"])
        self.assertNotIn(b"\x01intrus-2", self.srv.paquets)
        with self.assertRaises(socket.timeout, msg="retour adressé à un autre port"):
            intrus.recvfrom(65535)

    def test_reprise_apres_coupure(self):
        pont = self.mullvad()
        self.aller_retour(pont, [b"\x01avant"])
        pont.attendre("Connecté", 1)
        self.srv.couper()
        pont.attendre("Connexion perdue")
        attendre(lambda: len(self.srv.connexions) == 1)
        # Le paquet suivant rouvre la liaison (le premier peut être perdu,
        # comme en UDP : WireGuard renvoie).
        self.assertTrue(attendre(lambda: (pont.envoyer(b"\x01apres"),
                                          len(pont.messages("Connecté")) >= 2)[1]))
        pont.vider()
        self.aller_retour(pont, [b"\x01encore"])
        self.assertEqual(len(self.srv.connexions), 2)

    def _essais_rythmes(self, socks, n, pendant=None):
        """Un paquet toutes les 50 ms, comme WireGuard qui insiste, jusqu'à
        n demandes au proxy ; rend leurs instants."""
        fin = time.monotonic() + 120
        while len(socks.demandes) < n and time.monotonic() < fin:
            self.pont.envoyer(b"\x01essai")
            if pendant:
                pendant()
            time.sleep(0.05)
        self.assertGreaterEqual(len(socks.demandes), n)
        return [d["instant"] for d in socks.demandes]

    def assert_ecarts(self, instants, attendus):
        ecarts = [b - a for a, b in zip(instants, instants[1:])]
        for ecart, attendu in zip(ecarts, attendus):
            self.assertTrue(attendu - 0.1 <= ecart <= attendu + 0.6,
                            f"écarts {['%.2f' % e for e in ecarts]}, attendus {attendus}")

    def test_attente_double_puis_revient_a_une_seconde(self):
        socks = self.socks()
        socks.refus = 3
        self.pont = self.mullvad(socks.adresse)
        # Trois refus (1 s, 2 s, 4 s d'attente), puis la connexion réussit.
        instants = self._essais_rythmes(socks, 4)
        self.assert_ecarts(instants, [1, 2, 4])
        self.pont.attendre("Connecté")
        self.assertEqual(len(self.pont.messages("Échec")), 3)
        # Circuit coupé, Tor refuse de nouveau : l'attente repart de 1 s.
        socks.refus = None
        self.srv.couper()
        self.pont.attendre("Connexion perdue")
        instants = self._essais_rythmes(socks, 6)
        self.assert_ecarts(instants[4:], [1])

    @unittest.skipUnless(ESSAIS_LONGS, "90 s d'attente : KATAKOMBA_ESSAIS_LONGS=1")
    def test_attente_plafonnee_a_30_s(self):
        socks = self.socks()
        socks.refus = None
        self.pont = self.mullvad(socks.adresse)
        self.assert_ecarts(self._essais_rythmes(socks, 8), [1, 2, 4, 8, 16, 30, 30])

    def test_arret_immediat_sur_sigterm(self):
        pont = self.mullvad()
        self.aller_retour(pont, [b"\x01ouvert"])
        debut = time.monotonic()
        pont.proc.terminate()
        pont.proc.wait(5)
        self.assertLess(time.monotonic() - debut, 1.0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", pont.port))           # port d'écoute rendu

    def test_options_invalides(self):
        for options in (["--emballage", "mullvad"],                       # sans --serveur
                        ["--emballage", "ivpn", "--serveur", "127.0.0.1:1"],
                        ["--emballage", "wireguard", "--serveur", "127.0.0.1:1"],
                        ["--emballage", "mullvad", "--serveur", "127.0.0.1:1",
                         "--wireguard", "x"]):
            r = subprocess.run(COMMANDE + options + ["--ecoute", f"127.0.0.1:{port_libre()}"],
                               capture_output=True, timeout=DELAI, cwd="/",
                               env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
            self.assertNotEqual(r.returncode, 0, options)
            self.assertNotIn("Écoute UDP".encode(), r.stdout + r.stderr, options)


def contexte_tls():
    from tests_noyau import test_wireguard
    if test_wireguard.x509 is None:              # pragma: no cover
        return None
    dossier = pathlib.Path(tempfile.mkdtemp())
    try:
        test_wireguard.certificat(dossier)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(dossier / "cert.pem", dossier / "cle.pem")
    finally:
        for f in dossier.iterdir():
            f.unlink()
        dossier.rmdir()
    return ctx


@unittest.skipIf(AESGCM is None, "python3-cryptography absent")
class ContratProton(Contrat):

    def proton(self, *options):
        self.srv = self.serveur(FauxProton, contexte_tls())
        socks = self.socks()
        return self.lancer("--emballage", "proton", "--serveur", self.srv.adresse,
                           "--socks", socks.adresse, *options)

    def test_aller_retour_et_sni(self):
        pont = self.proton("--sni", "github.com")
        paquets = paquets_aleatoires(4)
        self.aller_retour(pont, paquets, FauxProton.reponse)
        self.assertEqual(self.srv.paquets, paquets)
        self.assertEqual(self.srv.sni, ["github.com"])

    def test_sni_stable_sans_option(self):
        """Le même nom vers un serveur donné, à chaque connexion."""
        pont = self.proton()
        self.aller_retour(pont, [b"\x01un"], FauxProton.reponse)
        self.srv.couper()
        pont.attendre("Connexion perdue")
        self.assertTrue(attendre(lambda: (pont.envoyer(b"\x01deux"),
                                          len(self.srv.sni) >= 2)[1]))
        # Le daemon relance le pont (sonde, reprise) : même nom encore.
        relance = self.lancer("--emballage", "proton", "--serveur", self.srv.adresse,
                              "--socks", "aucun")
        self.aller_retour(relance, [b"\x01trois"], FauxProton.reponse)
        self.assertEqual(len(self.srv.sni), 3)
        self.assertEqual(len(set(self.srv.sni)), 1, self.srv.sni)
        self.assertTrue(self.srv.sni[0])


@unittest.skipIf(AESGCM is None, "python3-cryptography absent")
class ContratIvpn(Contrat):
    UUID = "27de860d-5601-412d-8b71-baa048a94b98"
    CIBLE = "95.211.198.167:15351"

    def ivpn(self):
        self.srv = self.serveur(FauxIvpn, self.UUID)
        socks = self.socks()
        return self.lancer("--emballage", "ivpn", "--serveur", self.srv.adresse,
                           "--cible", self.CIBLE, "--uuid", self.UUID,
                           "--socks", socks.adresse)

    def test_kdf_vecteur_v2ray(self):
        """Le faux serveur suit V2Ray : proxy/vmess/aead/kdf_test.go."""
        self.assertEqual(
            kdf(b"Demo Key for KDF Value Test", "Demo Path for KDF Value Test",
                "Demo Path for KDF Value Test2", "Demo Path for KDF Value Test3").hex(),
            "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892")

    def test_aller_retour(self):
        pont = self.ivpn()
        paquets = paquets_aleatoires(5)
        self.aller_retour(pont, paquets)
        self.assertEqual(self.srv.paquets, paquets)
        r = self.srv.requetes[0]
        self.assertEqual(r["http"], b"GET / HTTP/1.1")
        self.assertEqual(f'{r["hote"]}:{r["port"]}', self.CIBLE)
        self.assertEqual((r["version"], r["commande"], r["securite"], r["option"] & 1),
                         (1, 2, 5, 1), "VMess : UDP, sans chiffrement, en morceaux")

    def test_statut_http_ne_forge_pas_de_ligne(self):
        """La ligne de statut, en clair chez IVPN, peut être écrite par un
        relais de sortie : citée au journal, elle ne doit pas y forger un
        « Connecté » (le daemon remesurerait le circuit) ni des commandes
        de terminal."""
        pont = self.ivpn()
        self.srv.statut = b"HTTP/1.1 500 x\nConnect\xc3\xa9 (faux).\x1b[2J\x85\xe2\x80\xa8Z"
        pont.envoyer(b"\x01un")
        pont.attendre("Connexion perdue")
        self.assertEqual(len(pont.messages("Connecté")), 1, pont.messages())
        for _, ligne in pont.lignes:
            self.assertNotIn("\x1b", ligne)


if __name__ == "__main__":
    unittest.main()
