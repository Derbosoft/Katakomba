"""Faux fournisseur rapide pour le banc du pont : déballe vers le WireGuard
local (127.0.0.1:51820) et remballe ses réponses.  Lecture tamponnée (pas un
appel système par trame), pour que le pont reste le maillon mesuré.

    python3 serveur.py RACINE EMBALLAGE UUID
"""
import socket
import struct
import sys
import threading

RACINE, EMBALLAGE, UUID = sys.argv[1:4]
sys.path.insert(0, RACINE)
from tests.test_pont_contrat import FauxIvpn, contexte_tls, lire_exact  # noqa: E402

import hashlib  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from tests.test_pont_contrat import kdf  # noqa: E402

WG = ("127.0.0.1", 51820)


class Lecteur:
    def __init__(self, sock):
        self.sock, self.buf, self.pos = sock, bytearray(), 0

    def exact(self, n):
        while len(self.buf) - self.pos < n:
            if self.pos:
                del self.buf[:self.pos]
                self.pos = 0
            d = self.sock.recv(262144)
            if not d:
                raise EOFError
            self.buf += d
        r = bytes(self.buf[self.pos:self.pos + n])
        self.pos += n
        return r


def ivpn_poignee(c, faux):
    http = b""
    while not http.endswith(b"\r\n\r\n"):
        http += lire_exact(c, 1)
    r = faux._entete(c)
    cle = hashlib.sha256(r["cle"]).digest()[:16]
    iv = hashlib.sha256(r["iv"]).digest()[:16]
    entete = bytes([r["v"], 0, 0, 0])
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
              + AESGCM(kdf(cle, "AEAD Resp Header Len Key")[:16]).encrypt(
                  kdf(iv, "AEAD Resp Header Len IV")[:12], struct.pack(">H", len(entete)), None)
              + AESGCM(kdf(cle, "AEAD Resp Header Key")[:16]).encrypt(
                  kdf(iv, "AEAD Resp Header IV")[:12], entete, None))


def servir(c, faux, ctx):
    if EMBALLAGE == "proton":
        c = ctx.wrap_socket(c, server_side=True)
    elif EMBALLAGE == "ivpn":
        ivpn_poignee(c, faux)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.connect(WG)
    lec = Lecteur(c)

    def monter():
        prefixe, compteur = bytes(8), 0
        try:
            while True:
                entete, = struct.unpack(">H", lec.exact(2))
                if EMBALLAGE == "proton":
                    genre, taille = entete >> 14, entete & 0x3FFF
                    if genre == 0b00:
                        p = lec.exact(taille)
                        if taille >= 16 and p[:4] == b"\x04\x00\x00\x00":
                            prefixe, compteur = p[:8], struct.unpack_from("<Q", p, 8)[0]
                    else:
                        compteur += 1
                        p = prefixe + struct.pack("<Q", compteur) + lec.exact(taille)
                else:
                    p = lec.exact(entete)
                u.send(p)
        except (OSError, EOFError):
            pass

    def descendre():
        try:
            while True:
                p = u.recv(65535)
                c.sendall(struct.pack(">H", len(p)) + p)   # trame 0b00 / taille
        except OSError:
            pass

    threading.Thread(target=monter, daemon=True).start()
    threading.Thread(target=descendre, daemon=True).start()


def main():
    faux = FauxIvpn(UUID) if EMBALLAGE == "ivpn" else None
    ctx = contexte_tls() if EMBALLAGE == "proton" else None
    srv = socket.create_server(("0.0.0.0", 443))
    print("prêt", flush=True)
    while True:
        c, _ = srv.accept()
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=servir, args=(c, faux, ctx), daemon=True).start()


main()
