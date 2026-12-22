"""
Boucle VPN : fournisseurs, transports, comptes, failover, contrôle du circuit.

Depuis la v4.0.0, un fournisseur peut offrir deux transports :

  wireguard  des fichiers .conf (config « wireguard ») : une clé, une
             adresse, un serveur chacun.  WireGuardMixin.
  openvpn    un .ovpn et des identifiants (config « ovpn_file » et
             « accounts »).  OpenVPNMixin.

Le parcours se fait par ÉTAPES : un fournisseur et l'un de ses transports,
dans l'ordre de config["transports"] (WireGuard d'abord par défaut, OpenVPN
en secours), ou dans celui du fournisseur s'il en a un (v4.1.0).  Dans une étape, les comptes passent dans l'ordre planifié
(_plan_accounts) ; une étape épuisée laisse la place à l'autre transport du
même fournisseur, puis au fournisseur suivant.

Chaque transport fournit deux méthodes : le compte courant
(_compte_openvpn, _compte_wireguard) et une session, du lancement à la
chute du tunnel (_session_openvpn, _session_wireguard).  Une session rend
son issue ; la décision qui suit est prise ici.
"""

import grp
import hashlib
import json
import math
import os
import pwd
import random
import socket
import stat
import subprocess
import threading
import time
import traceback
from pathlib import Path

from .core import (
    RECONNECT_DELAY, RECONNECT_MAX, AUTH_COOLDOWN, AUTH_PASS_MAX,
    AUTH_PASS_DELAY, VPN_USER, CIRCUITS_FILE, HOOK_RESERVATION,
    AUTH_TMP, _read_regular, _run, _write_private, horloge,
)
from .gestion_wg import (
    CAUSE_API, CAUSE_COMPTES, CAUSE_CONFIG, CAUSE_COUPURES, CAUSE_MODULE,
    CAUSE_SERVEURS, SERVEURS_GERES, service_gere,
)

TRANSPORTS = ("wireguard", "openvpn")
# Plancher de circuit_recheck_min, en minutes : config.json est modifiable par
# le groupe, et chaque mesure télécharge 4,5 Mo.
REMESURE_MIN = 5
NOMS_TRANSPORT = {"wireguard": "WireGuard", "openvpn": "OpenVPN"}
# Échecs de connexion WireGuard d'affilée (aucune poignée de main) sur un
# même .conf avant de passer au suivant.
ECHECS_PAR_CONF = 2
# Erreur imprévue de la boucle VPN après un tunnel qui a tenu ce temps (s) :
# isolée, elle ne compte pas avec les précédentes.
INCIDENT_ISOLE = 600

# ── Seuils du circuit (v4.8.0) ───────────────────────────────────────────────
#
# Un seuil fixe vieillit mal : la vitesse de tout Tor varie de 30 % en deux
# mois (OnionPerf, automne 2026), et un parc réglé à 500 Ko/s épuisait ses
# trois nouveaux tirages à chaque montée.  Avec circuit_relative_pct, un
# circuit est rejeté s'il fait partie des N % les moins bons de ceux que CETTE
# machine a tirés : le taux de nouveaux tirages est alors fixé d'avance, quelle
# que soit la vitesse du réseau ce mois-ci, et le seuil suit la garde de la
# machine, qui ne change presque jamais.  Les seuils fixes restent un plancher
# (débit) et un plafond (latence) : le seuil relatif ne peut que durcir, pour
# qu'une mauvaise garde ne fasse pas tout accepter.
#
# Historique : chaque circuit mesuré, accepté ou non (la distribution des
# tirages, pas celle des survivants).  Avant HISTO_MIN mesures, seuls les
# seuils fixes jouent ; à une mesure par démarrage, il faut quelques jours.
HISTO_MIN   = 10
HISTO_MAX   = 50
HISTO_AGE   = 60 * 86400        # s : au-delà, le réseau n'est plus le même
HISTO_TAILLE = 16384             # octets lus au plus


def centile(valeurs, p: float) -> float:
    """Centile p (0-100) au rang le plus proche : une valeur réellement
    mesurée, sans interpolation."""
    v = sorted(valeurs)
    if not v:
        raise ValueError("aucune valeur")
    rang = max(1, math.ceil(p / 100 * len(v)))
    return v[min(rang, len(v)) - 1]


def seuils_circuit(min_kbs, max_ms, pct, historique) -> tuple:
    """(débit minimum en Ko/s, latence maximale en ms) ; 0 : pas de critère.
    pct : part des circuits rejetés par le seuil relatif, 0 = désactivé."""
    seuil_kbs, seuil_ms = float(min_kbs), float(max_ms)
    if pct <= 0:
        return seuil_kbs, seuil_ms
    debits = [e["kbs"] for e in historique if e.get("kbs")]
    latences = [e["ms"] for e in historique if e.get("ms")]
    if len(debits) >= HISTO_MIN:
        seuil_kbs = max(seuil_kbs, centile(debits, pct))
    if len(latences) >= HISTO_MIN:
        relatif = centile(latences, 100 - pct)
        seuil_ms = min(seuil_ms, relatif) if seuil_ms > 0 else relatif
    return seuil_kbs, seuil_ms


def ordre_transports(config, fournisseur=None) -> list:
    """Transports à essayer, dans l'ordre : celui du fournisseur s'il en
    impose un (sa clé « transports »), sinon le réglage général.  Une valeur
    illisible est ignorée ; le défaut prend le relais : mieux vaut les deux
    transports qu'aucun."""
    for source in (fournisseur or {}, config):
        voulu = source.get("transports")
        if (isinstance(voulu, list) and voulu
                and all(t in TRANSPORTS for t in voulu)
                and len(set(voulu)) == len(voulu)):
            return list(voulu)
    return list(TRANSPORTS)


def transports_du(fournisseur: dict, ordre) -> list:
    """Transports que ce fournisseur peut servir, dans l'ordre voulu."""
    gere = service_gere(fournisseur)
    offerts = {
        "wireguard": bool(fournisseur.get("wireguard") or gere),
        # Mullvad n'a plus d'OpenVPN : ses comptes ne servent qu'au WireGuard géré.
        "openvpn":   bool(fournisseur.get("ovpn_file")
                          or (fournisseur.get("accounts") and gere != "mullvad")),
    }
    return [t for t in ordre if offerts[t]]


class SessionMixin:

    def _utilisateur_vpn(self):
        """(uid, gid) de l'utilisateur sans privilège d'OpenVPN et du pont
        WireGuard, ou None (journalisé)."""
        try:
            return pwd.getpwnam(VPN_USER).pw_uid, grp.getgrnam(VPN_USER).gr_gid
        except KeyError:
            self._log(f"Utilisateur {VPN_USER} absent : OpenVPN et le pont "
                      "WireGuard ne tournent jamais en root et ont besoin de "
                      "lui. Réinstallez Katakomba (sudo apt install --reinstall "
                      "katakomba, ou sudo bash install.sh).", "ERROR")
            return None

    def _stop_vpn_process(self):
        """Arrête le processus VPN, quel que soit le transport en cours."""
        self._stop_openvpn()
        self._stop_wireguard()

    def _processus_vpn(self):
        """Processus qui porte le tunnel de l'étape courante : OpenVPN, ou
        le pont WireGuard."""
        if self._transport == "wireguard":
            return self.pont_process
        return self.openvpn_process

    # ── Étapes : fournisseur et transport ────────────────────────────────────

    def _comptes(self) -> list:
        """Comptes de l'étape courante : identifiants OpenVPN, ou .conf."""
        providers = self.config.get("providers", [])
        if not (0 <= self._current_provider_idx < len(providers)):
            return []
        p = providers[self._current_provider_idx]
        if not self._transport:
            # Étape pas encore fixée (appel avant l'entrée dans la boucle) :
            # le premier transport que ce fournisseur sert.
            offerts = transports_du(p, ordre_transports(self.config, p))
            self._transport = offerts[0] if offerts else ""
        if self._transport == "wireguard":
            if service_gere(p):
                # WireGuard géré : une seule clé, valable partout ; les
                # « comptes » de l'étape sont des serveurs.
                return [{"serveur": i} for i in range(SERVEURS_GERES)]
            return p.get("wireguard", [])
        if self._transport == "openvpn":
            return p.get("accounts", [])
        return []

    def _entrer_fournisseur(self, idx: int, transport=None):
        """Se place sur le fournisseur `idx`, sur `transport` s'il le sert,
        sinon sur son premier transport ; planifie l'ordre des comptes."""
        providers = self.config.get("providers", [])
        self._current_provider_idx = idx
        offerts = (transports_du(providers[idx], ordre_transports(self.config, providers[idx]))
                   if 0 <= idx < len(providers) else [])
        self._transport = (transport if transport in offerts
                           else offerts[0] if offerts else "")
        self._wg_hotes = []              # serveurs gérés : nouveau tirage
        self._wg_resynchro = False
        self._plan_accounts()

    def _etapes(self) -> list:
        """Toutes les étapes, dans l'ordre : [(fournisseur, transport)]."""
        return [(i, t) for i, p in enumerate(self.config.get("providers", []))
                for t in transports_du(p, ordre_transports(self.config, p))]

    def _rang_etape(self) -> int:
        """Rang de l'étape courante, 1 pour la première ; 0 si elle n'en est
        pas une (fournisseur retiré à chaud, aucun transport)."""
        etapes = self._etapes()
        courante = (self._current_provider_idx, self._transport)
        return etapes.index(courante) + 1 if courante in etapes else 0

    def _etape_suivante(self, cause="") -> bool:
        """Passe à l'étape suivante, sur son premier compte : l'autre
        transport du même fournisseur, ou le fournisseur suivant.  `cause` :
        code de raison pour le statut, gardé s'il est le premier.

        À la différence de _try_failover, ne parcourt PAS les comptes
        restants de l'étape courante.  Sert quand l'étape entière est
        inutilisable (.ovpn refusé, aucun compte), ou quand une panne vient
        du serveur : tous les comptes OpenVPN d'un fournisseur partagent le
        même .ovpn, donc les mêmes serveurs, et en changer n'y ferait rien."""
        self._cause_etape = self._cause_etape or cause
        providers = self.config.get("providers", [])
        if 0 <= self._current_provider_idx < len(providers):
            p = providers[self._current_provider_idx]
            offerts = transports_du(p, ordre_transports(self.config, p))
            if self._transport in offerts:
                rang = offerts.index(self._transport)
                if rang + 1 < len(offerts):
                    ancien, self._transport = self._transport, offerts[rang + 1]
                    self._log(f"{p.get('name', '?')} : {NOMS_TRANSPORT[ancien]} "
                              f"épuisé → {NOMS_TRANSPORT[self._transport]}", "WARN")
                    self._plan_accounts()
                    return True
        if self._current_provider_idx + 1 >= len(providers):
            return False
        self._entrer_fournisseur(self._current_provider_idx + 1)
        self._log(f"Fournisseur suivant : "
                  f"{providers[self._current_provider_idx]['name']}", "WARN")
        return True

    # ── Comptes : ordre, quarantaine, failover ───────────────────────────────

    def _cle_compte(self, account_idx: int) -> tuple:
        """Clé d'un compte de l'étape courante dans _account_cooldown.  Les
        comptes OpenVPN gardent la forme d'avant la v4.0.0, (fournisseur,
        compte) ; un .conf porte en plus le nom de son transport."""
        if self._transport == "wireguard":
            return (self._current_provider_idx, account_idx, "wireguard")
        return (self._current_provider_idx, account_idx)

    def _cooldown_restant(self, account_idx: int) -> float:
        """Secondes de quarantaine restantes pour un compte de l'étape
        courante, 0 s'il est disponible."""
        fin = self._account_cooldown.get(self._cle_compte(account_idx), 0.0)
        return max(0.0, fin - horloge())

    def _mettre_en_quarantaine(self, account_idx: int):
        """Recule un compte refusé en fin d'ordre pour AUTH_COOLDOWN secondes."""
        self._account_cooldown[self._cle_compte(account_idx)] = \
            horloge() + AUTH_COOLDOWN

    def _au_hasard(self, fournisseur: dict) -> bool:
        """Ordre des comptes tiré au hasard ?  Le réglage du fournisseur s'il
        en a un (v4.6.0), sinon le réglage général : un parc tire ses comptes
        IVPN au hasard tout en gardant le compte Mullvad préféré de chaque PC."""
        for source in (fournisseur, self.config):
            if isinstance(source.get("random_account"), bool):
                return source["random_account"]
        return True

    def _plan_accounts(self):
        """Fixe l'ordre de passage des comptes de l'étape courante.

        Tirage au hasard si config["random_account"], sinon ordre de la liste.
        Les comptes en quarantaine sont relégués en FIN d'ordre — jamais
        retirés : un refus d'authentification ne prouve pas qu'un compte est
        mort, le quota de connexions simultanées produit le même message.
        L'ordre est journalisé : sans lui, un incident survenu sur un tirage
        donné serait impossible à reconstituer après coup."""
        providers = self.config.get("providers", [])
        if not (0 <= self._current_provider_idx < len(providers)):
            self._account_order = []
            self._account_pos   = 0
            self._current_account_idx = 0
            return
        p = providers[self._current_provider_idx]
        n = len(self._comptes())
        libres  = [i for i in range(n) if not self._cooldown_restant(i)]
        punis   = [i for i in range(n) if self._cooldown_restant(i)]
        if self._au_hasard(p):
            random.shuffle(libres)
            random.shuffle(punis)
        # Les deux groupes concaténés : l'ordre reste une permutation complète,
        # donc « tous les comptes essayés » garde son sens.
        ordre = libres + punis
        quoi = "des .conf" if self._transport == "wireguard" else "des comptes"
        # WireGuard géré : pas de .conf, le serveur est tiré à la connexion
        # (et nommé à ce moment-là) ; cet ordre interne n'apprend rien.
        gere = self._transport == "wireguard" and service_gere(p)
        if n > 1 and self._au_hasard(p) and not gere:
            self._log(f"[provider] {p.get('name','?')} : ordre {quoi} tiré "
                      f"au hasard → {' '.join(str(i+1) for i in ordre)}", "INFO")
        if punis:
            self._log(f"[provider] {p.get('name','?')} : "
                      f"{len(punis)} compte(s) en quarantaine, essayé(s) en "
                      f"dernier → {' '.join(str(i+1) for i in punis)}", "INFO")
        self._account_order = ordre
        self._account_pos   = 0
        # Pas de compte : on laisse l'index à 0, le compte courant sera None
        # et l'appelant passera à l'étape suivante.
        self._current_account_idx = ordre[0] if ordre else 0

    def _try_failover(self, cause="") -> bool:
        """Compte suivant de l'étape ; à défaut, étape suivante.  Faux quand
        tout est épuisé (on revient alors au premier fournisseur)."""
        providers = self.config.get("providers", [])
        if not providers:
            return False
        cur_p    = providers[self._current_provider_idx]
        accounts = self._comptes()
        # Plan absent ou périmé.  Absent : _try_failover peut être appelé avant
        # l'entrée dans la boucle.  Périmé : le GUI écrit config.json à chaud,
        # donc un fournisseur peut gagner ou perdre des comptes en cours de
        # route et l'ordre ne couvrirait plus la liste réelle.
        if len(self._account_order) != len(accounts):
            self._plan_accounts()
        # On avance dans l'ordre planifié, pas dans l'ordre de la liste : la
        # position dit combien de comptes ont déjà été essayés, ce qui reste
        # vrai que l'ordre soit mélangé ou non.
        if self._account_pos + 1 < len(self._account_order):
            self._account_pos += 1
            self._current_account_idx = self._account_order[self._account_pos]
            self._log(
                f"Failover : compte {self._current_account_idx+1} "
                f"({self._account_pos+1}/{len(accounts)} essayés) "
                f"chez {cur_p['name']}", "WARN")
            return True
        if self._etape_suivante(cause):
            return True
        self._log("Failover : tous les fournisseurs et comptes épuisés.", "ERROR")
        self._entrer_fournisseur(0)
        return False

    # ── Réservation des comptes (v4.13.0) ────────────────────────────────────
    #
    # Plusieurs passerelles d'un même hyperviseur peuvent puiser dans un même
    # lot de comptes : deux sur le même compte au même moment, et le
    # fournisseur coupe l'une des deux.  Un script posé par l'administrateur
    # (HOOK_RESERVATION) est appelé avant l'usage de chaque compte, et peut
    # le refuser ; il est prévenu quand le compte est quitté :
    #
    #   reserver-compte reserver|liberer <fournisseur> <transport> <numéro> <empreinte>
    #
    # Code 0 : accordé.  Tout autre code, ou pas de réponse en 30 s : refusé,
    # le compte passe en quarantaine comme après un refus du fournisseur, et
    # le suivant est essayé.  L'empreinte désigne le compte sans le dévoiler,
    # la même sur chaque passerelle qui l'a : SHA-256 de l'identifiant
    # OpenVPN, ou du nom du fichier .conf, en 16 caractères.  WireGuard géré
    # (IVPN, Mullvad) n'est pas concerné : chaque machine y a sa propre clé.

    def _hook_reservation(self):
        """Le script s'il est posé et sûr ; None s'il n'y en a pas ; False
        s'il est là mais refusé.  Exécuté en root : à root, ainsi que son
        dossier, sans droit d'écriture pour le groupe ni les autres."""
        try:
            st = os.lstat(HOOK_RESERVATION)
        except FileNotFoundError:
            return None
        except OSError:
            st = None
        sur = False
        if (st is not None and stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and not st.st_mode & 0o022 and st.st_mode & 0o100):
            try:
                d = os.lstat(HOOK_RESERVATION.parent)
                sur = (stat.S_ISDIR(d.st_mode) and d.st_uid == os.geteuid()
                       and not d.st_mode & 0o022)
            except OSError:
                pass
        if sur:
            self._hook_refus_signale = False
            return HOOK_RESERVATION
        if not self._hook_refus_signale:
            self._hook_refus_signale = True
            self._log(f"Script de réservation {HOOK_RESERVATION} refusé : lui et son "
                      "dossier doivent appartenir à root, sans droit d'écriture pour le "
                      "groupe ni les autres, et il doit être exécutable. Aucun compte "
                      "n'est utilisé tant qu'il est là.", "ERROR")
        return False

    @staticmethod
    def _empreinte_compte(transport: str, compte) -> str:
        """Désigne un compte sans le dévoiler (voir plus haut)."""
        if transport == "wireguard":
            base = Path(str(compte[0])).name
        else:
            base = str(compte[1]) if len(compte) > 1 else ""
        return hashlib.sha256(f"{transport}:{base}".encode()).hexdigest()[:16]

    def _reserver_compte(self, fournisseur: str, transport: str, idx: int, compte) -> bool:
        """Vrai si le compte peut servir : pas de script, ou script d'accord."""
        hook = self._hook_reservation()
        cle = (fournisseur, transport, str(idx + 1), self._empreinte_compte(transport, compte))
        if self._compte_reserve and self._compte_reserve != cle:
            self._liberer_compte()
        if hook is None:
            return True
        if hook is False:
            return False
        r = _run(str(hook), "reserver", *cle)
        if r.returncode == 0:
            if self._compte_reserve != cle:
                self._log(f"Compte {idx + 1} ({fournisseur}) réservé par le script de "
                          "réservation.", "INFO")
            self._compte_reserve = cle
            return True
        detail = (r.stdout or r.stderr or b"").decode(errors="ignore").strip()
        detail = detail.splitlines()[0][:120] if detail else f"code {r.returncode}"
        self._log(f"Compte {idx + 1} ({fournisseur}) refusé par le script de "
                  f"réservation ({detail}) — compte suivant.", "WARN")
        return False

    def _liberer_compte(self):
        """Prévient le script que le compte réservé est quitté (au mieux)."""
        cle, self._compte_reserve = getattr(self, "_compte_reserve", None), None
        if not cle:
            return
        hook = self._hook_reservation()
        if hook:
            _run(str(hook), "liberer", *cle)

    def _compte_courant(self):
        if self._transport == "wireguard":
            return self._compte_wireguard()
        if self._transport == "openvpn":
            return self._get_active_creds()
        return None

    # ── Tunnel monté ─────────────────────────────────────────────────────────

    def _tunnel_monte(self):
        """Le tunnel vient d'être monté (adresse et routes posées) : état,
        DNS, IPv6, partage LAN, contrôle du circuit.  Commun aux deux
        transports."""
        self._tunnel_up      = True
        self._tunnel_up_time = horloge()
        self._reconnect_reason = ""
        self._reconnect_vpn_count = 0
        # Une connexion réussie clôt la série de refus : le compteur de passes
        # ne doit pas s'accumuler sur la durée de vie du daemon.
        self._auth_passes = 0
        # Le compte qui vient de réussir n'est évidemment pas à mettre à
        # l'écart.
        self._account_cooldown.pop(self._cle_compte(self._current_account_idx), None)
        # Nouveau circuit : la mesure du précédent ne le décrit plus.  Remise
        # à zéro, sauf si aucune autre ne suivra (une mesure par démarrage) :
        # elle reste alors consultable, signalée comme celle d'un autre circuit.
        if self._circuit_a_remesurer():
            self._circuit_controle_fait = False
            self._circuit_attempts = 0
        if self._circuit_controle_fait:
            self._circuit_mesure_passee = self._last_circuit_at > 0
        else:
            self._last_circuit_kbs = 0.0
            self._last_circuit_ms  = 0.0
            self._last_circuit_at  = 0.0
            self._circuit_mesure_passee = False
        self._log("Tunnel VPN actif.", "OK")
        self._etape_montee()
        # DNS du VPN d'abord (resolvectl sur l'interface), puis le split DNS
        # (drop-in) qui garde la priorité sur les domaines exclus.
        self._apply_vpn_dns()
        self._apply_dns_split()
        if self.config.get("block_ipv6", True):
            self._ipv6_block_on()
        elif not self._kill_active:
            self._log("IPv6 ni bloqué ni porté par le tunnel : sur un réseau "
                      "IPv6, ce trafic sort à découvert, avec votre adresse "
                      "réelle. Activez « Bloquer IPv6 pendant la connexion ».",
                      "WARN")
        if self.config.get("lan_auto") and self.config.get("lan_iface"):
            self._setup_lan_sharing()
        # Contrôle qualité du circuit — en thread : la mesure ne doit pas
        # bloquer la lecture de la sortie d'OpenVPN ni le suivi des poignées
        # de main.
        threading.Thread(target=self._circuit_quality_check, daemon=True).start()

    # ── Contrôle qualité du circuit Tor ──────────────────────────────────────

    _SPEED_URL     = "https://speed.cloudflare.com/__down?bytes={n}"
    # Échauffement : petit et bon marché.  Son rôle est d'ouvrir la fenêtre de
    # contrôle de flux du circuit Tor, pas de mesurer quoi que ce soit.
    _SPEED_WARMUP_BYTES   = 500_000
    _SPEED_WARMUP_TIMEOUT = 15
    # Échantillons : 2 Mo, la taille sur laquelle le seuil circuit_min_kbs est
    # calibré.  NE PAS RÉDUIRE : chaque curl ouvre une connexion TCP neuve, si
    # bien qu'un échantillon court passe l'essentiel de sa vie en slow-start et
    # sous-estime massivement le débit.  Mesuré en conditions réelles, après
    # échauffement, sur le même circuit :
    #     500 Ko →  383 KB/s      2 Mo → 1061 KB/s
    #       1 Mo →  652 KB/s      5 Mo → 1520 KB/s
    # Descendre à 500 Ko diviserait la mesure par ~2,8 et ferait rejeter des
    # circuits sains — exactement le défaut que ce correctif vise à supprimer.
    _SPEED_BYTES   = 2_000_000
    _SPEED_SAMPLES = 2
    _SPEED_TIMEOUT = 30
    _SPEED_WAIT    = 5         # stabilisation du tunnel avant la mesure
    _SPEED_RETRY   = 5         # attente avant la seconde salve
    # Plafond de durée TOTALE du contrôle.  Sans lui, 2 salves × 4 requêtes à
    # 20 s valent 165 s dans le pire cas, contre 40 s pour la version à une
    # seule requête : un circuit pathologique ferait durer le contrôle plus
    # longtemps que la reconnexion qu'il est censé décider.
    _SPEED_BUDGET  = 75

    def _fetch_speed(self, iface: str, nbytes: int, timeout: int) -> float:
        """Une requête : débit descendant en KB/s, -1 si elle n'aboutit pas.

        « --interface » lie la requête au tunnel : si celui-ci tombe pendant
        la mesure, curl échoue au lieu de basculer sur la route par défaut —
        ce qui fausserait le résultat et enverrait la requête hors Tor."""
        cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{speed_download}",
               "--max-time", str(timeout)]
        if iface:
            cmd += ["--interface", iface]
        try:
            r = subprocess.run(
                cmd + [self._SPEED_URL.format(n=nbytes)],
                capture_output=True, text=True, timeout=timeout + 10)
            bps = float(r.stdout.strip() or 0)
            return bps / 1024 if bps > 0 else -1.0
        except Exception:
            return -1.0

    def _measure_tunnel_speed(self, iface: str = "", still_valid=None) -> float:
        """Capacité descendante du tunnel en KB/s (-1 si aucune mesure).

        La mesure crée elle-même la demande qu'elle mesure : contrairement à
        une lecture passive des compteurs, un résultat faible signifie bien
        « le lien est lent » et non « rien n'est demandé ».

        Trois choix, tous dictés par des mesures :

        1. UNE REQUÊTE D'ÉCHAUFFEMENT, dont le résultat est jeté.  La première
           requête paie l'ouverture d'un flux TCP/TLS à travers Tor et la
           montée de la fenêtre de congestion.  Relevé sur un circuit vieux de
           9 h : 344 KB/s au premier essai, 985 et 979 aux suivants.  Sans
           échauffement, on mesure le coût d'établissement, pas la capacité.

        2. LE MAXIMUM, pas la moyenne.  La question posée est « ce circuit
           peut-il aller assez vite ? ».  Un bon échantillon prouve la
           capacité ; la contention ne tire les mesures que vers le bas, si
           bien qu'une moyenne pénaliserait un circuit correct momentanément
           gêné.  Sur 344/985/979, la moyenne dirait 769 pour une capacité
           réelle de ~985.

        3. DES ÉCHANTILLONS DE 2 Mo, inchangés.  L'échauffement seul est
           réduit à 500 Ko.  Un échantillon court sous-estime le débit (voir
           le tableau au-dessus de _SPEED_BYTES) et le seuil circuit_min_kbs
           est calibré sur 2 Mo.

        Le plancher de mesure passe de 51 à 67 KB/s (2 Mo en 30 s au lieu de
        40).  C'est le prix du budget de durée ; en dessous, un circuit est de
        toute façon inutilisable pour un tunnel VPN.

        Empreinte réseau : 500 Ko + 2 × 2 Mo = 4,5 Mo par contrôle, contre
        2 Mo auparavant.  Le contrôle n'a lieu qu'une fois par tunnel monté.

        `still_valid` est un prédicat consulté entre les requêtes : la mesure
        en enchaîne désormais plusieurs, elle doit s'interrompre dès que le
        tunnel disparaît au lieu de continuer à sonder une interface morte."""
        fin = horloge() + self._SPEED_BUDGET

        def peut_continuer():
            if still_valid is not None and not still_valid():
                return False
            return horloge() < fin

        for salve in (1, 2):
            if not peut_continuer():
                break
            # Échauffement : résultat volontairement ignoré.
            self._fetch_speed(iface, self._SPEED_WARMUP_BYTES,
                              self._SPEED_WARMUP_TIMEOUT)
            mesures = []
            for _ in range(self._SPEED_SAMPLES):
                if not peut_continuer():
                    break
                kbs = self._fetch_speed(iface, self._SPEED_BYTES,
                                        self._SPEED_TIMEOUT)
                if kbs > 0:
                    mesures.append(kbs)
            if mesures:
                return max(mesures)
            if salve == 1 and peut_continuer():
                # Cas typique : la salve part trop tôt après un NEWNYM, avant
                # que le circuit soit utilisable.  Une seconde tentative, pas
                # une boucle.
                self._log("[circuit] Aucun échantillon exploitable — "
                          "seconde salve …", "WARN")
                time.sleep(self._SPEED_RETRY)
        return -1.0

    # ── Latence (v4.8.0) ─────────────────────────────────────────────────────
    #
    # Débit et latence d'un circuit n'ont aucun lien : sur 44 circuits mesurés
    # par un parc, corrélation ≈ 0 (211 ms d'ouverture pour 257 Ko/s, 673 ms
    # pour 852 Ko/s).  Le critère de débit laissait donc passer des circuits
    # lents à répondre — un détour par un relais lointain —, ce que la
    # navigation fait sentir.
    #
    # Mesurée AVANT le débit : elle coûte quelques Ko au lieu de 4,5 Mo, écarte
    # sans télécharger les circuits qui n'aboutiraient pas (ceux du parc avaient
    # presque tous plus de 450 ms), et n'est pas gonflée par les files d'attente
    # qu'un téléchargement laisse pleines.
    #
    # Une ouverture de connexion TCP à travers le tunnel = un aller-retour
    # complet : circuit Tor, serveur VPN, puis la cible.  Rien n'est envoyé ;
    # la connexion est refermée aussitôt.
    #
    # Cibles (v4.9.0) : les adresses que la surveillance joint déjà, par leur
    # IP.  Plus de requête DNS ni de nom de test de débit (speed.cloudflare.com)
    # juste après chaque connexion.  Toutes deux anycast, servies au plus près
    # du serveur VPN, comme l'ancien hôte (Cloudflare aussi).  La seconde ne
    # sert que si la première refuse : mêler les deux fausserait la médiane.
    _LAT_CIBLES   = (("1.1.1.1", 443), ("9.9.9.9", 443))
    _LAT_ESSAIS   = 10
    _LAT_TIMEOUT  = 3.0       # s ; une ouverture plus lente compte pour 3 s
    _LAT_VALIDES  = 6         # échantillons requis pour conclure
    _LAT_BUDGET   = 25        # s, durée totale au plus

    def _ouvrir_connexion(self, iface: str, adresse) -> float:
        """Durée d'ouverture d'une connexion TCP en ms ; le plafond si elle
        n'aboutit pas à temps (circuit lent : c'est une mesure) ; -1 si elle
        est refusée (rien à conclure).  SO_BINDTODEVICE, comme curl
        --interface : jamais par la route par défaut si le tunnel tombe."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if iface:
                s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25),
                             iface.encode())
            s.settimeout(self._LAT_TIMEOUT)
            debut = time.monotonic()
            s.connect(adresse)
            return (time.monotonic() - debut) * 1000
        except socket.timeout:
            return self._LAT_TIMEOUT * 1000
        except OSError:
            return -1.0
        finally:
            s.close()

    def _measure_tunnel_latency(self, iface: str = "", still_valid=None) -> float:
        """Médiane du temps d'ouverture d'une connexion à travers le tunnel,
        en ms (-1 si aucune mesure).  La médiane, pas le minimum : la question
        est « ce circuit répond-il vite d'ordinaire ? »."""
        fin = horloge() + self._LAT_BUDGET
        cibles = list(self._LAT_CIBLES)
        mesures = []
        for _ in range(self._LAT_ESSAIS):
            if horloge() >= fin or (still_valid is not None and not still_valid()):
                break
            ms = self._ouvrir_connexion(iface, cibles[0])
            if ms >= 0:
                mesures.append(ms)
            elif not mesures and len(cibles) > 1:
                cibles.pop(0)            # refusée d'emblée : cible suivante
        # Que des dépassements : le tunnel ne passe rien, ce n'est pas une
        # latence.  La mesure du débit le dira.
        if (len(mesures) < self._LAT_VALIDES
                or all(m >= self._LAT_TIMEOUT * 1000 for m in mesures)):
            return -1.0
        return centile(mesures, 50)

    # ── Historique des circuits (seuil relatif) ──────────────────────────────

    def _historique_circuits(self) -> list:
        """Mesures récentes de cette machine ; liste vide si le fichier manque
        ou ne ressemble à rien (il est sous STATE_DIR, root seul)."""
        try:
            entrees = json.loads(_read_regular(CIRCUITS_FILE, HISTO_TAILLE))
        except (OSError, ValueError):
            return []
        if not isinstance(entrees, list):
            return []
        maintenant, propres = time.time(), []
        for e in entrees:
            if not isinstance(e, dict):
                continue
            try:
                t, kbs, ms = float(e["t"]), e.get("kbs"), e.get("ms")
            except (KeyError, TypeError, ValueError):
                continue
            ok = [isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0
                  for v in (kbs, ms)]
            if 0 <= maintenant - t <= HISTO_AGE and any(ok):
                propres.append({"t": t, "kbs": kbs if ok[0] else None,
                                "ms": ms if ok[1] else None})
        return propres[-HISTO_MAX:]

    def _noter_circuit(self, kbs: float, ms: float):
        """Ajoute une mesure (-1 : non mesuré) à l'historique."""
        entree = {"t": int(time.time()), "kbs": round(kbs, 1) if kbs > 0 else None,
                  "ms": round(ms) if ms > 0 else None}
        if entree["kbs"] is None and entree["ms"] is None:
            return
        try:
            _write_private(CIRCUITS_FILE, json.dumps(
                (self._historique_circuits() + [entree])[-HISTO_MAX:]) + "\n",
                dir_mode=0o755)
        except OSError:
            pass

    def _circuit_quality_check(self):
        """Contrôle qualité UNIQUE, juste après l'établissement du tunnel.

        Le circuit Tor est tiré au sort à la connexion : on vérifie tout de
        suite si le tirage est bon — latence d'abord, puis débit (v4.8.0).
        S'il est mauvais, on force un circuit neuf (NEWNYM) puis on relance
        OpenVPN ou le pont WireGuard — seule action qui change réellement les
        relais.  Borné par circuit_max_retries pour ne jamais boucler :
        au-delà, on garde le circuit tel quel.

        Une fois par démarrage du daemon (v4.4.1) : une fois le contrôle
        conclu, les reconnexions suivantes (coupure, relance par la
        surveillance) ne mesurent plus.  Chaque mesure télécharge 4,5 Mo
        vers un tiers, et sature le circuit pendant jusqu'à 75 s.  Sauf
        avec circuit_recheck_min (v4.6.0) : chaque nouveau circuit est alors
        mesuré, au plus une fois par intervalle (_circuit_a_remesurer)."""
        if not self.config.get("circuit_check", True):
            return
        if self._circuit_controle_fait:
            return
        min_kbs = self.config.get("circuit_min_kbs", 0)
        max_ms = self.config.get("circuit_max_ms", 1500)
        pct = min(max(self.config.get("circuit_relative_pct", 0), 0), 50)
        max_try = self.config.get("circuit_max_retries", 3)
        mesurer_debit = min_kbs > 0 or pct > 0
        if not mesurer_debit and max_ms <= 0:
            return

        time.sleep(self._SPEED_WAIT)
        if not self._tunnel_up or self._stop_vpn or self._stop_flag:
            return

        # Processus et interface capturés AVANT la mesure : celle-ci enchaîne
        # plusieurs requêtes, pendant lesquelles le tunnel peut tomber et être
        # remplacé par un autre.
        proc = self._processus_vpn()
        tun  = self._tun_iface

        def tunnel_intact():
            return (proc is self._processus_vpn() and self._tunnel_up
                    and not self._stop_vpn and not self._stop_flag)

        historique = self._historique_circuits() if pct > 0 else []
        seuil_kbs, seuil_ms = seuils_circuit(max(min_kbs, 0), max(max_ms, 0), pct,
                                             historique)
        self._seuils_circuit = (seuil_kbs, seuil_ms)

        # Contrôle PENDANT la mesure : inutile de continuer à sonder une
        # interface morte pendant plusieurs requêtes.
        ms, kbs, raison = -1.0, -1.0, ""
        self._mesure_en_cours = True
        try:
            ms = self._measure_tunnel_latency(tun, still_valid=tunnel_intact)
            if seuil_ms > 0 and ms > seuil_ms:
                raison = (f"Latence élevée : {ms:.0f} ms > {seuil_ms:.0f} ms")
            elif mesurer_debit:
                kbs = self._measure_tunnel_speed(tun, still_valid=tunnel_intact)
        finally:
            self._mesure_en_cours = False

        # Et contrôle APRÈS : le tunnel peut tomber entre la dernière requête
        # et l'exploitation du résultat.  Sans ce second contrôle, un thread
        # périmé interpréterait les mesures d'un tunnel disparu et, pire,
        # tuerait le processus qui a pris sa place.
        if not tunnel_intact():
            self._log("[circuit] Tunnel renouvelé pendant la mesure — "
                      "résultat ignoré.", "WARN")
            return

        self._noter_circuit(kbs, ms)
        if ms < 0:
            # Sans critère de latence, la mesure n'était qu'indicative.
            self._log("[circuit] Mesure de la latence impossible"
                      + (" — critère ignoré." if seuil_ms > 0 else "."),
                      "WARN" if seuil_ms > 0 else "INFO")
        if not raison and (kbs < 0 if mesurer_debit else ms < 0):
            if mesurer_debit:
                self._log("[circuit] Mesure du débit impossible — "
                          "circuit conservé.", "WARN")
            if ms > 0:
                self._last_circuit_ms = ms
                self._last_circuit_at = horloge()
                self._circuit_mesure_passee = False
            self._conclure_controle()
            return
        # Mesures conservées pour le socket de statut : elles sont prises une
        # seule fois, autant les rendre consultables au lieu de les laisser
        # filer dans le journal.  Aucun trafic supplémentaire n'est généré.
        self._last_circuit_kbs = max(kbs, 0.0)
        self._last_circuit_ms  = max(ms, 0.0)
        self._last_circuit_at  = horloge()
        self._circuit_mesure_passee = False

        latence = f", latence {ms:.0f} ms" if ms > 0 else ""
        if not raison and mesurer_debit and kbs < seuil_kbs:
            raison = (f"Débit faible : {kbs:.0f} KB/s (~{kbs * 8 / 1000:.1f} Mbps) "
                      f"< {seuil_kbs:.0f} KB/s{latence}")
        if not raison:
            if mesurer_debit:
                self._log(f"[circuit] Débit OK : {kbs:.0f} KB/s "
                          f"(~{kbs * 8 / 1000:.1f} Mbps){latence}.", "OK")
            else:
                self._log(f"[circuit] Latence OK : {ms:.0f} ms.", "OK")
            self._circuit_attempts = 0
            self._conclure_controle()
            return

        if self._circuit_attempts >= max_try:
            self._conclure_controle()
            # « Circuit conservé » en tête : l'interface reconnaît les
            # événements à leur début (gui/modele.py, _EVENEMENTS).
            self._log(
                f"[circuit] Circuit conservé après {max_try} essais — {raison} "
                "(mieux vaut un tunnel lent qu'une boucle de reconnexions).", "WARN")
            return

        self._circuit_attempts += 1
        self._log(f"[circuit] {raison} — nouveau tirage de circuit "
                  f"({self._circuit_attempts}/{max_try}) …", "WARN")

        # NEWNYM AVANT la reconnexion : sinon MaxCircuitDirtiness ferait
        # réutiliser le même circuit, donc les mêmes relais lents.
        self._new_tor_circuit()
        self._circuit_retry = True
        self._reconnect_reason = ("circuit Tor trop lent à répondre, nouveau tirage"
                                  if raison.startswith("Latence")
                                  else "circuit Tor trop lent, nouveau tirage")
        if proc and proc.poll() is None:   # proc : celui qu'on vient de mesurer
            proc.terminate()   # sans _stop_vpn : la boucle reconnecte d'elle-même

    def _conclure_controle(self):
        self._circuit_controle_fait = True
        self._circuit_conclu_at = horloge()

    def _circuit_a_remesurer(self) -> bool:
        """Un contrôle conclu est-il à refaire pour un nouveau circuit ?
        Jamais avec circuit_recheck_min à 0 (le défaut, une mesure par
        démarrage) ; sinon une fois l'intervalle écoulé depuis la conclusion :
        une relance en rafale ne télécharge pas 4,5 Mo à chaque fois."""
        n = self.config.get("circuit_recheck_min", 0)
        if (isinstance(n, bool) or not isinstance(n, int) or n <= 0
                or not self._circuit_controle_fait):
            return False
        return horloge() - self._circuit_conclu_at >= max(n, REMESURE_MIN) * 60

    def _remesurer_circuit(self):
        """Le pont WireGuard a rouvert sa connexion à travers Tor, le tunnel
        restant en place : nouveau circuit, que rien d'autre ne mesurerait."""
        if self._mesure_en_cours or not self._circuit_a_remesurer():
            return
        self._circuit_controle_fait = False
        self._circuit_attempts = 0
        self._last_circuit_kbs = 0.0
        self._last_circuit_ms = 0.0
        self._last_circuit_at = 0.0
        self._circuit_mesure_passee = False
        self._log("[circuit] Nouveau circuit sous le tunnel : nouvelle mesure.", "INFO")
        threading.Thread(target=self._circuit_quality_check, daemon=True).start()

    # ── Boucle ───────────────────────────────────────────────────────────────

    def _wait_vpn_loop_exit(self, timeout: float = 15.0) -> bool:
        """Attend que la boucle VPN en cours se termine (utilisé avant d'en
        relancer une — évite deux boucles/processus concurrents)."""
        for _ in range(int(timeout * 10)):
            with self._vpn_lock:
                if not self._vpn_loop_active:
                    return True
            time.sleep(0.1)
        return False

    def _vpn_loop(self, start_provider_idx: int = 0, start_account_idx=None,
                  start_transport=None):
        # Garde-fou : une seule boucle VPN active à la fois.
        with self._vpn_lock:
            if self._vpn_loop_active:
                self._log("Boucle VPN déjà active — second démarrage ignoré.", "WARN")
                return
            self._vpn_loop_active = True
        # Ici et pas dans _vpn_loop_body : relancée après un incident, elle
        # effacerait un arrêt demandé entre-temps.
        self._stop_vpn = False
        depart = (start_provider_idx, start_account_idx, start_transport)
        incidents = 0
        try:
            while True:
                try:
                    self._vpn_loop_body(*depart)
                    return
                except Exception as e:
                    # Un tunnel qui a tenu : incident isolé, compteur soldé.
                    if (self._tunnel_up
                            and horloge() - self._tunnel_up_time > INCIDENT_ISOLE):
                        incidents = 0
                    incidents += 1
                    self._incident_boucle(e)
                if (self._stop_flag or self._stop_vpn
                        or not self.config.get("auto_reconnect", True)):
                    return
                if incidents > RECONNECT_MAX:
                    # Le filet anti-inertie de la surveillance fait relancer
                    # le service entier par systemd.
                    self._log(f"Boucle VPN : {RECONNECT_MAX} reprises après incident "
                              "sans succès, abandon.", "ERROR")
                    return
                if not self._attendre(RECONNECT_DELAY):
                    return
                depart = (self._current_provider_idx, self._current_account_idx,
                          self._transport or None)
        finally:
            try:
                self._liberer_compte()
            except Exception as e:
                self._log(f"Libération du compte : {type(e).__name__}.", "ERROR")
            finally:
                with self._vpn_lock:
                    self._vpn_loop_active = False

    def _incident_boucle(self, e: Exception):
        """Erreur imprévue dans la boucle VPN (v5.0.1) : la dire, et tout
        remettre à plat pour une reprise.  Sans cela le thread mourait, le
        tunnel restait annoncé actif, et plus rien ne le surveillait : le
        filet anti-inertie n'agissait que sur un tunnel absent.

        Chaque étape est protégée : la cause (mémoire pleine, plus de
        processus disponible) peut durer."""
        cadres = traceback.extract_tb(e.__traceback__)
        ou = (f" ({os.path.basename(cadres[-1].filename)}:{cadres[-1].lineno})"
              if cadres else "")
        # Le texte des seules erreurs système : les autres peuvent citer une
        # valeur de la configuration.
        detail = f" : {e.strerror}" if isinstance(e, OSError) and e.strerror else ""
        self._log(f"Boucle VPN interrompue par une erreur imprévue : "
                  f"{type(e).__name__}{detail}{ou} — reprise.", "ERROR")
        if self._tunnel_up:
            self._tunnel_down_at = horloge()
        self._tunnel_up = False
        self._reconnect_reason = "erreur interne, reprise de la connexion"
        etapes = [lambda p=p: self._arreter_processus(p)
                  for p in (self.openvpn_process, self.pont_process) if p]
        etapes += [lambda: AUTH_TMP.unlink(missing_ok=True),
                   self._revert_vpn_dns, self._demonter_tunnel]
        if not self.config.get("auto_reconnect", True):
            etapes.append(self._ipv6_block_off)
        for etape in etapes:
            try:
                etape()
            except Exception as e2:
                self._log(f"Remise à plat incomplète : {type(e2).__name__}.", "WARN")

    def _attendre(self, secondes: int) -> bool:
        """Attente interrompue par un arrêt ; faux si arrêt demandé."""
        for _ in range(secondes):
            if self._stop_flag or self._stop_vpn:
                return False
            time.sleep(1)
        return True

    def _attendre_tor(self) -> bool:
        """Proxy SOCKS de Tor joignable, au besoin après 60 s d'attente."""
        if not self._check_socks_port():
            self._log("Proxy Tor inaccessible — attente (60s max) …", "WARN")
            for _ in range(60):
                if self._stop_flag or self._stop_vpn:
                    return False
                if self._check_socks_port():
                    break
                time.sleep(1)
        if not self._check_socks_port():
            self._log("Proxy Tor inaccessible après attente — abandon.", "ERROR")
            return False
        self._log("Proxy SOCKS5 127.0.0.1:9050 OK.", "OK")
        return True

    def _noter_passerelle(self):
        self._orig_gw, self._orig_iface = self._get_default_gateway()
        if self._orig_gw:
            self._log(f"Passerelle : {self._orig_gw} via {self._orig_iface}")
        else:
            # Sans passerelle, _protect_tor_routes() ne peut rien faire et
            # sortait en silence : Tor tente alors de joindre ses relais
            # par le tunnel qui dépend d'eux — boucle de routage, tunnel
            # qui tombe, et aucune trace de la cause.  Cas typique : une
            # route par défaut point-à-point (« default dev ppp0 »), sans
            # « via », que _get_default_gateway ne sait pas lire.
            self._log(
                "Passerelle par défaut introuvable — la protection des "
                "routes /32 des guards Tor est DÉSACTIVÉE : risque de "
                "boucle de routage. Vérifiez « ip route show default » "
                "(une route sans « via » n'est pas reconnue).", "ERROR")

    def _nouvelle_passe(self, quoi: str):
        """Toutes les étapes épuisées sur des refus (OpenVPN) ou des
        connexions sans poignée de main (WireGuard).  Ce n'est pas forcément
        un problème de compte : tous peuvent être occupés au même instant, ou
        le circuit Tor mauvais.  Une seconde passe, après temporisation,
        avant de rendre la main à systemd.

        Renvoie True pour continuer, False pour abandonner, None si un arrêt
        est demandé pendant l'attente."""
        self._auth_passes += 1
        if self._auth_passes < AUTH_PASS_MAX:
            self._log(
                f"Aucun compte n'a pu {quoi} (passe "
                f"{self._auth_passes}/{AUTH_PASS_MAX}) — nouvelle passe "
                f"dans {AUTH_PASS_DELAY}s : des comptes sont "
                f"peut-être simplement occupés.", "WARN")
            if not self._attendre(AUTH_PASS_DELAY):
                return None
            self._entrer_fournisseur(0)
            return True
        self._log(
            f"Aucun compte n'a pu {quoi} après {AUTH_PASS_MAX} passes, chez "
            "aucun fournisseur — vérifiez les identifiants, les fichiers .conf "
            "(clé révoquée ?) et Tor.", "ERROR")
        return False

    def _vpn_loop_body(self, start_provider_idx: int = 0, start_account_idx=None,
                       start_transport=None):
        # Tirage de l'ordre des comptes, puis positionnement sur le compte
        # demandé s'il est explicite (reprise après réparation d'urgence).
        self._entrer_fournisseur(start_provider_idx, start_transport)
        self._wg_charger_etats()
        # « is not None » et non un test de vérité : 0 est un index de compte
        # valide (le compte 1).  Avec « if start_account_idx », le compte 1
        # n'aurait jamais pu être imposé explicitement.
        if start_account_idx is not None and start_account_idx in self._account_order:
            self._account_pos = self._account_order.index(start_account_idx)
            self._current_account_idx = start_account_idx
        self._reconnect_vpn_count  = 0
        self._circuit_attempts     = 0
        self._circuit_retry        = False
        echecs = 0          # WireGuard : sans poignée de main, d'affilée, sur ce .conf

        while not self._stop_vpn and not self._stop_flag:
            compte = self._compte_courant()
            if not compte:
                # Étape inutilisable (.ovpn manquant, aucun compte) : le défaut
                # touche l'étape entière, pas un compte — inutile de parcourir
                # ses autres comptes.
                if self._etape_suivante(CAUSE_COMPTES):
                    continue
                self._log("Aucun fournisseur/compte utilisable.", "ERROR")
                break
            transport = self._transport
            p_courant = self.config["providers"][self._current_provider_idx]
            prov_name = p_courant.get("name", "?")
            acc_idx = self._current_account_idx
            gere = transport == "wireguard" and bool(service_gere(p_courant))
            quoi_wg = "serveur" if gere else ".conf"
            if gere:
                self._log(f"Fournisseur : {prov_name}  (WireGuard géré)", "INFO")
            elif transport == "wireguard":
                self._log(f"Fournisseur : {prov_name}  (WireGuard, .conf "
                          f"{acc_idx+1} : {compte[0].rsplit('/', 1)[-1]})", "INFO")
            else:
                self._log(f"Fournisseur : {prov_name}  (compte {acc_idx+1})", "INFO")

            if gere:
                self._liberer_compte()
            elif not self._reserver_compte(prov_name, transport, acc_idx, compte):
                # Pris par une autre passerelle : comme un refus du fournisseur.
                self._reconnect_reason = "compte réservé ailleurs, compte suivant"
                self._mettre_en_quarantaine(acc_idx)
                if self._try_failover(CAUSE_COMPTES):
                    continue
                suite = self._nouvelle_passe("être réservé")
                if suite is None:
                    return
                if suite:
                    continue
                break

            ids = self._utilisateur_vpn()
            if ids is None:
                self._reconnect_reason = f"utilisateur {VPN_USER} absent"
                break

            if not self._attendre_tor():
                if self._stop_flag or self._stop_vpn:
                    return
                break
            self._noter_passerelle()
            self._wg_gere_menage()

            if gere:
                # Session et liste des serveurs par l'API (Tor prêt), sauf si
                # ce PC les a déjà : le cas d'un redémarrage ordinaire.
                with self._wg_verrou:
                    reglages, nom, issue = self._wg_gere_reglages(p_courant, acc_idx)
                if not issue:
                    issue = self._session_wireguard(nom, *ids, reglages=reglages)
            elif transport == "wireguard":
                issue = self._session_wireguard(compte[0], *ids)
            else:
                issue = self._session_openvpn(compte, *ids)

            if issue == "arret" or self._stop_vpn or self._stop_flag:
                self._ipv6_block_off()
                break
            if self._retour_vers:
                self._revenir()
                echecs = 0
                continue
            if issue == "interface":
                self._reconnect_reason = "interface tunnel impossible à créer"
                break
            if issue == "absent":
                # Programme manquant (openvpn, wg) : l'étape entière est
                # perdue, l'autre transport peut servir.
                if self._etape_suivante(CAUSE_MODULE):
                    continue
                break
            if issue == "indisponible":
                # WireGuard géré sans session ni liste de serveurs pour
                # l'instant (API injoignable, comptes pleins, captcha) :
                # l'étape suivante peut servir.  L'API n'est rappelée
                # qu'après une pause : un parc ne la martèle pas.
                if self._etape_suivante(self._wg_cause or CAUSE_API):
                    continue
                suite = self._nouvelle_passe("obtenir une session WireGuard")
                if suite is None:
                    return
                if suite:
                    continue
                break
            if issue == "refus":
                if transport == "openvpn":
                    # .ovpn refusé : tous les comptes de l'étape le partagent.
                    if self._etape_suivante(CAUSE_CONFIG):
                        continue
                    self._log("Aucun fournisseur/compte utilisable.", "ERROR")
                    break
                # Un .conf refusé ne concerne que lui : le suivant peut servir.
                self._reconnect_reason = "fichier .conf refusé"
                echecs = 0
                if self._try_failover(CAUSE_CONFIG):
                    continue
                self._log("Aucun .conf utilisable.", "ERROR")
                break

            if not self.config.get("auto_reconnect", True):
                self._ipv6_block_off()
                break

            # Reconnexion demandée pour re-tirer un circuit Tor : on garde le
            # MÊME compte (ce n'est pas un échec d'authentification).
            if self._circuit_retry:
                self._circuit_retry = False
                if gere:
                    self._wg_hotes = []      # nouveau tirage, autre serveur
                self._log("Reconnexion sur un circuit Tor neuf …", "WARN")
                time.sleep(2)
                continue

            # ── Décision de reconnexion ──────────────────────────────────────
            # Trois causes de rupture, trois réponses différentes.
            #
            # 1. OpenVPN : le serveur a REFUSÉ les identifiants.  Le compte est
            #    en cause.  Changer de compte est la bonne réponse, et tout de
            #    suite — s'acharner ne servirait à rien.
            #
            #    Mais le refus ne dit PAS pourquoi : le fournisseur envoie un
            #    « AUTH_FAILED » nu, identique pour un mot de passe invalide et
            #    pour un quota de connexions simultanées atteint.  Or les deux
            #    cas s'opposent : le premier est définitif, le second est
            #    temporaire (le compte remarche dès que l'autre session se
            #    termine).  Constaté en production : un compte refusé deux
            #    fois s'est ensuite connecté sans problème une douzaine de
            #    fois.
            #
            #    Réponse : quarantaine, pas exclusion.  Le compte recule en fin
            #    d'ordre pendant AUTH_COOLDOWN, et reste essayé si les autres
            #    échouent aussi.
            #
            # 2. WireGuard : aucune poignée de main.  Circuit Tor lent, serveur
            #    arrêté ou clé révoquée — WireGuard ne dit pas lequel.  Une
            #    seconde chance au même .conf (un autre circuit suffit
            #    souvent), puis le suivant, qui vise en général un autre
            #    serveur.  Le .conf abandonné passe en quarantaine, comme un
            #    compte refusé.
            #
            # 3. Tout le reste (coupure réseau, TLS qui expire, ping-exit,
            #    poignées de main qui cessent) : le compte n'y est pour rien.
            #    On réessaie le même, après temporisation.  Ce n'est qu'après
            #    RECONNECT_MAX échecs consécutifs qu'on change : d'étape pour
            #    OpenVPN (tous ses comptes partagent les mêmes serveurs), de
            #    .conf pour WireGuard (chacun vise en général un autre
            #    serveur).
            #
            # Auparavant, toute rupture déclenchait un failover : les dix
            # comptes du premier fournisseur puis ceux du suivant étaient
            # brûlés en une trentaine de secondes, sans que la temporisation
            # n'entre jamais en jeu.
            if issue == "identifiants":
                self._reconnect_reason = "identifiants refusés, compte suivant"
                self._mettre_en_quarantaine(acc_idx)
                self._log(f"Compte {acc_idx+1} refusé "
                          f"({prov_name}) — mis en quarantaine "
                          f"{AUTH_COOLDOWN//60} min (mot de passe invalide ou "
                          f"connexions simultanées épuisées).", "WARN")
                if self._try_failover(CAUSE_COMPTES):
                    self._log("Compte suivant, reconnexion immédiate …", "WARN")
                    time.sleep(3)
                    continue
                suite = self._nouvelle_passe("s'authentifier")
                if suite is None:
                    return
                if suite:
                    continue
                break

            if issue == "echec":
                echecs += 1
                if echecs == 1 and gere and self._wg_gere_echec(p_courant):
                    # Session fermée ou adresse changée chez le fournisseur :
                    # la panne venait de là, pas du serveur.
                    echecs = 0
                    continue
                if echecs < ECHECS_PAR_CONF:
                    self._reconnect_reason = "aucune poignée de main, nouvel essai"
                    self._log(f"WireGuard : nouvel essai du même {quoi_wg} dans "
                              f"{RECONNECT_DELAY}s ({echecs}/{ECHECS_PAR_CONF}) …", "WARN")
                    if not self._attendre(RECONNECT_DELAY):
                        return
                    continue
                echecs = 0
                self._reconnect_reason = f"aucune poignée de main, {quoi_wg} suivant"
                self._mettre_en_quarantaine(acc_idx)
                if gere:
                    self._log(f"Serveur {self._wg_dernier} ({prov_name}) sans "
                              "poignée de main — serveur suivant.", "WARN")
                else:
                    self._log(f"{quoi_wg} {acc_idx+1} ({prov_name}) sans poignée de "
                              f"main — mis en quarantaine {AUTH_COOLDOWN//60} min.",
                              "WARN")
                if self._try_failover(CAUSE_SERVEURS):
                    time.sleep(3)
                    continue
                suite = self._nouvelle_passe("se connecter")
                if suite is None:
                    return
                if suite:
                    continue
                break

            echecs = 0
            nom = NOMS_TRANSPORT[transport]
            self._reconnect_vpn_count += 1
            if self._reconnect_vpn_count > RECONNECT_MAX:
                # Le compte courant ne repart pas après plusieurs essais
                # espacés : la panne est probablement côté serveur.
                change = (self._etape_suivante(CAUSE_COUPURES) if transport == "openvpn"
                          else self._try_failover(CAUSE_COUPURES))
                if change:
                    self._reconnect_vpn_count = 0
                    time.sleep(3)
                    continue
                self._log(
                    f"{nom} : {RECONNECT_MAX} tentatives échouées et plus "
                    "aucun fournisseur de secours, abandon.", "ERROR")
                break

            if gere:
                # La clé vaut pour tous les serveurs : la reconnexion en tire
                # un autre, sans appel à l'API (« remote-random » d'OpenVPN).
                self._wg_hotes = []
                quoi = "sur un autre serveur"
            else:
                quoi = f"du même {quoi_wg}" if transport == "wireguard" else "du même compte"
            self._log(
                f"{nom} : reconnexion {quoi} dans {RECONNECT_DELAY}s "
                f"({self._reconnect_vpn_count}/{RECONNECT_MAX}) …", "WARN")
            if not self._attendre(RECONNECT_DELAY):
                return
