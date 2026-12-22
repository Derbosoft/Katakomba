"""
Watchdog : surveillance de connectivité, redémarrage automatique.
"""

import errno
import json
import select
import socket
import subprocess
import sys
import time

from .core import (_run, _read_regular, _sd_notify, _write_private, horloge,
                   CONN_FAIL_MAX, REPAIR_THRESHOLD, REPRISES_FILE, REPRISES_MEMOIRE,
                   SCRIPT_DIR, TUN_IFACE)


class WatchdogMixin:

    def _vpn_is_active(self) -> bool:
        # Uniquement le processus lancé par ce daemon (OpenVPN, ou le pont
        # WireGuard).  L'ancien repli sur « pgrep -x openvpn » comptait
        # n'importe quel OpenVPN de la machine.
        proc = self._processus_vpn()
        return bool(proc and proc.poll() is None)

    _CONN_GRACE = 30  # secondes de grâce après tunnel up avant de vérifier la connectivité
    _CANAL_MORT_TICKS = 3   # ~9 s d'émission sans réception → canal mort
    _SILENCE_TICKS    = 2   # ~6 s sans aucun trafic : on repart de zéro
    _SONDE_LENTE      = 2.0 # s ; au-delà, la durée de la sonde est notée

    # Deux endpoints indépendants (Cloudflare, Quad9) : une panne ponctuelle
    # de l'un ne doit pas déclencher un redémarrage complet pour rien.
    _CONN_ENDPOINTS = (("1.1.1.1", 443), ("9.9.9.9", 443))

    _CONN_TIMEOUT = 5   # secondes, pour les deux endpoints ENSEMBLE

    # Preuve par le trafic (v4.9.0).  Sonder toutes les 9 s, c'était ~800
    # connexions par heure vers deux résolveurs publics, à cadence fixe : la
    # signature la plus reconnaissable de Katakomba, pour le fournisseur VPN
    # comme pour Cloudflare et Quad9.  Un tunnel qui reçoit du trafic est
    # vivant : on ne sonde plus que dans le doute.
    #
    # Seuil de la preuve : bien au-dessus de ce qu'un tunnel mort reçoit
    # encore — une keepalive WireGuard (32 octets, une par 10 s au plus), les
    # SYN-ACK et FIN de nos propres sondes (moins de 500 octets).
    _PREUVE_OCTETS = 2048   # reçus en une fenêtre de vérification
    # Émis sans en recevoir autant : on sonde tout de suite.  Au-dessus du
    # trafic d'une sonde, qui ne doit pas en appeler une autre.
    _DOUTE_OCTETS  = 2048
    # Tunnel au repos : une sonde de routine au plus par intervalle.  Une
    # panne survenue au repos se voit de toute façon dès la reprise du
    # trafic (canal muet, ou envoi sans réponse).
    _CONN_REPOS    = 300    # secondes

    def _check_connectivity(self) -> bool:
        """Joignabilité d'Internet PAR LE TUNNEL : vrai dès qu'un endpoint
        accepte la connexion.

        Les deux endpoints sont testés EN PARALLÈLE.  Testés l'un après
        l'autre, un tunnel mort coûtait 2 × 5 s par vérification — 10 s de
        coupure supplémentaires avant même de décider quoi que ce soit.

        Le délai de grâce est l'affaire de _monitor_loop, qui ne vérifie pas
        pendant ce temps.  Le compter ici comme un succès réarmait la relance
        légère à chaque tunnel remonté : jamais d'escalade, une session
        ouverte chez le fournisseur par tour, sans fin."""
        tun = self._tun_iface
        if _run("ip", "link", "show", tun).returncode != 0:
            return False
        ouverts, en_cours = [], []
        try:
            for host, port in self._CONN_ENDPOINTS:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    ouverts.append(s)
                    s.setsockopt(socket.SOL_SOCKET,
                                 getattr(socket, "SO_BINDTODEVICE", 25),
                                 tun.encode() + b"\0")
                    s.setblocking(False)
                    err = s.connect_ex((host, port))
                except OSError:
                    continue
                if err == 0:
                    return True
                if err in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
                    en_cours.append(s)
            debut = horloge()
            fin = debut + self._CONN_TIMEOUT
            while en_cours:
                reste = fin - horloge()
                if reste <= 0:
                    return False
                _, prets, _ = select.select([], en_cours, [], reste)
                if not prets:
                    return False
                for s in prets:
                    if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                        duree = horloge() - debut
                        if duree >= self._SONDE_LENTE:
                            # Trace pour le diagnostic (v4.9.1) : un circuit
                            # lent à répondre passe la sonde sans rien dire.
                            self._log(f"Watchdog : sonde lente ({duree:.1f} s "
                                      "pour ouvrir une connexion).", "WARN")
                        return True
                    en_cours.remove(s)
            return False
        finally:
            for s in ouverts:
                try:
                    s.close()
                except OSError:
                    pass

    def _sonde_utile(self, tx_fenetre: int) -> bool:
        """Faut-il sonder ?  Appelé quand le trafic reçu n'a rien prouvé."""
        if self._conn_fail_count or self._canal_mort():
            return True                  # panne à confirmer ou canal muet
        if tx_fenetre >= self._DOUTE_OCTETS:
            return True                  # des envois restés sans réponse
        if self._derniere_preuve <= self._tunnel_up_time:
            return True                  # rien de vérifié pour ce tunnel
        return horloge() - self._derniere_preuve >= self._CONN_REPOS

    def _connectivite_prouvee(self):
        """Seule une connectivité vérifiée — par une sonde, ou par du trafic
        reçu — clôt la panne."""
        self._conn_fail_count      = 0
        self._full_restart_count   = 0
        self._light_restart_done   = False
        self._derniere_preuve      = horloge()
        if self._reprises_sans_succes:
            self._solder_reprises()

    def _compteurs_tun(self) -> tuple:
        """Octets (reçus, émis) de l'interface tunnel ; (0, 0) si absente."""
        tun = self._tun_iface
        try:
            with open("/proc/net/dev") as f:
                for line in f:
                    name, _, rest = line.partition(":")
                    if name.strip() == tun:
                        champs = rest.split()
                        return int(champs[0]), int(champs[8])
        except Exception:
            pass
        return 0, 0

    def _read_tun0_rx(self) -> int:
        return self._compteurs_tun()[0]

    def _canal_mort(self) -> bool:
        """Le tunnel émet sans rien recevoir depuis ~9 s : le canal de données
        est mort (relais d'entrée de Tor routé dans le tunnel, serveur
        muet…).  Signal gratuit, tiré des compteurs de l'interface."""
        return self._tx_sans_rx >= self._CANAL_MORT_TICKS

    def _emergency_repair(self):
        """Lance repair_network.sh --internal puis quitte : systemd relance le service."""
        self._log(
            f"Watchdog : {REPAIR_THRESHOLD} redémarrages échoués — "
            "lancement de repair_network.sh …", "ERROR")
        script = SCRIPT_DIR / "repair_network.sh"
        try:
            subprocess.run(["bash", str(script), "--internal"],
                           timeout=60, check=False)
        except Exception as e:
            self._log(f"repair_network.sh : {e}", "ERROR")
        self._log("Réparation terminée — sortie pour relance systemd.", "WARN")
        sys.exit(1)

    def _full_restart(self):
        self._full_restart_count += 1
        self._reconnect_reason = "redémarrage complet de Tor et du VPN"
        self._log(
            f"Watchdog : redémarrage complet "
            f"({self._full_restart_count}/{REPAIR_THRESHOLD}) …", "ERROR")
        if self._full_restart_count >= REPAIR_THRESHOLD:
            self._emergency_repair()
        self._stop_vpn      = True
        self._stop_tor_flag = True
        self._stop_vpn_process()
        self._stop_tor()
        self._wait_vpn_loop_exit()
        self._cleanup_tor_routes()
        self._ipv6_block_off()
        # Attendre que le port SOCKS soit réellement libéré, pas un délai fixe
        # (6 s auparavant) : _stop_tor attend déjà la fin du processus, si
        # bien que le port est en général libre sur-le-champ.
        for _ in range(20):
            if not self._check_socks_port():
                break
            time.sleep(0.25)
        self._stop_vpn             = False
        self._stop_tor_flag        = False
        self._conn_fail_count      = 0
        self._conn_restart_pending = False
        self._reconnect_vpn_count  = 0
        self._reconnect_tor_count  = 0
        self._tunnel_up            = False
        self._tunnel_up_time       = 0.0
        self._tunnel_down_at       = horloge()
        self._tun_iface            = TUN_IFACE
        # _light_restart_done reste armé : la panne n'est pas finie tant
        # qu'aucune connectivité n'a été VÉRIFIÉE.  Le réarmer ici faisait
        # alterner relance légère et redémarrage complet.
        self._light_restart_at     = 0.0
        self._tor_ready.clear()
        self._log("Relance des services …", "WARN")
        if not self._start_services():
            self._log("Watchdog : relance échouée (Tor ne démarre pas).", "ERROR")

    # ── Reprise graduée ──────────────────────────────────────────────────────
    # Mesuré sur ~5 semaines de production : les redémarrages complets
    # faisaient 83 % du temps de coupure (médiane 28 s), alors que Tor allait
    # bien — il était de nouveau prêt 2 s après sa relance.  Le tunnel était
    # mort, pas Tor.  Premier recours : relancer le VPN seul, sur un circuit
    # neuf.  Le redémarrage complet ne vient qu'en second.
    _LIGHT_TIMEOUT = 45   # s sans tunnel après une relance légère → complet

    def _tor_is_healthy(self) -> bool:
        """Tor tourne et déclare pouvoir construire des circuits."""
        if not (self.tor_process and self.tor_process.poll() is None):
            return False
        try:
            rep = self._tor_ctrl("GETINFO status/circuit-established", timeout=3.0)
        except OSError:
            return False
        return "circuit-established=1" in rep

    def _restart_vpn(self):
        """Relance OpenVPN (ou le pont WireGuard) seul, même compte, sur un
        circuit Tor neuf.

        Même mécanisme que le re-tirage de circuit : NEWNYM, puis arrêt du
        processus SANS _stop_vpn — la boucle VPN reconnecte d'elle-même,
        après 2 s, sans temporisation ni changement de compte."""
        proc = self._processus_vpn()
        self._new_tor_circuit()
        self._circuit_retry = True
        self._reconnect_reason = "perte de connectivité, relance du VPN"
        if proc and proc.poll() is None:
            proc.terminate()

    # Délai avant la reprise suivante d'une même panne : 30 s, doublé à
    # chaque reprise sans succès, plafonné à 5 min.  Chaque reprise ouvre une
    # session chez le fournisseur ; les rafales épuisaient les connexions
    # simultanées des comptes, mis en quarantaine les uns après les autres.
    _REPRISE_DELAI     = 30
    _REPRISE_DELAI_MAX = 300

    def _noter_reprise(self):
        self._reprises_sans_succes += 1
        delai = min(self._REPRISE_DELAI_MAX,
                    self._REPRISE_DELAI * 2 ** (self._reprises_sans_succes - 1))
        self._reprise_pas_avant = horloge() + delai
        # Sur disque : la réparation d'urgence fait relancer le daemon par
        # systemd, qui repartirait sinon à 30 s, quatre reprises sur cinq.
        # En dates : l'horloge des durées repart à zéro avec la machine.
        try:
            _write_private(REPRISES_FILE, json.dumps({
                "n": self._reprises_sans_succes, "pas_avant": time.time() + delai,
                "le": time.time()}) + "\n", dir_mode=0o755)
        except OSError:
            pass

    def _charger_reprises(self):
        """Reprend la série d'une panne en cours au démarrage du daemon."""
        try:
            d = json.loads(_read_regular(REPRISES_FILE, 4096))
            n, pas_avant, le = int(d["n"]), float(d["pas_avant"]), float(d["le"])
        except (OSError, ValueError, KeyError, TypeError):
            return
        if not 0 <= time.time() - le <= REPRISES_MEMOIRE or not 0 < n < 1000:
            return
        self._reprises_sans_succes = n
        reste = min(pas_avant, le + self._REPRISE_DELAI_MAX) - time.time()
        self._reprise_pas_avant = horloge() + max(0.0, reste)
        self._log(f"Watchdog : panne en cours avant le redémarrage du service "
                  f"({n} reprise(s) sans succès) — délai entre reprises conservé.",
                  "WARN")

    def _solder_reprises(self):
        self._reprises_sans_succes = 0
        self._reprise_pas_avant    = 0.0
        REPRISES_FILE.unlink(missing_ok=True)

    def _reprise_differee(self) -> bool:
        """Une reprise attend la fin de son délai (voir _noter_reprise)."""
        return horloge() < self._reprise_pas_avant

    def _entretien_routage(self) -> bool:
        """Repose routes, règles et adresse LAN effacées par un tiers.  Les
        relais Tor d'abord : le tunnel ne doit jamais les recouvrir.  Vrai si
        quelque chose a été reposé."""
        tor = self._protect_tor_routes()
        routage = self._verifier_routage()
        lan = self._verifier_lan()
        return bool(tor or routage or lan)

    def _recover(self):
        """Panne de connectivité confirmée : reprise légère d'abord."""
        self._conn_fail_count = 0
        self._noter_reprise()
        if not self._light_restart_done and self._tor_is_healthy():
            self._light_restart_done = True
            self._light_restart_at   = horloge()
            self._light_restart_count += 1
            self._log("Watchdog : Tor est sain — relance du VPN seul, sur "
                      "un circuit neuf …", "WARN")
            self._restart_vpn()
            return
        if self._light_restart_done:
            self._log("Watchdog : la relance du VPN n'a pas suffi — "
                      "redémarrage complet.", "ERROR")
        self._conn_restart_pending = True
        self._full_restart()

    _GUARD_REFRESH_TICKS = 10   # ~30s (10 × 3s)
    _INERT_WARN_TICKS    = 20   # ~60s  d'inertie → avertissement
    _INERT_EXIT_TICKS    = 40   # ~120s d'inertie → sortie (relance systemd)

    def _monitor_loop(self):
        conn_tick  = 0
        guard_tick = 0
        self._charger_reprises()
        while not self._stop_flag:
            time.sleep(3)
            if self._stop_flag:
                break

            # Ping watchdog systemd (WatchdogSec=90) : émis par CETTE boucle
            # uniquement — si elle gèle (deadlock, syscall suspendu), les
            # pings cessent et systemd tue puis relance le daemon.
            _sd_notify("WATCHDOG=1")

            rx, tx = self._compteurs_tun()
            d_rx = max(0, rx - self._last_rx) if self._last_rx else 0
            d_tx = max(0, tx - self._last_tx) if self._last_tx else 0
            self._last_rx, self._last_tx = rx, tx
            self._rx_history.append(float(d_rx))
            self._rx_fenetre += d_rx
            self._tx_fenetre += d_tx
            # Mesure du débit en cours : elle sature le circuit, qui peut se
            # taire plusieurs secondes sans être mort (constaté deux fois
            # sur deux).  Si le tunnel meurt vraiment, la mesure échoue et
            # s'arrête au plus tard après son budget (75 s).
            if not self._tunnel_up or d_rx or self._mesure_en_cours:
                self._tx_sans_rx = 0
                self._ticks_silence = 0
            elif d_tx:
                self._ticks_silence = 0
                self._tx_sans_rx += 1
                if self._tx_sans_rx == self._CANAL_MORT_TICKS:
                    self._log(f"Watchdog : {self._tun_iface} émet sans rien "
                              f"recevoir depuis {self._CANAL_MORT_TICKS * 3} s — "
                              "canal de données muet.", "WARN")
            else:
                # Ni émission ni réception (v4.9.1).  Sans cette remise à zéro,
                # trois paquets sans réponse espacés d'une minute faisaient un
                # « canal muet » : 635 alertes en une journée sur un poste au
                # repos, une sonde à chaque fois.  Avant la v4.9.0, les
                # réponses aux sondes (toutes les 9 s) le masquaient.  Un
                # silence d'un tick reste toléré : le renvoi d'un SYN double
                # son délai (1, 2, 4 s…) et laisse des trous.
                self._ticks_silence += 1
                if self._ticks_silence >= self._SILENCE_TICKS:
                    self._tx_sans_rx = 0

            # ── Filet anti-inertie ────────────────────────────────────────
            # Les boucles Tor/VPN abandonnent après un nombre borné de
            # tentatives : sans ce filet, une longue coupure réseau laisserait
            # le daemon vivant mais inerte pour toujours.  Si plus aucune
            # boucle VPN ne tourne (et reconnexion auto active), on sort au
            # bout de 2 min : systemd (Restart=on-failure, illimité) relance
            # alors le daemon complet — aucune impasse n'est définitive.
            # Tunnel annoncé actif ou non (v5.0.1) : sans boucle, personne
            # ne le suit ni ne le remontera.
            with self._vpn_lock:
                vpn_loop_alive = self._vpn_loop_active
            if (self.config.get("auto_reconnect", True)
                    and not vpn_loop_alive):
                self._inert_ticks += 1
                if self._inert_ticks == self._INERT_WARN_TICKS:
                    self._log(
                        "Watchdog : plus aucune boucle VPN active — sortie "
                        "pour relance systemd dans "
                        f"{(self._INERT_EXIT_TICKS - self._INERT_WARN_TICKS) * 3}s "
                        "si rien ne repart.", "WARN")
                elif self._inert_ticks >= self._INERT_EXIT_TICKS:
                    self._log(
                        "Watchdog : daemon inerte depuis "
                        f"{self._INERT_EXIT_TICKS * 3}s — sortie pour relance "
                        "complète par systemd.", "ERROR")
                    sys.exit(1)
            else:
                self._inert_ticks = 0

            # Rafraîchit les routes /32 des guards Tor : si Tor change de
            # garde en cours de session, son IP doit rester routée hors
            # tunnel, sinon boucle de routage (le tunnel dépend du guard).
            # Repose au passage ce qu'un tiers a effacé (systemd-networkd).
            guard_tick += 1
            if guard_tick >= self._GUARD_REFRESH_TICKS:
                guard_tick = 0
                # Tunnel monté ou non : c'est sans tunnel que le blocage
                # hors tunnel compte le plus.
                self._verifier_blocage()
                self._verifier_dhcp()
                if self._tunnel_up:
                    self._entretien_routage()
                    # Même rythme (~30s) : revérifie que le DNS n'a pas été
                    # effacé par un redémarrage externe de systemd-resolved.
                    self._ensure_dns_config()

            if self._tunnel_up:
                self._light_restart_at = 0.0     # la relance légère a abouti

            if self._retour_du():
                self._lancer_sonde()

            conn_tick += 1
            if conn_tick < 3:   # vérifier toutes les 9s (3 × 3s)
                continue
            conn_tick = 0
            # Trafic depuis la dernière vérification : 9 s, ou 3 s après un
            # échec à confirmer.
            rx_fenetre, tx_fenetre = self._rx_fenetre, self._tx_fenetre
            self._rx_fenetre = self._tx_fenetre = 0

            # Relance légère restée sans effet : le tunnel ne remonte pas (Tor
            # malade malgré les apparences, serveur injoignable…).  Sans ce
            # garde, la boucle VPN pourrait s'user seule en tentatives de
            # 60 s au lieu de rendre la main au redémarrage complet.
            if (self._light_restart_at and not self._tunnel_up
                    and self.config.get("auto_reconnect", True)
                    and not self._conn_restart_pending
                    and not self._reprise_differee()
                    and horloge() - self._light_restart_at > self._LIGHT_TIMEOUT):
                self._log(f"Watchdog : tunnel toujours absent "
                          f"{self._LIGHT_TIMEOUT} s après la relance "
                          "du VPN — redémarrage complet.", "ERROR")
                self._light_restart_at = 0.0
                self._conn_restart_pending = True
                self._noter_reprise()
                self._full_restart()
                continue

            vpn_up = self._vpn_is_active()
            if not vpn_up or not self._tunnel_up:
                self._conn_fail_count = 0
                continue

            if not self.config.get("auto_reconnect", True) or self._conn_restart_pending:
                continue

            # Délai de grâce : trop tôt pour juger un tunnel tout juste monté
            # — et surtout pour conclure qu'il marche.  Seul un canal qui
            # émet sans rien recevoir l'abrège.
            if (horloge() - self._tunnel_up_time < self._CONN_GRACE
                    and not self._canal_mort()):
                continue

            if self._mesure_en_cours:
                continue
            # Du trafic reçu prouve le tunnel : aucune sonde.  Pas pendant une
            # panne ouverte, que seule une sonde clôt.
            if not self._conn_fail_count and rx_fenetre >= self._PREUVE_OCTETS:
                self._connectivite_prouvee()
                continue
            if not self._sonde_utile(tx_fenetre):
                continue
            ok = self._check_connectivity()
            if ok:
                self._connectivite_prouvee()
            elif self._entretien_routage():
                # Le routage avait été effacé : reposé, le tunnel peut
                # reprendre seul.  Pas de reprise — elle coûterait une
                # session chez le fournisseur ; nouvel avis dans 3 s.
                self._conn_fail_count = 0
                conn_tick = 2
            else:
                self._conn_fail_count += 1
                self._log(
                    f"Watchdog : pas de connectivité "
                    f"({self._conn_fail_count}/{CONN_FAIL_MAX}) …", "WARN")
                if self._conn_fail_count >= CONN_FAIL_MAX and not self._stop_vpn:
                    if self._reprise_differee():
                        if self._reprise_annoncee != self._reprise_pas_avant:
                            self._reprise_annoncee = self._reprise_pas_avant
                            self._log(
                                "Watchdog : reprise différée de "
                                f"{int(self._reprise_pas_avant - horloge())} s "
                                f"({self._reprises_sans_succes} sans succès), "
                                "pour ménager les comptes du fournisseur.", "WARN")
                        self._conn_fail_count = 0
                    else:
                        self._recover()
                else:
                    # Confirmation au tick suivant (3 s), pas au prochain
                    # cycle (9 s) : un second échec reste exigé contre les
                    # faux positifs, mais il n'a plus à se faire attendre.
                    conn_tick = 2
