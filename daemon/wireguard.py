"""
WireGuard : un des deux transports (voir session.py pour la boucle, le
failover et le contrôle du circuit).

Tor ne transporte que du TCP ; WireGuard ne parle qu'UDP.  Entre les deux,
le pont (pont_wg.py) emballe les paquets de WireGuard dans une connexion
TCP, à la façon que le fournisseur sait déballer (TLS chez Proton, VMess
chez IVPN, udp-over-tcp chez Mullvad), et la fait passer par le proxy
SOCKS de Tor :

  interface WireGuard (noyau) ──UDP──► pont, 127.0.0.1 ──► Tor ──► serveur

Le pont tourne sans aucun droit, sous l'utilisateur dédié : il analyse des
données reçues du réseau.  L'interface WireGuard est créée et configurée
par le daemon ; la clé privée ne passe que par un fichier de /etc/wireguard,
effacé aussitôt lu (le profil AppArmor de wg, sous Ubuntu, ne lui laisse
lire que ce répertoire).

Un « compte » WireGuard est un fichier .conf : une clé, une adresse, un serveur.
Deux .conf d'un même fournisseur visent en général deux serveurs différents :
changer de .conf, c'est aussi changer de serveur.

Le tunnel est déclaré actif à la première poignée de main WireGuard réussie,
et mort quand le pont s'arrête ou que les poignées de main cessent.

Deux ponts tiennent le même contrat (tests/test_pont_contrat.py) : pont_wg.py,
et le pont compilé du paquet katakomba-pont (v5.0), pris quand il est
installé.  Un pont compilé suspect (fichier modifiable par un autre que
root), muet au démarrage ou arrêté de lui-même cède la place à pont_wg.py :
il ne doit jamais coûter le tunnel.
"""

import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

from .core import (
    _run, _read_regular, _write_private, horloge, PONT_BINAIRE, PONT_ECOUTE, PONT_PATTERN,
    PONT_SONDE, SCRIPT_DIR, TUN_SONDE, WG_CONF_RUN, WG_CONF_SONDE, WG_MTU_DEFAUT,
    WG_PORT, WG_PORT_SONDE,
)
from .gestion_wg import SERVEURS_GERES, service_gere
from validation import analyser_wg, chemin_fournisseur_sur, conf_wg_noyau

# Poignée de main : délai pour la première (circuit Tor neuf, puis TLS ou
# VMess, puis WireGuard), et âge au-delà duquel le tunnel est mort.  WireGuard
# renouvelle ses clés toutes les 2 min et les refuse après 3 : passé 200 s
# sans poignée de main, plus rien ne passe.
POIGNEE_DELAI = 90
POIGNEE_PERIMEE = 200
PONT_PRET_DELAI = 3     # s pour que le pont écoute avant de lever l'interface
SONDE_DELAI = 60        # s pour la poignée de main d'une sonde
# Propriétaire exigé du pont compilé et de ses dossiers, et dernier dossier
# contrôlé en remontant : modifiables par les essais.
PONT_UID = 0
PONT_RACINE = Path("/")


def defaut_binaire(chemin: Path, uid=None, racine=None) -> str:
    """Pourquoi ce pont compilé ne doit pas être lancé, "" s'il peut l'être.

    Le daemon, root, le lance (sous un compte sans droit, mais c'est par lui
    que passe le tunnel) : le fichier et chaque dossier jusqu'à la racine
    doivent appartenir à root et n'être modifiables que par lui, sinon un
    autre compte pourrait le remplacer.  Un lien symbolique est refusé."""
    uid = PONT_UID if uid is None else uid
    racine = PONT_RACINE if racine is None else racine
    try:
        st = os.lstat(chemin)
    except OSError as e:
        return f"illisible ({e.strerror})"
    if not stat.S_ISREG(st.st_mode):
        return "pas un fichier ordinaire"
    if not st.st_mode & stat.S_IXOTH:
        return "non exécutable par le compte du pont"
    for p in (chemin, *chemin.parents):
        try:
            st = os.lstat(p)
        except OSError as e:
            return f"{p} illisible ({e.strerror})"
        if st.st_uid != uid:
            return f"{p} n'appartient pas à root"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{p} modifiable par un autre compte que root"
        if p == racine:
            break
    return ""


def _signature(chemin: Path):
    """Ce qui change quand le fichier est remplacé, modifié, ou que ses
    droits changent (ctime)."""
    try:
        st = os.lstat(chemin)
    except OSError:
        return None
    return st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size


class WireGuardMixin:

    def _stop_wireguard(self):
        self._stop_vpn = True
        proc = self.pont_process
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)                   # reape, évite le zombie
            except Exception:
                proc.kill()                            # SIGTERM ignoré → SIGKILL
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass
        else:
            # Orphelin d'une session précédente, reconnu à sa ligne de
            # commande — jamais un autre programme de la machine.
            _run("pkill", "-f", PONT_PATTERN)

    def _compte_wireguard(self):
        """(chemin du .conf, fournisseur, index) du .conf courant, ou None
        (journalisé quand c'est une erreur de configuration)."""
        providers = self.config.get("providers", [])
        if not providers or self._current_provider_idx >= len(providers):
            return None
        p = providers[self._current_provider_idx]
        if service_gere(p):
            # WireGuard géré : pas de fichier ; le serveur et la session sont
            # préparés par la boucle, Tor prêt (GestionWgMixin).
            if self._current_account_idx >= SERVEURS_GERES:
                return None
            return "", p.get("name", "?"), self._current_account_idx
        confs = p.get("wireguard", [])
        if not confs or self._current_account_idx >= len(confs):
            return None
        chemin = self._chemin_conf(p, self._current_account_idx)
        if not chemin:
            return None
        return chemin, p.get("name", "?"), self._current_account_idx

    def _chemin_conf(self, p: dict, i: int) -> str:
        """Chemin du .conf n° i du fournisseur, "" s'il est inutilisable
        (journalisé quand c'est une erreur de configuration)."""
        conf = p["wireguard"][i].get("conf", "")
        if not conf:
            return ""
        # Chemin relatif sous providers/, rien d'autre : config.json est
        # modifiable par le groupe, et tout autre chemin ferait lire au
        # daemon, en root, un fichier arbitraire de la machine.
        if not chemin_fournisseur_sur(conf):
            self._log(f"[provider] {p.get('name', '?')!r} : chemin du .conf "
                      "refusé (hors de providers/<fournisseur>/).", "ERROR")
            return ""
        path = SCRIPT_DIR / conf
        if not path.exists():
            self._log(f"[provider] Fichier .conf introuvable : {path}", "ERROR")
            return ""
        return str(path)

    _WG_MAX = 65536     # octets ; un .conf réel en fait quelques centaines

    def _preparer_wg(self, chemin: str):
        """Lit et contrôle un .conf.  Réglages, ou None s'il est refusé.

        Lecture sans suivre de lien symbolique : un .conf remplacé par un
        lien vers /etc/shadow ferait sinon analyser ce fichier en root."""
        nom = os.path.basename(chemin)
        try:
            texte = _read_regular(chemin, self._WG_MAX).decode("utf-8", errors="replace")
        except OSError as e:
            self._log(f"[provider] {nom} illisible ({e.strerror or e}) — "
                      "lien symbolique, fichier spécial ou trop volumineux.",
                      "ERROR")
            return None
        reglages, refus, avertissements = analyser_wg(texte)
        for m in avertissements:
            self._log(f"[provider] {nom} : {m}", "WARN")
        for m in refus:
            self._log(f"[provider] {nom} : {m}", "ERROR")
        if refus:
            self._log(f"[provider] {nom} refusé.", "ERROR")
        return reglages

    def _configurer_wg(self, reglages: dict, sonde=False) -> str:
        """Interface WireGuard neuve : clés, pair joint par le pont local,
        adresse, levée.  Aucune route : _monter_tunnel les pose après la
        première poignée de main, relais Tor protégés d'abord.  `sonde` :
        l'interface de la sonde, sans adresse ni route, qui ne sert qu'à
        la poignée de main ; le tunnel en service n'en voit rien.

        Renvoie "" si tout est en place, « absent » si WireGuard manque à la
        machine (module noyau, wg), « interface » pour tout autre échec."""
        tun = TUN_SONDE if sonde else self._tun_iface
        fichier = WG_CONF_SONDE if sonde else WG_CONF_RUN
        _run("ip", "link", "del", "dev", tun)
        r = _run("ip", "link", "add", "dev", tun, "type", "wireguard")
        if r.returncode != 0:
            self._log(f"Interface WireGuard {tun} impossible à créer "
                      f"({r.stderr.decode(errors='ignore').strip()}) — module "
                      "noyau wireguard absent ?", "ERROR")
            return "absent"
        try:
            # La clé privée ne fait que passer : fichier 0600 en root, effacé
            # dès que wg l'a lu.
            _write_private(fichier, conf_wg_noyau(
                reglages, PONT_SONDE if sonde else PONT_ECOUTE,
                WG_PORT_SONDE if sonde else WG_PORT))
            r = _run("wg", "setconf", tun, str(fichier))
            erreur = "" if r.returncode == 0 else "wg setconf a échoué"
            issue = "interface"
        except FileNotFoundError:
            erreur = "wg introuvable : sudo apt install wireguard-tools"
            issue = "absent"
        except OSError as e:
            erreur = f"fichier de configuration impossible à écrire ({e})"
            issue = "interface"
        finally:
            fichier.unlink(missing_ok=True)
        if erreur:
            # Jamais la sortie de wg : il y recopie une clé qu'il refuse.
            self._log(f"WireGuard : {erreur}.", "ERROR")
            _run("ip", "link", "del", "dev", tun)
            return issue
        mtu = reglages["mtu"] or WG_MTU_DEFAUT
        for cmd in ([] if sonde else
                    [["ip", "addr", "add", f"{reglages['adresse']}/32", "dev", tun],
                     ["ip", "link", "set", "dev", tun, "mtu", str(mtu)]]) + [
                ["ip", "link", "set", "dev", tun, "up"]]:
            r = _run(*cmd)
            if r.returncode != 0:
                self._log(f"WireGuard : « {' '.join(cmd)} » : "
                          f"{r.stderr.decode(errors='ignore').strip()}", "ERROR")
                _run("ip", "link", "del", "dev", tun)
                return "interface"
        return ""

    def _binaire_pont(self):
        """Le pont compilé à lancer, ou None : absent, refusé (journalisé une
        fois par version du fichier), ou écarté après un échec."""
        if not PONT_BINAIRE.exists() and not PONT_BINAIRE.is_symlink():
            self._pont_secours = ""
            return None
        signature = _signature(PONT_BINAIRE)
        if self._pont_ecarte is not None and self._pont_ecarte == signature:
            return None
        defaut = defaut_binaire(PONT_BINAIRE)
        if defaut:
            # Journalisé une fois : la signature arrête les appels suivants.
            self._log(f"Pont compilé {PONT_BINAIRE} refusé : {defaut}. "
                      "pont_wg.py le remplace.", "WARN")
            self._pont_ecarte, self._pont_secours = signature, "refuse"
            return None
        self._pont_secours = ""
        return PONT_BINAIRE

    def _ecarter_binaire(self, raison: str, message: str):
        """Le pont compilé a failli : pont_wg.py jusqu'à ce que le fichier
        change (mise à jour du paquet) ou que le service redémarre."""
        self._pont_ecarte = _signature(PONT_BINAIRE)
        self._pont_secours = raison
        self._log(f"Pont compilé {message} : pont_wg.py le remplace jusqu'à sa "
                  "mise à jour ou au redémarrage du service.", "WARN")

    def _demarrer_pont(self, reglages: dict, uid: int, gid: int, sonde=False):
        """Lance le pont et attend qu'il écoute (PONT_PRET_DELAI).  Le pont
        compilé qui ne dit pas « Écoute UDP » à temps cède la place à
        pont_wg.py."""
        binaire = self._binaire_pont()
        if binaire is not None:
            try:
                proc = self._lancer_pont(reglages, uid, gid, sonde, binaire)
            except OSError as e:
                self._ecarter_binaire("muet", f"impossible à lancer ({e.strerror})")
                binaire = None
        if binaire is not None:
            (self._sonde_pret if sonde else self._pont_pret).wait(PONT_PRET_DELAI)
            if not (self._sonde_ecoute if sonde else self._pont_ecoute).is_set():
                code = proc.poll()
                self._arreter_processus(proc)
                self._ecarter_binaire("muet", (
                    f"muet au démarrage (pas d'« Écoute UDP » en {PONT_PRET_DELAI} s)"
                    if code is None else f"arrêté au démarrage (code de sortie {code})"))
                binaire = None
        if binaire is None:
            proc = self._lancer_pont(reglages, uid, gid, sonde, None)
            (self._sonde_pret if sonde else self._pont_pret).wait(PONT_PRET_DELAI)
        if not sonde:
            self._pont_genre = "python" if binaire is None else "compile"
        return proc

    def _pont_mort_seul(self, proc):
        """Le pont du tunnel s'est arrêté sans que la session le lui demande.
        Le pont compilé n'a aucune raison de le faire : il est écarté.

        Sauf s'il a reçu SIGTERM ou SIGKILL (v5.0.0) : il ne se les envoie
        jamais, ils viennent de qui a des droits sur lui — le daemon lui-même
        (nouveau tirage de circuit, retour depuis le secours, nettoyage des
        orphelins), ou root.  Écarté sinon, le pont compilé l'était au premier
        circuit trop lent.  Ce qui est de son fait reste vu : code d'erreur,
        SIGABRT d'une panique, SIGSYS du filtre d'appels système, SIGSEGV."""
        code = proc.poll()
        if code in (-signal.SIGTERM, -signal.SIGKILL):
            return
        if self._pont_genre == "compile" and code not in (None, 0):
            self._ecarter_binaire("arret", f"arrêté de lui-même (code de sortie {code})")

    def _lancer_pont(self, reglages: dict, uid: int, gid: int, sonde=False,
                     binaire=None):
        """Le pont, sans aucun droit : `binaire`, le pont compilé, ou
        pont_wg.py si None.  Ses arguments ne contiennent rien de secret
        (l'identifiant VMess d'IVPN est public, le même pour tous)."""
        ecoute = PONT_SONDE if sonde else PONT_ECOUTE
        cmd = ([str(binaire)] if binaire is not None
               else [sys.executable, "-I", str(SCRIPT_DIR / "pont_wg.py")])
        cmd += ["--emballage", reglages["emballage"],
               "--serveur",   reglages["serveur"],
               "--socks",     "127.0.0.1:9050",
               "--ecoute",    ecoute,
               "--wireguard", str(WG_PORT_SONDE if sonde else WG_PORT)]
        if reglages["emballage"] == "ivpn":
            cmd += ["--cible", reglages["cible"], "--uuid", reglages["uuid"]]
        # errors="replace" : un octet hors UTF-8 ne doit pas tuer la lecture
        # du journal (le contrat l'interdit, mais le daemon ne s'y fie pas).
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding="utf-8", errors="replace",
            user=uid, group=gid, extra_groups=[], cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
        if not sonde:
            self.pont_process = proc
        pret, ecoute = threading.Event(), threading.Event()
        if sonde:
            self._sonde_pret, self._sonde_ecoute = pret, ecoute
        else:
            self._pont_pret, self._pont_ecoute = pret, ecoute
        threading.Thread(target=self._journal_pont, args=(proc, pret, sonde, ecoute),
                         daemon=True).start()
        return proc

    @staticmethod
    def _arreter_processus(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

    def _journal_pont(self, proc, pret, sonde=False, ecoute=None):
        for ligne in proc.stdout:
            ligne = ligne.strip()
            # Le pont horodate ses lignes ; le journal du daemon aussi.
            if len(ligne) > 9 and ligne[2] == ":" and ligne[5] == ":" and ligne[8] == " ":
                ligne = ligne[9:]
            if ligne:
                if ligne.startswith("Écoute UDP"):
                    if ecoute is not None:
                        ecoute.set()
                    pret.set()
                # Reprise du pont sous un tunnel déjà monté : nouveau circuit
                # Tor.  Un premier « Connecté » précède toujours le montage.
                if (not sonde and ligne.startswith("Connecté") and self._tunnel_up
                        and proc is self.pont_process):
                    self._remesurer_circuit()
                # Une sonde qui échoue n'est pas une panne : le tunnel en
                # service n'y est pour rien.
                grave = not sonde and ligne.startswith(("Échec", "Connexion perdue"))
                self._log(f"[{'sonde' if sonde else 'pont'}] {ligne}",
                          "WARN" if grave else "INFO")
        pret.set()        # pont arrêté : plus rien à attendre
        proc.stdout.close()

    def _poignee_age(self, tun=None):
        """Secondes depuis la dernière poignée de main WireGuard, None si
        aucune n'a encore réussi.

        wg en donne la date, à l'heure de la machine.  Si celle-ci saute,
        l'âge calculé avec elle est faux : une heure d'avance, et un tunnel
        sain passait pour mort.  La date ne sert donc qu'à reconnaître une
        poignée de main nouvelle ; l'âge se compte ensuite à horloge()
        (v5.0.1).  Nouvelle, elle est forcément postérieure au relevé
        précédent : cela borne l'âge de départ."""
        tun = tun or self._tun_iface
        r = _run("wg", "show", tun, "latest-handshakes")
        if r.returncode != 0:
            return None
        for ligne in r.stdout.decode(errors="ignore").splitlines():
            champs = ligne.split()
            if len(champs) != 2 or not champs[1].isdigit():
                continue
            date, maintenant = int(champs[1]), horloge()
            vue, instant, releve = self._poignees.get(tun, (0, 0.0, None))
            if date and date != vue:
                age = max(0.0, time.time() - date)
                if releve is not None:
                    age = min(age, maintenant - releve)
                instant = maintenant - age
            self._poignees[tun] = (date, instant, maintenant)
            return maintenant - instant if date else None
        return None

    def _sonder_poignee(self, reglages: dict, uid: int, gid: int) -> bool:
        """Une poignée de main avec ce serveur, à côté du tunnel en service :
        vrai si elle réussit.  Interface et pont sont retirés dans tous les
        cas ; la clé privée ne fait que passer, comme pour un vrai tunnel."""
        proc = None
        try:
            proc = self._demarrer_pont(reglages, uid, gid, sonde=True)
            if self._configurer_wg(reglages, sonde=True):
                return False
            for _ in range(SONDE_DELAI):
                if self._stop_vpn or self._stop_flag or proc.poll() is not None:
                    return False
                if self._poignee_age(TUN_SONDE) is not None:
                    return True
                time.sleep(1)
            return False
        except OSError as e:
            self._log(f"Sonde WireGuard impossible à lancer : {e}", "WARN")
            return False
        finally:
            _run("ip", "link", "del", "dev", TUN_SONDE)
            if proc:
                self._arreter_processus(proc)

    def _tunnel_actif(self, reglages: dict) -> bool:
        """Première poignée de main réussie : routes, DNS, et tout ce qui
        suit un tunnel monté."""
        tunnel = {"refus": [], "ifconfig": (reglages["adresse"], "255.255.255.255"),
                  "topology": "subnet", "tun_mtu": reglages["mtu"] or WG_MTU_DEFAUT,
                  "routes": [], "dns": list(reglages["dns"])}
        if not self._monter_tunnel(tunnel):
            self._reconnect_reason = "tunnel impossible à monter"
            return False
        self._tunnel_monte()
        return True

    def _session_wireguard(self, chemin: str, uid: int, gid: int,
                           reglages=None) -> str:
        """Une connexion, du .conf à la chute du tunnel.  `reglages` : déjà
        lus et contrôlés (WireGuard géré) ; `chemin` n'est alors qu'un nom
        pour le journal.  Renvoie :
          « arret »     arrêt demandé
          « refus »     .conf refusé
          « absent »    WireGuard manque à la machine (module noyau, wg)
          « interface » interface WireGuard impossible à créer
          « echec »     aucune poignée de main (serveur, circuit, clé révoquée)
          « coupure »   tunnel monté, puis perdu"""
        if reglages is None:
            reglages = self._preparer_wg(chemin)
        if reglages is None:
            return "refus"
        self._vpn_dns_ips = list(reglages["dns"])
        self._log(f"WireGuard : {os.path.basename(chemin)} "
                  f"({reglages['emballage']}, {reglages['serveur']}) via Tor …")
        self._tunnel_up = False
        # Le pont d'abord : WireGuard envoie sa première poignée de main dès
        # l'interface levée, et n'en renvoie une que 5 s plus tard si personne
        # n'écoutait.  Le pont garde ce paquet le temps d'ouvrir la connexion.
        try:
            proc = self._demarrer_pont(reglages, uid, gid)
        except OSError as e:
            self._log(f"Pont WireGuard impossible à lancer : {e}", "ERROR")
            return "interface"
        issue = self._configurer_wg(reglages)
        if issue:
            self._arreter_processus(proc)
            return issue

        def continuer():
            return not (self._stop_vpn or self._stop_flag) and proc.poll() is None

        monte = False
        for _ in range(POIGNEE_DELAI):
            if not continuer():
                break
            if self._poignee_age() is not None:
                monte = self._tunnel_actif(reglages)
                break
            time.sleep(1)
        else:
            self._log(f"WireGuard : aucune poignée de main en {POIGNEE_DELAI} s.", "WARN")
        if monte:
            while continuer():
                time.sleep(2)
                if not continuer():
                    break
                age = self._poignee_age()
                if age is None or age > POIGNEE_PERIMEE:
                    self._log("WireGuard : plus de poignée de main depuis "
                              f"{POIGNEE_PERIMEE} s — tunnel mort.", "WARN")
                    break
            self._tunnel_down_at = horloge()
            if not self._reconnect_reason:
                self._reconnect_reason = "connexion VPN interrompue"
        if proc.poll() is not None and not (self._stop_vpn or self._stop_flag):
            self._pont_mort_seul(proc)
        self._arreter_processus(proc)
        self._tunnel_up = False
        self._revert_vpn_dns()
        self._demonter_tunnel()
        if self._stop_vpn or self._stop_flag:
            return "arret"
        self._log("Pont WireGuard arrêté.", "WARN")
        return "coupure" if monte else "echec"
