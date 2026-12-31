"""Scripts shell et unité systemd : syntaxe, complétude du nettoyage, cohérence.

Aucun script n'est EXÉCUTÉ : on vérifie leur syntaxe (bash -n) et leur contenu.
Lancer install.sh ou repair_network.sh couperait le réseau de la machine.
"""

import fnmatch
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = (ROOT / "install.sh").read_text()
REPAIR = (ROOT / "repair_network.sh").read_text()
CLI = (ROOT / "katakomba-cli.sh").read_text()


class SyntaxTest(unittest.TestCase):

    def test_syntaxe_bash(self):
        for nom in ("install.sh", "repair_network.sh", "katakomba-cli.sh",
                    "uninstall.sh", "packaging/build-deb.sh", "packaging/build-pont.sh",
                    "pont/conteneur/preparer.sh", "pont/conteneur/construire.sh",
                    "packaging/postinst", "packaging/prerm", "packaging/postrm",
                    "packer/image/katakomba-amorcage", "packer/actualiser-images.sh",
                    "packer/katakomba-image",
                    "packer/instanciation/fabriquer-user-data.sh",
                    *sorted(str(f.relative_to(ROOT)) for f in
                            (ROOT / "packer/construction/scripts").glob("*.sh"))):
            r = subprocess.run(["bash", "-n", str(ROOT / nom)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{nom} : {r.stderr}")

    def test_python_compile(self):
        import py_compile
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            fichiers = ([ROOT / "constants.py", ROOT / "main.py",
                         ROOT / "validation.py", ROOT / "adaptation.py"]
                        + sorted((ROOT / "daemon").glob("*.py"))
                        + sorted((ROOT / "gui").glob("*.py")))
            for f in fichiers:
                py_compile.compile(str(f), cfile=f"{tmp}/x.pyc", doraise=True)


class RepairCompletenessTest(unittest.TestCase):
    """repair_network.sh doit annuler TOUT ce que le daemon installe."""

    def test_chaines_ip6tables(self):
        self.assertIn("KATAKOMBA_KS6", REPAIR)
        self.assertIn("KATAKOMBA_KS6_FWD", REPAIR)
        self.assertRegex(REPAIR, r"while ip6tables -D FORWARD -j \"?\$\{?KS6_FWD_CHAIN")

    def test_blocage_hors_tunnel(self):
        """Sans tunnel, un blocage resté en place couperait tout."""
        for chaine in ("KATAKOMBA_KILL", "KATAKOMBA_KILL_FWD", "KATAKOMBA_KILL6",
                       "KATAKOMBA_KILL6_FWD"):
            self.assertRegex(REPAIR, rf"{chaine}[\" ]")
        self.assertIn('while $1 -D "$2" -j "$3"', REPAIR)

    def test_chaine_lan_et_nat(self):
        self.assertIn("KATAKOMBA_LAN_FWD", REPAIR)
        self.assertIn("iptables -t nat -X KATAKOMBA_LAN_DNS", REPAIR)
        self.assertIn("iptables -t mangle -D FORWARD -j KATAKOMBA_LAN_MSS", REPAIR)
        self.assertIn("iptables -t mangle -X KATAKOMBA_LAN_MSS", REPAIR)
        self.assertIn("MASQUERADE", REPAIR,
                      "la règle NAT du partage LAN n'est pas nettoyée")

    def test_routes_32_des_relais_tor(self):
        self.assertIn("tor-routes.txt", REPAIR,
                      "les routes /32 des relais Tor ne sont pas supprimées")
        self.assertRegex(REPAIR, r'ip route del "\$\{?IP\}?/32"')

    def test_traite_tun0_et_tun1(self):
        """tun-katakomba depuis la v3.9.0 ; tun0 ou tun1 avant (« dev tun »)."""
        self.assertIn("TUNS=(tun-katakomba tun0 tun1)", REPAIR)
        self.assertIn("ip link del dev tun-katakomba", REPAIR)
        for bloc in ("resolvectl revert", "ip route del 0.0.0.0/1"):
            self.assertIn(bloc, REPAIR)
        self.assertGreaterEqual(REPAIR.count('for T in "${TUNS[@]}"'), 3,
                                "la boucle sur les deux tunnels manque quelque part")

    def test_dropin_dns_supprime(self):
        self.assertIn("katakomba-split.conf", REPAIR)

    def test_dnsmasq_cible_par_pid_file(self):
        """« pkill dnsmasq » tuerait aussi ceux de libvirt."""
        self.assertIn("pkill -f /run/katakomba/dnsmasq.pid", REPAIR)
        self.assertNotRegex(REPAIR, r"pkill\s+(-x\s+)?dnsmasq\s*$")

    def test_numerotation_des_etapes_coherente(self):
        etapes = re.findall(r"\[(\d+)/(\d+)\]", REPAIR)
        self.assertTrue(etapes, "aucune étape numérotée")
        total = etapes[0][1]
        self.assertTrue(all(t == total for _, t in etapes),
                        f"totaux incohérents : {etapes}")
        self.assertEqual([n for n, _ in etapes],
                         [str(i) for i in range(1, int(total) + 1)],
                         "numéros d'étapes non consécutifs")

    def test_mode_internal_saute_le_systemctl_stop(self):
        self.assertIn("--internal", REPAIR)
        self.assertRegex(REPAIR, r"if \[\[ \$INTERNAL -eq 0 \]\]")

    def test_exige_root(self):
        self.assertIn("EUID", REPAIR)

    def test_set_euo_pipefail(self):
        self.assertIn("set -euo pipefail", REPAIR)


class InstallServiceUnitTest(unittest.TestCase):
    """L'unité systemd porte la chaîne de survie : Type=notify + WatchdogSec."""

    def test_type_notify_et_watchdog(self):
        self.assertIn("Type=notify", INSTALL)
        self.assertIn("NotifyAccess=main", INSTALL)
        self.assertIn("WatchdogSec=90", INSTALL)

    def test_relance_illimitee(self):
        self.assertIn("Restart=on-failure", INSTALL)
        self.assertIn("StartLimitIntervalSec=0", INSTALL,
                      "sans cela, une série d'échecs au boot laisse le service mort")

    def test_watchdog_plus_long_que_le_pas_de_ping(self):
        """Les pings sortent toutes les ~3 s : 90 s laisse une marge confortable."""
        w = int(re.search(r"WatchdogSec=(\d+)", INSTALL).group(1))
        self.assertGreaterEqual(w, 30)

    def test_nettoyage_avant_et_apres(self):
        self.assertIn("ExecStartPre=", INSTALL)
        self.assertIn("ExecStopPost=", INSTALL)

    def test_cleanup_traite_les_deux_tunnels(self):
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):]
        self.assertIn("-o tun0 -j MASQUERADE", cleanup)
        self.assertIn("-o tun1 -j MASQUERADE", cleanup)
        self.assertIn("iptables -t nat -X KATAKOMBA_LAN_DNS", cleanup)
        self.assertIn("iptables -t mangle -D FORWARD -j KATAKOMBA_LAN_MSS", cleanup)
        self.assertIn("iptables -t mangle -X KATAKOMBA_LAN_MSS", cleanup)

    def test_cleanup_leve_le_blocage_hors_tunnel(self):
        """Lancé après chaque arrêt du service : la connexion normale revient."""
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):]
        cleanup = cleanup[:cleanup.index("CLEANUP_EOF", 20)]
        for chaine in ("KATAKOMBA_KILL", "KATAKOMBA_KILL_FWD", "KATAKOMBA_KILL6",
                       "KATAKOMBA_KILL6_FWD"):
            self.assertRegex(cleanup, rf"{chaine}[\" ]")
        self.assertIn('while $1 -D "$2" -j "$3"', cleanup)
        self.assertIn('$1 -X "$3"', cleanup)

    def test_blocage_garde_quand_le_service_redemarre_ou_echoue(self):
        """v4.7.0 : ExecStopPost levait le blocage à CHAQUE sortie — réveil
        de veille, mise à jour, Tor bloqué — et la connexion normale revenait
        jusqu'au lancement suivant.  Comportement vérifié sur de vraies règles
        dans tests_noyau/test_nettoyage.py."""
        unite = INSTALL[INSTALL.index('cat > "$SERVICE_FILE" << SERVICE_EOF'):]
        unite = unite[:unite.index("\nSERVICE_EOF")]
        self.assertIn("\nExecStartPre=$CLEANUP_SCRIPT avant\n", unite)
        self.assertIn("\nExecStopPost=$CLEANUP_SCRIPT apres\n", unite)
        # La pause après un échec se fait dans ExecStartPre : un arrêt demandé
        # pendant l'attente RestartSec de systemd n'exécute aucun script.
        self.assertIn("\nRestartSec=1\n", unite)
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):INSTALL.rindex("CLEANUP_EOF")]
        self.assertIn('systemctl list-jobs --no-legend "$SERVICE"', cleanup)
        self.assertIn("restart|try-restart|reload-or-restart) lever=0", cleanup)
        self.assertIn('"${EXIT_STATUS:-}" = 78', cleanup)
        self.assertIn('"$0" filet', cleanup)
        self.assertLess(cleanup.index('if [ "$lever" = 1 ]; then'),
                        cleanup.index("KATAKOMBA_KILL6_FWD"),
                        "blocage retiré sans condition")

    def test_reparation_par_le_daemon_garde_le_blocage(self):
        """repair_network.sh --internal : le service repart aussitôt."""
        bloc = REPAIR[REPAIR.index("[3/8]"):REPAIR.index("[4/8]")]
        self.assertLess(bloc.index("if [[ $INTERNAL -eq 0 ]]; then"),
                        bloc.index('"iptables OUTPUT KATAKOMBA_KILL"'))
        self.assertLess(bloc.index("KATAKOMBA_KILL6_FWD"), bloc.index("\nfi\n"))

    def test_arret_par_le_cli_leve_toujours_le_blocage(self):
        bloc = CLI[CLI.index("    stop)"):CLI.index("    restart)")]
        self.assertLess(bloc.index('systemctl stop "$SERVICE"'),
                        bloc.index("katakomba-cleanup.sh"))
        self.assertIn('"$c" >/dev/null 2>&1 || true', bloc)

    def test_garde_du_compte_vpn_retiree_partout(self):
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):INSTALL.rindex("CLEANUP_EOF")]
        for texte, nom in ((cleanup, "cleanup"), (REPAIR, "repair_network.sh")):
            for chaine in ("OUTPUT KATAKOMBA_VPN", "OUTPUT KATAKOMBA_VPN6"):
                self.assertIn(chaine, texte, f"{nom} : {chaine}")

    def test_ports_wireguard_rouverts_partout(self):
        """Chaînes raw de la v4.11.0 : retirées par le script d'arrêt et par
        repair_network.sh, dans la table raw."""
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):INSTALL.rindex("CLEANUP_EOF")]
        self.assertIn('retirer "iptables -t raw" PREROUTING KATAKOMBA_WG\n', cleanup)
        self.assertIn('retirer "ip6tables -t raw" PREROUTING KATAKOMBA_WG6\n', cleanup)
        for chaine in ('"iptables KATAKOMBA_WG"', '"ip6tables KATAKOMBA_WG6"',
                       '$1 -t raw -D PREROUTING -j "$2"', '$1 -t raw -X "$2"'):
            self.assertIn(chaine, REPAIR)

    def test_entrees_par_le_tunnel_rouvertes_partout(self):
        """Chaînes de la v4.12.0 : retirées par le script d'arrêt et par
        repair_network.sh."""
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):INSTALL.rindex("CLEANUP_EOF")]
        for parent, chaine in (("iptables INPUT", "KATAKOMBA_TUN_IN"),
                               ("iptables FORWARD", "KATAKOMBA_TUN_FWD"),
                               ("ip6tables INPUT", "KATAKOMBA_TUN6_IN"),
                               ("ip6tables FORWARD", "KATAKOMBA_TUN6_FWD")):
            self.assertIn(f"retirer {parent} {chaine}\n", cleanup)
            self.assertIn(f'"{parent} {chaine}"', REPAIR)

    def test_migration_ancienne_config_sans_suivre_de_lien(self):
        """v4.11.0 : le config.json du dossier personnel est lu sous le compte
        de l'utilisateur, jamais copié par root (« cp » suivait un lien vers
        /etc/shadow et le donnait au groupe katakomba)."""
        bloc = INSTALL[INSTALL.index("# Migration depuis une installation précédente"):
                       INSTALL.index("# L'ancien code (fournisseurs")]
        self.assertNotRegex(bloc, r"(?m)^\s*cp ")
        self.assertIn('LIRE=(runuser -u "$REAL_USER" --)', bloc)
        self.assertIn('! "${LIRE[@]}" test -L "$OLD/config.json"', bloc)
        self.assertIn("os.O_EXCL | os.O_NOFOLLOW", bloc)

    def test_python_lance_en_root_isole_du_dossier_courant(self):
        """« python3 - » et « python3 -c » importent d'abord depuis le dossier
        courant : un json.py posé là où l'on tape « sudo katakomba status »
        s'exécutait en root (vérifié).  -I l'écarte."""
        import re as _re
        for nom, texte in (("install.sh", INSTALL), ("repair_network.sh", REPAIR),
                           ("katakomba-cli.sh", CLI), ("uninstall.sh", UNINSTALL)):
            for m in _re.finditer(r"python3 ([^\n]*)", texte):
                suite = m.group(1)
                if _re.match(r"(-B )?(-c\b|- |-$)", suite):
                    self.fail(f"{nom} : « python3 {suite[:40]} » sans -I")

    def test_droits_jamais_poses_par_le_chemin(self):
        """find -exec chgrp/chmod suit un lien glissé entre l'examen et
        l'appel ; « cat > », chown puis chmod aussi.  Le groupe katakomba
        écrit dans ces dossiers."""
        self.assertNotRegex(INSTALL, r"find [^\n]*-exec ch(grp|own|mod)[^\n]*(CONFIG_DIR|providers)")
        self.assertNotIn('chown root:katakomba "$TORRC_FILE"', INSTALL)
        self.assertNotIn('cat > "$TORRC_FILE"', INSTALL)
        self.assertIn('droits_surs plat "$CONFIG_DIR"', INSTALL)
        self.assertIn('droits_surs arbre "$INSTALL_DIR/providers"', INSTALL)
        aide = INSTALL[INSTALL.index("droits_surs() {"):INSTALL.index("DROITS_EOF\n}")]
        for requis in ("os.O_NOFOLLOW", "dir_fd=parent", "os.fchown(fd", "os.fchmod(fd",
                       "st.st_nlink == 1"):
            self.assertIn(requis, aide)
        self.assertNotRegex(aide, r"os\.ch(own|mod)\(")

    def test_openvpn_sans_privilege(self):
        """Utilisateur dédié, répertoire d'exécution à part, interface retirée
        à chaque arrêt, utilisateur effacé à la purge."""
        self.assertIn("useradd --system --user-group --no-create-home", INSTALL)
        self.assertIn("RuntimeDirectory=katakomba katakomba-vpn", INSTALL)
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):]
        self.assertIn("ip link del dev tun-katakomba", cleanup[:cleanup.index("CLEANUP_EOF", 20)])
        for script in (UNINSTALL, (PAQ / "postrm").read_text()):
            self.assertIn("userdel katakomba-vpn", script)

    def test_cleanup_purge_en_boucle(self):
        """Des crashs répétés peuvent empiler plusieurs jumps identiques."""
        self.assertIn("while ip6tables -D OUTPUT", INSTALL)
        self.assertIn("while iptables  -D FORWARD", INSTALL)

    def test_hook_de_reveil(self):
        """« restart » démarrait aussi un service arrêté exprès."""
        self.assertIn("system-sleep", INSTALL)
        hook = INSTALL[INSTALL.index("SLEEP_EOF"):]
        hook = hook[:hook.index("SLEEP_EOF", 10)]
        self.assertIn("systemctl try-restart katakomba", hook)
        self.assertNotIn("systemctl restart", hook)

    def test_pas_de_relance_sans_fournisseur(self):
        self.assertIn("RestartPreventExitStatus=78", INSTALL)

    def test_repertoire_d_execution_prive(self):
        self.assertIn("RuntimeDirectory=katakomba", INSTALL)
        self.assertIn("RuntimeDirectoryMode=0700", INSTALL)

    def _unite(self):
        """Directives de l'unité, sans les commentaires."""
        bloc = INSTALL[INSTALL.index('cat > "$SERVICE_FILE" << SERVICE_EOF'):]
        bloc = bloc[:bloc.index("\nSERVICE_EOF")]
        return "\n".join(l for l in bloc.splitlines() if not l.startswith("#")) + "\n"

    def test_durcissement_de_l_unite(self):
        """v3.11.0 : exposition 8.7 → 3.6 (systemd-analyze security).  Le
        comportement réel (blocage hors tunnel, OpenVPN sans droit, retour
        des connexions entrantes) a été vérifié avec ces droits et ce filtre
        d'appels système, dans un espace réseau isolé."""
        unite = self._unite()
        for directive in ("NoNewPrivileges=yes", "ProtectHome=yes", "ProtectSystem=strict",
                          "PrivateTmp=yes", "DevicePolicy=closed",
                          "DeviceAllow=/dev/net/tun rw", "ProtectKernelModules=yes",
                          "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
                          "ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes",
                          "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
                          "SystemCallArchitectures=native", "SystemCallFilter=@system-service",
                          "SystemCallErrorNumber=EPERM"):
            self.assertIn("\n" + directive + "\n", unite, directive)

    def test_seulement_les_droits_utiles(self):
        unite = self._unite()
        ligne = next(l for l in unite.splitlines() if l.startswith("CapabilityBoundingSet="))
        droits = set(ligne.split("=", 1)[1].split())
        self.assertEqual(droits, {"CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_NET_BIND_SERVICE",
                                  "CAP_SETUID", "CAP_SETGID", "CAP_CHOWN", "CAP_DAC_OVERRIDE",
                                  "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_KILL"})
        for interdit in ("CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO"):
            self.assertNotIn(interdit, droits)

    def test_ce_qui_casserait_le_daemon_reste_absent(self):
        unite = self._unite()
        # /proc/sys/net : src_valid_mark, ip_forward du partage LAN.
        self.assertNotIn("ProtectKernelTunables=yes", unite)
        # Tor tourne sous debian-tor : le daemon doit le voir pour l'arrêter.
        self.assertNotIn("ProtectProc=invisible", unite)
        # /dev/net/tun : interface du tunnel.
        self.assertNotIn("PrivateDevices=yes", unite)
        # Drop-in DNS lu par systemd-resolved (utilisateur systemd-resolve).
        self.assertNotIn("UMask=", unite)
        familles = next(l for l in unite.splitlines() if l.startswith("RestrictAddressFamilies="))
        for f in ("AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK", "AF_PACKET"):
            self.assertIn(f, familles)

    def test_pas_de_user_root(self):
        """v3.11.0 : « User=root » + CapabilityBoundingSet → systemd retire
        CAP_SETUID des droits effectifs, et Tor ne passe plus à debian-tor
        (Operation not permitted).  Constaté sur systemd 259, Tor ne
        démarrait plus.  root est le défaut : la ligne n'a rien à faire là."""
        unite = self._unite()
        self.assertNotRegex(unite, r"\nUser=", "User= retire CAP_SETUID (v3.11.0)")
        self.assertIn("CAP_SETUID", unite)

    def test_ecritures_permises(self):
        """Système de fichiers en lecture seule (strict) : seuls ces chemins."""
        unite = self._unite()
        ligne = next(l for l in unite.splitlines() if l.startswith("ReadWritePaths="))
        self.assertEqual(ligne.split("=", 1)[1].split(),
                         ["$CONFIG_DIR", "$STATE_DIR", "/run", "-/etc/systemd/resolved.conf.d",
                          "-/var/lib/misc", "-/etc/wireguard"])

    def test_tor_systeme_desactive(self):
        """Sinon conflit sur le port 9050."""
        self.assertIn("systemctl disable tor", INSTALL)

    def test_groupe_katakomba_et_permissions(self):
        self.assertIn("groupadd -f katakomba", INSTALL)
        self.assertIn("chmod 2770", INSTALL)

    def test_dnsmasq_optionnel(self):
        """Ne doit plus être installé systématiquement pour être désactivé."""
        deps = re.search(r"apt-get install -y ([^\n]+)", INSTALL).group(1)
        self.assertNotIn("dnsmasq", deps,
                         "dnsmasq est encore dans les dépendances obligatoires")
        self.assertNotIn("dnsutils", deps, "dnsutils n'est utilisé nulle part")
        self.assertIn("command -v dnsmasq", INSTALL)

    def test_dnsmasq_absent_n_est_pas_un_echec(self):
        bloc = INSTALL[INSTALL.index("── Vérification"):]
        self.assertNotRegex(bloc, r"for bin in [^\n]*dnsmasq")

    def test_skip_apt_verifie_avant_de_sauter(self):
        """Rejouable sans réseau, mais jamais sur une machine incomplète.

        Sauter apt sur une machine à laquelle il manque des paquets produirait
        une installation à moitié fonctionnelle, plus dure à diagnostiquer
        qu'un échec franc."""
        self.assertIn("KATAKOMBA_SKIP_APT", INSTALL)
        bloc = INSTALL[INSTALL.index("KATAKOMBA_SKIP_APT"):
                       INSTALL.index("[2/7]")]
        self.assertIn("command -v", bloc, "aucune vérification des binaires")
        self.assertIn("import cryptography", bloc, "module Python non vérifié")
        self.assertIn("gui_disponible", bloc, "interface graphique non vérifiée")
        self.assertIn("exit 1", bloc, "n'échoue pas quand une dépendance manque")

    def test_aucun_apt_get_hors_garde(self):
        """Chaque appel à apt doit être atteignable seulement sans le garde."""
        for i, ligne in enumerate(INSTALL.splitlines(), 1):
            if "apt-get" not in ligne or ligne.strip().startswith("#"):
                continue
            # Contexte : les 12 lignes précédentes doivent porter le garde.
            debut = max(0, i - 13)
            contexte = "\n".join(INSTALL.splitlines()[debut:i])
            self.assertIn("KATAKOMBA_SKIP_APT", contexte,
                          f"install.sh:{i} appelle apt hors du garde : {ligne.strip()}")

    def test_torrc_par_defaut_non_ecrase(self):
        # « absent » : ni fichier, ni lien symbolique (même pendant).
        self.assertIn('if absent "$TORRC_FILE"', INSTALL)

    def test_torrc_par_defaut_complet(self):
        for cle in ("SocksPort 9050", "ControlPort 9051",
                    "CookieAuthentication 1", "DataDirectory"):
            self.assertIn(cle, INSTALL, f"{cle} absent du torrc par défaut")


class CliTest(unittest.TestCase):

    def test_commandes_privilegiees_exigent_root(self):
        for cmd in ("start", "stop", "restart", "enable", "disable"):
            bloc = CLI[CLI.index(f"    {cmd})"):]
            self.assertIn("_need_root", bloc[:200], f"« {cmd} » ne vérifie pas root")

    def test_lecture_sans_root(self):
        for cmd in ("status", "logs", "follow", "ip"):
            bloc = CLI[CLI.index(f"    {cmd})"):]
            self.assertNotIn("_need_root", bloc[:150], f"« {cmd} » exige root sans raison")

    def test_gui_lance_sans_root(self):
        bloc = CLI[CLI.index("    gui)"):]
        bloc = bloc[:bloc.index("\n        ;;\n")]
        self.assertNotIn("_need_root", bloc)
        self.assertIn("exec python3", bloc)

    def test_gui_transmet_seulement_arriere_plan(self):
        """Lancement à l'ouverture de session : « katakomba gui
        --arriere-plan » arrive jusqu'à main.py ; toute autre option est
        refusée (le CLI ne relaie pas n'importe quoi à Python)."""
        bloc = CLI[CLI.index("    gui)"):CLI.index("    autoriser)")]
        filtre = bloc[bloc.index('for a in "${@:2}"'):bloc.index("done")]
        self.assertIn("--arriere-plan) OPTS+=", filtre)
        self.assertIn("*) echo \"Option inconnue", filtre)
        self.assertIn("exit 2", filtre)
        self.assertIn('exec python3 "$DAEMON_DIR/main.py" "${OPTS[@]}"', bloc)
        self.assertIn("main.py' ${OPTS[*]}\"", bloc, "options perdues via sg")
        self.assertNotIn('"$@"', bloc[bloc.index("done"):], "arguments relayés sans filtre")


class VersionCoherenceTest(unittest.TestCase):

    def test_version_identique_partout(self):
        import sys
        sys.path.insert(0, str(ROOT))
        from constants import VERSION
        for nom in ("README.md", "README.fr.md"):
            txt = (ROOT / nom).read_text()
            self.assertIn(f"# Katakomba — v{VERSION}", txt,
                          f"titre de {nom} désynchronisé de constants.py")
            self.assertIn(f"Version-{VERSION}-blue", txt,
                          f"badge de {nom} désynchronisé")

    def test_jamais_script_security_2_documente(self):
        """La doc ne doit jamais montrer le niveau 2 dans la commande."""
        for nom in ("README.md", "README.fr.md"):
            txt = (ROOT / nom).read_text()
            bloc = txt[txt.index("openvpn\n  --config"):]
            bloc = bloc[:bloc.index("```")]
            self.assertNotIn("--script-security 2", bloc,
                             f"{nom} documente --script-security 2 dans la commande")

    def test_script_security_1_impose_apres_config(self):
        """Le niveau 1 doit être IMPOSÉ, et après --config.

        Ne pas passer l'option du tout ne suffisait pas : le .ovpn peut
        déclarer « script-security 2 » lui-même, et OpenVPN la prend.  Vérifié
        empiriquement — seule une occurrence en ligne de commande placée APRÈS
        --config reprend la main.  C'est donc la POSITION qui fait la sécurité,
        d'où ce test sur l'ordre et pas seulement sur la présence."""
        code = (ROOT / "daemon" / "openvpn.py").read_text()
        self.assertIn('"--script-security",   "1"', code,
                      "le niveau 1 n'est plus imposé en ligne de commande")
        self.assertNotIn('"--script-security",   "2"', code,
                         "niveau 2 réintroduit dans argv")
        i_conf = code.index('"--config",            conf_run')
        i_sec  = code.index('"--script-security",   "1"')
        self.assertGreater(i_sec, i_conf,
                           "--script-security doit venir APRÈS --config, sinon "
                           "le fichier reprend la main")


def _fichiers_suivis():
    """Fichiers suivis par git, ou None si la question n'a pas de sens ici.

    La suite doit pouvoir tourner sur une machine DÉPLOYÉE après une mise à
    jour — c'est tout son intérêt.  Or `git` y est souvent absent, et le
    répertoire d'installation n'est pas un dépôt.  Un test qui plante dans ce
    cas rend la suite inutilisable là où elle sert le plus."""
    if not shutil.which("git"):
        return None
    r = subprocess.run(["git", "ls-files"], cwd=ROOT,
                       capture_output=True, text=True)
    if r.returncode != 0:          # hors dépôt
        return None
    return r.stdout.splitlines()


class GitignoreTest(unittest.TestCase):
    """Les secrets ne doivent pas pouvoir être committés par accident."""

    def test_ignore_les_donnees_personnelles(self):
        ign_path = ROOT / ".gitignore"
        if not ign_path.exists():
            self.skipTest("pas de .gitignore (installation déployée)")
        ign = ign_path.read_text()
        for motif in ("providers/*/", "auth.tmp", "id.txt", "__pycache__/"):
            self.assertIn(motif, ign, f"{motif} n'est pas ignoré")

    def test_aucun_ovpn_ni_config_suivi_par_git(self):
        """La règle garde tout son sens DANS un dépôt : un .ovpn contient des
        certificats.  Hors dépôt, elle n'a simplement pas d'objet."""
        suivis = _fichiers_suivis()
        if suivis is None:
            self.skipTest("git absent ou hors dépôt (installation déployée)")
        for f in suivis:
            self.assertFalse(f.startswith("providers/") and f.endswith(".ovpn"),
                             f"fichier .ovpn personnel suivi par git : {f}")
            self.assertNotEqual(f, "config.json")
            self.assertFalse(f.endswith("auth.tmp"), f)


class DoctorCommandTest(unittest.TestCase):
    """« katakomba doctor » : diagnostic en lecture seule, sans root."""

    def test_commande_presente_et_documentee(self):
        self.assertIn("    doctor)", CLI)
        self.assertIn('console.py" help', CLI[CLI.index("help|--help"):])
        self.assertTrue('("doctor", _(' in (ROOT / "console.py").read_text(),
                        "doctor absent de l'aide")

    def test_n_exige_pas_root(self):
        """Doit rester lançable par l'utilisateur, sans invite de mot de passe.

        « sudo » peut apparaître dans un CONSEIL affiché (« sudo katakomba
        restart ») : on vérifie donc l'absence d'INVOCATION privilégiée, pas
        l'absence du mot."""
        bloc = CLI[CLI.index("    doctor)"):]
        bloc = bloc[:bloc.index("    logs)")]
        self.assertNotIn("_need_root", bloc)
        self.assertNotIn("pkexec", bloc)
        for invocation in ('sh("sudo"', '"sudo",', 'subprocess.run(["sudo'):
            self.assertNotIn(invocation, bloc, f"doctor invoque sudo : {invocation}")

    def test_aucune_commande_mutante(self):
        """Un diagnostic ne doit RIEN modifier sur la machine."""
        bloc = CLI[CLI.index("    doctor)"):]
        bloc = bloc[:bloc.index("    logs)")]
        for interdit in ('"iptables"', '"ip6tables"', '"pkill"', '"sysctl"',
                         '"restart"', '"stop"', '"start"',
                         '"route", "add"', '"route", "del"',
                         '"addr", "add"', '"addr", "flush"'):
            self.assertNotIn(interdit, bloc,
                             f"doctor exécute une commande mutante : {interdit}")

    def test_verifie_les_invariants_attendus(self):
        bloc = CLI[CLI.index("    doctor)"):]
        bloc = bloc[:bloc.index("    logs)")]
        for sonde, quoi in [
            ("is-active", "état du service"),
            ("katakomba.sock", "état du daemon"),
            ("tor_ready", "bootstrap Tor"),
            ("last_circuit_kbs", "qualité du circuit"),
            ("tor_outside_tunnel", "Tor hors du tunnel"),
            ("accounts_cooldown", "comptes en quarantaine"),
            ("route", "route par défaut et guards /32"),
            ("scope", "piège scope-link"),
            ("resolvectl", "DNS du tunnel"),
            ("~.", "domaine catch-all"),
            ("Default Route", "default-route du tunnel"),
            ("ipv6_blocked", "blocage IPv6"),
            ("api.ipify.org", "sortie Internet réelle"),
            ("--interface", "sortie liée au tunnel"),
            ("incoming_return", "retour des connexions entrantes (SSH)"),
            ("wg_ports_closed", "ports WireGuard fermés au réseau"),
            ("tunnel_inbound_closed", "entrées par le tunnel refusées"),
            ("lan_mss", "MSS des clients du partage réduit"),
            ('"rule", "show"', "règles de routage réellement posées"),
        ]:
            self.assertIn(sonde, bloc, f"doctor ne vérifie pas : {quoi}")

    def test_code_de_sortie_non_nul_si_probleme(self):
        bloc = CLI[CLI.index("    doctor)"):]
        self.assertIn("publier(conclusion, 1 if n_ko else (2 if en_cours else "
                      "(3 if non_verifie else 0)))", bloc)
        self.assertIn("sys.exit(code)", bloc)

    def test_reconnexion_en_cours_reconnue(self):
        """Pendant une reconnexion voulue, pas de faux KO ni de « restart »."""
        bloc = CLI[CLI.index("    doctor)"):]
        bloc = bloc[:bloc.index("    logs)")]
        self.assertIn('st.get("reconnect_reason"', bloc)
        self.assertIn("bas < RECONNEXION_MAX", bloc)
        for titre in ("Redirection du trafic", "DNS du tunnel",
                      "Chemin des requêtes DNS", "Sortie Internet",
                      "Protection des guards Tor"):
            self.assertIn(f'note(REPORTE, _("{titre}"), NON_VERIFIE)', bloc,
                          f"« {titre} » compté en panne pendant une reconnexion")
        verdict = bloc[bloc.index("# ── Verdict"):]
        self.assertLess(verdict.index("if en_cours:"), verdict.index("elif n_ko:"),
                        "le conseil « restart » interromprait la reconnexion")

    def test_reconnexion_trop_longue_reste_une_panne(self):
        bloc = CLI[CLI.index("    doctor)"):]
        self.assertIn('note(KO, _("Tunnel"), _("fermé{depuis}{cause}")', bloc)

    def test_interface_uplink_non_codee_en_dur(self):
        """Le nom de l'interface varie d'une machine à l'autre."""
        bloc = CLI[CLI.index("    doctor)"):]
        bloc = bloc[:bloc.index("    logs)")]
        self.assertNotIn('"eth0"', bloc, "nom d'interface codé en dur")

    def test_aucune_requete_dns_par_la_carte_reseau(self):
        """v4.9.0 : la comparaison avec le résolveur local partait en clair
        chez le FAI, à chaque diagnostic."""
        bloc = CLI[CLI.index("    doctor)"):]
        bloc = bloc[:bloc.index("    logs)")]
        self.assertNotIn('"-i", uplink', bloc)
        self.assertEqual(bloc.count('"resolvectl", "query"'), 1)

    def test_ip_publique_demandee_par_le_tunnel_seulement(self):
        """v4.9.0 : « status » et « ip » ne demandent jamais l'adresse hors
        du tunnel, où elle partirait avec l'adresse réelle."""
        for cmd, fin in (("    status)", "    doctor)"), ("    ip)", ";;")):
            bloc = CLI[CLI.index(cmd):]
            bloc = bloc[:bloc.index(fin)]
            for ligne in bloc.splitlines():
                if "api.ipify.org" in ligne:
                    self.assertIn("--interface tun-katakomba", ligne, cmd)
            self.assertIn("ip link show tun-katakomba up", bloc, cmd)

    def test_sortie_json_pour_l_interface(self):
        """L'interface lit --json : aucun découpage en colonnes, que des
        titres traduits (plus longs en allemand) casseraient."""
        bloc = CLI[CLI.index("    doctor)"):CLI.index("    logs)")]
        self.assertIn('python3 -I - "$DAEMON_DIR" "${@:2}"', bloc)
        self.assertIn('JSON = "--json" in sys.argv[2:]', bloc)
        self.assertIn("json.dumps({\"resultats\"", bloc)

    def test_diagnostic_traduit_mais_autonome(self):
        """Traductions absentes (ancienne installation) : le diagnostic
        tourne quand même, en français."""
        bloc = CLI[CLI.index("    doctor)"):CLI.index("    logs)")]
        self.assertIn("i18n.activer(os.environ.get(\"KATAKOMBA_LANGUE\", \"\"))", bloc)
        self.assertIn("except Exception:\n    _ = lambda s: s", bloc)

    def test_statut_affiche_la_qualite_du_circuit(self):
        bloc = CLI[CLI.index("    status)"):CLI.index("    doctor)")]
        self.assertIn("last_circuit_kbs", bloc)
        self.assertIn("last_circuit_age", bloc)
        self.assertIn("last_circuit_past", bloc)

    def test_doctor_ne_signale_pas_l_age_de_la_mesure(self):
        """Une seule mesure par démarrage : l'alerte deviendrait permanente."""
        bloc = CLI[CLI.index("    doctor)"):CLI.index("    logs)")]
        self.assertNotIn("mesure ancienne", bloc)
        self.assertIn('st.get("circuit_pending", True)', bloc)

class DeploymentTest(unittest.TestCase):
    """Le service root ne doit exécuter que du code modifiable par root seul."""

    def test_service_lance_depuis_opt(self):
        self.assertIn('INSTALL_DIR="/opt/katakomba"', INSTALL)
        self.assertIn("WorkingDirectory=$INSTALL_DIR", INSTALL)
        self.assertNotIn("WorkingDirectory=$SCRIPT_DIR", INSTALL,
                         "le service exécuterait le clone de l'utilisateur")

    def test_code_appartient_a_root(self):
        self.assertIn('chown -R root:root "$INSTALL_DIR"', INSTALL)

    def test_tous_les_modules_deployes(self):
        bloc = INSTALL[INSTALL.index("FICHIERS_CODE=("):]
        bloc = bloc[:bloc.index(")")]
        for f in ("constants.py", "main.py", "validation.py", "adaptation.py",
                  "daemon", "gui",
                  "repair_network.sh", "katakomba-cli.sh"):
            self.assertIn(f, bloc, f"{f} non déployé")

    def test_cli_n_utilise_plus_install_dir(self):
        """Fichier remplaçable par le groupe katakomba : il ne doit pas désigner
        le code exécuté (« sudo katakomba gui »)."""
        self.assertNotIn("$(cat /etc/katakomba/install_dir", CLI)
        self.assertIn('DAEMON_DIR="/opt/katakomba"', CLI)

    def test_ecritures_root_sans_lien_symbolique(self):
        self.assertIn("absent()", INSTALL)
        self.assertIn('if absent "$TORRC_FILE"', INSTALL)

    def test_torrc_par_defaut_accepte_par_le_daemon(self):
        import sys
        sys.path.insert(0, str(ROOT))
        from validation import analyser_torrc
        bloc = INSTALL[INSTALL.index("<< 'TORRC_EOF'") + len("<< 'TORRC_EOF'"):]
        bloc = bloc[:bloc.index("TORRC_EOF")]
        self.assertEqual(analyser_torrc(bloc), [])


class NoBroadKillTest(unittest.TestCase):
    """Jamais « pkill -x openvpn/tor » : un autre VPN, Tor Browser."""

    def test_scripts(self):
        for nom, txt in (("repair_network.sh", REPAIR), ("install.sh", INSTALL)):
            code = "\n".join(l for l in txt.splitlines()
                              if not l.lstrip().startswith("#"))
            self.assertNotRegex(code, r"pkill\s+-x\s+(openvpn|tor)\b", nom)

    def test_daemon(self):
        for f in sorted((ROOT / "daemon").glob("*.py")):
            code = f.read_text()
            self.assertNotIn('"pkill", "-x"', code, f.name)
            self.assertNotIn('"pgrep", "-x"', code, f.name)


PAQ = ROOT / "packaging"
UNINSTALL = (ROOT / "uninstall.sh").read_text()


def _liste_bash(texte, nom):
    """Éléments d'un tableau bash « nom=( … ) » (sur plusieurs lignes)."""
    bloc = texte[texte.index(f"{nom}=(") + len(nom) + 2:]
    return bloc[:bloc.index(")")].split()


class PaquetDebTest(unittest.TestCase):
    """Paquet .deb : même installation que depuis les sources."""

    def test_memes_fichiers_que_l_installation_depuis_les_sources(self):
        self.assertEqual(_liste_bash(INSTALL, "FICHIERS_CODE"),
                         _liste_bash((PAQ / "build-deb.sh").read_text(), "FICHIERS_CODE"))

    def test_tous_les_modules_python_sont_livres(self):
        """Chaque module de premier niveau importé par le daemon ou le GUI
        doit être livré — sinon l'installation démarre puis plante."""
        import re
        livres = _liste_bash(INSTALL, "FICHIERS_CODE")
        sources = list((ROOT / "daemon").glob("*.py")) + list((ROOT / "gui").glob("*.py")) \
            + [ROOT / "main.py", ROOT / "console.py"]
        for f in sources:
            for mod in re.findall(r"^\s*(?:from|import)\s+(\w+)", f.read_text(), re.M):
                if (ROOT / f"{mod}.py").exists():
                    self.assertIn(f"{mod}.py", livres, f"{mod}.py (importé par {f.name}) absent")
        for f in ("install.sh", "uninstall.sh"):
            self.assertIn(f, livres)

    def test_session_ivpn_rendue_avant_l_arret(self):
        """WireGuard géré : la place d'appareil est rendue au compte pendant
        que Tor (lancé par le service) tourne encore."""
        self.assertIn('for service in ivpn mullvad', UNINSTALL)
        self.assertIn('$service.py" liberer', UNINSTALL)
        self.assertLess(UNINSTALL.index('$service.py" liberer'),
                        UNINSTALL.index("systemctl disable --now katakomba"))

    def test_postinst_reutilise_install_sh(self):
        post = (PAQ / "postinst").read_text()
        self.assertIn("KATAKOMBA_PAQUET=1 bash /opt/katakomba/install.sh", post)
        self.assertIn("try-restart", post, "une mise à jour doit relancer le daemon actif")

    def test_prerm_ne_desinstalle_pas_sur_mise_a_jour(self):
        prerm = (PAQ / "prerm").read_text()
        self.assertIn("uninstall.sh --paquet", prerm)
        bloc = prerm[prerm.index("case"):]
        self.assertNotIn("upgrade)", bloc)

    def test_postrm_efface_seulement_sur_purge(self):
        postrm = (PAQ / "postrm").read_text()
        self.assertIn("purge)", postrm)
        self.assertNotIn("remove)", postrm)

    def test_dependances(self):
        control = (PAQ / "control.in").read_text()
        depends = next(l for l in control.splitlines() if l.startswith("Depends:"))
        for dep in ("python3-gi", "python3-gi-cairo", "gir1.2-gtk-4.0", "gir1.2-adw-1 (>= 1.5)",
                    "tor", "openvpn", "curl", "iptables",
                    "systemd-resolved", "pkexec"):
            self.assertIn(dep, depends)
        self.assertIn("Architecture: all", control)

    def test_mode_paquet_n_ecrit_pas_dans_usr_local(self):
        bloc = INSTALL[INSTALL.index('if [ "$PAQUET" = "1" ]; then\n    # Un paquet'):]
        bloc = bloc[:bloc.index("fi")]
        self.assertIn('CLI_BIN="/usr/bin/katakomba"', bloc)
        self.assertIn("/usr/lib/katakomba/", bloc)

    def test_lanceur_du_paquet(self):
        desktop = (PAQ / "org.katakomba.Katakomba.desktop").read_text()
        self.assertIn("Exec=/usr/bin/katakomba gui", desktop)

    def test_fiche_appstream(self):
        """Fiche des centres d'applications : livrée par le paquet, liée au
        lanceur, à jour de la version, captures présentes dans le dépôt.
        La validation par appstreamcli est faite par la CI."""
        import sys
        import xml.etree.ElementTree as ET
        sys.path.insert(0, str(ROOT))
        from constants import VERSION
        fiche = ET.parse(PAQ / "org.katakomba.Katakomba.metainfo.xml").getroot()
        lanceur = fiche.findtext("launchable")
        self.assertEqual(lanceur, fiche.findtext("id") + ".desktop")
        self.assertTrue((PAQ / lanceur).exists(), lanceur)
        versions = [r.get("version") for r in fiche.iter("release")]
        self.assertEqual(versions[0], VERSION, "version courante absente de la fiche")
        self.assertEqual(versions, sorted(versions, reverse=True,
                                          key=lambda v: tuple(map(int, v.split(".")))))
        for image in fiche.iter("image"):
            chemin = image.text.split("/main/", 1)[1]
            self.assertTrue((ROOT / chemin).exists(), chemin)
        self.assertIn("/usr/share/metainfo/org.katakomba.Katakomba.metainfo.xml",
                      (PAQ / "build-deb.sh").read_text())

    def test_ancien_cli_retire_s_il_est_le_notre(self):
        self.assertIn('grep -qs "Katakomba — CLI wrapper" /usr/local/bin/katakomba',
                      INSTALL)
        self.assertIn("# Katakomba — CLI wrapper", CLI)


class SansInterfaceTest(unittest.TestCase):
    """Serveur, machine sans écran : paquet katakomba-headless, ou
    « install.sh --sans-interface »."""

    BUILD = (PAQ / "build-deb.sh").read_text()

    def test_paquet_sans_dependance_graphique(self):
        control = (PAQ / "control-headless.in").read_text()
        self.assertIn("Package: katakomba-headless", control)
        depends = next(l for l in control.splitlines() if l.startswith("Depends:"))
        for absent in ("gi", "gtk", "adw", "rsvg", "pkexec", "policykit"):
            self.assertNotIn(absent, depends.lower(), absent)
        for dep in ("tor", "openvpn", "iptables", "iproute2", "procps", "systemd-resolved"):
            self.assertIn(dep, depends)

    def test_les_deux_variantes_s_excluent(self):
        """Installer l'une remplace l'autre, réglages conservés."""
        for modele, autre in (("control.in", "katakomba-headless"),
                              ("control-headless.in", "katakomba")):
            control = (PAQ / modele).read_text()
            for champ in ("Conflicts", "Replaces"):
                ligne = next(l for l in control.splitlines() if l.startswith(champ + ":"))
                self.assertIn(autre, [x.strip() for x in ligne.split(":", 1)[1].split(",")],
                              f"{modele} : {champ}")

    def test_remplacement_ne_desinstalle_rien(self):
        """prerm « remove in-favour » : le postinst de l'autre variante
        reconfigure ; désinstaller couperait le service pour rien."""
        prerm = (PAQ / "prerm").read_text()
        self.assertLess(prerm.index('"in-favour"'), prerm.index("uninstall.sh --paquet"))

    def test_purge_d_une_variante_remplacee_n_efface_rien(self):
        """La variante remplacée reste « à purger » : la purger plus tard ne
        doit pas effacer les réglages ni le code de celle qui est installée."""
        postrm = (PAQ / "postrm").read_text()
        bloc = postrm[postrm.index("purge)"):]
        self.assertLess(bloc.index("/opt/katakomba/constants.py"), bloc.index("rm -rf"))

    def test_meme_contenu_que_l_installation_sans_interface(self):
        for texte in (self.BUILD, INSTALL):
            self.assertIn("! -name modele.py ! -name __init__.py", texte)
            for retire in ("main.py", "assets", "polkit"):
                self.assertRegex(texte, r"rm -rf [^\n]*/opt/katakomba/" + retire
                                 if texte is self.BUILD else
                                 r'rm -rf [^\n]*"\$INSTALL_DIR/' + retire + '"')
        for systeme in ("usr/share/applications", "usr/share/metainfo",
                        "usr/share/polkit-1", "usr/share/icons"):
            self.assertIn(f'"$H/{systeme}"', self.BUILD)

    def test_console_livree_avec_son_modele(self):
        """La console importe gui.modele : il doit rester dans le paquet."""
        console = (ROOT / "console.py").read_text()
        self.assertIn("from gui import modele", console)
        self.assertIn("console.py", _liste_bash(INSTALL, "FICHIERS_CODE"))
        modele = (ROOT / "gui" / "modele.py").read_text()
        for interdit in ("import gi", "from gi", "from gui.", "from .page", "from . import"):
            self.assertNotIn(interdit, modele, f"le modèle dépend de l'interface : {interdit}")

    def test_installation_detecte_la_variante(self):
        self.assertIn("--sans-interface|--headless) AVEC_GUI=0", INSTALL)
        self.assertIn('[ "$PAQUET" = "1" ] && [ ! -f /opt/katakomba/main.py ]', INSTALL)
        bloc = INSTALL[INSTALL.index("apt-get update -qq"):]
        bloc = bloc[:bloc.index("\nfi\n")]
        self.assertIn('if [ "$AVEC_GUI" = 1 ]', bloc, "GTK installé sur un serveur")

    def test_verifications_sans_interface(self):
        """Sans interface, ni GTK ni polkit ne doivent compter comme des échecs."""
        bloc = INSTALL[INSTALL.index("── Vérification"):]
        self.assertLess(bloc.index('if [ "$AVEC_GUI" = 1 ]'), bloc.index("gui_disponible"))
        self.assertLess(bloc.index('if [ "$AVEC_GUI" = 1 ]', bloc.index("gui_disponible")),
                        bloc.index("règles polkit absentes"))

    def test_commandes_de_configuration(self):
        bloc = CLI[CLI.index("    provider|fournisseur"):]
        self.assertIn('exec python3 -B "$DAEMON_DIR/console.py" "$@"', bloc[:bloc.index(";;")])
        self.assertNotIn("_need_root", bloc[:bloc.index(";;")],
                         "le groupe katakomba configure sans sudo, comme l'interface")

    def test_interface_absente_expliquee(self):
        bloc = CLI[CLI.index("    gui)"):CLI.index("    autoriser)")]
        self.assertIn("katakomba help", bloc)

    def test_demarrage_a_l_essai(self):
        """À distance : arrêt automatique sauf confirmation, l'accès revient."""
        bloc = CLI[CLI.index("    start)"):CLI.index("    confirm|confirmer)")]
        self.assertIn('systemd-run --quiet --unit=katakomba-essai --on-active="${ESSAI}min"', bloc)
        self.assertIn('/usr/bin/systemctl stop "$SERVICE"', bloc)
        self.assertLess(bloc.index("systemd-run"), bloc.index('systemctl start "$SERVICE"'),
                        "le filet doit être posé avant le démarrage")
        self.assertIn("_session_ssh", bloc)
        confirmer = CLI[CLI.index("    confirm|confirmer)"):CLI.index("    stop)")]
        self.assertIn("systemctl stop katakomba-essai.timer", confirmer)
        arret = CLI[CLI.index("    stop)"):CLI.index("    restart)")]
        self.assertIn("katakomba-essai.timer", arret, "un essai survivrait à l'arrêt")


class IntegriteDesVersionsTest(unittest.TestCase):
    """v3.11.0 : paquets construits par la CI, reproductibles, signés."""

    WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

    def test_actions_figees_par_empreinte(self):
        """Une étiquette (v4) peut être déplacée vers un autre code ; pas une
        empreinte de commit."""
        for f in self.WORKFLOWS:
            for ligne in f.read_text().splitlines():
                if "uses:" in ligne:
                    self.assertRegex(ligne, r"uses: [\w./-]+@[0-9a-f]{40} # v[\d.]+$",
                                     f"{f.name} : {ligne.strip()}")
        self.assertIn("package-ecosystem: github-actions",
                      (ROOT / ".github" / "dependabot.yml").read_text())

    def test_publication_par_la_ci(self):
        pub = (ROOT / ".github" / "workflows" / "publication.yml").read_text()
        self.assertIn("types: [published]", pub)
        self.assertIn('test "v$VERSION" = "$TAG"', pub, "tag et version du code non comparés")
        self.assertIn("attest-build-provenance", pub)
        self.assertIn("SHA256SUMS", pub)
        self.assertIn("id-token: write", pub)
        # Le nom du tag passe par l'environnement, jamais collé dans un script.
        for ligne in pub.splitlines():
            if "run:" in ligne:
                self.assertNotIn("${{", ligne, ligne)

    def test_construction_reproductible(self):
        build = (PAQ / "build-deb.sh").read_text()
        self.assertIn("export SOURCE_DATE_EPOCH", build)
        self.assertIn('touch -h -d "@$SOURCE_DATE_EPOCH"', build)
        self.assertIn("--root-owner-group", build)
        self.assertNotIn("du -sk", build, "taille dépendante du système de fichiers")
        # Maintainer fixe : même champ en CI et sur un poste (IdentitePubliqueTest).
        self.assertIn('MAINTAINER="${DEB_MAINTAINER:-Derbo ', build)
        ci = (ROOT / ".github" / "workflows" / "tests.yml").read_text()
        self.assertIn("Reproductibilité", ci)


class StatutLectureSeuleScriptsTest(unittest.TestCase):
    """v3.12.0 : lire l'état sans pouvoir modifier la configuration, et un
    diagnostic qui distingue « pas le droit de lire » d'une panne."""

    DOCTOR = CLI[CLI.index("    doctor)"):CLI.index("    logs)")]

    def test_groupe_cree_et_retire(self):
        self.assertIn("groupadd -f katakomba-statut", INSTALL)
        for texte, nom in ((UNINSTALL, "uninstall.sh"), ((PAQ / "postrm").read_text(), "postrm")):
            self.assertIn("groupdel katakomba-statut", texte, nom)

    def test_doctor_lit_le_socket_en_lecture_seule(self):
        self.assertIn('"/run/katakomba-statut.sock"', self.DOCTOR)
        self.assertLess(self.DOCTOR.index('"/run/katakomba.sock"'),
                        self.DOCTOR.index('"/run/katakomba-statut.sock"'))

    def test_refus_de_permission_n_est_pas_une_panne(self):
        """Une supervision lancée hors des groupes concluait à une panne."""
        bloc = self.DOCTOR[self.DOCTOR.index("except PermissionError"):]
        self.assertIn("refus = True", bloc[:200])
        self.assertIn("note(REPORTE, _(\"Socket de statut\")", self.DOCTOR)
        self.assertIn("(3 if non_verifie else 0)", self.DOCTOR)
        # Un vrai problème reste prioritaire : code 1.
        self.assertIn("publier(conclusion, 1 if n_ko else", self.DOCTOR)

    def test_pas_de_faux_avertissement_sans_etat(self):
        bloc = self.DOCTOR[self.DOCTOR.index("# ── 5. IPv6"):]
        self.assertLess(bloc.index("if not st:"), bloc.index('st.get("ipv6_blocked")'))

    def test_status_lit_les_deux_sockets(self):
        bloc = CLI[CLI.index("    status)"):CLI.index("    doctor)")]
        self.assertIn('"/run/katakomba-statut.sock"', bloc)

    def test_autoriser_en_lecture_seule(self):
        bloc = CLI[CLI.index("    autoriser)"):CLI.index("    uninstall|desinstaller)")]
        self.assertIn("--statut|--status) GROUPE=katakomba-statut", bloc)
        self.assertIn('usermod -aG "$GROUPE" "$CIBLE"', bloc)


class IdentitePubliqueTest(unittest.TestCase):
    """Le champ Maintainer des paquets publiés ne vient jamais de l'identité
    git du poste qui construit : un pseudonyme fixe, une adresse anonyme."""

    def test_maintainer_fixe(self):
        build = (PAQ / "build-deb.sh").read_text()
        self.assertIn('MAINTAINER="${DEB_MAINTAINER:-Derbo '
                      '<200386924+Derbosoft@users.noreply.github.com>}"', build)
        self.assertNotIn("%ae", build, "adresse de l'auteur du commit reprise")


class DoctorNetworkdTest(unittest.TestCase):
    """systemd-networkd réglé par défaut : signalé, avec le remède."""

    BLOC = CLI[CLI.index("# systemd-networkd retire"):]
    BLOC = BLOC[:BLOC.index("# ── 4. DNS")]

    def _diagnostic(self, actif, conf):
        notes = []
        reponses = {"is-active": (0 if actif else 3, ""), "cat-config": (0, conf)}

        def sh(*cmd, timeout=15):
            return next(v for k, v in reponses.items() if k in cmd)
        exec(self.BLOC, {"sh": sh, "note": lambda *a: notes.append(a),
                         "_": lambda t: t, "OK": "OK", "WARN": "WARN"})
        return notes

    def test_reglages_par_defaut_signales(self):
        (niveau, titre, detail), = self._diagnostic(True, "# /etc/systemd/networkd.conf\n[Network]\n")
        self.assertEqual((niveau, titre), ("WARN", "systemd-networkd"))
        self.assertIn("ManageForeignRoutes, ManageForeignRoutingPolicyRules", detail)

    def test_remede_applique(self):
        conf = ("[Network]\nManageForeignRoutes=yes\n"
                "# /etc/systemd/networkd.conf.d/katakomba.conf\n[Network]\n"
                "ManageForeignRoutes=no\nManageForeignRoutingPolicyRules = false\n")
        self.assertEqual(self._diagnostic(True, conf)[0][0], "OK")

    def test_moitie_du_remede(self):
        detail = self._diagnostic(True, "[Network]\nManageForeignRoutes=no\n")[0][2]
        self.assertTrue(detail.startswith("ManageForeignRoutingPolicyRules actif"))

    def test_commentaire_ignore(self):
        conf = "[Network]\n#ManageForeignRoutes=no\n;ManageForeignRoutingPolicyRules=no\n"
        self.assertEqual(self._diagnostic(True, conf)[0][0], "WARN")

    def test_networkd_inactif_rien_a_dire(self):
        self.assertEqual(self._diagnostic(False, ""), [])


class DoctorPortsWireGuardTest(unittest.TestCase):
    """v4.11.0 : ports d'écoute WireGuard ouverts au réseau = KO."""

    BLOC = CLI[CLI.index("# Ports d'écoute WireGuard : seul le pont"):]
    BLOC = BLOC[:BLOC.index("# Réponses aux connexions entrantes")]

    def _diagnostic(self, st):
        notes = []
        exec(self.BLOC, {"st": st, "note": lambda *a: notes.append(a),
                         "_": lambda t: t, "OK": "OK", "KO": "KO"})
        return notes

    def test_fermes(self):
        (niveau, titre, _d), = self._diagnostic({"wg_ports_closed": True})
        self.assertEqual((niveau, titre), ("OK", "Ports WireGuard"))

    def test_ouverts(self):
        (niveau, _t, detail), = self._diagnostic({"wg_ports_closed": False})
        self.assertEqual(niveau, "KO")
        self.assertIn("hors de Tor", detail)

    def test_daemon_ancien_rien_a_dire(self):
        self.assertEqual(self._diagnostic({"kill_switch": True}), [])


class DoctorEntreesTunnelTest(unittest.TestCase):
    """v4.12.0 : entrées par le tunnel non filtrées = KO."""

    BLOC = CLI[CLI.index("# Rien de neuf n'entre par le tunnel.  Absent"):]
    BLOC = BLOC[:BLOC.index("# Réponses aux connexions entrantes")]

    def _diagnostic(self, st):
        notes = []
        exec(self.BLOC, {"st": st, "note": lambda *a: notes.append(a),
                         "_": lambda t: t, "OK": "OK", "KO": "KO"})
        return notes

    def test_refusees(self):
        (niveau, titre, _d), = self._diagnostic({"tunnel_inbound_closed": True})
        self.assertEqual((niveau, titre), ("OK", "Entrées par le tunnel"))

    def test_non_filtrees(self):
        (niveau, _t, detail), = self._diagnostic({"tunnel_inbound_closed": False})
        self.assertEqual(niveau, "KO")
        self.assertIn("services de la machine", detail)

    def test_daemon_ancien_rien_a_dire(self):
        self.assertEqual(self._diagnostic({"kill_switch": True}), [])


class DoctorMssPartageTest(unittest.TestCase):
    """v4.15.0 : partage actif sans réduction du MSS = KO.  La panne ne se
    voit ni au ping ni au DNS."""

    BLOC = CLI[CLI.index("# Taille des segments TCP du partage"):]
    BLOC = BLOC[:BLOC.index("# Ports d'écoute WireGuard")]

    def _diagnostic(self, st):
        notes = []
        exec(self.BLOC, {"st": st, "note": lambda *a: notes.append(a),
                         "_": lambda t: t, "OK": "OK", "KO": "KO"})
        return notes

    def test_reduit(self):
        (niveau, titre, detail), = self._diagnostic({"lan_sharing": True, "lan_mss": 1280})
        self.assertEqual((niveau, titre), ("OK", "Segments TCP du partage"))
        self.assertIn("1280 octets", detail)

    def test_non_reduit(self):
        (niveau, _t, detail), = self._diagnostic({"lan_sharing": True, "lan_mss": 0})
        self.assertEqual(niveau, "KO")
        self.assertIn("HTTPS", detail)

    def test_partage_inactif_rien_a_dire(self):
        self.assertEqual(self._diagnostic({"lan_sharing": False, "lan_mss": 0}), [])

    def test_daemon_ancien_rien_a_dire(self):
        self.assertEqual(self._diagnostic({"lan_sharing": True}), [])


class DoctorConnexionsTorTest(unittest.TestCase):
    """Sockets de Tor : aucun ne doit partir du tunnel ni d'une adresse
    disparue (cas réel : Send-Q bloqué sur une ancienne adresse du tunnel)."""

    BLOC = CLI[CLI.index("# ── Connexions de Tor ──"):CLI.index("# ── Fin des connexions de Tor ──")]
    ADRESSES = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
                "1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever\n"
                "2: ens18    inet 10.0.50.55/24 brd 10.0.50.255 scope global ens18\\ x\n"
                "2: ens18    inet6 fe80::1/64 scope link \\       valid_lft forever\n"
                "7: tun-katakomba    inet 10.149.122.39/32 scope global tun-katakomba\\ x\n")

    @staticmethod
    def _socket(locale, distante, uid=112, etat="ESTAB", sendq=0):
        return (f"{etat}     0      {sendq}     {locale}     {distante}  "
                f"timer:(on,224ms,0) uid:{uid} ino:9642778 sk:3042 cgroup:/system.slice\n")

    def _diagnostic(self, sockets, st=None, en_cours="", rc_ss=0):
        from unittest import mock
        import pwd
        notes = []

        def sh(*cmd, timeout=15):
            return (rc_ss, sockets) if cmd[0] == "ss" else (0, self.ADRESSES)
        ngettext = lambda s, p, n: s if n == 1 else p
        with mock.patch.object(pwd, "getpwnam", return_value=mock.Mock(pw_uid=112)):
            exec(self.BLOC, {"sh": sh, "note": lambda *a: notes.append(a),
                             "_": lambda t: t, "ngettext": ngettext,
                             "OK": "OK", "KO": "KO", "en_cours": en_cours,
                             "st": {"tunnel_up": True} if st is None else st,
                             "tun": "tun-katakomba"})
        return notes

    def test_tout_par_la_carte(self):
        sockets = (self._socket("127.0.0.1:9050", "127.0.0.1:41008")
                   + self._socket("10.0.50.55:32788", "195.201.206.184:9001")
                   + self._socket("10.0.50.55:33720", "198.51.100.7:443"))
        (niveau, titre, detail), = self._diagnostic(sockets)
        self.assertEqual((niveau, titre), ("OK", "Connexions de Tor"))
        self.assertTrue(detail.startswith("2 connexions"), detail)

    def test_cas_rapporte(self):
        """Une connexion sur l'adresse du tunnel actuel, une sur celle d'un
        tunnel précédent, une saine.  Aucun relais dans le message."""
        sockets = (self._socket("10.0.50.55:33720", "203.0.113.1:9001", sendq=1072)
                   + self._socket("10.149.7.12:49928", "203.0.113.2:9001", sendq=12328)
                   + self._socket("10.149.122.39:49156", "203.0.113.3:9001"))
        (niveau, titre, detail), = self._diagnostic(sockets)
        self.assertEqual((niveau, titre), ("KO", "Connexions de Tor"))
        self.assertIn("3 connexions vers des relais", detail)
        self.assertIn("1 part du tunnel", detail)
        self.assertIn("1 d'une adresse disparue", detail)
        self.assertNotIn("203.0.113", detail)

    def test_ouverture_en_cours_comptee(self):
        """SYN-SENT depuis le tunnel : Tor est en train d'y passer."""
        sockets = self._socket("10.149.122.39:49156", "203.0.113.3:9001", etat="SYN-SENT")
        self.assertEqual(self._diagnostic(sockets)[0][0], "KO")

    def test_autres_utilisateurs_ignores(self):
        """Le reste du trafic passe dans le tunnel, c'est voulu ; uid 1120
        ne doit pas être pris pour uid 112."""
        sockets = (self._socket("10.149.122.39:40006", "160.79.104.10:443", uid=1000)
                   + self._socket("10.149.122.39:40007", "160.79.104.10:443", uid=1120)
                   + self._socket("10.0.50.55:32788", "195.201.206.184:9001"))
        (niveau, _t, detail), = self._diagnostic(sockets)
        self.assertEqual(niveau, "OK")
        self.assertTrue(detail.startswith("1 connexion"), detail)

    def test_ipv6_et_adresses_mappees(self):
        sockets = (self._socket("[::1]:9050", "[::1]:41008")
                   + self._socket("[fe80::1%ens18]:5000", "[fe80::2]:9001")
                   + self._socket("[::ffff:10.149.122.39]:5001", "[::ffff:203.0.113.4]:9001"))
        (niveau, _t, detail), = self._diagnostic(sockets)
        self.assertEqual(niveau, "KO")
        self.assertIn("2 connexions vers des relais", detail)
        self.assertIn("1 part du tunnel", detail)

    def test_sonde_du_retour_comptee_comme_tunnel(self):
        adresses = self.ADRESSES + "8: tun-kksonde    inet 10.66.0.2/32 scope global tun-kksonde\n"
        self.ADRESSES = adresses
        sockets = self._socket("10.66.0.2:5000", "203.0.113.5:9001")
        self.assertEqual(self._diagnostic(sockets)[0][0], "KO")

    def test_rien_a_dire(self):
        """Tunnel absent, reconnexion en cours, ss en échec, Tor sans
        connexion vers un relais : aucune ligne plutôt qu'une fausse alerte."""
        perdu = self._socket("10.149.7.12:49928", "203.0.113.2:9001")
        self.assertEqual(self._diagnostic(perdu, st={}), [])
        self.assertEqual(self._diagnostic(perdu, en_cours="nouveau circuit"), [])
        self.assertEqual(self._diagnostic(perdu, rc_ss=1), [])
        self.assertEqual(self._diagnostic(self._socket("127.0.0.1:9050", "127.0.0.1:1")), [])

    def test_meme_utilisateur_que_le_daemon(self):
        import daemon.core as core
        self.assertEqual(core.TOR_USER, "debian-tor")
        self.assertIn('pwd.getpwnam("debian-tor")', self.BLOC)
        self.assertIn('"ss", "-Htne", "state", "connected"', self.BLOC)


class RetourEntrantScriptsTest(unittest.TestCase):
    """Le nettoyage (arrêt, réparation) retire aussi le retour des connexions
    entrantes : marquage, règles et table de routage."""

    def test_nettoyage(self):
        cleanup = INSTALL[INSTALL.index("CLEANUP_EOF"):INSTALL.rindex("CLEANUP_EOF")]
        for texte, nom in ((cleanup, "cleanup"), (REPAIR, "repair_network.sh")):
            for attendu in ("KATAKOMBA_RETOUR", "KATAKOMBA_RETOUR_OUT", "-t mangle -D",
                            "ip rule del priority 30300", "ip rule del priority 30301",
                            "ip rule del priority 30302", "ip rule del priority 30303",
                            "ip route flush table 19265"):
                self.assertIn(attendu, texte, f"{nom} : {attendu}")

    def test_memes_valeurs_que_le_daemon(self):
        import daemon.core as core
        self.assertEqual(core.RETOUR_TABLE, "19265")
        self.assertEqual(core.RETOUR_PRIORITES, ("30300", "30301"))
        self.assertEqual(core.TOR_PRIORITES, ("30302", "30303"))
        self.assertEqual([c for _p, c in core.RETOUR_CHAINES],
                         ["KATAKOMBA_RETOUR", "KATAKOMBA_RETOUR_OUT"])
        self.assertIn("lookup 19265", CLI, "doctor ne vérifie pas la bonne table")


class DesinstallationTest(unittest.TestCase):

    def test_reglages_conserves_sans_purge(self):
        bloc = UNINSTALL[UNINSTALL.index('if [ "$PAQUET" = "0" ]'):]
        bloc = bloc[:bloc.index('if [ "$PURGE" = "1" ]; then\n    echo')]
        self.assertIn("! -name providers", bloc, "les fournisseurs seraient effacés")
        self.assertNotIn("/etc/katakomba", bloc)

    def test_purge_efface_tout(self):
        bloc = UNINSTALL[UNINSTALL.index('if [ "$PURGE" = "1" ]; then\n    echo'):]
        for chemin in ("/etc/katakomba", "/var/lib/katakomba", "providers"):
            self.assertIn(chemin, bloc)

    def test_nettoyage_reseau_avant_retrait(self):
        self.assertLess(UNINSTALL.index("katakomba-cleanup.sh; do"),
                        UNINSTALL.index("rm -f /etc/systemd/system/katakomba.service"))

    def test_cli_renvoie_vers_apt_si_installe_par_paquet(self):
        bloc = CLI[CLI.index("    uninstall|desinstaller)"):]
        self.assertIn("dpkg-query", bloc)
        self.assertIn("for PAQ in katakomba katakomba-headless", bloc)
        self.assertIn("apt remove $PAQ", bloc)


class AccesGuiTest(unittest.TestCase):
    """Un débutant ne doit jamais rester bloqué sur une erreur de droits."""

    def test_commande_autoriser(self):
        bloc = CLI[CLI.index("    autoriser)"):]
        bloc = bloc[:bloc.index("\n        ;;")]          # fin de la commande
        self.assertIn("GROUPE=katakomba\n", bloc, "accès complet par défaut")
        self.assertIn('usermod -aG "$GROUPE" "$CIBLE"', bloc)

    def test_interface_refusee_en_root(self):
        """GTK en root : pas d'accès à l'écran Wayland, et aucune utilité."""
        bloc = CLI[CLI.index("    gui)"):CLI.index("    autoriser)")]
        self.assertLess(bloc.index('if [ "$EUID" -eq 0 ]'), bloc.index("exec python3"))

    def test_sg_seulement_s_il_existe(self):
        """Absent d'Ubuntu 26.04 : ne jamais l'appeler à l'aveugle."""
        bloc = CLI[CLI.index("    gui)"):CLI.index("    autoriser)")]
        self.assertIn("command -v sg", bloc)

    def test_message_distingue_session_et_absence_d_acces(self):
        app = (ROOT / "gui" / "app.py").read_text()
        self.assertIn("fermez votre session", app)
        self.assertIn("sudo katakomba autoriser", app)


def _bloc_migration():
    debut = INSTALL.index("# ── Migration : Tor-VPN Manager → Katakomba")
    return INSTALL[debut:INSTALL.index("# ── [1/7]", debut)]


class MigrationTest(unittest.TestCase):
    """Reprise d'une installation « Tor-VPN Manager » (v3.7.0 et avant)."""

    def test_migration_avant_toute_installation(self):
        m = INSTALL.index("# ── Migration : Tor-VPN Manager → Katakomba")
        self.assertLess(m, INSTALL.index("groupadd -f katakomba"),
                        "le groupe doit être renommé avant d'être créé")
        self.assertLess(m, INSTALL.index('mkdir -p "$CONFIG_DIR"'))
        self.assertLess(INSTALL.index("absent() {"), m)

    def test_ancien_service_arrete_avant_deplacement(self):
        bloc = _bloc_migration()
        self.assertLess(bloc.index("systemctl disable --now tor-vpn-manager"),
                        bloc.index('mv "$ANCIEN" "$NOUVEAU"'))

    def test_groupe_renomme_gid_conserve(self):
        self.assertIn("groupmod -n katakomba torvpn", _bloc_migration())

    def test_repertoires_repris_sans_ecraser(self):
        bloc = _bloc_migration()
        for paire in ('"/etc/tor-vpn-manager:$CONFIG_DIR"',
                      '"/var/lib/tor-vpn-manager:$STATE_DIR"'):
            self.assertIn(paire, bloc)
        self.assertIn('absent "$NOUVEAU"', bloc)
        self.assertIn("cp -a -n /opt/tor-vpn-manager/providers/.", bloc)

    def test_reecriture_sans_suivre_les_liens(self):
        bloc = _bloc_migration()
        self.assertIn("os.O_NOFOLLOW", bloc)
        self.assertIn("O_EXCL", bloc)

    def test_ancien_cli_retire_seulement_s_il_est_le_notre(self):
        bloc = _bloc_migration()
        self.assertIn('grep -qs "Tor-VPN Manager — CLI wrapper" /usr/local/bin/tor-vpn',
                      bloc)

    def test_anciens_fichiers_systeme_retires(self):
        bloc = _bloc_migration()
        for f in ("/etc/systemd/system/tor-vpn-manager.service",
                  "/lib/systemd/system-sleep/tor-vpn-sleep",
                  "/etc/systemd/resolved.conf.d/tor-vpn-split.conf",
                  "/usr/share/applications/tor-vpn-gui.desktop"):
            self.assertIn(f, bloc)

    def test_ancien_code_retire_apres_reprise_de_la_config(self):
        self.assertLess(INSTALL.index('"/opt/tor-vpn-manager"; do'),
                        INSTALL.index("    rm -rf /opt/tor-vpn-manager\n"))

    def test_service_relance_s_il_tournait(self):
        self.assertIn("systemctl is-active tor-vpn-manager &>/dev/null && ANCIEN_ACTIF=true",
                      _bloc_migration())
        self.assertIn('if [ "$ANCIEN_ACTIF" = true ]; then\n    systemctl start katakomba',
                      INSTALL)

    def test_paquet_remplace_l_ancien(self):
        control = (ROOT / "packaging" / "control.in").read_text()
        self.assertIn("Conflicts: tor-vpn-manager", control)
        self.assertIn("Replaces: tor-vpn-manager", control)


class NomUniformeTest(unittest.TestCase):
    """Plus d'ancien nom dans le code, hors migration et compatibilité."""

    _ANCIEN = re.compile(r"tor-vpn|torvpn|tor_vpn|Tor-VPN|TORVPN|\.tvpn")

    def test_aucun_ancien_nom_hors_migration(self):
        migration = _bloc_migration()
        tolere = ("tor-vpn-dnsmasq.pid",          # pid d'avant la v3.7.0
                  ".tvpn",                        # anciennes sauvegardes importables
                  ": tor-vpn-manager")            # Conflicts/Replaces du paquet
        # Scripts locaux de l'utilisateur, ignorés par git : hors projet.
        ignores = [l.strip().lstrip("/") for l in
                   (ROOT / ".gitignore").read_text().splitlines()
                   if l.strip() and not l.startswith("#")]
        restes = []
        for f in sorted(ROOT.rglob("*")):
            rel = f.relative_to(ROOT)
            if (not f.is_file() or rel.parts[0] in ("dist", "tests", "assets", "providers")
                    or any(p.startswith(".") for p in rel.parts)
                    or any(fnmatch.fnmatch(str(rel), m) for m in ignores)
                    or "__pycache__" in rel.parts or f.suffix == ".md"):
                continue
            for n, ligne in enumerate(f.read_text(errors="replace").splitlines(), 1):
                if not self._ANCIEN.search(ligne) or any(t in ligne for t in tolere):
                    continue
                if f.name == "install.sh" and (ligne in migration
                                               or "/opt/tor-vpn-manager" in ligne
                                               or ".config/tor-vpn-manager" in ligne):
                    continue
                restes.append(f"{rel}:{n}: {ligne.strip()}")
        self.assertEqual(restes, [], "\n".join(restes))


class LogoTest(unittest.TestCase):

    def test_icones_livrees(self):
        for f in ("katakomba.svg", "katakomba-32.png", "katakomba-48.png",
                  "katakomba-128.png"):
            self.assertTrue((ROOT / "assets" / f).is_file(), f)
        self.assertIn("assets", _liste_bash(INSTALL, "FICHIERS_CODE"))

    def test_lanceurs_utilisent_l_icone(self):
        for texte in (INSTALL, (PAQ / "org.katakomba.Katakomba.desktop").read_text()):
            self.assertIn("Icon=katakomba\n", texte)
            # Identifiant de l'application GTK : c'est lui que GNOME compare
            # (Wayland) pour rattacher la fenêtre à son lanceur et à l'icône.
            self.assertIn("StartupWMClass=org.katakomba.Katakomba", texte)
        self.assertIn('APP_ID = "org.katakomba.Katakomba"',
                      (ROOT / "gui" / "app.py").read_text())
        self.assertIn("usr/share/icons/hicolor/scalable/apps/katakomba.svg",
                      (ROOT / "packaging" / "build-deb.sh").read_text())


if __name__ == "__main__":
    unittest.main()


class PasserelleScriptsTest(unittest.TestCase):
    """v4.13.0 : passerelle — installation, blocage permanent, vsock."""

    @staticmethod
    def _bloc(texte, debut, fin):
        bloc = texte[texte.index(debut):]
        return bloc[:bloc.index(fin, len(debut))]

    def _cleanup(self):
        return self._bloc(INSTALL, "<< 'CLEANUP_EOF'", "\nCLEANUP_EOF\n")

    def test_iptables_installe_et_verifie(self):
        """Image cloud minimale : l'installation réussissait, puis le daemon échouait."""
        appels = re.findall(r"apt-get install -y tor openvpn [^\n]*\\\n[^\n]+", INSTALL)
        self.assertEqual(len(appels), 2, "avec et sans interface")
        for a in appels:
            self.assertIn("iptables", a)
            self.assertIn("iproute2", a)
        deps = INSTALL[INSTALL.index("DEPS_BIN=("):].split(")", 1)[0]
        for binaire in ("iptables", "ip6tables", "iptables-restore", "ip6tables-restore"):
            self.assertIn(f" {binaire}", deps)

    def test_dnsmasq_obligatoire_avec_le_dhcp_du_partage(self):
        bloc = self._bloc(INSTALL, "LAN_PARTAGE=$(", "[2/7]")
        self.assertIn("lan_dhcp", bloc)
        self.assertIn("if ! apt-get install -y dnsmasq; then", bloc)
        self.assertNotIn("dnsmasq || true", bloc)
        self.assertEqual(bloc.count("exit 1"), 2, "SKIP_APT et échec d'apt")
        # Paquet : un postinst en échec laisserait le paquet à moitié configuré.
        paquet = bloc[bloc.index('[ "$PAQUET" = "1" ]'):bloc.index("KATAKOMBA_SKIP_APT")]
        self.assertNotIn("exit 1", paquet)
        self.assertIn('elif [ "$LAN_PARTAGE" = fixe ]', bloc)

    def test_option_passerelle_retenue(self):
        self.assertIn("--passerelle|--gateway) PASSERELLE=1", INSTALL)
        self.assertIn("--sans-passerelle|--no-gateway) PASSERELLE=0", INSTALL)
        self.assertIn('PASSERELLE="${KATAKOMBA_PASSERELLE:-}"', INSTALL)
        self.assertIn("if [ -e /var/lib/katakomba/passerelle ]; then PASSERELLE=1", INSTALL)
        self.assertIn('install -m 644 -o root -g root /dev/null "$STATE_DIR/passerelle"', INSTALL)

    def test_passerelle_sans_resolved_ni_hook_de_veille(self):
        bloc = self._bloc(INSTALL, "[4/7] Configuration", "# Tor géré en subprocess")
        self.assertLess(bloc.index('if [ "$PASSERELLE" = 1 ]; then'), bloc.index("apt-get install"))
        actions = bloc[bloc.index('if [ "$PASSERELLE" = 0 ]; then'):]
        for ligne in ("systemctl enable systemd-resolved", "mkdir -p /etc/systemd/resolved.conf.d"):
            self.assertIn(ligne, actions)
        veille = self._bloc(INSTALL, "[6/7] Hook", "[7/7]")
        self.assertLess(veille.index('rm -f "$SLEEP_HOOK"'), veille.index("cat > \"$SLEEP_HOOK\""))
        verif = INSTALL[INSTALL.index("── Vérification"):]
        self.assertIn("non requis (mode passerelle)", verif)

    def test_resolved_relance_seulement_s_il_y_avait_un_drop_in(self):
        cleanup = self._cleanup()
        bloc = cleanup[cleanup.index("if [ -e /etc/systemd/resolved.conf.d/katakomba-split.conf ]"):]
        self.assertLess(bloc.index("reload-or-restart"), bloc.index("fi"))
        self.assertIn("[ -e /var/lib/katakomba/passerelle ] || systemctl reload-or-restart",
                      UNINSTALL)
        self.assertIn("[[ -e /var/lib/katakomba/passerelle ]] || systemctl restart", REPAIR)

    def test_unite_du_blocage_permanent(self):
        unite = self._bloc(INSTALL, 'cat > "$BLOCAGE_UNIT" << BLOCAGE_EOF', "\nBLOCAGE_EOF") + "\n"
        for directive in ("DefaultDependencies=no", "Before=network-pre.target katakomba.service shutdown.target",
                          "Wants=network-pre.target", "ConditionPathExists=$STATE_DIR/blocage-permanent",
                          "Type=oneshot", "RemainAfterExit=yes",
                          "ExecStart=/usr/bin/python3 -m daemon.permanent poser",
                          "WantedBy=sysinit.target"):
            self.assertIn("\n" + directive + "\n", unite, directive)
        self.assertNotIn("ExecStop", unite, "rien n'est levé à l'arrêt")
        self.assertIn('systemctl enable katakomba-blocage.service', INSTALL)

    def test_nettoyage_garde_le_blocage_permanent(self):
        cleanup = self._cleanup()
        self.assertIn('if [ -e /var/lib/katakomba/blocage-permanent ] && [ "$MODE" != desinstaller ]',
                      cleanup)
        self.assertIn('[ "$PERMANENT" = 1 ] || systemd-run', cleanup)
        self.assertIn('[ "$PERMANENT" = 0 ] || exit 0', cleanup)
        self.assertLess(cleanup.index('if [ "$PERMANENT" = 1 ] && [ "$lever" = 1 ]; then'),
                        cleanup.index('if [ "$lever" = 1 ]; then'))
        lan = cleanup[cleanup.index('if [ "$PERMANENT" = 0 ]; then\n    while iptables  -D FORWARD'):]
        self.assertLess(lan.index("KATAKOMBA_LAN_FWD"), lan.index("\nfi\n"))

    def test_seule_la_desinstallation_leve_le_blocage_permanent(self):
        self.assertIn('"$c" desinstaller || true', UNINSTALL)
        for unite in ("katakomba-blocage.service", "katakomba-vsock.socket",
                      "katakomba-vsock@.service"):
            self.assertIn(f"/etc/systemd/system/{unite}", UNINSTALL)
        self.assertIn("PERMANENT=1", REPAIR)
        bloc = REPAIR[REPAIR.index("[3/8]"):REPAIR.index("[4/8]")]
        self.assertIn("BLOCAGE=()", bloc)
        stop = CLI[CLI.index("    stop)"):CLI.index("    restart)")]
        self.assertNotIn("desinstaller", stop)

    def test_vsock(self):
        socket_ = self._bloc(INSTALL, "cat > \"$VSOCK_SOCKET\" << 'VSOCK_EOF'", "\nVSOCK_EOF")
        for directive in ("ListenStream=vsock::51875", "Accept=yes", "MaxConnections=4"):
            self.assertIn("\n" + directive + "\n", socket_)
        service = self._bloc(INSTALL, 'cat > "$VSOCK_SERVICE" << VSOCK_EOF', "\nVSOCK_EOF")
        for directive in ("ExecStart=/usr/bin/python3 -I $INSTALL_DIR/statut_vsock.py",
                          "StandardInput=socket", "StandardOutput=socket",
                          "NoNewPrivileges=yes", "ProtectSystem=strict"):
            self.assertIn("\n" + directive + "\n", service)
        self.assertNotIn("systemctl enable katakomba-vsock", INSTALL, "désactivé par défaut")
        self.assertIn("statut_vsock.py", _liste_bash(INSTALL, "FICHIERS_CODE"))

    def test_commandes_root(self):
        for cmd in ("blocage-permanent|permanent-block)", "vsock)"):
            bloc = CLI[CLI.index(f"    {cmd}"):]
            self.assertIn("_need_root", bloc[:600], cmd)
        bloc = CLI[CLI.index("    vsock)"):CLI.index("    uninstall|desinstaller)")]
        self.assertIn('[[ "$PORT" =~ ^[0-9]{1,9}$ ]]', bloc)

    def test_vsock_restart_meme_reglage_que_l_ecoute(self):
        """v4.14.0 : la CLI écrit ce que statut_vsock.py lit, au même endroit
        (root seul, hors de /etc/katakomba), avec la même règle de secret."""
        import statut_vsock
        bloc = CLI[CLI.index("    vsock)"):CLI.index("    uninstall|desinstaller)")]
        self.assertIn(f"REGLAGE_RESTART={statut_vsock.REGLAGE_RESTART}", bloc)
        self.assertFalse(statut_vsock.REGLAGE_RESTART.startswith("/etc/katakomba"))
        self.assertIn(f'=~ ^{statut_vsock.SECRET_VALIDE.pattern}$ ]]', bloc)
        self.assertIn('mv -fT "$TMP" "$REGLAGE_RESTART"', bloc)
        self.assertIn('"$(stat -c \'%u %a\' "$REGLAGE_RESTART")" != "0 600"', bloc)
        # La ligne « restart <secret le plus long> » tient dans ce que lit l'écoute.
        self.assertLessEqual(len("restart ") + 48, statut_vsock.LIGNE_MAX)


class DoctorPasserelleTest(unittest.TestCase):
    BLOC = CLI[CLI.index("# Blocage permanent (v4.13.0) : posé au démarrage"):]
    BLOC = BLOC[:BLOC.index("# Ports d'écoute WireGuard : seul le pont")]

    def _diagnostic(self, st, active=True, en_cours=""):
        notes = []
        exec(self.BLOC, {"st": st, "note": lambda *a: notes.append(a), "_": lambda t: t,
                         "sh": lambda *c: (0 if active else 1, ""), "en_cours": en_cours,
                         "NON_VERIFIE": "reporté", "OK": "OK", "KO": "KO", "WARN": "WARN",
                         "REPORTE": "--"})
        return notes

    def test_blocage_permanent(self):
        self.assertEqual(self._diagnostic({"kill_switch_permanent": True})[0][:2],
                         ("OK", "Blocage permanent"))
        self.assertEqual(self._diagnostic({"kill_switch_permanent": True}, active=False)[0][0],
                         "WARN")
        self.assertEqual(self._diagnostic({"kill_switch": True}), [])

    def test_partage_lan_de_la_passerelle(self):
        st = {"gateway_mode": True, "tunnel_up": True}
        self.assertEqual(self._diagnostic({**st, "lan_sharing": True})[0][0], "OK")
        self.assertEqual(self._diagnostic({**st, "lan_sharing": False})[0][0], "KO")
        self.assertEqual(self._diagnostic({"gateway_mode": True}, en_cours="x")[0][0], "--")
        self.assertEqual(self._diagnostic({"lan_sharing": False, "tunnel_up": True}), [])

    def test_dns_non_gere_sans_resolved(self):
        self.assertIn('dns_non_gere = bool(st.get("gateway_mode")) and sh(', CLI)
        bloc = CLI[CLI.index("# ── 4. DNS"):CLI.index("# ── 5. IPv6")]
        self.assertIn("if not en_cours and not dns_non_gere:", bloc)
        self.assertLess(bloc.index("if dns_non_gere:"), bloc.index("elif manquants:"))


class PackerTest(unittest.TestCase):
    """Image Packer (packer/) : base épinglée, réglages de l'image.  Le
    comportement de katakomba-amorcage est vérifié en le lançant, dans
    tests_noyau/test_amorcage.py."""

    PACKER = ROOT / "packer"

    def test_images_de_base_epinglees(self):
        """Adresse d'une image DATÉE et empreinte écrite dans le dépôt
        (actualiser-images.sh) : jamais « latest/ », « release/ » ni
        « file: », qui feraient confiance à une liste lue au moment de la
        construction, sans signature vérifiée."""
        fichiers = sorted((self.PACKER / "distributions").glob("*.pkrvars.hcl"))
        self.assertEqual(len(fichiers), 3)
        for f in fichiers:
            texte = f.read_text()
            url = re.search(r'^image_source_url *= "([^"]+)"', texte, re.M).group(1)
            somme = re.search(r'^image_source_checksum *= "([^"]+)"', texte, re.M).group(1)
            self.assertRegex(url, r"^https://[^/]+/.*/(20\d{6}-\d+|release-20\d{6})/[^/]+$", f.name)
            self.assertRegex(somme, r"^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$", f.name)

    def test_signature_ubuntu_verifiee_par_empreinte(self):
        script = (self.PACKER / "actualiser-images.sh").read_text()
        self.assertIn("EMPREINTE_UBUNTU=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81", script)
        self.assertIn('VALIDSIG $EMPREINTE_UBUNTU ', script)
        self.assertTrue((self.PACKER / "cles" / "ubuntu-cloudimage.gpg").stat().st_size > 0)

    def test_networkd_regle_dans_les_deux_modes(self):
        """Serveur comme passerelle : sans ManageForeignRoutes=no, le tunnel
        se coupe à chaque redémarrage de systemd-networkd."""
        systeme = (self.PACKER / "construction/scripts/10-systeme.sh").read_text()
        self.assertIn("if [ -d /etc/systemd/network ]; then\n", systeme)
        self.assertNotRegex(systeme, r"passerelle \] && \[ -d /etc/systemd/network")
        self.assertIn("ManageForeignRoutingPolicyRules=no", systeme)

    def test_etat_du_tor_systeme_efface(self):
        nettoyage = (self.PACKER / "construction/scripts/90-nettoyage.sh").read_text()
        self.assertIn("find /var/lib/tor -mindepth 1 -delete", nettoyage)

    def test_shellcheck_couvre_les_scripts_sans_extension(self):
        """Sans extension .sh, le motif de la CI les laisserait de côté."""
        ci = (ROOT / ".github/workflows/tests.yml").read_text()
        for script in ("packer/image/katakomba-amorcage", "packer/katakomba-image"):
            self.assertIn(script, ci)


class PaquetImageTest(unittest.TestCase):
    """Paquet katakomba-image : indépendant de Katakomba, recette Packer et
    paquet sans interface de la même version embarqués.  La commande est
    lancée pour de vrai dans tests_noyau/test_katakomba_image.py, et le
    paquet installé par la CI (job « Installation des paquets »)."""

    BUILD = (PAQ / "build-deb.sh").read_text()
    CONTROL = (PAQ / "control-image.in").read_text()

    def test_independant_de_katakomba(self):
        for champ in ("Conflicts:", "Replaces:", "Breaks:", "Pre-Depends:"):
            self.assertNotIn(champ, self.CONTROL)
        depends = next(l for l in self.CONTROL.splitlines() if l.startswith("Depends:"))
        self.assertNotIn("katakomba", depends)
        for dep in ("qemu-system-x86", "qemu-utils", "xorriso", "curl", "gpgv"):
            self.assertIn(dep, depends)
        self.assertIn("Package: katakomba-image", self.CONTROL)
        self.assertIn("Architecture: all", self.CONTROL)

    def test_paquet_sans_interface_de_la_meme_version_embarque(self):
        self.assertIn('install -m 644 "$RACINE/dist/katakomba-headless_${VERSION}_all.deb" "$PI/"',
                      self.BUILD)
        # Construit après lui : sinon un ancien .deb de dist/ serait embarqué.
        self.assertLess(self.BUILD.index('emballer "$H"'),
                        self.BUILD.index('katakomba-headless_${VERSION}_all.deb" "$PI/"'))

    def test_seuls_les_fichiers_suivis_entrent(self):
        """Une image, un seed.iso ou un user-data laissés dans packer/ ne
        doivent jamais finir dans un paquet publié."""
        self.assertIn('git -C "$RACINE/packer" ls-files -z .', self.BUILD)
        self.assertIn("find \"$PI/recette\" -name seed.iso -delete", self.BUILD)

    def test_commande_installee(self):
        self.assertIn('install -m 755 "$RACINE/packer/katakomba-image" "$I/usr/bin/katakomba-image"',
                      self.BUILD)
        self.assertIn('emballer "$I" "$RACINE/packaging/control-image.in"', self.BUILD)


class PaquetPontTest(unittest.TestCase):
    """Lot 3 de la v5.0 : paquet katakomba-pont, construit dans un conteneur
    figé (packaging/build-pont.sh) : base par empreinte, paquets d'Ubuntu à
    une date fixe, Rust et crates par empreintes, compilation sans réseau.
    Construit, éprouvé (contrat, vrai tunnel) et installé par la CI : jobs
    « Paquet .deb », « Pont livré », « Installation des paquets »."""

    BUILD = (PAQ / "build-pont.sh").read_text()
    CONTROL = (PAQ / "control-pont.in").read_text()
    PREPARER = (ROOT / "pont/conteneur/preparer.sh").read_text()
    CONSTRUIRE = (ROOT / "pont/conteneur/construire.sh").read_text()
    DOCKERFILE = (ROOT / "pont/conteneur/Dockerfile").read_text()

    def test_version_de_katakomba(self):
        """Les quatre paquets d'une version portent le même numéro."""
        from constants import VERSION
        cargo = (ROOT / "pont/Cargo.toml").read_text()
        self.assertRegex(cargo, rf'(?m)^version = "{re.escape(VERSION)}"$')
        verrou = (ROOT / "pont/Cargo.lock").read_text()
        self.assertIn(f'name = "katakomba-pont"\nversion = "{VERSION}"\n', verrou)
        self.assertIn('if [ "$VC" != "$VERSION" ]', self.CONSTRUIRE)

    def test_rust_de_rust_toolchain(self):
        canal = re.search(r'(?m)^channel = "(.+)"$',
                          (ROOT / "pont/rust-toolchain.toml").read_text()).group(1)
        self.assertIn(f"RUST={canal}\n", self.PREPARER)
        for composant in ("rustc-$HOTE", "rust-std-$HOTE", "cargo-$HOTE", "rust-std-$ARM"):
            self.assertRegex(self.PREPARER, rf"\[{re.escape(composant)}\]=[0-9a-f]{{64}}\n")
        self.assertIn('sha256sum -c --strict', self.PREPARER)

    def test_tout_est_fige(self):
        self.assertRegex(self.DOCKERFILE,
                         r"(?m)^FROM docker\.io/library/ubuntu:24\.04@sha256:[0-9a-f]{64}$")
        self.assertRegex(self.PREPARER, r"(?m)^INSTANTANE=\d{8}T\d{6}Z$")
        self.assertIn("URIs: https://snapshot.ubuntu.com/ubuntu/$INSTANTANE/", self.PREPARER)
        self.assertIn("Check-Valid-Until: no", self.PREPARER)
        # Aucune autre source : la liste d'origine est retirée.
        self.assertIn("rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*", self.PREPARER)
        # Les certificats de l'hôte sont prêtés, pas installés depuis l'archive
        # du jour (un openssl non figé suivrait).
        installe = self.PREPARER[self.PREPARER.index("apt-get install"):]
        installe = installe[:installe.index("\n\n")]
        self.assertNotIn("ca-certificates", installe)
        self.assertIn('-v "$CERTIFICATS:/etc/ssl/certs/ca-certificates.crt:ro"', self.BUILD)
        self.assertIn("cargo vendor --quiet --locked", self.PREPARER)

    def test_compilation_sans_reseau(self):
        self.assertIn("--network=none", self.BUILD)
        self.assertIn('-v "$RACINE:/src:ro"', self.BUILD)
        self.assertIn("--pull=never", self.BUILD)
        self.assertIn("cargo build --release --locked --offline", self.CONSTRUIRE)
        # L'image est refaite quand ce qui la définit change.
        for f in ("Dockerfile", "preparer.sh", "rust-toolchain.toml", "Cargo.toml", "Cargo.lock"):
            self.assertIn(f, self.BUILD[self.BUILD.index("EMPREINTE="):])

    def test_binaire_la_ou_le_daemon_le_cherche(self):
        # Lu dans le source : les essais redirigent daemon.core.PONT_BINAIRE.
        chemin = re.search(r'(?m)^PONT_BINAIRE\s*=\s*Path\("([^"]+)"\)',
                           (ROOT / "daemon/core.py").read_text()).group(1)
        self.assertEqual(chemin, "/usr/libexec/katakomba/pont-wg")
        self.assertIn(f'install -m 755 "$BINAIRE" "$P{chemin}"', self.CONSTRUIRE)

    def test_controle(self):
        self.assertIn("Package: katakomba-pont", self.CONTROL)
        self.assertIn("Architecture: @ARCHITECTURE@", self.CONTROL)
        for a, cible in (("amd64", "x86_64"), ("arm64", "aarch64")):
            self.assertIn(f"emballer {a} {cible}-unknown-linux-gnu ", self.CONSTRUIRE)
        self.assertIn("Depends: @DEPENDANCES@", self.CONTROL)
        # Facultatif : le daemon revient à pont_wg.py sans lui.
        for champ in ("Conflicts:", "Replaces:", "Pre-Depends:"):
            self.assertNotIn(champ, self.CONTROL)
        self.assertNotRegex(self.CONTROL, r"(?m)^Depends:.*katakomba")
        # Mais pas avec un daemon d'avant la v5.0.0 : il prenait l'arrêt du
        # pont par lui-même (nouveau tirage de circuit) pour une panne, et
        # l'écartait jusqu'au redémarrage du service.
        self.assertIn("Breaks: katakomba (<< 5.0.0), katakomba-headless (<< 5.0.0)\n",
                      self.CONTROL)
        self.assertIn("dpkg-shlibdeps", self.CONSTRUIRE)
        self.assertIn('-e "s|@DEPENDANCES@|$DEPENDANCES|"', self.CONSTRUIRE)

    def test_recommande_jamais_exige(self):
        """v5.1.0 : recommandé par les deux variantes, exigé par aucune (le
        pont en Python reste le secours, et il n'y a pas de dépôt apt)."""
        for modele in ("control.in", "control-headless.in"):
            lignes = (PAQ / modele).read_text().splitlines()
            self.assertIn("Recommends: katakomba-pont", lignes, modele)
            depends = next(l for l in lignes if l.startswith("Depends:"))
            self.assertNotIn("katakomba-pont", depends, modele)
        # Donc les deux fichiers dans la commande des README.
        for readme in ("README.md", "README.fr.md"):
            texte = (ROOT / readme).read_text()
            for paquet in ("katakomba", "katakomba-headless"):
                self.assertIn(f"apt install ./{paquet}_<version>_all.deb "
                              "./katakomba-pont_<version>_amd64.deb", texte)

    def test_licences_des_crates_livrees(self):
        self.assertIn("-e normal,no-proc-macro", self.CONSTRUIRE)
        self.assertIn('Aucun texte de licence dans la crate', self.CONSTRUIRE)

    def test_reproductible_comme_les_autres(self):
        self.assertIn('touch -h -d "@$SOURCE_DATE_EPOCH"', self.CONSTRUIRE)
        self.assertIn("--root-owner-group", self.CONSTRUIRE)
        self.assertNotIn("du -sk", self.CONSTRUIRE)
        self.assertIn('MAINTAINER="${DEB_MAINTAINER:-Derbo '
                      '<200386924+Derbosoft@users.noreply.github.com>}"', self.BUILD)
        self.assertIn("-e VERSION -e MAINTAINER -e SOURCE_DATE_EPOCH", self.BUILD)

    def test_ci_et_publication(self):
        pub = (ROOT / ".github/workflows/publication.yml").read_text()
        self.assertLess(pub.index("bash packaging/build-pont.sh"), pub.index("SHA256SUMS &&"))
        ci = (ROOT / ".github/workflows/tests.yml").read_text()
        repro = ci[ci.index("- name: Reproductibilité"):]
        self.assertIn("bash packaging/build-pont.sh", repro[:repro.index("upload-artifact")])
        livre = ci[ci.index("  pont-livre:"):ci.index("  paquet:")]
        self.assertIn("needs: paquet", livre)
        self.assertIn("KATAKOMBA_ESSAIS_LONGS", livre)
        self.assertIn("tests.test_pont_contrat", livre)
        self.assertIn("tests_noyau/lancer.sh -v -p test_wireguard.py", livre)
        installation = ci[ci.index("  installation:"):]
        self.assertIn("defaut_binaire(PONT_BINAIRE)", installation)
        dependabot = (ROOT / ".github/dependabot.yml").read_text()
        self.assertIn("package-ecosystem: cargo\n    directory: /pont", dependabot)


class MotifsDuPontTest(unittest.TestCase):
    """v4.18.0 : les scripts reconnaissent les deux ponts (pont_wg.py et le
    pont compilé) avec les motifs mêmes du daemon, sinon un pont compilé
    orphelin garderait son port après une réparation d'urgence."""

    def test_memes_motifs_que_le_daemon(self):
        from daemon.core import PONT_PATTERN, PONT_SONDE_PATTERN
        for motif in (PONT_PATTERN, PONT_SONDE_PATTERN):
            self.assertIn(f'pkill -f -- "{motif}"', REPAIR)
        self.assertIn(f'pgrep -f -- "{PONT_PATTERN}"', CLI)
        for script in (REPAIR, CLI):
            self.assertNotRegex(script, r'"pont_wg\\\.py \.\*--ecoute')


class DoctorPontTest(unittest.TestCase):
    """v4.18.0 : quel pont porte le tunnel WireGuard, et pourquoi pas le
    pont compilé quand il est installé."""

    import textwrap
    BLOC = CLI[CLI.index("    # Pont WireGuard → Tor (v4.18.0)"):]
    BLOC = textwrap.dedent(BLOC[:BLOC.index('    for c in st.get("wg_accounts")')])

    def _diagnostic(self, st, dpkg=(0, "5.0.0")):
        notes, appels = [], []

        def sh(*cmd):
            appels.append(cmd)
            return dpkg
        exec(self.BLOC, {"st": st, "note": lambda *a: notes.append(a), "sh": sh,
                         "_": lambda t: t, "OK": "OK", "WARN": "WARN"})
        return notes, appels

    def test_compile(self):
        notes, appels = self._diagnostic({"bridge": "compile"})
        self.assertEqual(notes, [("OK", "Pont WireGuard", "compilé (katakomba-pont 5.0.0)")])
        self.assertEqual(appels, [("dpkg-query", "-W", "-f", "${Version}", "katakomba-pont")])
        notes, _ = self._diagnostic({"bridge": "compile"}, dpkg=(1, ""))
        self.assertIn("katakomba-pont ?", notes[0][2])

    def test_python(self):
        notes, _ = self._diagnostic({"bridge": "python", "bridge_fallback": ""})
        self.assertEqual(notes, [("OK", "Pont WireGuard", "pont_wg.py")])

    def test_releve(self):
        for raison, texte in (("refuse", "refusé"), ("muet", "pas démarré"),
                              ("arret", "de lui-même")):
            notes, _ = self._diagnostic({"bridge": "python", "bridge_fallback": raison})
            (niveau, titre, detail), = notes
            self.assertEqual((niveau, titre), ("WARN", "Pont WireGuard"))
            self.assertIn(texte, detail)

    def test_openvpn_ou_daemon_ancien(self):
        for st in ({"bridge": ""}, {}):
            self.assertEqual(self._diagnostic(st)[0], [])
