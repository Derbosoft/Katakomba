#!/bin/bash
# Katakomba — CLI wrapper
SERVICE="katakomba"
# Emplacement fixe, propriété de root (install.sh).  Il était lu dans
# /etc/katakomba/install_dir, fichier que le groupe katakomba peut
# remplacer : « sudo katakomba gui » aurait alors exécuté n'importe quel code.
DAEMON_DIR="/opt/katakomba"

# Lancé depuis une session SSH ?  sudo efface SSH_CONNECTION : on remonte
# aussi la lignée des processus jusqu'à sshd.
_session_ssh() {
    [ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}" ] && return 0
    local pid=$$ _
    for _ in $(seq 30); do
        pid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')
        if [ -z "$pid" ] || [ "$pid" -le 1 ]; then return 1; fi
        case "$(cat "/proc/$pid/comm" 2>/dev/null)" in sshd*) return 0 ;; esac
    done
    return 1
}

_need_root() {
    if [ "$EUID" -ne 0 ]; then
        echo "Cette commande nécessite les droits root."
        echo "Utilisez : sudo katakomba $*"
        exit 1
    fi
}

case "${1:-help}" in

    start)
        _need_root "$@"
        # --essai [MIN] : mise en route à distance sans risque.  Le service
        # s'arrête de lui-même au bout de MIN minutes (5 par défaut) sauf
        # « katakomba confirm » — l'accès revient si quelque chose a coupé
        # la session.
        ESSAI=""
        case "${2:-}" in
            "") ;;
            --essai|--trial)
                ESSAI="${3:-5}"
                if ! [[ "$ESSAI" =~ ^[0-9]{1,3}$ ]] || [ "$ESSAI" -lt 1 ] || [ "$ESSAI" -gt 120 ]; then
                    echo "Durée de l'essai : de 1 à 120 minutes." >&2
                    exit 2
                fi
                ;;
            *) echo "Option inconnue : $2" >&2; exit 2 ;;
        esac
        if [ -z "$ESSAI" ] && _session_ssh; then
            echo "Session SSH détectée : elle reste joignable une fois le tunnel monté."
            echo "Par prudence, pour une première mise en route à distance :"
            echo "    sudo katakomba start --essai     (arrêt automatique dans 5 min sauf"
            echo "                                      « sudo katakomba confirm »)"
        fi
        systemctl reset-failed "$SERVICE" 2>/dev/null || true
        if [ -n "$ESSAI" ]; then
            systemctl stop katakomba-essai.timer 2>/dev/null || true
            systemctl reset-failed katakomba-essai.service 2>/dev/null || true
            systemd-run --quiet --unit=katakomba-essai --on-active="${ESSAI}min" \
                --description="Katakomba : fin de l'essai" \
                /usr/bin/systemctl stop "$SERVICE" || exit 1
        fi
        systemctl start "$SERVICE" && echo "Service démarré."
        if [ -n "$ESSAI" ]; then
            echo "À l'essai : arrêt automatique dans $ESSAI min."
            echo "Vérifiez (katakomba doctor), puis gardez-le :  sudo katakomba confirm"
        fi
        ;;

    confirm|confirmer)
        _need_root "$@"
        if systemctl is-active --quiet katakomba-essai.timer; then
            systemctl stop katakomba-essai.timer
            echo "Service gardé : l'arrêt automatique est annulé."
        else
            echo "Aucun essai en cours."
        fi
        ;;

    stop)
        _need_root "$@"
        systemctl stop katakomba-essai.timer 2>/dev/null || true
        systemctl stop "$SERVICE" && echo "Service arrêté."
        # Le blocage hors tunnel, gardé quand le service redémarre ou sort en
        # échec, ne doit pas survivre à un arrêt demandé : arrêté pendant
        # l'attente d'un redémarrage, le service n'exécute plus son script.
        # (Sauf blocage permanent : le script le garde.)
        for c in /usr/lib/katakomba/katakomba-cleanup.sh /usr/local/lib/katakomba-cleanup.sh; do
            if [ -x "$c" ] && [ ! -L "$c" ]; then
                "$c" >/dev/null 2>&1 || true
                break
            fi
        done
        ;;

    restart)
        _need_root "$@"
        systemctl reset-failed "$SERVICE" 2>/dev/null || true
        systemctl restart "$SERVICE" && echo "Service redémarré."
        ;;

    enable)
        _need_root "$@"
        systemctl enable "$SERVICE" && echo "Démarrage automatique activé."
        ;;

    disable)
        _need_root "$@"
        systemctl disable "$SERVICE" && echo "Démarrage automatique désactivé."
        ;;

    gui)
        if [ ! -f "$DAEMON_DIR/main.py" ]; then
            # Paquet katakomba-headless (serveur) : pas d'interface.
            echo "Interface graphique non installée (version sans interface)." >&2
            echo "Configuration en console : katakomba help" >&2
            echo "Pour l'interface : installez le paquet katakomba (avec interface)." >&2
            exit 1
        fi
        # Le GUI tourne en utilisateur normal (groupe katakomba) ; les actions
        # privilégiées passent par polkit depuis le GUI lui-même.
        # Seule option transmise : --arriere-plan (ouverture de session).
        OPTS=()
        for a in "${@:2}"; do
            case "$a" in
                --arriere-plan) OPTS+=("$a") ;;
                *) echo "Option inconnue : $a" >&2; exit 2 ;;
            esac
        done
        # En root, une application GTK n'accède pas à l'écran d'une session
        # Wayland — et n'a aucune raison de le demander.
        if [ "$EUID" -eq 0 ]; then
            echo "Lancez l'interface sans sudo :  katakomba gui" >&2
            echo "(le mot de passe est demandé quand une action l'exige)" >&2
            exit 1
        fi
        #
        # Juste après l'installation, l'utilisateur est inscrit dans le groupe
        # katakomba mais sa session ne le sait pas encore : il faudrait se
        # déconnecter puis se reconnecter.  « sg » ouvre le GUI avec le
        # groupe dès maintenant (sans mot de passe pour un membre du groupe).
        # Absent de certaines distributions (Ubuntu 26.04) : le GUI explique
        # alors qu'il faut rouvrir la session.
        if [ "$EUID" -ne 0 ] && command -v sg &>/dev/null \
           && ! id -nG | tr ' ' '\n' | grep -qx katakomba \
           && getent group katakomba | cut -d: -f4 | tr ',' '\n' | grep -qx "$(id -un)"; then
            exec sg katakomba -c "exec python3 '$DAEMON_DIR/main.py' ${OPTS[*]}"
        fi
        exec python3 "$DAEMON_DIR/main.py" "${OPTS[@]}"
        ;;

    autoriser)
        # Donne à un compte l'accès à la configuration (groupe katakomba), ou,
        # avec --statut, la seule lecture de l'état (groupe katakomba-statut :
        # supervision, tableau de bord — sans pouvoir désactiver le blocage
        # hors tunnel).  L'installation accorde le premier à l'administrateur.
        _need_root "$@"
        GROUPE=katakomba
        CIBLE=""
        for a in "${@:2}"; do
            case "$a" in
                --statut|--status) GROUPE=katakomba-statut ;;
                -*) echo "Option inconnue : $a" >&2; exit 2 ;;
                *) CIBLE="$a" ;;
            esac
        done
        [ -n "$CIBLE" ] || CIBLE="${SUDO_USER:-}"
        if [ -z "$CIBLE" ] || ! id "$CIBLE" &>/dev/null; then
            echo "Usage : sudo katakomba autoriser <utilisateur> [--statut]"
            exit 1
        fi
        if ! getent group "$GROUPE" >/dev/null; then
            echo "Groupe $GROUPE absent : réinstallez Katakomba (sudo bash install.sh)." >&2
            exit 1
        fi
        usermod -aG "$GROUPE" "$CIBLE" || exit 1
        if [ "$GROUPE" = katakomba ]; then
            echo "« $CIBLE » peut maintenant configurer Katakomba (katakomba gui, ou en console : katakomba help)."
        else
            echo "« $CIBLE » peut maintenant lire l'état (katakomba status, katakomba doctor),"
            echo "sans pouvoir modifier la configuration."
        fi
        echo "Prise d'effet à la prochaine ouverture de session de ce compte."
        ;;

    blocage-permanent|permanent-block)
        # Passerelle (v4.13.0) : blocage hors tunnel et filtrage des clients
        # du partage LAN posés dès le démarrage de la machine, avant le
        # réseau, et jamais levés — ni à l'arrêt du service, ni par le filet.
        # Seuls « off » et la désinstallation les retirent.
        _need_root "$@"
        MARQUE=/var/lib/katakomba/blocage-permanent
        case "${2:-status}" in
            on)
                install -d -m 755 -o root -g root /var/lib/katakomba
                install -m 644 -o root -g root /dev/null "$MARQUE"
                systemctl enable katakomba-blocage.service 2>/dev/null || true
                if systemctl restart katakomba-blocage.service; then
                    echo "Blocage permanent activé : posé maintenant, puis à chaque démarrage"
                    echo "de la machine, avant le réseau ; gardé à l'arrêt du service."
                    echo "Rien ne sort hors du tunnel, sauf Tor et le réseau local."
                else
                    echo "Blocage permanent activé, mais sa pose a échoué :" >&2
                    echo "    journalctl -u katakomba-blocage -n 20" >&2
                    exit 1
                fi
                ;;
            off)
                rm -f "$MARQUE"
                systemctl disable katakomba-blocage.service 2>/dev/null || true
                systemctl stop katakomba-blocage.service 2>/dev/null || true
                if systemctl is-active --quiet "$SERVICE"; then
                    echo "Blocage permanent désactivé.  Le service tourne : le blocage suit"
                    echo "maintenant le réglage kill-switch (sudo katakomba restart pour l'appliquer)."
                else
                    for c in /usr/lib/katakomba/katakomba-cleanup.sh /usr/local/lib/katakomba-cleanup.sh; do
                        if [ -x "$c" ] && [ ! -L "$c" ]; then
                            "$c" >/dev/null 2>&1 || true
                            break
                        fi
                    done
                    echo "Blocage permanent désactivé et levé (service arrêté)."
                fi
                ;;
            status|statut)
                if [ -e "$MARQUE" ]; then
                    echo "Blocage permanent : activé"
                else
                    echo "Blocage permanent : désactivé"
                fi
                if systemctl is-enabled --quiet katakomba-blocage.service 2>/dev/null; then
                    echo "  Pose au démarrage : oui (katakomba-blocage.service)"
                else
                    echo "  Pose au démarrage : non"
                fi
                if iptables -S OUTPUT 2>/dev/null | grep -q -- "-j KATAKOMBA_KILL$"; then
                    echo "  Règles en place   : oui"
                else
                    echo "  Règles en place   : non"
                fi
                [ -e "$MARQUE" ] || exit 0
                systemctl is-failed --quiet katakomba-blocage.service 2>/dev/null \
                    && { echo "  Dernière pose     : ÉCHEC (journalctl -u katakomba-blocage)"; exit 1; }
                ;;
            *) echo "Usage : sudo katakomba blocage-permanent on|off|status" >&2; exit 2 ;;
        esac
        ;;

    vsock)
        # État lisible depuis l'hôte d'une machine virtuelle (v4.13.0) :
        # status, ip, doctor et restart, pour l'hôte seul (CID 2).
        _need_root "$@"
        DROPIN=/etc/systemd/system/katakomba-vsock.socket.d
        # « restart » par vsock (v4.14.0) : vsock ne dit pas quel compte de
        # l'hôte appelle.  Réglage à root seul, hors de /etc/katakomba où le
        # groupe katakomba pourrait l'effacer et rouvrir « restart ».
        REGLAGE_RESTART=/var/lib/katakomba/vsock-restart
        _mode_restart() {
            if [ ! -e "$REGLAGE_RESTART" ] && [ ! -L "$REGLAGE_RESTART" ]; then
                echo "ouvert à tout compte de l'hôte"
            elif [ -L "$REGLAGE_RESTART" ] || [ "$(stat -c '%u %a' "$REGLAGE_RESTART")" != "0 600" ]; then
                echo "refusé (réglage à root seul, en 600 : sudo katakomba vsock restart on|off|secret)"
            else
                case "$(awk 'NR==1 {print $1}' "$REGLAGE_RESTART")" in
                    on)     echo "ouvert à tout compte de l'hôte" ;;
                    secret) echo "réservé au secret (« restart <secret> »)" ;;
                    *)      echo "désactivé" ;;
                esac
            fi
        }
        case "${2:-status}" in
            on)
                PORT="${3:-51875}"
                if ! [[ "$PORT" =~ ^[0-9]{1,9}$ ]] || [ "$PORT" -lt 1 ]; then
                    echo "Port vsock : un nombre entier (51875 par défaut)." >&2
                    exit 2
                fi
                [ -e /dev/vsock ] || echo "Attention : pas de /dev/vsock (module vsock absent ? machine non virtuelle ?)." >&2
                if [ "$PORT" = 51875 ]; then
                    rm -rf "$DROPIN"
                else
                    install -d -m 755 "$DROPIN"
                    printf '[Socket]\nListenStream=\nListenStream=vsock::%s\n' "$PORT" > "$DROPIN/port.conf"
                fi
                systemctl daemon-reload
                systemctl enable katakomba-vsock.socket 2>/dev/null || true
                if systemctl restart katakomba-vsock.socket; then
                    echo "Écoute vsock active, port $PORT : status, ip, doctor, restart, pour l'hôte seul."
                    echo "restart : $(_mode_restart)"
                    echo "Depuis l'hôte :  echo status | socat - VSOCK-CONNECT:<CID>:$PORT"
                else
                    echo "Écoute vsock impossible : journalctl -u katakomba-vsock.socket" >&2
                    exit 1
                fi
                ;;
            off)
                systemctl disable --now katakomba-vsock.socket 2>/dev/null || true
                rm -rf "$DROPIN"
                systemctl daemon-reload
                echo "Écoute vsock arrêtée."
                ;;
            status|statut)
                if systemctl is-active --quiet katakomba-vsock.socket; then
                    echo "Écoute vsock : active ($(systemctl show katakomba-vsock.socket -p Listen --value))"
                else
                    echo "Écoute vsock : inactive"
                fi
                echo "restart       : $(_mode_restart)"
                ;;
            restart)
                # Écrit à côté puis renommé : jamais à moitié, jamais à travers
                # un lien posé à la place.
                ECRIRE=""
                case "${3:-}" in
                    on|off) ECRIRE="$3" ;;
                    secret)
                        SECRET="${4:-}"
                        if [ -z "$SECRET" ]; then
                            SECRET="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
                        elif ! [[ "$SECRET" =~ ^[A-Za-z0-9_-]{16,48}$ ]]; then
                            echo "Secret : 16 à 48 caractères parmi A-Z a-z 0-9 _ -" >&2
                            exit 2
                        fi
                        ECRIRE="secret $SECRET"
                        ;;
                    *) echo "Usage : sudo katakomba vsock restart on | off | secret [SECRET]" >&2; exit 2 ;;
                esac
                install -d -m 755 -o root -g root /var/lib/katakomba
                TMP="$(mktemp /var/lib/katakomba/.vsock-restart.XXXXXX)"
                if ! { printf '%s\n' "$ECRIRE" > "$TMP" && chmod 600 "$TMP" \
                        && mv -fT "$TMP" "$REGLAGE_RESTART"; }; then
                    rm -f "$TMP"
                    exit 1
                fi
                echo "restart par vsock : $(_mode_restart)"
                if [ "${3:-}" = secret ]; then
                    echo "Secret : $SECRET"
                    echo "Depuis l'hôte :  echo 'restart $SECRET' | socat - VSOCK-CONNECT:<CID>:<PORT>"
                    echo "Gardez-le à root seul sur l'hôte aussi. Il passe en clair sur vsock, qui ne quitte pas la machine."
                fi
                ;;
            *) echo "Usage : sudo katakomba vsock on [PORT] | off | status | restart on|off|secret [SECRET]" >&2; exit 2 ;;
        esac
        ;;

    uninstall|desinstaller)
        _need_root "$@"
        for PAQ in katakomba katakomba-headless; do
            if dpkg-query -W -f='${Status}' "$PAQ" 2>/dev/null \
                    | grep -q "install ok installed"; then
                echo "Installé par paquet — désinstallez avec :"
                echo "    sudo apt remove $PAQ    (garde vos réglages)"
                echo "    sudo apt purge  $PAQ    (efface tout)"
                exit 1
            fi
        done
        exec bash "$DAEMON_DIR/uninstall.sh" "${@:2}"
        ;;

    status)
        echo "╔══════════════════════════════════════════════════════╗"
        echo "║  Katakomba — État                                    ║"
        echo "╚══════════════════════════════════════════════════════╝"
        echo ""
        if systemctl is-active "$SERVICE" &>/dev/null; then
            SINCE=$(systemctl show "$SERVICE" \
                --property=ActiveEnterTimestamp --value 2>/dev/null \
                | sed 's/ [A-Z]*$//')
            echo "  Service    : actif  (depuis $SINCE)"
        else
            STATE=$(systemctl show "$SERVICE" --property=SubState --value 2>/dev/null)
            echo "  Service    : $STATE"
        fi
        if systemctl is-enabled "$SERVICE" &>/dev/null; then
            echo "  Boot auto  : activé"
        else
            echo "  Boot auto  : désactivé"
        fi
        echo ""
        # État précis via le socket du daemon ; repli sur pgrep si absent.
        DSTATUS=$(python3 -I - << 'PYEOF' 2>/dev/null
import json, socket
try:
    d = None
    for chemin in ("/run/katakomba.sock", "/run/katakomba-statut.sock"):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(1.5)
            s.connect(chemin)
            d = json.loads(s.makefile().readline())
            break
        except OSError:
            continue
    if d is None:
        raise OSError("statut illisible")
    tor = "actif (bootstrap OK)" if d["tor_ready"] else \
          ("bootstrap en cours" if d["tor_running"] else "inactif")
    if d["tunnel_up"]:
        up = d["tunnel_uptime"]
        vpn = (f"actif ({d['tunnel_iface']} UP, {d['provider']}, "
               f"{d['rx_kbs']:.0f} KB/s, depuis {up//3600}h{(up%3600)//60:02d})")
        if d.get("fallback"):
            vpn += f" — SECOURS, étape {d['stage_rank']}/{d['stage_count']}"
    else:
        vpn = "connexion en cours" if d["tor_ready"] else "en attente de Tor"
    print(f"  Tor        : {tor}")
    print(f"  VPN        : {vpn}")
    kbs = d.get("last_circuit_kbs", 0)
    if kbs:
        age = d.get("last_circuit_age", 0)
        quand = f"il y a {age//3600}h{(age%3600)//60:02d}" if age >= 3600 \
                else f"il y a {age//60} min" if age >= 60 else "à l'instant"
        passe = " (circuit précédent)" if d.get("last_circuit_past") else ""
        ms = d.get("last_circuit_ms", 0)
        latence = f", {ms} ms" if ms else ""
        print(f"  Circuit    : {kbs:.0f} KB/s (~{kbs*8/1000:.1f} Mbps){latence} "
              f"mesuré {quand}{passe}")
    elif d["tunnel_up"] and d.get("last_circuit_ms"):
        print(f"  Circuit    : {d['last_circuit_ms']} ms (débit non mesuré)")
    elif d["tunnel_up"]:
        print("  Circuit    : non mesuré")
    if d["lan_sharing"]:  print("  Partage LAN: actif")
    if d["ipv6_blocked"]: print("  IPv6       : bloqué")
    if d.get("kill_switch"): print("  Hors tunnel: bloqué")
    if d.get("incoming_return"): print("  Entrantes  : réponses hors tunnel (SSH joignable)")
except Exception:
    pass
PYEOF
)
        if [ -n "$DSTATUS" ]; then
            echo "$DSTATUS"
        else
            # Processus de ce programme uniquement (pas Tor Browser, pas un
            # autre VPN), reconnus à leur ligne de commande.
            TOR_PID=$(pgrep -f "^tor .*katakomba/tor(rc|_data)" | head -1)
            if [ -n "$TOR_PID" ]; then
                echo "  Tor        : actif  (PID $TOR_PID)"
            else
                echo "  Tor        : inactif"
            fi
            if pgrep -f -- "^openvpn .*katakomba(-vpn)?/auth" &>/dev/null \
                    || pgrep -f -- "(pont_wg\.py|katakomba/pont-wg) .*--ecoute 127\.0\.0\.1:51871" &>/dev/null; then
                if ip link show tun-katakomba up 2>/dev/null | grep -q .; then
                    echo "  VPN        : actif  (tun-katakomba UP)"
                else
                    echo "  VPN        : connexion en cours"
                fi
            else
                echo "  VPN        : inactif"
            fi
        fi
        if [ -f /etc/systemd/resolved.conf.d/katakomba-split.conf ]; then
            DNS_SERVER=$(grep '^DNS=' /etc/systemd/resolved.conf.d/katakomba-split.conf | cut -d= -f2)
            echo "  DNS split  : actif  (→ $DNS_SERVER)"
        else
            echo "  DNS split  : inactif"
        fi
        echo ""
        # Par le tunnel seulement (v4.9.0) : sans lui, la requête partait avec
        # l'adresse réelle dès que le blocage hors tunnel était désactivé.
        if ip link show tun-katakomba up 2>/dev/null | grep -q .; then
            IP=$(curl -s --max-time 6 --interface tun-katakomba https://api.ipify.org 2>/dev/null)
            echo "  IP publique: ${IP:-(inaccessible)}"
        else
            echo "  IP publique: (pas de tunnel, non demandée)"
        fi
        echo ""
        echo "── Derniers logs ────────────────────────────────────────"
        journalctl -u "$SERVICE" -n 15 --no-pager --output=short-precise 2>/dev/null \
            || echo "  (journalctl non disponible)"
        echo "────────────────────────────────────────────────────────"
        ;;

    doctor)
        # Diagnostic complet, en LECTURE SEULE et sans root : vérifie les
        # invariants qui doivent tenir quand la connexion est saine.
        # Code de sortie : 0 si aucun KO, 1 sinon, 2 si une reconnexion est en
        # cours (contrôles du tunnel reportés, rien de bloquant par ailleurs),
        # 3 si l'état du daemon n'est pas lisible par ce compte (ni membre de
        # katakomba ou katakomba-statut, ni root) : rien de cassé, mais rien
        # de vérifié non plus côté daemon.
        # --json : mêmes résultats pour l'interface graphique.  Textes dans la
        # langue de l'utilisateur (KATAKOMBA_LANGUE, sinon celle du système).
        python3 -I - "$DAEMON_DIR" "${@:2}" << 'PYEOF'
import datetime, importlib.util, json, os, socket, subprocess, sys, time

DAEMON_DIR = sys.argv[1] if len(sys.argv) > 1 else ""
JSON = "--json" in sys.argv[2:]
# Textes dans la langue de l'utilisateur (KATAKOMBA_LANGUE, sinon celle du
# système) ; en français si les traductions sont introuvables.
try:
    sys.path.insert(0, DAEMON_DIR)
    import i18n
    i18n.activer(os.environ.get("KATAKOMBA_LANGUE", ""))
    from i18n import _, ngettext, nombre
except Exception:
    _ = lambda s: s
    ngettext = lambda s, p, n: s if n == 1 else p
    nombre = lambda v, d=1: f"{v:.{d}f}"

OK, WARN, KO = "OK  ", "WARN", "KO  "
ATTENTE, REPORTE = "....", "--  "
NIVEAUX_JSON = {OK: "ok", WARN: "attention", KO: "erreur", ATTENTE: "attente",
                REPORTE: "reporte"}
# Une reconnexion voulue (nouveau circuit, relance du VPN) dure quelques
# secondes.  Au-delà de ce délai, un tunnel toujours absent est une panne,
# même si le daemon est encore en train d'essayer.
RECONNEXION_MAX = 120
ECHEANCE_ALERTE = 14     # jours avant la fin d'un abonnement
NON_VERIFIE = _("reporté — le tunnel se reconnecte")
en_cours = ""        # raison d'une reconnexion en cours ; vide sinon
non_verifie = False  # état du daemon illisible pour ce compte (droits)
resultats = []

def note(niveau, titre, detail=""):
    resultats.append((niveau, titre, detail))

def sh(*cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except Exception:
        return 1, ""

def duree(s):
    return _("{h} h {m:02d}").format(h=s // 3600, m=(s % 3600) // 60)

def publier(conclusion, code):
    """Résultats puis verdict : tableau lisible, ou JSON pour l'interface."""
    if JSON:
        print(json.dumps({"resultats": [{"niveau": NIVEAUX_JSON[n], "titre": t, "detail": d}
                                        for n, t, d in resultats],
                          "conclusion": conclusion, "code": code}, ensure_ascii=False))
        sys.exit(code)
    largeur = max(len(t) for _n, t, _d in resultats) + 2
    print()
    print("  ╔══════════════════════════════════════════════════════╗")
    print("  ║  " + _("Diagnostic Katakomba").ljust(52) + "║")
    print("  ╚══════════════════════════════════════════════════════╝")
    print()
    for niveau, titre, detail in resultats:
        print(f"  [{niveau}] {titre:{largeur}} {detail}")
    print()
    for ligne in conclusion:
        print(f"  {ligne}")
    print()
    sys.exit(code)

# ── 1. Service ────────────────────────────────────────────────────────────────
rc, _sortie = sh("systemctl", "is-active", "katakomba")
if rc != 0:
    note(KO, _("Service"), _("katakomba n'est pas actif — sudo katakomba start"))
    publier([_("Le service est arrêté : aucun autre contrôle n'a de sens.")], 1)
note(OK, _("Service"), _("actif"))

# ── 2. État du daemon ─────────────────────────────────────────────────────────
# Socket complet (groupe katakomba), sinon celui en lecture seule (groupe
# katakomba-statut, v3.12.0) : le même JSON.  Un refus de permission n'est
# pas une panne — le compte n'a simplement pas le droit de lire l'état.
st, refus, erreur = {}, False, None
for chemin in ("/run/katakomba.sock", "/run/katakomba-statut.sock"):
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3)
        s.connect(chemin)
        st = json.loads(s.makefile().readline())
        break
    except PermissionError:
        refus = True
    except FileNotFoundError as e:
        erreur = erreur or e
    except Exception as e:
        erreur = e
if not st and refus:
    non_verifie = True
    note(REPORTE, _("Socket de statut"),
         _("non vérifiable — réservé aux groupes katakomba et katakomba-statut "
           "(ou sudo)"))
elif not st:
    note(KO, _("Socket de statut"), _("injoignable ({erreur})").format(erreur=erreur))

if st:
    # Reconnexion voulue en cours ?  Décidé avant tout le reste : pendant
    # ces quelques secondes, Tor et le tunnel sont absents par construction.
    bas = st.get("tunnel_down_for", 0)
    raison = st.get("reconnect_reason", "")
    if not st.get("tunnel_up") and raison and bas < RECONNEXION_MAX:
        en_cours = _(raison)          # raisons du daemon : traduites (catalogue)
    note(OK, _("Version du daemon"), st["version"])
    if st.get("tor_ready"):
        note(OK, _("Tor"), _("bootstrap terminé"))
    elif en_cours:
        note(ATTENTE, _("Tor"), _("démarrage en cours"))
    else:
        note(KO, _("Tor"), _("pas prêt"))
    gere = st.get("wg_managed") or {}
    if (st.get("tunnel_up") and st.get("transport") == "wireguard"
            and gere.get("provider") == st.get("provider")):
        note(OK, _("Tunnel"), _("{iface} depuis {duree} ({fournisseur}, WireGuard géré, "
                                "compte {n}, clé du {date})").format(
            iface=st["tunnel_iface"], duree=duree(st["tunnel_uptime"]),
            fournisseur=st["provider"], n=gere.get("account", 0),
            date=datetime.date.fromtimestamp(gere.get("key_since", 0)).isoformat()))
    elif st.get("tunnel_up") and st.get("transport") == "wireguard":
        note(OK, _("Tunnel"), _("{iface} depuis {duree} ({fournisseur}, WireGuard, "
                                "fichier {n})").format(
            iface=st["tunnel_iface"], duree=duree(st["tunnel_uptime"]),
            fournisseur=st["provider"], n=st["account_index"] + 1))
    elif st.get("tunnel_up"):
        note(OK, _("Tunnel"), _("{iface} depuis {duree} ({fournisseur}, compte {n})").format(
            iface=st["tunnel_iface"], duree=duree(st["tunnel_uptime"]),
            fournisseur=st["provider"], n=st["account_index"] + 1))
    elif en_cours:
        note(ATTENTE, _("Tunnel"), _("reconnexion en cours depuis {s} s ({raison})").format(
            s=bas, raison=en_cours))
    else:
        depuis = _(" depuis {m} min {s:02d} s").format(m=bas // 60, s=bas % 60) if bas else ""
        cause = _(" — dernière cause : {raison}").format(raison=_(raison)) if raison else ""
        note(KO, _("Tunnel"), _("fermé{depuis}{cause}").format(depuis=depuis, cause=cause))
    secours = st.get("fallback") or {}
    if secours:
        raisons = {"module_missing": _("composant manquant"),
                   "accounts_full": _("comptes pleins"),
                   "api_unreachable": _("API injoignable"),
                   "captcha": _("captcha demandé par l'API"),
                   "subscription_expired": _("abonnement expiré"),
                   "accounts_refused": _("comptes refusés"),
                   "servers_silent": _("serveurs muets"),
                   "connection_lost": _("connexion instable"),
                   "config_refused": _("fichier de configuration refusé")}
        note(WARN, _("Mode secours"),
             _("étape {rang}/{total} depuis {duree} : {raison}").format(
                 rang=st.get("stage_rank", 0), total=st.get("stage_count", 0),
                 duree=duree(int(time.time()) - secours.get("since", int(time.time()))),
                 raison=raisons.get(secours.get("reason"), _("cause inconnue")))
             + (_(" — prochain essai dans {duree}").format(
                 duree=duree(max(0, secours["next_try"] - int(time.time()))))
                if secours.get("next_try") else ""))
    # Pont WireGuard → Tor (v4.18.0) : le compilé (paquet katakomba-pont)
    # quand il est installé, sinon pont_wg.py.
    pont = st.get("bridge", "")
    if pont == "compile":
        rc, version = sh("dpkg-query", "-W", "-f", "${Version}", "katakomba-pont")
        note(OK, _("Pont WireGuard"), _("compilé (katakomba-pont {version})").format(
            version=version.strip() if rc == 0 and version.strip() else "?"))
    elif pont:
        pourquoi = {
            "refuse": _("pont compilé refusé : droits ou nature du fichier"),
            "muet": _("le pont compilé n'a pas démarré"),
            "arret": _("le pont compilé s'est arrêté de lui-même"),
        }.get(st.get("bridge_fallback", ""))
        if pourquoi:
            note(WARN, _("Pont WireGuard"),
                 _("pont_wg.py — {raison} (voir le journal du service)").format(raison=pourquoi))
        else:
            note(OK, _("Pont WireGuard"), "pont_wg.py")
    for c in st.get("wg_accounts") or []:
        fin = c.get("expires", 0)
        titre = _("Compte {fournisseur}").format(fournisseur=c.get("provider", "?"))
        if not c.get("account"):
            # Un fournisseur de réserve jamais utilisé n'a pas de place : normal.
            if secours:
                note(WARN, titre, _("aucune place enregistrée pour ce PC"))
            continue
        qui = "•••• " + c.get("tail", "") + (f", {c['device']}" if c.get("device") else "")
        if not fin:
            note(OK, titre, _("{compte} — échéance relevée au prochain renouvellement").format(
                compte=qui))
            continue
        jours = (fin - int(time.time())) // 86400
        date = datetime.date.fromtimestamp(fin).isoformat()
        if jours < 0:
            note(KO, titre, _("{compte} — abonnement expiré le {date}").format(
                compte=qui, date=date))
        elif jours < ECHEANCE_ALERTE:
            note(WARN, titre, _("{compte} — expire le {date}, dans {n} j").format(
                compte=qui, date=date, n=jours))
        else:
            note(OK, titre, _("{compte} — expire le {date}").format(compte=qui, date=date))
    if st.get("wg_accounts") and importlib.util.find_spec("cryptography") is None:
        note(KO, _("WireGuard géré"), _("python3-cryptography manque : aucune clé ne "
                                        "peut être créée (sudo apt install "
                                        "python3-cryptography)"))
    kbs, age = st.get("last_circuit_kbs", 0), st.get("last_circuit_age", 0)
    ms = st.get("last_circuit_ms", 0)
    latence = _(", {ms} ms à l'ouverture d'une connexion").format(ms=ms) if ms else ""
    if kbs or ms:
        # Une seule mesure par démarrage (v4.4.1) : son âge n'annonce rien.
        mesure = (_("{kbs} Ko/s (~{mbps} Mb/s)").format(kbs=f"{kbs:.0f}",
                                                        mbps=nombre(kbs * 8 / 1000))
                  if kbs else _("débit non mesuré"))
        note(OK, _("Qualité du circuit"),
             _("{mesure}{latence}, mesuré il y a {age}").format(
                 mesure=mesure, latence=latence, age=duree(age))
             + (_(" — sur un circuit précédent") if st.get("last_circuit_past") else ""))
    elif st.get("tunnel_up") and st.get("circuit_pending", True):
        note(WARN, _("Qualité du circuit"), _("aucune mesure pour ce tunnel"))

    # Comptes écartés temporairement : ni une panne ni un état normal, une
    # information.  Un refus d'authentification ne distingue pas un mot de
    # passe invalide d'un quota de connexions simultanées atteint.
    quar = st.get("accounts_cooldown") or {}
    if quar:
        detail = ", ".join(_("compte {n} ({min} min)").format(n=n, min=s // 60)
                           for n, s in sorted(quar.items(), key=lambda kv: int(kv[0])))
        note(WARN, _("Comptes en quarantaine"), detail + _(" — essayés en dernier"))
    else:
        note(OK, _("Comptes"), _("aucun écarté"))

tun = st.get("tunnel_iface", "tun-katakomba")

# ── 3. Routage ────────────────────────────────────────────────────────────────
_rc, routes = sh("ip", "-4", "route", "show")
lignes = routes.splitlines()

defauts = [l for l in lignes if l.startswith("default")]
if not defauts:
    note(KO, _("Route par défaut"), _("absente"))
elif f"dev {tun}" in defauts[0]:
    note(KO, _("Route par défaut"),
         _("pointe sur {tun} — boucle de routage probable").format(tun=tun))
else:
    note(OK, _("Route par défaut"),
         _("{route} (hors tunnel)").format(route=defauts[0].split("proto")[0].strip()))

if "tor_guard_routes" in st:
    # Relais que le daemon a protégés, retrouvés dans la table de routage.
    # Compter toutes les routes /32 « via » prenait aussi les exclusions de
    # l'utilisateur (192.168.50.10/32…) pour des guards : faux OK possible.
    attendus = st["tor_guard_routes"]
    hors_tunnel = {l.split()[0] for l in lignes if " via " in l}
    guards = [ip for ip in attendus if ip in hors_tunnel]
    if guards:
        note(OK, _("Protection des guards Tor"),
             ngettext("{n}/{total} relais routé hors tunnel",
                      "{n}/{total} relais routés hors tunnel", len(guards)).format(
                 n=len(guards), total=len(attendus)))
    elif en_cours:
        # Posées à la montée du tunnel ; un redémarrage complet les retire.
        note(REPORTE, _("Protection des guards Tor"), NON_VERIFIE)
    else:
        note(KO, _("Protection des guards Tor"),
             _("aucun relais protégé dans la table de routage — Tor risque de "
               "joindre ses relais par le tunnel"))
else:
    # Daemon antérieur à la v3.7.0 : heuristique d'origine.
    guards = [l for l in lignes
              if l[:1].isdigit() and "/" not in l.split()[0] and " via " in l]
    if guards:
        note(OK, _("Protection des guards Tor"),
             ngettext("{n} route /32 hors tunnel", "{n} routes /32 hors tunnel",
                      len(guards)).format(n=len(guards)))
    else:
        note(KO, _("Protection des guards Tor"),
             _("aucune route /32 — Tor risque de joindre ses relais par le tunnel"))

redirect = [l for l in lignes if l.startswith(("0.0.0.0/1", "128.0.0.0/1"))]
if en_cours:
    note(REPORTE, _("Redirection du trafic"), NON_VERIFIE)
else:
    note(OK if len(redirect) == 2 else WARN, _("Redirection du trafic"),
         _("{n}/2 routes def1 présentes").format(n=len(redirect)))

# Piège scope-link : un réseau directement connecté ne doit jamais être
# supplanté par une route « via » de métrique 0.
_rc, liens = sh("ip", "-4", "route", "show", "scope", "link")
connectes = {l.split()[0] for l in liens.splitlines() if "/" in l.split()[0]}
detournes = [c for c in connectes
             if any(l.startswith(c + " ") and " via " in l for l in lignes)]
if detournes:
    note(KO, _("Réseaux locaux"),
         _("détourné(s) par une route via : {reseaux} — casse l'accès aux machines "
           "du segment").format(reseaux=", ".join(detournes)))
else:
    note(OK, _("Réseaux locaux"),
         ngettext("{n} réseau en accès direct", "{n} réseaux en accès direct",
                  len(connectes)).format(n=len(connectes)))

# systemd-networkd retire à son redémarrage (une mise à jour suffit) les routes
# et règles qu'il n'a pas posées.  Le daemon les repose (v3.12.1), mais le
# tunnel reste coupé jusqu'à 30 s.  Dernière valeur lue = celle qui s'applique.
if sh("systemctl", "is-active", "systemd-networkd")[0] == 0:
    _rc, conf = sh("systemd-analyze", "cat-config", "systemd/networkd.conf")
    valeurs = {}
    for l in conf.splitlines():
        l = l.strip()
        if "=" in l and not l.startswith(("#", ";", "[")):
            cle, _sep, val = l.partition("=")
            valeurs[cle.strip()] = val.strip().lower()
    actifs = [cle for cle in ("ManageForeignRoutes", "ManageForeignRoutingPolicyRules")
              if valeurs.get(cle, "yes") not in ("no", "false", "0", "off")]
    if actifs:
        note(WARN, _("systemd-networkd"),
             _("{reglages} actif : à chaque redémarrage de networkd, le tunnel est "
               "coupé jusqu'à 30 s — « =no » dans networkd.conf l'évite (README)").format(
                 reglages=", ".join(actifs)))
    else:
        note(OK, _("systemd-networkd"), _("ne retire pas les routes du tunnel"))

# ── 4. DNS ────────────────────────────────────────────────────────────────────
# Mode passerelle (v4.13.0) sans systemd-resolved : le DNS de cette machine
# n'est pas géré, celui des clients du partage passe par la passerelle.
dns_non_gere = bool(st.get("gateway_mode")) and sh(
    "systemctl", "is-active", "systemd-resolved")[0] != 0
rc, sortie = ((1, "") if dns_non_gere else sh("resolvectl", "status", tun))
attrs = {}
for ligne in sortie.splitlines():
    label, sep, val = ligne.partition(":")
    if sep:
        attrs[label.strip()] = val.strip()
# default-route : le format varie selon la version de systemd.  Le drapeau de
# « Protocols » est présent partout ; l'étiquette « Default Route » n'existe
# pas sur systemd 255.  None = format non reconnu, on ne conclut pas.
def etat_default_route(attrs):
    proto = attrs.get("Protocols", "")
    if "+DefaultRoute" in proto:
        return True
    if "-DefaultRoute" in proto:
        return False
    for label in ("Default Route", "DefaultRoute setting"):
        if label in attrs:
            return attrs[label].strip().lower() in ("yes", "true")
    return None

route_dns = etat_default_route(attrs)
manquants = []
if not attrs.get("DNS Servers"):
    manquants.append(_("serveur"))
if "~." not in attrs.get("DNS Domain", "").split():
    manquants.append(_("domaine ~."))
if route_dns is False:
    manquants.append("default-route")
if dns_non_gere:
    note(REPORTE, _("DNS du tunnel"),
         _("mode passerelle : DNS de cette machine non géré (sans systemd-resolved)"))
elif en_cours:
    note(REPORTE, _("DNS du tunnel"), NON_VERIFIE)
elif manquants:
    note(KO, _("DNS du tunnel"),
         _("incomplet ({manquants}) — risque de requêtes hors tunnel").format(
             manquants=", ".join(manquants)))
elif route_dns is None:
    note(WARN, _("DNS du tunnel"),
         _("{serveurs} · ~. — default-route non vérifiable (format resolvectl "
           "inconnu)").format(serveurs=attrs.get("DNS Servers", "?")))
else:
    note(OK, _("DNS du tunnel"), f"{attrs['DNS Servers']} · ~. · default-route")

if os.path.exists("/etc/systemd/resolved.conf.d/katakomba-split.conf"):
    note(OK, _("DNS split"), _("drop-in en place"))

# Où part réellement une requête publique ? Un résolveur local répond en
# ~0 ms, celui du tunnel en dizaines/centaines de ms.  Plus de requête de
# comparaison par la carte réseau (v4.9.0) : elle partait en clair chez le
# résolveur du FAI, à chaque diagnostic.
if not en_cours and not dns_non_gere:
    t0 = time.monotonic()
    sh("resolvectl", "query", "--cache=no", "wikipedia.org", timeout=20)
    lat_defaut = time.monotonic() - t0

if dns_non_gere:
    pass
elif en_cours:
    note(REPORTE, _("Chemin des requêtes DNS"), NON_VERIFIE)
elif lat_defaut < 0.02:
    note(WARN, _("Chemin des requêtes DNS"),
         _("trop rapide pour passer par Tor — vérifiez une éventuelle fuite"))
else:
    note(OK, _("Chemin des requêtes DNS"), f"{lat_defaut * 1000:.0f} ms")

# ── 5. IPv6 et blocage hors tunnel ────────────────────────────────────────────
# Connus du daemon seul : sans son état, rien à conclure (pas de faux WARN).
if not st:
    pass
elif st.get("ipv6_blocked"):
    note(OK, _("IPv6"), _("bloqué"))
elif st.get("kill_switch"):
    note(OK, _("IPv6"), _("bloqué hors tunnel"))
else:
    note(WARN, _("IPv6"), _("non bloqué (option désactivée dans les paramètres)"))
# Absent d'un daemon plus ancien : rien à vérifier.
if st.get("kill_switch"):
    note(OK, _("Blocage hors tunnel"),
         _("actif — seuls le tunnel, Tor et le réseau local sortent"))
elif st.get("kill_switch_config"):
    note(KO, _("Blocage hors tunnel"),
         _("activé dans les réglages mais inactif — cause dans le journal "
           "(katakomba logs)"))
elif "kill_switch_config" in st:
    note(WARN, _("Blocage hors tunnel"),
         _("désactivé — pendant une reconnexion, le trafic peut sortir à découvert"))
# Blocage permanent (v4.13.0) : posé au démarrage de la machine, avant le
# réseau.  Absent d'un daemon plus ancien.
if st.get("kill_switch_permanent"):
    if sh("systemctl", "is-enabled", "katakomba-blocage")[0] == 0:
        note(OK, _("Blocage permanent"),
             _("posé dès le démarrage de la machine, gardé à l'arrêt du service"))
    else:
        note(WARN, _("Blocage permanent"),
             _("activé, mais pas posé au démarrage de la machine — sudo katakomba "
               "blocage-permanent on"))
# Passerelle : partager le tunnel est sa raison d'être.
if st.get("gateway_mode"):
    if st.get("lan_sharing"):
        note(OK, _("Partage LAN"), _("actif — les clients sortent par le tunnel"))
    elif en_cours:
        note(REPORTE, _("Partage LAN"), NON_VERIFIE)
    elif st.get("tunnel_up"):
        note(KO, _("Partage LAN"),
             _("inactif en mode passerelle — cause dans le journal (katakomba logs), "
               "réglages : katakomba set"))
# Taille des segments TCP du partage (v4.15.0) : sans elle, DNS et ping
# passent, HTTPS se fige.  Absent d'un daemon plus ancien.
if st.get("lan_sharing") and "lan_mss" in st:
    if st["lan_mss"]:
        note(OK, _("Segments TCP du partage"),
             _("ramenés à {mss} octets, ce que le tunnel transporte").format(
                 mss=st["lan_mss"]))
    else:
        note(KO, _("Segments TCP du partage"),
             _("non réduits — les clients résolvent les noms mais leurs connexions "
               "HTTPS se figent (cause dans le journal)"))
# Ports d'écoute WireGuard : seul le pont (boucle locale) doit les joindre.
# Absent d'un daemon plus ancien : rien à vérifier.
if "wg_ports_closed" in st:
    if st["wg_ports_closed"]:
        note(OK, _("Ports WireGuard"), _("fermés au réseau — seul le pont les joint"))
    else:
        note(KO, _("Ports WireGuard"),
             _("ouverts au réseau — le fournisseur VPN pourrait détourner le "
               "tunnel hors de Tor (cause dans le journal)"))
# Rien de neuf n'entre par le tunnel.  Absent d'un daemon plus ancien.
if "tunnel_inbound_closed" in st:
    if st["tunnel_inbound_closed"]:
        note(OK, _("Entrées par le tunnel"),
             _("refusées — seules les réponses à ce que la machine a ouvert passent"))
    else:
        note(KO, _("Entrées par le tunnel"),
             _("non filtrées — le fournisseur VPN pourrait joindre les services de "
               "la machine (cause dans le journal)"))
# Réponses aux connexions entrantes (SSH, services) : par la carte réseau.
# Absent d'un daemon plus ancien : rien à vérifier.
if st.get("tunnel_up") and "incoming_return" in st:
    _rc, regles = sh("ip", "-4", "rule", "show")
    if st["incoming_return"] and "lookup 19265" in regles:
        note(OK, _("Connexions entrantes"),
             _("réponses par la carte réseau — SSH et services restent joignables"))
    else:
        note(KO, _("Connexions entrantes"),
             _("réponses envoyées dans le tunnel — une session SSH distante serait "
               "coupée (cause dans le journal)"))
# Tor sort par la carte réseau dès sa première connexion vers un relais.
# Absent d'un daemon plus ancien : rien à vérifier.
if st.get("tunnel_up") and "tor_outside_tunnel" in st:
    _rc, regles = sh("ip", "-4", "rule", "show")
    if st["tor_outside_tunnel"] and "uidrange" in regles:
        note(OK, _("Tor hors du tunnel"),
             _("ses connexions sortent toutes par la carte réseau"))
    else:
        note(WARN, _("Tor hors du tunnel"),
             _("relais protégés seulement toutes les 30 s (cause dans le journal)"))
# ── Connexions de Tor ──
# Les règles ci-dessus disent où Tor DEVRAIT sortir ; ses sockets disent où il
# est sorti.  L'adresse source est figée au connect() : une connexion ouverte
# pendant que les règles manquaient (daemon antérieur à la v4.4.2, règles
# retirées par networkd entre deux vérifications) garde l'adresse du tunnel.
# Elle passe dans le tunnel qui dépend de Tor, puis meurt avec lui quand il est
# refait ; les circuits qui l'empruntent calent jusqu'à ce que Tor l'abandonne.
# ss -e donne l'uid sans root.  Relais jamais affichés : la sortie de doctor
# finit dans des tickets, et les gardes d'un poste ne regardent personne.
if st.get("tunnel_up") and not en_cours:
    import ipaddress, pwd
    try:
        uid_tor = pwd.getpwnam("debian-tor").pw_uid      # daemon.core.TOR_USER
    except KeyError:
        uid_tor = None
    rc_ss, sockets = sh("ss", "-Htne", "state", "connected")
    _rc, adresses = sh("ip", "-o", "addr", "show")
    if uid_tor is not None and rc_ss == 0:
        iface_de = {}
        for l in adresses.splitlines():
            champs = l.split()
            if len(champs) > 3 and champs[2] in ("inet", "inet6"):
                try:
                    iface_de[ipaddress.ip_address(champs[3].split("/")[0])] = champs[1]
                except ValueError:
                    pass
        tunnels = {tun, "tun-katakomba", "tun-kksonde"}
        relais = par_tunnel = disparues = 0
        for l in sockets.splitlines():
            champs = l.split()
            if f"uid:{uid_tor}" not in champs or len(champs) < 5:
                continue
            hote = champs[3].rsplit(":", 1)[0].strip("[]").split("%")[0]
            try:
                locale = ipaddress.ip_address(hote)
            except ValueError:
                continue
            if getattr(locale, "ipv4_mapped", None):
                locale = locale.ipv4_mapped
            if locale.is_loopback:
                continue                 # clients SOCKS, port de contrôle
            relais += 1
            if locale not in iface_de:
                disparues += 1
            elif iface_de[locale] in tunnels:
                par_tunnel += 1
        if par_tunnel or disparues:
            causes = []
            if par_tunnel:
                causes.append(ngettext("{n} part du tunnel", "{n} partent du tunnel",
                                       par_tunnel).format(n=par_tunnel))
            if disparues:
                causes.append(ngettext("{n} d'une adresse disparue (tunnel précédent)",
                                       "{n} d'une adresse disparue (tunnel précédent)",
                                       disparues).format(n=disparues))
            note(KO, _("Connexions de Tor"),
                 ngettext("{total} connexion vers un relais", "{total} connexions vers des "
                          "relais", relais).format(total=relais) + " : "
                 + ", ".join(causes) + _(" — les circuits qui y passent calent"))
        elif relais:
            note(OK, _("Connexions de Tor"),
                 ngettext("{n} connexion vers un relais, par la carte réseau",
                          "{n} connexions vers des relais, toutes par la carte réseau",
                          relais).format(n=relais))
# ── Fin des connexions de Tor ──
# Une exclusion vers Internet est légitime (un service qui refuse Tor), mais
# elle doit rester visible : elle a pu être ajoutée hors de l'interface.
if st.get("public_exclusions"):
    note(WARN, _("Exclusions vers Internet"),
         _("{reseaux} — ce trafic sort hors du tunnel, avec votre adresse "
           "réelle").format(reseaux=", ".join(st["public_exclusions"])))

# ── 6. Connectivité réelle à travers le tunnel ────────────────────────────────
if en_cours:
    rc, ip = 1, ""
else:
    rc, ip = sh("curl", "-s", "--max-time", "20", "--interface", tun,
                "https://api.ipify.org", timeout=25)
ip = ip.strip()
if en_cours:
    note(REPORTE, _("Sortie Internet"), NON_VERIFIE)
elif rc == 0 and ip:
    import ipaddress
    try:
        # is_private couvre tout 172.16.0.0/12, pas seulement 172.16.x.
        prive = not ipaddress.ip_address(ip).is_global
    except ValueError:
        prive = True
    note(KO if prive else OK, _("Sortie Internet"),
         _("IP publique {ip}").format(ip=ip)
         + (_(" — adresse privée, sortie anormale") if prive else ""))
else:
    note(KO, _("Sortie Internet"), _("aucune réponse via {tun}").format(tun=tun))

# ── Verdict ───────────────────────────────────────────────────────────────────
n_ko = sum(1 for n, _t, _d in resultats if n == KO)
n_warn = sum(1 for n, _t, _d in resultats if n == WARN)
conclusion = []
if en_cours:
    # Surtout pas « restart » ici : il interromprait la reconnexion en cours
    # et repartirait de zéro.
    conclusion.append(_("Reconnexion en cours ({raison}) : les contrôles du tunnel "
                        "sont reportés.").format(raison=en_cours))
    conclusion.append(_("C'est normal et passager : relancez le diagnostic dans 30 s."))
    if n_ko:
        conclusion.append(ngettext("{n} autre problème bloquant ci-dessus, à revoir ensuite.",
                                   "{n} autres problèmes bloquants ci-dessus, à revoir ensuite.",
                                   n_ko).format(n=n_ko))
elif n_ko:
    conclusion.append(ngettext("{n} problème bloquant", "{n} problèmes bloquants",
                               n_ko).format(n=n_ko) + ", "
                      + ngettext("{n} avertissement.", "{n} avertissements.",
                                 n_warn).format(n=n_warn))
    conclusion.append(_("Piste : sudo katakomba restart (3 s de coupure), puis "
                        "relancez ce diagnostic."))
elif n_warn:
    conclusion.append(ngettext("Aucun problème bloquant, {n} avertissement à surveiller.",
                               "Aucun problème bloquant, {n} avertissements à surveiller.",
                               n_warn).format(n=n_warn))
elif non_verifie:
    conclusion.append(_("Aucun problème vu, mais l'état du daemon (Tor, tunnel, blocage "
                        "hors tunnel) n'est pas lisible par ce compte."))
    conclusion.append(_("Supervision : sudo katakomba autoriser <compte> --statut "
                        "(lecture seule), ou lancez avec sudo."))
else:
    conclusion.append(_("Tout est conforme."))
publier(conclusion, 1 if n_ko else (2 if en_cours else (3 if non_verifie else 0)))
PYEOF
        ;;

    logs)
        N="${2:-60}"
        journalctl -u "$SERVICE" -n "$N" --no-pager
        ;;

    follow)
        echo "Suivi des logs en temps réel (Ctrl+C pour quitter) …"
        journalctl -u "$SERVICE" -f
        ;;

    ip)
        # Par le tunnel seulement (v4.9.0), comme « status ».
        if ! ip link show tun-katakomba up 2>/dev/null | grep -q .; then
            echo "Pas de tunnel : IP non demandée (elle partirait hors Tor)."
            exit 1
        fi
        IP=$(curl -s --max-time 8 --interface tun-katakomba https://api.ipify.org 2>/dev/null)
        if [ -n "$IP" ]; then echo "$IP"; else echo "Impossible de récupérer l'IP."; fi
        ;;

    provider|fournisseur|account|compte|exclude|exclusion|set|reglage|backup|sauvegarde)
        # Configuration sans interface graphique (serveur) : console.py,
        # mêmes contrôles que l'interface.  Root ou groupe katakomba.
        exec python3 -B "$DAEMON_DIR/console.py" "$@"
        ;;

    help|--help|-h|aide|*)
        # Aide traduite (langue du système), tenue à jour dans console.py.
        python3 -B "$DAEMON_DIR/console.py" help
        # Commande inconnue : code 2, comme toute erreur d'usage.
        case "${1:-help}" in help|--help|-h|aide) ;; *) exit 2 ;; esac
        ;;
esac
