"""
Utilitaires communs aux tests : daemon factice et interception des commandes.

Principe de sûreté : AUCUN test ne doit exécuter de commande réelle.  Toutes
les fonctions qui touchent au système (iptables, ip, resolvectl, systemctl,
curl, openvpn, wg, tor) passent par `_run` ou `subprocess`, tous deux remplacés
par les enregistreurs ci-dessous.  Un test qui oublierait de les remplacer
serait détecté par `tests/test_safety.py`.
"""

import atexit
import contextlib
import io
import shutil
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from constants import DEFAULT_CONFIG          # noqa: E402
from daemon import Daemon                     # noqa: E402

# Modules daemon qui importent `_run` depuis .core : chacun garde SA propre
# référence, il faut donc les remplacer un par un (patcher core ne suffit pas).
import daemon.core      as m_core             # noqa: E402
import daemon.dns       as m_dns              # noqa: E402
import daemon.firewall  as m_firewall         # noqa: E402
import daemon.gestion_wg as m_gestion_wg      # noqa: E402
import daemon.network   as m_network          # noqa: E402
import daemon.openvpn   as m_openvpn          # noqa: E402
import daemon.session   as m_session          # noqa: E402
import daemon.tor       as m_tor              # noqa: E402
import daemon.watchdog  as m_watchdog         # noqa: E402
import daemon.wireguard as m_wireguard        # noqa: E402

RUN_MODULES = (m_core, m_dns, m_firewall, m_gestion_wg, m_network, m_openvpn,
               m_session, m_tor, m_watchdog, m_wireguard)

# ── Bac à sable des fichiers du daemon ───────────────────────────────────────
# Sur une machine déployée, /run/katakomba et /var/lib/katakomba
# existent et appartiennent à root.  Un test qui y accéderait échouerait sans
# root (constaté : PermissionError sur dnsmasq.pid) — et, lancé en root,
# modifierait les fichiers de production.  Tous ces chemins sont donc
# redirigés, pour toute la suite, vers un répertoire temporaire.  Un test qui
# patche lui-même un chemin reste libre de le faire.
_BAC_A_SABLE = Path(tempfile.mkdtemp(prefix="katakomba-tests-"))
atexit.register(shutil.rmtree, _BAC_A_SABLE, True)
_RUN, _STATE = _BAC_A_SABLE / "run", _BAC_A_SABLE / "state"
_REDIRECTIONS = {
    "RUN_DIR":            _RUN,
    "STATE_DIR":          _STATE,
    "AUTH_TMP":           _RUN / "auth.tmp",
    "OVPN_RUN":           _RUN / "openvpn.conf",
    # Sous /etc/wireguard en production : les tests ne doivent jamais y écrire.
    "WG_CONF_RUN":        _RUN / "wg.conf",
    "TORRC_RUN":          _RUN / "torrc",
    "LAN_DNSMASQ_PID":    _RUN / "dnsmasq.pid",
    "TOR_ROUTES_FILE":    _STATE / "tor-routes.txt",
    "REPRISES_FILE":      _STATE / "reprises.json",
    "CIRCUITS_FILE":      _STATE / "circuits.json",
    # WireGuard géré : identité de la machine (ses fichiers vont sous STATE_DIR).
    "MACHINE_ID":         _BAC_A_SABLE / "machine-id",
    "TOR_DATA_DIR":       _STATE / "tor_data",
    "TOR_COOKIE":         _STATE / "tor_data" / "control_auth_cookie",
    "LEGACY_TOR_DATA":    _BAC_A_SABLE / "etc" / "tor_data",
    "LEGACY_DNSMASQ_PID": _BAC_A_SABLE / "etc" / "tor-vpn-dnsmasq.pid",
    # Réglage noyau : lancés en root, les tests l'auraient modifié pour de bon.
    "SRC_VALID_MARK":     _BAC_A_SABLE / "src_valid_mark",
    # Réglages de l'administrateur et script de réservation (v4.13.0).
    "BLOCAGE_PERMANENT":  _STATE / "blocage-permanent",
    "MODE_PASSERELLE":    _STATE / "passerelle",
    "HOOK_RESERVATION":   _BAC_A_SABLE / "hooks" / "reserver-compte",
    # Pont compilé (v4.18.0) : celui de la machine ne doit pas être lancé.
    "PONT_BINAIRE":       _BAC_A_SABLE / "libexec" / "pont-wg",
}
for _m in RUN_MODULES:
    for _nom, _chemin in _REDIRECTIONS.items():
        if hasattr(_m, _nom):
            setattr(_m, _nom, _chemin)
# Sockets de statut : sur une machine installée, le groupe katakomba-statut
# existe et le daemon ouvrirait /run/katakomba-statut.sock pour de bon.
import daemon.status as _m_status             # noqa: E402
_m_status.STATUS_SOCKET = _BAC_A_SABLE / "katakomba.sock"
_m_status.STATUS_SOCKET_LECTURE = _BAC_A_SABLE / "katakomba-statut.sock"


class Result:
    """Imite subprocess.CompletedProcess pour les deux conventions d'accès :
    `.stdout` en bytes (via _run) comme en str (via subprocess.run(text=True))."""

    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        self.returncode = returncode
        self._out = stdout.encode() if isinstance(stdout, str) else stdout
        self._err = stderr.encode() if isinstance(stderr, str) else stderr
        self.text = False

    @property
    def stdout(self):
        return self._out.decode() if self.text else self._out

    @property
    def stderr(self):
        return self._err.decode() if self.text else self._err


class Recorder:
    """Remplaçant de `_run` : enregistre chaque commande, répond selon un script.

    `responses` associe une sous-chaîne de la commande à `(returncode, stdout)`.
    La première correspondance gagne ; sinon `default` s'applique.
    """

    def __init__(self, responses=None, default=(0, b"")):
        self.calls = []
        self.responses = list((responses or {}).items())
        self.default = default

    def __call__(self, *cmd, **kwargs):
        argv = list(cmd[0]) if len(cmd) == 1 and isinstance(cmd[0], (list, tuple)) else list(cmd)
        line = " ".join(str(c) for c in argv)
        self.calls.append(line)
        # iptables-restore : chaque ligne remise à son entrée est notée comme
        # la commande iptables équivalente (« iptables -A CHAÎNE … »), et un
        # motif de réponse qui y correspond fait échouer le tout — comme le
        # vrai, qui ne pose rien si une seule règle est refusée.
        entree = kwargs.get("entree")
        if entree and str(argv[0]).endswith("-restore"):
            outil = str(argv[0])[:-len("-restore")]
            lignes = [f"{outil} {l}" for l in entree.decode().splitlines()]
            self.calls += lignes
            line = "\n".join([line, *lignes])
        for pattern, (rc, out) in self.responses:
            if pattern in line:
                r = Result(rc, out)
                r.text = bool(kwargs.get("text"))
                return r
        r = Result(*self.default)
        r.text = bool(kwargs.get("text"))
        return r

    # ── Assertions de lecture ────────────────────────────────────────────────

    def matching(self, *needles):
        """Commandes contenant TOUTES les sous-chaînes données."""
        return [c for c in self.calls if all(n in c for n in needles)]

    def count(self, *needles):
        return len(self.matching(*needles))

    def ran(self, *needles):
        return self.count(*needles) > 0

    def dump(self):
        return "\n".join(f"  {c}" for c in self.calls)


@contextlib.contextmanager
def patched_run(recorder, modules=RUN_MODULES):
    """Remplace `_run` dans tous les modules daemon le temps du bloc."""
    saved = [(m, getattr(m, "_run", None)) for m in modules]
    for m in modules:
        if hasattr(m, "_run"):
            m._run = recorder
    try:
        yield recorder
    finally:
        for m, old in saved:
            if old is not None:
                m._run = old


@contextlib.contextmanager
def patched_subprocess(module, recorder, popen=None):
    """Remplace `subprocess` dans un module par un faux minimal."""
    saved = module.subprocess
    module.subprocess = types.SimpleNamespace(
        run=recorder,
        Popen=popen or (lambda *a, **k: FakeProc("")),
        PIPE=-1, STDOUT=-2, DEVNULL=-3,
        TimeoutExpired=saved.TimeoutExpired,
        CalledProcessError=saved.CalledProcessError,
    )
    try:
        yield recorder
    finally:
        module.subprocess = saved


@contextlib.contextmanager
def fausse_horloge(lire, *modules):
    """Remplace horloge() (durées et délais, v5.0.1) par `lire`."""
    saved = [(m, m.horloge) for m in modules]
    for m in modules:
        m.horloge = lire
    try:
        yield
    finally:
        for m, old in saved:
            m.horloge = old


@contextlib.contextmanager
def no_sleep(*modules):
    """Neutralise time.sleep sans toucher à time.time."""
    saved = []
    for m in modules:
        if not hasattr(m, "time"):
            continue
        saved.append((m, m.time))
        m.time = types.SimpleNamespace(sleep=lambda s: None,
                                       time=saved[-1][1].time,
                                       monotonic=saved[-1][1].monotonic)
    try:
        yield
    finally:
        for m, old in saved:
            m.time = old


class FakeProc:
    """Faux processus : sortie scriptée, terminaison observable."""

    def __init__(self, output="", returncode=0):
        self.stdout = io.StringIO(output)
        self._rc = returncode
        self.terminated = False
        self.killed = False
        self.pid = 4242

    def poll(self):
        return self._rc

    def wait(self, timeout=None):
        return self._rc

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True


class FakeDaemon(Daemon):
    """Daemon réel (tous les mixins), mais sans accès disque ni journal stdout.

    On instancie la vraie classe pour tester le vrai code — seuls la lecture
    de configuration et la journalisation sont détournées.
    """

    def __init__(self, config=None, **state):
        self.logs = []                       # avant super() : _load_config loggue
        self._cfg_override = {**DEFAULT_CONFIG, **(config or {})}
        super().__init__()
        for k, v in state.items():
            setattr(self, k, v)

    def _load_config(self):
        return dict(self._cfg_override)

    def _log(self, msg, level="INFO"):
        self.logs.append((level.strip(), str(msg)))

    def _measure_tunnel_latency(self, iface="", still_valid=None):
        """Jamais de vraie connexion depuis la suite : « non mesurée ».  Un
        test de la latence remplace cette méthode, ou appelle celle du mixin
        (SessionMixin._measure_tunnel_latency) avec un socket simulé."""
        return -1.0

    # ── Assertions de lecture ────────────────────────────────────────────────

    def logged(self, needle, level=None):
        return [(l, m) for l, m in self.logs
                if needle in m and (level is None or l == level)]

    def has_log(self, needle, level=None):
        return bool(self.logged(needle, level))

    def log_dump(self):
        return "\n".join(f"  [{l}] {m}" for l, m in self.logs)


def provider(name, n_accounts=1, ovpn="/dev/null", obfuscate=True):
    """Fabrique une entrée `providers` valide."""
    import base64
    enc = (lambda s: base64.b64encode(s.encode()).decode()) if obfuscate else (lambda s: s)
    return {
        "name": name,
        "ovpn_file": ovpn,
        "accounts": [{"u": enc(f"user{i}"), "p": enc(f"pass{i}")}
                     for i in range(n_accounts)],
    }


def provider_wg(name, n_confs=1, ovpn="", n_accounts=0):
    """Fournisseur WireGuard : un .conf par entrée ; OpenVPN en plus si
    `ovpn` et `n_accounts` sont donnés."""
    p = provider(name, n_accounts, ovpn) if (ovpn or n_accounts) else {"name": name}
    p["wireguard"] = [{"conf": f"providers/{name}/serveur{i}.conf"}
                      for i in range(n_confs)]
    return p
