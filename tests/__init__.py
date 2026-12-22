"""Exécuté avant tout module de test : la configuration réelle de la machine
est hors d'atteinte.  Le daemon et l'interface mettent de côté (« .bad ») un
config.json illisible ; un test qui oubliait de rediriger ce chemin, ou dont un
thread survivait à la redirection, déplaçait celui de l'utilisateur."""

import atexit
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import constants                                                   # noqa: E402

CONFIG_REELLE = Path("/etc/katakomba")
_ETC = Path(tempfile.mkdtemp(prefix="katakomba-etc-"))
atexit.register(shutil.rmtree, _ETC, True)
constants.CONFIG_DIR = _ETC
constants.CONFIG_FILE = _ETC / "config.json"
constants.TORRC_FILE = _ETC / "torrc"
