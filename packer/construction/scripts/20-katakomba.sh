#!/usr/bin/env bash
# Dans la VM, en root : installe Katakomba sans interface, par le paquet.
# Le postinst appelle install.sh en mode paquet : même procédure que sur une
# machine installée à la main (README, « Serveur sans écran » et
# « Passerelle (machine virtuelle) »).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

DEB=/tmp/katakomba-headless.deb

if [ "${MODE:-serveur}" = passerelle ]; then
    # Retenu d'une mise à jour à l'autre (/var/lib/katakomba/passerelle).
    export KATAKOMBA_PASSERELLE=1
else
    export KATAKOMBA_PASSERELLE=0
fi

# Sans les recommandations de tor et openvpn (torsocks, easy-rsa, cartes à
# puce…), qui reviendraient après l'allègement de 15-allegement.sh — sauf
# tor-geoipdb : Tor en a besoin pour exclure des pays de sortie
# (ExcludeExitNodes {xx}, réglable dans l'interface).
apt-get install -y --no-install-recommends "$DEB" tor-geoipdb
rm -f "$DEB"

# Le service est activé au démarrage par install.sh.  Sans fournisseur, il
# sort en 78 et n'est pas relancé : l'image démarre donc proprement tant que
# l'amorçage (cloud-init) n'a rien déposé.
systemctl stop katakomba.service 2>/dev/null || true
