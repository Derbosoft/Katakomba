#!/usr/bin/env bash
# Sur la MACHINE DE CONSTRUCTION (provisionneur shell-local), pas dans la VM :
# construit katakomba-headless_<version>_all.deb depuis ce dépôt, par la même
# procédure que les versions publiées (packaging/build-deb.sh, reproductible),
# et le copie en DEB_SORTIE pour le provisionneur suivant.
#
# KATAKOMBA_DEB non vide : un paquet est fourni (-var katakomba_deb=…), rien
# à construire.
set -euo pipefail

if [ -n "${KATAKOMBA_DEB:-}" ]; then
    if [ ! -f "$KATAKOMBA_DEB" ]; then
        echo "katakomba_deb : fichier introuvable : $KATAKOMBA_DEB" >&2
        exit 1
    fi
    echo "Paquet fourni : $KATAKOMBA_DEB"
    exit 0
fi

: "${DEB_SORTIE:?DEB_SORTIE non défini}"
RACINE="$(cd "$(dirname "$0")/../../.." && pwd)"

for outil in python3 dpkg-deb git; do
    if ! command -v "$outil" >/dev/null; then
        echo "$outil manque pour construire le paquet (ou passez -var katakomba_deb=…)." >&2
        exit 1
    fi
done

VERSION="$(python3 -B -c "import sys; sys.path.insert(0, sys.argv[1]); from constants import VERSION; print(VERSION)" "$RACINE")"
bash "$RACINE/packaging/build-deb.sh"

mkdir -p "$(dirname "$DEB_SORTIE")"
cp "$RACINE/dist/katakomba-headless_${VERSION}_all.deb" "$DEB_SORTIE"
echo "Paquet construit : $DEB_SORTIE (version $VERSION)"
