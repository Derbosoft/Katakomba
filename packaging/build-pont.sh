#!/usr/bin/env bash
# Construit les paquets du pont compilé, dans un conteneur figé :
#
#     bash packaging/build-pont.sh
#     → dist/katakomba-pont_<version>_amd64.deb
#     → dist/katakomba-pont_<version>_arm64.deb   (Raspberry Pi 4 et 5…)
#
# Il faut podman (sudo apt install podman) ; pas de Rust sur le poste, pas
# de droits root.  Deux temps :
#
#  1. l'image de construction (pont/conteneur) : ubuntu:24.04 figée par
#     empreinte, paquets d'Ubuntu à une date fixe, Rust et crates figés par
#     empreintes.  Seule étape avec réseau ; refaite seulement quand ce qui
#     la définit change (étiquette = empreinte de ces fichiers) ;
#  2. compilation et paquet dans cette image, SANS réseau (--network=none),
#     dépôt en lecture seule.
#
# Les deux architectures sortent du même conteneur amd64, sans émulation.
# Reproductible : le même commit donne, ici comme en CI, le même .deb à
# l'octet près.  Les versions publiées sont construites par la CI
# (.github/workflows/publication.yml) ; chacun peut les reconstruire et
# comparer (README, « Vérifier un téléchargement »).
set -euo pipefail
umask 022

RACINE="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(python3 -B -c "import sys; sys.path.insert(0, '$RACINE'); from constants import VERSION; print(VERSION)")"
MAINTAINER="${DEB_MAINTAINER:-Derbo <200386924+Derbosoft@users.noreply.github.com>}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || echo 0)}"
export VERSION MAINTAINER SOURCE_DATE_EPOCH
CERTIFICATS=/etc/ssl/certs/ca-certificates.crt

if ! command -v podman >/dev/null; then
    echo "podman introuvable : sudo apt install podman" >&2
    exit 1
fi
if [ "$(uname -m)" != x86_64 ]; then
    echo "Le pont se compile sur un PC amd64, pour arm64 aussi (machine : $(uname -m))." >&2
    exit 1
fi

# ── 1. Image de construction ──
CONTEXTE="$(mktemp -d)"
trap 'rm -rf "$CONTEXTE"' EXIT
cp "$RACINE/pont/conteneur/Dockerfile" "$RACINE/pont/conteneur/preparer.sh" \
   "$RACINE/pont/rust-toolchain.toml" "$RACINE/pont/Cargo.toml" "$RACINE/pont/Cargo.lock" \
   "$CONTEXTE/"
EMPREINTE="$(cd "$CONTEXTE" && cat Dockerfile preparer.sh rust-toolchain.toml Cargo.toml Cargo.lock \
             | sha256sum | cut -c1-16)"
IMAGE="localhost/katakomba-pont-construction:$EMPREINTE"
if ! podman image exists "$IMAGE"; then
    if [ ! -s "$CERTIFICATS" ]; then
        echo "$CERTIFICATS absent : paquet ca-certificates." >&2
        exit 1
    fi
    podman build --platform linux/amd64 --pull=missing \
        -v "$CERTIFICATS:/etc/ssl/certs/ca-certificates.crt:ro" \
        -t "$IMAGE" "$CONTEXTE"
fi

# ── 2. Compilation et paquet, sans réseau ──
mkdir -p "$RACINE/dist"
podman run --rm --platform linux/amd64 --pull=never --network=none \
    -e VERSION -e MAINTAINER -e SOURCE_DATE_EPOCH \
    -v "$RACINE:/src:ro" -v "$RACINE/dist:/sortie" \
    "$IMAGE" bash /src/pont/conteneur/construire.sh
echo "Pont compilé     : sudo apt install ./dist/katakomba-pont_${VERSION}_amd64.deb   (ou _arm64)"
