#!/usr/bin/env bash
# Met à jour l'image de base de chaque distribution (distributions/*.pkrvars.hcl) :
# adresse d'une image DATÉE et son empreinte, écrites dans le dépôt.  Packer
# vérifie ensuite l'image téléchargée contre cette empreinte.  La confiance se
# décide donc ici, une fois, et se relit dans git, comme les actions GitHub
# épinglées par empreinte.
#
#  - Ubuntu : liste SHA256SUMS signée.  Signature vérifiée par gpgv avec la clé
#    du dépôt (cles/ubuntu-cloudimage.gpg, exportée du paquet ubuntu-keyring),
#    puis l'empreinte de la clé qui a signé est comparée à celle attendue.
#  - Debian : ses images cloud ne publient pas de liste signée.  SHA512SUMS est
#    lu en HTTPS sur cloud.debian.org, sa seule source.
#
# Image retenue : la plus récente publiée depuis au moins DELAI jours (7 par
# défaut, comme Dependabot).  La construction met ensuite le système à jour
# par apt, dont les paquets sont signés : une base de quelques semaines ne
# laisse rien d'ancien dans l'image.
#
#   bash packer/actualiser-images.sh                # les trois distributions
#   bash packer/actualiser-images.sh ubuntu2404     # une seule
#   DELAI=0 bash packer/actualiser-images.sh        # la toute dernière
#
# Les anciennes images datées finissent par disparaître des serveurs : une
# construction qui échoue sur une erreur 404 demande de relancer ce script.
set -euo pipefail

ICI="$(cd "$(dirname "$0")" && pwd)"
DELAI="${DELAI:-7}"
CLE_UBUNTU="$ICI/cles/ubuntu-cloudimage.gpg"
EMPREINTE_UBUNTU=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81   # UEC Image Automatic Signing Key

for outil in curl gpgv awk date; do
    command -v "$outil" >/dev/null || { echo "$outil manque." >&2; exit 1; }
done
[[ "$DELAI" =~ ^[0-9]+$ ]] || { echo "DELAI : nombre de jours attendu." >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
LIMITE="$(date -u -d "-$DELAI days" +%Y%m%d)"

echec() { echo "$1 : $2" >&2; exit 1; }
telecharger() { curl -fsS --proto '=https' --tlsv1.2 -o "$2" "$1"; }

# Dossier daté le plus récent qui n'est pas plus jeune que LIMITE.
# $1 = index du serveur, $2 = motif du nom de dossier (date en 8 chiffres).
choisir() {
    local d date
    telecharger "$1" "$TMP/index"
    { grep -oE "href=\"$2/\"" "$TMP/index" || true; } \
        | sed -E 's/^href="(.*)\/"$/\1/' | sort -u \
        | while read -r d; do
              date="$(grep -oE '[0-9]{8}' <<< "$d" | head -n 1)"
              if [ "$date" -le "$LIMITE" ]; then echo "$d"; fi
          done \
        | tail -n 1
}

# Écrit l'adresse et l'empreinte dans distributions/<nom>.pkrvars.hcl.
ecrire() {
    local f="$ICI/distributions/$1.pkrvars.hcl"
    sed -i -E -e "s|^image_source_url( *)= .*|image_source_url\\1= \"$2\"|" \
              -e "s|^image_source_checksum( *)= .*|image_source_checksum\\1= \"$3\"|" "$f"
    if ! grep -qF "\"$2\"" "$f" || ! grep -qF "\"$3\"" "$f"; then
        echec "$1" "lignes image_source_url / image_source_checksum introuvables dans $f"
    fi
    echo "$1 : $2"
}

debian() {   # $1 nom, $2 version (trixie), $3 début du nom de l'image
    local base="https://cloud.debian.org/images/cloud/$2/" d h f
    d="$(choisir "$base" '20[0-9]{6}-[0-9]+')"
    [ -n "$d" ] || echec "$1" "aucune image publiée depuis $DELAI jours ou plus"
    f="$3-$d.qcow2"   # dans un dossier daté, le nom de l'image porte la date
    telecharger "$base$d/SHA512SUMS" "$TMP/sommes"
    h="$(awk -v f="$f" '$2 == f {print $1}' "$TMP/sommes")"
    [[ "$h" =~ ^[0-9a-f]{128}$ ]] || echec "$1" "$f absent de $base$d/SHA512SUMS"
    ecrire "$1" "$base$d/$f" "sha512:$h"
}

ubuntu() {   # $1 nom, $2 nom de code (noble), $3 fichier image
    local base="https://cloud-images.ubuntu.com/minimal/releases/$2/" d h
    d="$(choisir "$base" 'release-20[0-9]{6}')"
    [ -n "$d" ] || echec "$1" "aucune image publiée depuis $DELAI jours ou plus"
    telecharger "$base$d/SHA256SUMS" "$TMP/sommes"
    telecharger "$base$d/SHA256SUMS.gpg" "$TMP/sommes.gpg"
    if ! gpgv --status-fd 3 --keyring "$CLE_UBUNTU" "$TMP/sommes.gpg" "$TMP/sommes" \
            3>"$TMP/etat" 2>/dev/null \
       || ! grep -q "^\[GNUPG:\] VALIDSIG $EMPREINTE_UBUNTU " "$TMP/etat"; then
        echec "$1" "signature de $base$d/SHA256SUMS invalide"
    fi
    h="$(awk -v f="*$3" '$2 == f {print $1}' "$TMP/sommes")"
    [[ "$h" =~ ^[0-9a-f]{64}$ ]] || echec "$1" "$3 absent de $base$d/SHA256SUMS"
    ecrire "$1" "$base$d/$3" "sha256:$h"
}

CIBLES=("$@")
[ ${#CIBLES[@]} -gt 0 ] || CIBLES=(debian13 ubuntu2404 ubuntu2604)
for c in "${CIBLES[@]}"; do
    case "$c" in
        debian13)   debian debian13   trixie   debian-13-genericcloud-amd64 ;;
        ubuntu2404) ubuntu ubuntu2404 noble    ubuntu-24.04-minimal-cloudimg-amd64.img ;;
        ubuntu2604) ubuntu ubuntu2604 resolute ubuntu-26.04-minimal-cloudimg-amd64.img ;;
        *) echo "distribution inconnue : $c (debian13, ubuntu2404, ubuntu2604)" >&2; exit 2 ;;
    esac
done
