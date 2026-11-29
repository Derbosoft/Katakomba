#!/usr/bin/env bash
# Fabrique le user-data cloud-init d'une instance à partir d'un dossier local
# qui a la forme de /etc/katakomba-amorcage (voir packer/README.md, « The bootstrap
# directory ») : chaque fichier devient une entrée write_files, encodée en
# base64 (un .ovpn ou une clé passe tel quel, sans souci d'indentation YAML),
# en 0600 root.
#
#   bash fabriquer-user-data.sh -k ~/.ssh/id_ed25519.pub -n kk-1 mon-amorcage/ > user-data
#
#   -k FICHIER   clé(s) SSH publique(s) autorisée(s) pour l'utilisateur par
#                défaut de l'image (debian, ubuntu) ; répétable
#   -n NOM       nom d'hôte de l'instance (facultatif)
#
# Le network-config (deux cartes d'une passerelle, adresse fixe…) reste un
# fichier à part, donné à l'outil qui crée l'instance.
#
# Le résultat contient vos identifiants : ne le committez pas, supprimez-le
# (et l'ISO qui le porte) une fois l'instance créée.
set -euo pipefail

usage() { sed -n '2,18p' "$0" >&2; exit 2; }

CLES=()
NOM=""
while getopts "k:n:h" opt; do
    case "$opt" in
        k) CLES+=("$OPTARG") ;;
        n) NOM="$OPTARG" ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ $# = 1 ] || usage
SRC="${1%/}"
[ -d "$SRC" ] || { echo "$SRC : dossier introuvable." >&2; exit 1; }

# Chaîne YAML entre apostrophes (l'apostrophe se double).
yaml() { printf "'%s'" "${1//\'/\'\'}"; }

echo "#cloud-config"
echo "# Fabriqué par fabriquer-user-data.sh depuis $(yaml "$(basename "$SRC")"). Contient des secrets."
[ -z "$NOM" ] || echo "hostname: $(yaml "$NOM")"

if [ ${#CLES[@]} -gt 0 ]; then
    echo "ssh_authorized_keys:"
    for f in "${CLES[@]}"; do
        while IFS= read -r cle; do
            [ -n "$cle" ] && [ "${cle:0:1}" != "#" ] && echo "  - $(yaml "$cle")"
        done < "$f"
    done
fi

echo "write_files:"
n=0
while IFS= read -r -d '' f; do
    rel="${f#"$SRC"/}"
    echo "  - path: $(yaml "/etc/katakomba-amorcage/$rel")"
    echo "    owner: root:root"
    echo "    permissions: '0600'"
    echo "    encoding: b64"
    echo "    content: $(base64 -w 0 < "$f")"
    n=$((n + 1))
done < <(find "$SRC" -type f ! -name '.*' -print0 | sort -z)
[ "$n" -gt 0 ] || { echo "$SRC : aucun fichier." >&2; exit 1; }
# Rien d'autre à faire : katakomba-amorcage.service applique ces fichiers
# une fois cloud-init terminé, puis démarre Katakomba.
