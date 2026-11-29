#!/usr/bin/env bash
# Dans la VM, en root : retire les paquets inutiles à une VM Katakomba sans
# écran (liste : variable paquets_retires, dans distributions/*.pkrvars.hcl).
#
# Garde-fous :
#  - un paquet absent de la liste installée est ignoré (une liste peut
#    servir à plusieurs versions d'une distribution) ;
#  - un méta-paquet emporté par le retrait (ubuntu-cloud-minimal…) part seul :
#    ses autres dépendances sont d'abord marquées « installées à la main »,
#    sinon l'autoremove de 90-nettoyage.sh supprimerait cloud-init, ssh… ;
#  - la construction échoue si le retrait emporterait un paquet vital
#    (noyau, chargeur d'amorçage, cloud-init, ssh, systemd, apt).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

read -r -a DEMANDES <<< "${PAQUETS_RETIRES:-}"
CIBLES=()
for p in "${DEMANDES[@]}"; do
    if dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'ok installed'; then
        CIBLES+=("$p")
    fi
done
if [ ${#CIBLES[@]} = 0 ]; then
    echo "Allègement : rien à retirer."
    exit 0
fi

est_cible() { local c; for c in "${CIBLES[@]}"; do [ "$c" = "$1" ] && return 0; done; return 1; }
retraits() { apt-get -s purge "$@" 2>/dev/null | awk '/^(Purg|Remv) /{print $2}'; }

# Paquets emportés en plus des cibles : méta-paquets, en principe.
EMPORTES=()
while read -r p; do
    est_cible "$p" || EMPORTES+=("$p")
done < <(retraits "${CIBLES[@]}")

# Leurs dépendances et recommandations restantes deviennent « manuelles » :
# l'image de base les avait choisies (curl n'est qu'une recommandation
# d'ubuntu-cloud-minimal en 24.04, par exemple).
for m in "${EMPORTES[@]}"; do
    while read -r dep; do
        est_cible "$dep" && continue
        dpkg-query -W -f='${Status}' "$dep" 2>/dev/null | grep -q 'ok installed' || continue
        apt-mark manual "$dep" >/dev/null
    done < <(apt-cache depends --installed --no-suggests \
                 --no-conflicts --no-breaks --no-replaces --no-enhances "$m" \
             | awk '/(Depends|Recommends):/{gsub(/[<>]/, "", $NF); print $NF}')
done

# Ce qui partirait, autoremove compris : rien de vital.
mapfile -t TOUT < <(apt-get -s purge --autoremove "${CIBLES[@]}" 2>/dev/null \
                        | awk '/^(Purg|Remv) /{print $2}')
VITAL='^(linux-image-|linux-modules-|linux-base$|grub|shim|cloud-init|cloud-guest-utils$|openssh-server$|systemd|udev$|apt$|dpkg$|sudo|netplan|ifupdown$|initramfs-tools|dracut|python3$|python3\.[0-9]+(-minimal)?$|libpython3)'
interdits=()
for p in "${TOUT[@]}"; do
    est_cible "$p" && continue
    [[ "$p" =~ $VITAL ]] && interdits+=("$p")
done
if [ ${#interdits[@]} -gt 0 ]; then
    echo "Allègement refusé : emporterait ${interdits[*]}" >&2
    exit 1
fi

echo "Allègement : ${#TOUT[@]} paquets retirés :"
printf '  %s\n' "${TOUT[@]}"
apt-get purge -y --autoremove "${CIBLES[@]}"

