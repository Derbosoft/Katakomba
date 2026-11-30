#!/usr/bin/env bash
# Dans la VM, en root : l'image a-t-elle tout ce qu'il faut ?  Un manque fait
# échouer la construction plutôt que de livrer une image qui ne montera
# jamais de tunnel.
set -uo pipefail

ERREURS=0
ok()   { echo "  OK   $*"; }
ko()   { echo "  KO   $*" >&2; ERREURS=$((ERREURS + 1)); }
verif() { local libelle="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$libelle"; else ko "$libelle"; fi; }

echo "Vérification de l'image (mode ${MODE:-serveur}) :"

verif "paquet katakomba-headless installé" dpkg-query -W katakomba-headless
verif "commande katakomba"                 command -v katakomba
verif "katakomba.service activé"            systemctl is-enabled katakomba.service
verif "katakomba-amorcage.service activé"   systemctl is-enabled katakomba-amorcage.service
verif "groupe katakomba"                    getent group katakomba
verif "utilisateur katakomba-vpn"           getent passwd katakomba-vpn
verif "/etc/katakomba"                      test -d /etc/katakomba
verif "lecture des réglages"                katakomba reglage
for outil in tor openvpn wg iptables ip6tables ip curl python3; do
    verif "outil $outil" command -v "$outil"
done
verif "service tor du système désactivé"    bash -c '! systemctl is-enabled tor.service'
verif "tor-geoipdb (exclusion de pays)"      dpkg-query -W tor-geoipdb
verif "filet des clés SSH activé"            systemctl is-enabled katakomba-cles-ssh.service
if [ -d /etc/systemd/network ]; then
    verif "networkd laisse les routes du daemon" \
          grep -qx 'ManageForeignRoutes=no' /etc/systemd/networkd.conf.d/katakomba.conf
fi

# Allègement : aucun paquet retiré n'est revenu.
read -r -a RETIRES <<< "${PAQUETS_RETIRES:-}"
for p in "${RETIRES[@]}"; do
    verif "paquet $p absent" bash -c "! dpkg-query -W -f='\${Status}' '$p' 2>/dev/null | grep -q 'ok installed'"
done

# Module WireGuard du noyau qui démarrera l'instance : le plus récent
# installé (full-upgrade a pu en ajouter un, que la VM n'a pas encore démarré).
NOYAU="$(find /lib/modules -mindepth 1 -maxdepth 1 -printf '%f\n' | sort -V | tail -n 1)"
verif "module wireguard ($NOYAU)" bash -c "find '/lib/modules/$NOYAU' -name 'wireguard.ko*' | grep -q ."
verif "module vsock ($NOYAU, état lisible depuis l'hôte)" \
      bash -c "find '/lib/modules/$NOYAU' -name 'vmw_vsock_virtio_transport.ko*' | grep -q . \
               || grep -q vmw_vsock_virtio_transport '/lib/modules/$NOYAU/modules.builtin'"

if [ "${MODE:-serveur}" = passerelle ]; then
    verif "mode passerelle retenu"            test -e /var/lib/katakomba/passerelle
    verif "dnsmasq présent"                   command -v dnsmasq
    verif "service dnsmasq du système désactivé" bash -c '! systemctl is-enabled dnsmasq.service'
else
    verif "mode serveur (pas passerelle)"     test ! -e /var/lib/katakomba/passerelle
fi

if [ "$ERREURS" -gt 0 ]; then
    echo "$ERREURS vérification(s) en échec." >&2
    exit 1
fi
echo "Image conforme."
