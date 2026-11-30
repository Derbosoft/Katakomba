#!/usr/bin/env bash
# Dans la VM, en root : système à jour et paquets d'appoint.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# cloud-init de construction terminé (il tient sinon le verrou d'apt).
cloud-init status --wait >/dev/null || true

apt-get update
apt-get -y -o Dpkg::Options::=--force-confold full-upgrade

# Liste de paquets séparés par des espaces.
read -r -a PAQUETS <<< "${PAQUETS_SUPPLEMENTAIRES:-}"
if [ "${MODE:-serveur}" = passerelle ]; then
    # Le partage LAN avec DHCP exige dnsmasq : présent d'avance, la
    # passerelle se configure à l'instanciation sans rien télécharger.
    # install.sh désactive ensuite le service dnsmasq du système (le daemon
    # lance le sien à la demande).
    PAQUETS+=(dnsmasq)
fi
if [ ${#PAQUETS[@]} -gt 0 ]; then
    apt-get install -y --no-install-recommends "${PAQUETS[@]}"
fi

if [ -d /etc/systemd/network ]; then
    # systemd-networkd (images cloud), dans les deux modes : à chaque
    # redémarrage, il retirerait les routes /32 des relais Tor et les règles
    # de routage que pose le daemon, et le tunnel resterait coupé jusqu'à
    # 30 s, le temps que le daemon les repose (README, « Routage effacé par
    # un tiers »).
    install -d -m 755 /etc/systemd/networkd.conf.d
    cat > /etc/systemd/networkd.conf.d/katakomba.conf <<'EOF'
# Katakomba : routes et règles posées par le daemon.
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no
EOF
fi
