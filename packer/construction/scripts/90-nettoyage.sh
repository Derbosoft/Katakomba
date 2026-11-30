#!/usr/bin/env bash
# Dans la VM, en root, en dernier : retire tout ce qui est propre à la VM de
# construction, pour que chaque instance démarre comme une machine neuve.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

systemctl stop katakomba.service 2>/dev/null || true

# Tor du système : lancé par son paquet à l'installation, avant qu'install.sh
# ne le désactive, il a pu se connecter depuis la VM de construction et
# garder dans /var/lib/tor son état (gardes choisies, consensus).  Katakomba
# ne s'en sert pas (son Tor a son propre répertoire, dans
# /var/lib/katakomba), mais l'image ne doit rien garder de la construction.
systemctl stop tor.service tor@default.service 2>/dev/null || true
if [ -d /var/lib/tor ]; then
    find /var/lib/tor -mindepth 1 -delete
fi
rm -rf /var/log/tor/*

# État de Katakomba : seuls les choix de l'administrateur restent (mode
# passerelle, blocage permanent, réglage vsock).  Données Tor, routes,
# circuits mesurés et places WireGuard géré appartiennent à une machine.
if [ -d /var/lib/katakomba ]; then
    find /var/lib/katakomba -mindepth 1 -maxdepth 1 \
         ! -name passerelle ! -name blocage-permanent ! -name vsock-restart \
         -exec rm -rf {} +
fi

# Accès SSH de construction : mot de passe verrouillé (l'utilisateur reste,
# cloud-init lui posera les clés SSH de l'instance), authentification par
# mot de passe rendue à son défaut.
usermod -p '!' "${UTILISATEUR_CONSTRUCTION:?}"
rm -f /etc/ssh/sshd_config.d/50-cloud-init.conf
sed -i 's/^PasswordAuthentication yes$/#PasswordAuthentication yes/' /etc/ssh/sshd_config
rm -f "/home/${UTILISATEUR_CONSTRUCTION}/.bash_history" /root/.bash_history

# Identité de la machine : /etc/machine-id vide (régénéré au démarrage ; la
# place d'un WireGuard géré y est liée), clés d'hôte SSH (cloud-init en crée
# de nouvelles), état de cloud-init (l'instance repasse par le premier
# démarrage et lit SON user-data).
rm -f /etc/ssh/ssh_host_*
# (Si elles se perdent, katakomba-cles-ssh.service en recrée : voir image/.)
cloud-init clean --logs --machine-id
rm -f /var/lib/dbus/machine-id

apt-get -y autoremove --purge
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true

# Blocs libérés rendus au qcow2 (disque en discard=unmap) : image plus petite.
fstrim -av || true
sync
