#!/usr/bin/env bash
# Dans la VM, en root : installe ce que contient image/ — l'amorçage, qui
# applique au premier démarrage la configuration déposée par cloud-init dans
# /etc/katakomba-amorcage/, et le filet des clés d'hôte SSH.
set -euo pipefail

SRC=/tmp/image
install -m 755 -o root -g root "$SRC/katakomba-amorcage" /usr/local/sbin/katakomba-amorcage
install -m 644 -o root -g root "$SRC/katakomba-amorcage.service" \
        /etc/systemd/system/katakomba-amorcage.service
# Et le filet des clés d'hôte SSH (voir l'unité).
install -m 644 -o root -g root "$SRC/katakomba-cles-ssh.service" \
        /etc/systemd/system/katakomba-cles-ssh.service
rm -rf "$SRC"

systemctl daemon-reload
systemctl enable katakomba-amorcage.service katakomba-cles-ssh.service
