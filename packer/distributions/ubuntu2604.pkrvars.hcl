# Ubuntu 26.04 LTS « resolute », image cloud MINIMALE officielle : sans le
# méta-paquet ubuntu-server (bpftrace/LLVM, snapd, en-têtes du noyau…),
# inutile à Katakomba.  80-verification.sh s'assure que son noyau a bien
# WireGuard et vsock.
distribution             = "ubuntu2604"
# Image et empreinte épinglées par ../actualiser-images.sh (ne pas modifier à
# la main) : relancer ce script pour passer à une image plus récente.
image_source_url         = "https://cloud-images.ubuntu.com/minimal/releases/resolute/release-20261118/ubuntu-26.04-minimal-cloudimg-amd64.img"
image_source_checksum    = "sha256:f6c630c04d4fad012f2c4ed3a21a2b0c0f814f13f6873568da4c31d8df65c12e"
utilisateur_construction = "ubuntu"

# Inutile à une VM Katakomba sans écran (construction/scripts/15-allegement.sh).
# Un paquet absent de cette version est ignoré.  Le méta-paquet
# ubuntu-cloud-minimal part avec : ses autres dépendances (cloud-init, ssh,
# sudo…) sont gardées.  Gardés exprès : les sous-paquets du noyau
# (linux-main-modules-*, wireless-regdb : le noyau en dépend), wget
# (ssh-import-id), ubuntu-pro-client et unattended-upgrades (mises à jour).
paquets_retires = [
  "snapd", "lxd-installer", "lxd-agent-loader", # snaps, LXD
  "intel-microcode", "amd64-microcode",         # microcode : chargé par l'hôte
  "iucode-tool", "microcode-initrd",
  "apport", "apport-core-dump-handler", # rapports de plantage
  "python3-apport", "python3-problem-report",
  "ubuntu-drivers-common", "python3-xkit", # pilotes matériels
  "ubuntu-release-upgrader-core",          # changement de version : on reconstruit l'image
  "python3-distupgrade", "python3-update-manager",
  "console-setup", "console-setup-linux", # clavier et police de console
  "keyboard-configuration", "xkb-data", "kbd",
  "pollinate", # contacte Ubuntu au démarrage, hors tunnel
  "screen", "usbutils", "torsocks",
]
