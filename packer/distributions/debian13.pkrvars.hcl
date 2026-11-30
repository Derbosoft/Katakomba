# Debian 13 « trixie », image cloud générique (genericcloud : noyau cloud,
# avec WireGuard et vsock, sans pilotes matériels inutiles en VM).
distribution             = "debian13"
# Image et empreinte épinglées par ../actualiser-images.sh (ne pas modifier à
# la main) : relancer ce script pour passer à une image plus récente.
image_source_url         = "https://cloud.debian.org/images/cloud/trixie/20261123-2671/debian-13-genericcloud-amd64-20261123-2671.qcow2"
image_source_checksum    = "sha512:76488ba3bea2349cc595fedad7748b8ba98d6b36da398eaf2bbbae3db896ba1017d4ff41cd277926784cef2c1c11145a0d600f9b4afde9b8f174d698db0cda03"
utilisateur_construction = "debian"

# Inutile à une VM Katakomba sans écran (construction/scripts/15-allegement.sh).
# Gardés exprès : outils réseau de diagnostic (ping, traceroute, tcpdump,
# host), locales (module locale de cloud-init), wget (ssh-import-id),
# vim-tiny et nano.
paquets_retires = [
  "vim", "vim-runtime",               # vim complet : vim-tiny reste
  "cloud-utils", "cloud-image-utils", # fabriquer des images : pas dans l'invité
  "genisoimage", "qemu-utils",        #   (cloud-init growpart agrandit le disque)
  "cloud-initramfs-growroot",
  "man-db", "manpages", # pages de manuel
  "reportbug", "python3-reportbug", "python3-debianbts", "apt-listchanges",
  "opensc", "opensc-pkcs11", "pcscd", "libccid", # cartes à puce (recommandées par OpenVPN)
  "easy-rsa",                                    # PKI côté serveur VPN
  "screen", "torsocks",
]
