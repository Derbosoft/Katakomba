# Image qcow2 de Katakomba, prête à instancier avec cloud-init.
#
#   packer init  packer/
#   packer build -var-file=packer/distributions/debian13.pkrvars.hcl packer/
#
# Déroulement : l'image cloud officielle démarre sous QEMU, avec un cloud-init
# de construction (construction/cloud-init/) qui ouvre un accès SSH temporaire ;
# les scripts de construction/scripts/ s'exécutent dans l'ordre de leur numéro,
# avec un redémarrage après 10-systeme.sh (noyau à jour, l'ancien retiré) ;
# la VM s'éteint et son disque devient sortie/<nom>/<nom>.qcow2.
# Détail et exemple d'instanciation : README.md.  Paquet katakomba-image :
# la commande katakomba-image lance cette recette (voir katakomba-image).

locals {
  # Chemin absolu de ce dossier : file() et les provisionneurs résolvent
  # sinon les chemins relatifs chacun à leur façon.
  ici = abspath(path.root)

  # Version : donnée par katakomba-image (paquet), sinon lue dans le code du
  # dépôt.  Le nom de l'image dit ce qu'elle contient.  try() : hors du
  # dépôt, constants.py n'existe pas, et HCL peut évaluer les deux branches.
  version_depot = try(regex("VERSION\\s*=\\s*\"([^\"]+)\"", file("${local.ici}/../constants.py"))[0], "")
  version       = var.version_katakomba != "" ? var.version_katakomba : local.version_depot
  nom           = "katakomba-${local.version}-${var.distribution}-${var.mode}"
  dossier       = var.dossier_sortie != "" ? var.dossier_sortie : "${local.ici}/sortie"
  sortie        = "${local.dossier}/${local.nom}"

  # Paquet installé : celui fourni, ou celui que construit le premier
  # provisionneur (construction/scripts/00-construire-deb.sh).
  deb_construit = "${local.ici}/sortie/deb/katakomba-headless.deb"
  deb           = var.katakomba_deb != "" ? var.katakomba_deb : local.deb_construit

  # Scripts de la VM : en root, avec ces variables.
  commande_root = "chmod +x '{{ .Path }}'; sudo env {{ .Vars }} '{{ .Path }}'"
  env_vm = [
    "MODE=${var.mode}",
    "PAQUETS_SUPPLEMENTAIRES=${join(" ", var.paquets_supplementaires)}",
    "PAQUETS_RETIRES=${join(" ", var.paquets_retires)}",
    "UTILISATEUR_CONSTRUCTION=${var.utilisateur_construction}",
  ]
}

# Mot de passe de l'accès SSH de construction : tiré au hasard à chaque
# construction, jamais écrit ailleurs que dans le cloud-init de construction,
# et verrouillé avant l'extinction (construction/scripts/90-nettoyage.sh).
local "mot_de_passe_construction" {
  expression = uuidv4()
  sensitive  = true
}

source "qemu" "katakomba" {
  iso_url      = var.image_source_url
  iso_checksum = var.image_source_checksum
  disk_image   = true # démarre directement sur l'image cloud, sans installeur

  disk_size          = var.taille_disque
  format             = "qcow2"
  disk_interface     = "virtio"
  disk_discard       = "unmap"
  disk_detect_zeroes = "unmap"
  disk_compression   = true
  net_device         = "virtio-net"
  accelerator        = var.accelerateur
  memory             = var.memoire
  cpus               = var.cpus
  headless           = var.sans_ecran
  output_directory   = local.sortie
  vm_name            = "${local.nom}.qcow2"

  # Données cloud-init de la construction, sur un CD « cidata » (NoCloud).
  cd_label = "cidata"
  cd_content = {
    "meta-data" = file("${local.ici}/construction/cloud-init/meta-data")
    "user-data" = templatefile("${local.ici}/construction/cloud-init/user-data.pkrtpl", {
      utilisateur  = var.utilisateur_construction
      mot_de_passe = local.mot_de_passe_construction
    })
  }

  communicator     = "ssh"
  ssh_username     = var.utilisateur_construction
  ssh_password     = local.mot_de_passe_construction
  ssh_timeout      = "15m"
  shutdown_command = "sudo shutdown -P now"
}

build {
  name    = "katakomba"
  sources = ["source.qemu.katakomba"]

  # 1. Sur la machine de construction : le paquet, depuis ce dépôt
  #    (sauf si katakomba_deb en fournit un).
  provisioner "shell-local" {
    script           = "${local.ici}/construction/scripts/00-construire-deb.sh"
    execute_command  = ["/bin/sh", "-c", "{{.Vars}} bash {{.Script}}"]
    environment_vars = ["KATAKOMBA_DEB=${var.katakomba_deb}", "DEB_SORTIE=${local.deb_construit}"]
  }

  # 2. Dans la VM : système à jour, paquets inutiles retirés, puis
  #    redémarrage sur le noyau le plus
  #    récent — l'ancien, qui n'est plus en service, part alors avec
  #    l'autoremove de 90-nettoyage.sh (sinon l'image en garde deux).
  provisioner "shell" {
    execute_command  = local.commande_root
    environment_vars = local.env_vm
    scripts = [
      "${local.ici}/construction/scripts/10-systeme.sh",
      "${local.ici}/construction/scripts/15-allegement.sh",
    ]
  }

  provisioner "shell" {
    inline            = ["sudo systemctl reboot"]
    expect_disconnect = true
  }

  # 3. Après le redémarrage (/tmp a pu être vidé) : fichiers à installer.
  #    QEMU accepte la connexion avant que sshd soit prêt ; un provisionneur
  #    shell réessaie (start_retry_timeout), un provisionneur file non.
  provisioner "shell" {
    pause_before        = "10s" # le temps que la VM soit vraiment tombée
    start_retry_timeout = "5m"
    inline              = ["uname -r"]
  }

  provisioner "file" {
    source      = local.deb
    destination = "/tmp/katakomba-headless.deb"
    generated   = true # créé à l'étape 1 : vérifié à l'envoi seulement
  }

  provisioner "file" {
    source      = "${local.ici}/image" # sans « / » final : copié en /tmp/image
    destination = "/tmp"
  }

  # 4. Installation, vérification, nettoyage, dans l'ordre.
  provisioner "shell" {
    execute_command  = local.commande_root
    environment_vars = local.env_vm
    scripts = [
      "${local.ici}/construction/scripts/20-katakomba.sh",
      "${local.ici}/construction/scripts/30-amorcage.sh",
      "${local.ici}/construction/scripts/80-verification.sh",
      "${local.ici}/construction/scripts/90-nettoyage.sh",
    ]
  }

  # 5. Empreinte de l'image produite, au format de sha256sum -c.
  post-processor "shell-local" {
    inline = ["cd '${local.sortie}' && sha256sum '${local.nom}.qcow2' > '${local.nom}.qcow2.sha256'"]
  }
}
