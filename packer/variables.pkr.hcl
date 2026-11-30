# Paramètres de la construction.  Les valeurs propres à une distribution
# sont dans distributions/<distribution>.pkrvars.hcl ; le reste a un défaut
# raisonnable, modifiable par -var nom=valeur.

# ── Distribution de base (fournie par distributions/*.pkrvars.hcl) ─────────

variable "distribution" {
  type        = string
  description = "Nom court de la distribution de base, repris dans le nom de l'image (debian13, ubuntu2404…)."
}

variable "image_source_url" {
  type        = string
  description = "Image cloud officielle (qcow2) servant de base : adresse d'une image datée, épinglée par actualiser-images.sh."
}

variable "image_source_checksum" {
  type        = string
  description = "Empreinte de l'image de base (sha256:… ou sha512:…), épinglée par actualiser-images.sh : vérifiée là contre la liste signée d'Ubuntu, ou celle de Debian, en HTTPS."
  validation {
    condition     = can(regex("^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$", var.image_source_checksum))
    error_message = "Empreinte attendue : sha256:<64 hex> ou sha512:<128 hex> (pas de « file: », qui ferait confiance à une liste non vérifiée)."
  }
}

variable "utilisateur_construction" {
  type        = string
  description = "Utilisateur par défaut de l'image cloud (debian, ubuntu) : Packer s'y connecte pendant la construction ; son mot de passe est verrouillé à la fin."
}

# ── Ce que contient l'image ─────────────────────────────────────────────────

variable "mode" {
  type        = string
  default     = "serveur"
  description = "serveur : Katakomba sans interface, tout le trafic de la VM dans le tunnel. passerelle : en plus, la VM partage son tunnel sur une seconde carte (dnsmasq préinstallé)."
  validation {
    condition     = contains(["serveur", "passerelle"], var.mode)
    error_message = "Le mode doit être « serveur » ou « passerelle »."
  }
}

variable "katakomba_deb" {
  type        = string
  default     = ""
  description = "Paquet katakomba-headless_<version>_all.deb déjà construit (par exemple celui d'une version publiée, vérifié). Vide : construit depuis ce dépôt par packaging/build-deb.sh."
}

variable "version_katakomba" {
  type        = string
  default     = ""
  description = "Version de Katakomba, reprise dans le nom de l'image. Vide : lue dans constants.py du dépôt. La commande katakomba-image la donne (celle du paquet embarqué)."
  validation {
    condition     = var.version_katakomba == "" || can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", var.version_katakomba))
    error_message = "Version attendue : X.Y.Z."
  }
}

variable "dossier_sortie" {
  type        = string
  default     = ""
  description = "Dossier où écrire l'image (dans un sous-dossier à son nom). Vide : sortie/, à côté de cette recette."
}

variable "paquets_retires" {
  type        = list(string)
  default     = []
  description = "Paquets inutiles à une VM Katakomba sans écran, retirés par construction/scripts/15-allegement.sh. Fixés par distribution, dans distributions/*.pkrvars.hcl."
}

variable "paquets_supplementaires" {
  type        = list(string)
  default     = ["qemu-guest-agent"]
  description = "Paquets Debian/Ubuntu ajoutés à l'image."
}

# ── Machine de construction et image produite ───────────────────────────────

variable "taille_disque" {
  type        = string
  default     = "4G"
  description = "Taille virtuelle du disque de l'image ; cloud-init l'agrandit à la taille du disque de l'instance."
}

variable "memoire" {
  type    = number
  default = 2048
}

variable "cpus" {
  type    = number
  default = 2
}

variable "accelerateur" {
  type        = string
  default     = "kvm"
  description = "kvm (Linux, /dev/kvm), hvf (macOS) ou tcg (émulation, lente)."
}

variable "sans_ecran" {
  type        = bool
  default     = true
  description = "false : affiche la console de la VM de construction (dépannage)."
}
