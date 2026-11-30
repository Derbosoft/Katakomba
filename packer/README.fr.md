# Image qcow2 de Katakomba (Packer)

*[English version](README.md)*

Ce dossier construit une **image disque qcow2 prête à l'emploi** : une image
cloud officielle (Debian 13 `genericcloud`, ou Ubuntu 24.04 / 26.04 `minimal`)
avec Katakomba installé sans interface, comme le décrit le README principal
(« Serveur sans écran » et « Passerelle (machine virtuelle) »).

L'image ne contient **aucun secret** ni mot de passe. Chaque instance reçoit
les siens au premier démarrage, par cloud-init : cloud-init **dépose** les
fichiers des fournisseurs VPN dans `/etc/katakomba-amorcage/`, et l'image les
**applique** d'elle-même avant de démarrer Katakomba.

```
  construction (une fois)                     instanciation (chaque VM)
  ───────────────────────                     ─────────────────────────
  image cloud officielle                      katakomba-….qcow2
        │  packer build                              │  + user-data cloud-init
        ▼                                            ▼
  + paquet katakomba-headless           cloud-init : write_files → /etc/katakomba-amorcage/
  + katakomba-amorcage                  katakomba-amorcage.service : fournisseurs, réglages
  − identité de la machine                     │  puis systemctl restart katakomba
        ▼                                            ▼
  sortie/katakomba-….qcow2              tunnel monté, répertoire d'amorçage effacé
```

---

## Sommaire

1. [Organisation du dossier](#organisation-du-dossier)
2. [Construire l'image](#construire-limage)
3. [Ce que contient l'image](#ce-que-contient-limage)
4. [Instancier : le principe](#instancier--le-principe)
5. [Le répertoire d'amorçage](#le-répertoire-damorçage)
6. [Pas à pas : un serveur](#pas-à-pas--un-serveur)
7. [Exemple : une passerelle](#exemple--une-passerelle)
8. [Vérifier et dépanner](#vérifier-et-dépanner)
9. [Secrets : où ils passent](#secrets--où-ils-passent)

---

## Organisation du dossier

```
packer/
├── README.md, README.fr.md        ce document
├── plugins.pkr.hcl                greffon Packer nécessaire (qemu)
├── variables.pkr.hcl              tous les paramètres, avec leur défaut
├── katakomba.pkr.hcl              la construction : source QEMU + étapes
├── actualiser-images.sh           met à jour les images de base épinglées
├── katakomba-image                la commande du paquet katakomba-image
├── cles/                          clé de signature des images cloud d'Ubuntu
│
├── distributions/                 UNE distribution de base par fichier
│   ├── debian13.pkrvars.hcl
│   ├── ubuntu2404.pkrvars.hcl
│   └── ubuntu2604.pkrvars.hcl
│
├── construction/                  sert SEULEMENT à construire l'image
│   ├── cloud-init/                accès SSH temporaire pour Packer
│   └── scripts/                   exécutés dans l'ordre de leur numéro
│       ├── 00-construire-deb.sh       (sur votre machine) paquet .deb depuis ce dépôt
│       ├── 10-systeme.sh              mise à jour, paquets d'appoint
│       ├── 15-allegement.sh           paquets inutiles retirés, puis redémarrage
│       ├── 20-katakomba.sh            installation du paquet (sans Recommends)
│       ├── 30-amorcage.sh             installation de l'amorçage (image/)
│       ├── 80-verification.sh         tout y est ? sinon la construction échoue
│       └── 90-nettoyage.sh            nettoyage : identité de la VM effacée, mot de passe verrouillé
│
├── image/                         fichiers DÉPOSÉS dans l'image
│   ├── katakomba-amorcage             → /usr/local/sbin/
│   ├── katakomba-amorcage.service     → /etc/systemd/system/
│   └── katakomba-cles-ssh.service     → /etc/systemd/system/ (filet des clés d'hôte SSH)
│
├── instanciation/                 sert à CRÉER une VM à partir de l'image
│   ├── fabriquer-user-data.sh         dossier local → user-data cloud-init
│   └── exemples/
│       ├── serveur/                   serveur : user-data, meta-data
│       └── passerelle/                passerelle : user-data, meta-data, network-config
│
└── sortie/                        (créé, ignoré par git) images construites
```

Trois questions, trois dossiers : *sur quelle base ?* → `distributions/` ;
*comment l'image est-elle faite ?* → `construction/` ; *comment s'en
servir ?* → `instanciation/`.

---

## Construire l'image

### Avec le paquet `katakomba-image` *(v4.16.0)*

Chaque version publie, à côté de `katakomba` et `katakomba-headless`, un
paquet à part, `katakomba-image_<version>_all.deb`. Il porte cette recette
(`/usr/share/katakomba-image/recette`), le paquet `katakomba-headless` de la
même version (installé dans l'image) et la commande `katakomba-image`. Il ne
dépend pas de Katakomba, et Katakomba ne dépend pas de lui : il s'installe et
s'en va sans y toucher.

```bash
sudo apt install ./katakomba-image_<version>_all.deb     # tire QEMU, xorriso, gpgv
# Packer : depuis le dépôt de HashiCorp (absent de Debian et d'Ubuntu)

katakomba-image construire debian13                      # image serveur, dans le dossier courant
katakomba-image construire ubuntu2404 passerelle --sortie ~/images
katakomba-image construire debian13 --actualiser          # si l'image de base épinglée a disparu (404)
katakomba-image construire debian13 -- -force             # ce qui suit -- va à packer build
katakomba-image distributions                            # debian13, ubuntu2404, ubuntu2604
katakomba-image exemples ~/mes-vm                        # exemples de user-data commentés
katakomba-image user-data -k ~/.ssh/id_ed25519.pub -n kk-1 amorcage/ > user-data
```

La commande travaille sur une copie de la recette, garde les images de base
téléchargées dans `~/.cache/katakomba-image`, et nomme l'image d'après le
paquet embarqué : `katakomba-<version>-<distribution>-<mode>/`. Pas besoin de
root, seulement d'un accès à `/dev/kvm` (groupe `kvm`). La suite de ce
document s'applique telle quelle ; depuis une copie du dépôt,
`packer/katakomba-image` fonctionne de la même façon, avec le paquet construit
depuis le code du dépôt.

### Prérequis (machine de construction sous Linux)

| Outil | Rôle |
|---|---|
| Packer ≥ 1.10 | la construction |
| `qemu-system-x86_64`, `qemu-img` | la VM de construction et l'image |
| `xorriso` (ou `genisoimage`, `mkisofs`) | le CD cloud-init de la construction |
| accès à `/dev/kvm` | l'accélération ; sans lui, `-var accelerateur=tcg` (bien plus lent) |
| `python3`, `dpkg-deb`, `git` | construire le paquet depuis ce dépôt (inutile avec `katakomba_deb`) |
| `curl`, `gpgv` | `actualiser-images.sh` seulement (mise à jour des images de base épinglées) |

Sur Debian ou Ubuntu : `sudo apt install qemu-system-x86 qemu-utils xorriso dpkg-dev`, et Packer depuis
[le dépôt de HashiCorp](https://developer.hashicorp.com/packer/install).

### Commandes (depuis le dépôt)

Depuis la racine du dépôt :

```bash
packer init packer/                                   # une fois : télécharge le greffon qemu
packer build -var-file=packer/distributions/debian13.pkrvars.hcl packer/
```

Résultat :

```
packer/sortie/katakomba-<version>-debian13-serveur/
├── katakomba-<version>-debian13-serveur.qcow2          image compressée
└── katakomba-<version>-debian13-serveur.qcow2.sha256   sha256sum -c …
```

Variantes :

```bash
# Ubuntu 24.04 / 26.04
packer build -var-file=packer/distributions/ubuntu2404.pkrvars.hcl packer/
packer build -var-file=packer/distributions/ubuntu2604.pkrvars.hcl packer/

# Image passerelle (partage le tunnel sur une seconde carte)
packer build -var-file=packer/distributions/debian13.pkrvars.hcl -var mode=passerelle packer/

# Avec un paquet publié (vérifiez-le d'abord : README principal, « Vérifier un téléchargement »)
packer build -var-file=packer/distributions/debian13.pkrvars.hcl \
             -var katakomba_deb=$HOME/katakomba-headless_<version>_all.deb packer/
```

### Paramètres

| Variable | Défaut | Rôle |
|---|---|---|
| `mode` | `serveur` | `serveur` : tout le trafic de la VM dans le tunnel. `passerelle` : partage en plus le tunnel ; `dnsmasq` préinstallé |
| `katakomba_deb` | *(vide)* | `katakomba-headless_*.deb` fourni ; vide : construit depuis ce dépôt (`packaging/build-deb.sh`) |
| `paquets_supplementaires` | `["qemu-guest-agent"]` | paquets ajoutés |
| `paquets_retires` | fixé par distribution | paquets retirés car inutiles (voir plus bas) |
| `taille_disque` | `4G` | taille virtuelle du disque, donc disque minimal d'une instance ; l'instance l'agrandit à son propre disque (cloud-init) |
| `memoire`, `cpus` | `2048`, `2` | VM de construction seulement |
| `accelerateur` | `kvm` | `kvm`, `hvf` (macOS), `tcg` |
| `sans_ecran` | `true` | `false` affiche la console de la VM de construction |

Les variables de `distributions/*.pkrvars.hcl` (`image_source_url`,
`image_source_checksum`, `utilisateur_construction`) décrivent l'image de
base. Pour une autre base, copiez l'un de ces fichiers.

### Images de base épinglées

Chaque `distributions/*.pkrvars.hcl` désigne une image **datée** et son
empreinte, écrites dans le dépôt : Packer vérifie l'image téléchargée contre
elle, et un changement d'image de base se voit dans git comme n'importe quelle
modification (comme les actions GitHub épinglées par empreinte).
`packer/actualiser-images.sh` les écrit :

```bash
bash packer/actualiser-images.sh                # les trois distributions
bash packer/actualiser-images.sh ubuntu2404     # une seule
```

- **Ubuntu** : la liste `SHA256SUMS` est signée. Le script vérifie la
  signature avec `gpgv` et la clé de `cles/ubuntu-cloudimage.gpg` (exportée
  du paquet `ubuntu-keyring`), puis que l'empreinte de la clé qui a signé est
  `D2EB 4462 6FDD C30B 513D 5BB7 1A5D 6C4C 7DB8 7C81` (*UEC Image Automatic
  Signing Key*).
- **Debian** : ses images cloud ne publient pas de liste signée ;
  `SHA512SUMS` est lu en HTTPS sur cloud.debian.org, sa seule source.

Il retient l'image la plus récente publiée depuis au moins 7 jours (`DELAI=n`
pour changer, comme le délai d'attente de Dependabot). La construction met
ensuite le système à jour par apt, dont les paquets sont signés : une base de
quelques semaines ne laisse rien d'ancien dans l'image. Les anciennes images
datées finissent par disparaître des serveurs : une construction qui échoue
sur une erreur 404 indique qu'il est temps de relancer le script.

Les deux bases sont la plus petite image cloud officielle de leur
distribution : Debian `genericcloud` (noyau cloud, pilotes virtuels
seulement) et Ubuntu `minimal` (sans le méta-paquet `ubuntu-server` : ni
bpftrace/LLVM, ni snapd, ni en-têtes du noyau). Après la mise à jour, la VM de
construction redémarre sur le noyau le plus récent : l'ancien est retiré au
lieu de rester dans l'image.

---

## Ce que contient l'image

- Katakomba **sans interface** (`katakomba-headless`), installé par son
  paquet : même procédure qu'une installation à la main (`install.sh` en mode
  paquet), service `katakomba` activé au démarrage. Sans fournisseur, il sort
  avec le code 78 et n'est pas relancé : l'image démarre donc proprement tant
  que rien n'est configuré.
- Tor, OpenVPN, WireGuard, iptables : vérifiés pendant la construction, comme
  le module `wireguard` du noyau et le transport vsock (`80-verification.sh`).
- `katakomba-amorcage` et son service (voir plus bas).
- `katakomba-cles-ssh.service` : cloud-init ne crée les clés d'hôte SSH qu'au
  premier démarrage d'une instance. Si elles se perdent (VM coupée net juste
  après, écritures pas encore sur le disque), sshd ne démarrerait plus
  jamais ; cette unité les recrée avant sshd, et ne fait rien tant qu'il en
  reste une.
- `ManageForeignRoutes=no` et `ManageForeignRoutingPolicyRules=no` pour
  systemd-networkd, dans les deux modes : sinon, chaque redémarrage de
  networkd retire les routes et règles du daemon, et le tunnel est coupé
  jusqu'à 30 s (README principal, « Routage effacé par un tiers »).
- Avec `mode=passerelle` : mode passerelle retenu
  (`/var/lib/katakomba/passerelle`), `dnsmasq` présent (service du système
  désactivé : le daemon lance le sien).

Effacé avant l'extinction (`90-nettoyage.sh`) : `/etc/machine-id` (une place
de WireGuard géré y est liée : chaque instance a donc la sienne), clés d'hôte
SSH, état de cloud-init, données Tor et état du daemon, état du Tor du système
(`/var/lib/tor` : son service tourne une fois à l'installation ; le Tor de
Katakomba a son propre répertoire), historique du shell, journaux, listes
d'apt. Le mot de passe de l'accès de construction est verrouillé.

### Paquets retirés

Chaque `distributions/*.pkrvars.hcl` liste dans `paquets_retires` ce dont une
VM Katakomba sans écran n'a pas besoin, avec la raison sur chaque ligne ; un
paquet absent d'une version donnée est ignoré. Katakomba lui-même est installé
sans ses Recommends (ils ramèneraient `torsocks`, `easy-rsa`, la prise en
charge des cartes à puce…), sauf `tor-geoipdb`, dont Tor a besoin pour exclure
des pays de sortie.

| Retiré | Debian 13 | Ubuntu 24.04 / 26.04 |
|---|---|---|
| Éditeurs, documentation, rapports de bogue | `vim` complet, pages de manuel, `reportbug`, `apt-listchanges` | `apport` |
| Outils de fabrication d'images | `cloud-utils`, `qemu-utils`, `genisoimage`, `cloud-initramfs-growroot` (le `growpart` de cloud-init agrandit le disque) | |
| Matériel, sans objet en VM | cartes à puce (`opensc`, `pcscd`) | microcode du processeur (l'hôte le charge), `ubuntu-drivers-common`, clavier et police de console, `usbutils` |
| Autres | `screen`, `torsocks`, `easy-rsa` | `snapd`, LXD, outil de changement de version, `pollinate` (contacte Ubuntu au démarrage, hors du tunnel), `screen`, `torsocks` |

Gardés exprès : outils réseau de diagnostic (`ping`, `traceroute`, `tcpdump`,
`host` sur Debian), `locales` (module locale de cloud-init), `wget` (requis
par `ssh-import-id`), `vim-tiny` et `nano`, `unattended-upgrades`, et les
sous-paquets du noyau (les retirer retirerait le noyau).

`15-allegement.sh` refuse de continuer si un retrait emportait un paquet vital
(noyau, chargeur d'amorçage, cloud-init, ssh, systemd, apt, Python). Sur
Ubuntu, le méta-paquet `ubuntu-cloud-minimal` part avec les paquets retirés :
ses autres dépendances sont d'abord marquées installées à la main, et rien
d'autre ne le suit.

---

## Instancier : le principe

1. Écrivez un **user-data** cloud-init qui ne fait que déposer des fichiers
   (`write_files`) dans `/etc/katakomba-amorcage/`, plus une clé SSH.
2. Au premier démarrage, cloud-init les écrit. Puis
   `katakomba-amorcage.service` (placé **après** cloud-init) les applique par
   la commande `katakomba`, avec les mêmes contrôles et la même adaptation des
   fichiers que l'interface, et démarre Katakomba.
3. Chaque élément appliqué est effacé ; une fois tout appliqué, le répertoire
   a disparu. En cas d'erreur, ce qui reste à faire reste en place :
   corrigez-le, puis lancez `sudo katakomba-amorcage`.

Le service tourne à chaque démarrage s'il trouve le répertoire : on peut donc
aussi le déposer plus tard (`scp`, `virt-customize`…). cloud-init n'est qu'un
moyen parmi d'autres de l'y mettre.

---

## Le répertoire d'amorçage

```
/etc/katakomba-amorcage/
├── fournisseurs/            un dossier par fournisseur ; l'ordre alphabétique est
│   │                        l'ordre de priorité, le préfixe « NN- » est retiré du nom
│   ├── 10-proton/
│   │   └── *.conf           WireGuard : un fichier par serveur, rien d'autre
│   ├── 20-ivpn/
│   │   ├── ivpn.ovpn        OpenVPN : un seul .ovpn (ou .zip)
│   │   ├── identifiants     identifiant, puis mot de passe, une ligne chacun ;
│   │   │                    chaque paire en plus ajoute un compte
│   │   ├── *.conf           facultatif : WireGuard en plus
│   │   └── gere             facultatif : « ivpn » active le WireGuard géré
│   └── 30-mullvad/
│       ├── gere             « mullvad » (ou « ivpn ») : WireGuard géré, sans fichier
│       ├── numeros          numéros de compte, un par ligne
│       └── pays             facultatif : NL,DE,SE | europe | all
├── reglages                 « réglage valeur », un par ligne
├── exclusions               une adresse, un réseau ou un domaine par ligne
└── systeme                  « blocage-permanent on », « vsock on [PORT] »…
```

| Fichier | Commande lancée |
|---|---|
| `fournisseurs/NN-nom/*.conf` seuls | `katakomba fournisseur ajouter *.conf --name nom` |
| `fournisseurs/NN-nom/x.ovpn` + `identifiants` | `katakomba fournisseur ajouter x.ovpn --name nom --stdin` (+ `compte ajouter nom --stdin` par paire en plus, `compte ajouter nom *.conf`) |
| `fournisseurs/NN-nom/gere` + `numeros` | `katakomba fournisseur managed <service> --name nom --stdin` |
| … `gere` à côté d'un `.ovpn` | `katakomba fournisseur wg-auto nom on` |
| … `pays` | `katakomba fournisseur wg-auto nom countries <pays>` |
| `reglages` | `katakomba reglage clé valeur clé valeur …` : **une seule** commande, validée d'un bloc |
| `exclusions` | `katakomba exclusion ajouter <ligne>`, ligne par ligne |
| `systeme` | `katakomba <ligne>`, seulement `blocage-permanent` et `vsock` |

Identifiants et numéros de compte passent **par l'entrée standard**, jamais en
argument (ils seraient visibles dans la liste des processus). Dans
`reglages`, `exclusions`, `systeme`, `gere` et `pays`, les lignes vides et
tout ce qui suit `#` sont ignorés ; `identifiants` et `numeros` sont pris tels
quels (un mot de passe peut contenir `#` ou des espaces), seules les lignes
vides sont sautées. Un fichier OpenVPN doit s'appeler `.ovpn` (ou être un
`.zip`) : un `.conf` est toujours pris pour du WireGuard. Les réglages et
leurs valeurs sont ceux du README principal (« Toutes les commandes de
configuration »).

---

## Pas à pas : un serveur

Exemple complet et commenté :
[`instanciation/exemples/serveur/user-data`](instanciation/exemples/serveur/user-data),
avec trois fournisseurs (Proton en WireGuard, Mullvad géré, IVPN en OpenVPN),
des réglages, une exclusion et vsock. Retirez ce dont vous n'avez pas besoin
et remplacez chaque `<…>`.

Version courte, un seul fournisseur WireGuard :

```yaml
#cloud-config
hostname: katakomba-1
ssh_authorized_keys:
  - ssh-ed25519 AAAA… vous@bureau
write_files:
  - path: /etc/katakomba-amorcage/fournisseurs/10-proton/nl-free-1.conf
    permissions: '0600'
    content: |
      [Interface]
      PrivateKey = …
      Address = 10.2.0.2/32
      DNS = 10.2.0.1
      [Peer]
      PublicKey = …
      AllowedIPs = 0.0.0.0/0, ::/0
      Endpoint = 203.0.113.10:51820
  - path: /etc/katakomba-amorcage/reglages
    permissions: '0600'
    content: |
      kill-switch on
```

C'est tout : pas de `runcmd`, l'image fait le reste.

### Fabriquer le user-data à partir de vos fichiers

Plutôt que de coller un `.ovpn` dans du YAML, préparez un dossier local qui a
la forme de `/etc/katakomba-amorcage/` et laissez le script l'encoder (en
base64 : aucun souci d'indentation YAML) :

```bash
mkdir -p amorcage/fournisseurs/10-proton
cp ~/Téléchargements/nl-free-1.conf amorcage/fournisseurs/10-proton/
printf 'kill-switch on\n' > amorcage/reglages

bash packer/instanciation/fabriquer-user-data.sh -k ~/.ssh/id_ed25519.pub -n katakomba-1 amorcage/ > user-data
```

### Créer la VM

Avec libvirt (`virt-install` ≥ 4.0 transmet lui-même les données cloud-init) :

```bash
IMG=packer/sortie/katakomba-<version>-debian13-serveur/katakomba-<version>-debian13-serveur.qcow2
sudo cp "$IMG" /var/lib/libvirt/images/katakomba-1.qcow2
sudo qemu-img resize /var/lib/libvirt/images/katakomba-1.qcow2 10G

sudo virt-install --name katakomba-1 --memory 1024 --vcpus 1 \
     --osinfo debian13 --import \
     --disk /var/lib/libvirt/images/katakomba-1.qcow2,bus=virtio \
     --network network=default,model=virtio \
     --vsock cid.auto=yes \
     --cloud-init user-data=user-data,meta-data=packer/instanciation/exemples/serveur/meta-data \
     --noautoconsole
```

Sans libvirt, avec QEMU seul et un CD « cidata » :

```bash
cloud-localds seed.iso user-data packer/instanciation/exemples/serveur/meta-data   # paquet cloud-image-utils
qemu-img create -f qcow2 -F qcow2 -b "$PWD/$IMG" katakomba-1.qcow2 10G         # disque propre à la VM
qemu-system-x86_64 -enable-kvm -m 1024 -cpu host \
     -drive file=katakomba-1.qcow2,if=virtio \
     -drive file=seed.iso,media=cdrom \
     -nic user,model=virtio,hostfwd=tcp:127.0.0.1:2222-:22 \
     -device vhost-vsock-pci,guest-cid=42 \
     -nographic
```

Puis `ssh -p 2222 debian@127.0.0.1` (`ubuntu@` sur l'image Ubuntu). Le
fichier `meta-data` porte l'`instance-id` : changez-le pour chaque VM.

---

## Exemple : une passerelle

Image construite avec `-var mode=passerelle`. Fichiers :
[`instanciation/exemples/passerelle/`](instanciation/exemples/passerelle/).

- `network-config` nomme les deux cartes d'après leur adresse MAC : `wan0`
  (route par défaut, Tor sort par là) et `lan0` (vers les clients, sans
  adresse : Katakomba y pose `lan-gateway`).
- `user-data` dépose un fournisseur, les réglages du partage LAN (validés
  ensemble, comme `lan-subnet`/`lan-gateway` l'exigent), puis
  `blocage-permanent on` et `vsock on`.

```bash
sudo virt-install --name katakomba-gw --memory 1024 --vcpus 1 \
     --osinfo debian13 --import \
     --disk /var/lib/libvirt/images/katakomba-gw.qcow2,bus=virtio \
     --network network=default,model=virtio,mac=52:54:00:00:4b:01 \
     --network bridge=br-clients,model=virtio,mac=52:54:00:00:4b:02 \
     --vsock cid.auto=yes \
     --cloud-init user-data=user-data,meta-data=packer/instanciation/exemples/passerelle/meta-data,network-config=packer/instanciation/exemples/passerelle/network-config \
     --noautoconsole
```

`br-clients` est le pont auquel les clients sont reliés. Côté hôte, lisez
« Derrière un réseau NATé » dans le README principal : l'hôte ne doit pas
renvoyer à la passerelle son propre trafic. Depuis l'hôte, l'état se lit sans
entrer dans la VM :

```bash
CID=$(sudo virsh dumpxml katakomba-gw | sed -n "s/.*<cid auto='yes' address='\([0-9]*\)'.*/\1/p")
echo status | socat - VSOCK-CONNECT:$CID:51875
```

---

## Vérifier et dépanner

Dans l'instance :

```bash
journalctl -u katakomba-amorcage      # ce que l'amorçage a appliqué, ou son erreur
katakomba doctor                      # tout est OK ?
katakomba fournisseur liste
cloud-init status --long              # cloud-init lui-même
```

| Symptôme | Cause habituelle |
|---|---|
| `/etc/katakomba-amorcage` toujours là | une erreur, visible au journal (ligne `ERREUR`, ou message de la commande `katakomba` qui a échoué) ; corrigez le fichier, lancez `sudo katakomba-amorcage` |
| `Un fournisseur « … » existe déjà.` | élément appliqué lors d'un lancement précédent, puis déposé à nouveau : retirez-le du répertoire |
| `katakomba.service` en échec, code 78 | aucun fournisseur : l'amorçage n'a rien trouvé (vérifiez les chemins des `write_files`) |
| aucune trace de l'amorçage | user-data non lu : la première ligne est-elle `#cloud-config` ? cet `instance-id` était-il déjà connu de la VM ? |

---

## Secrets : où ils passent

- **Image** : aucun. Elle peut être publiée telle quelle.
- **user-data et `seed.iso`** : tout en clair. Gardez-les hors de tout dépôt
  et supprimez-les une fois la VM créée ; avec QEMU seul, détachez `seed.iso`
  après le premier démarrage.
- **Dans l'instance** : `/etc/katakomba-amorcage/` est réservé à root
  (0600/0700), puis effacé une fois appliqué (`shred` n'est qu'un effort :
  sur un système de fichiers journalisé ou copy-on-write, seul le retrait de
  l'arborescence est garanti). Les identifiants vivent ensuite là où
  Katakomba les garde (`/etc/katakomba`, `/var/lib/katakomba`, voir
  « Sécurité » dans le README principal). cloud-init garde sa propre copie du
  user-data, réservée à root, sous `/var/lib/cloud/instances/`.
- `vsock restart secret` affiche le secret : écrit dans `systeme`, il finirait
  dans le journal de l'amorçage. Posez-le plutôt à la main, par SSH.
