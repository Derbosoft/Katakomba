# Katakomba qcow2 image (Packer)

*[Version française](README.fr.md)*

This directory builds a **ready-to-use qcow2 disk image**: an official cloud
image (Debian 13 `genericcloud`, or Ubuntu 24.04 / 26.04 `minimal`) with Katakomba installed without the GUI, as
described in the main README ("Server Without a Screen" and "Gateway (Virtual
Machine)").

The image holds **no secret** and no password. Each instance receives its own
on first boot, through cloud-init: cloud-init **drops** the VPN provider files
into `/etc/katakomba-amorcage/` (*amorçage* = bootstrap), and the image
**applies** them by itself before starting Katakomba.

```
  build (once)                                instantiation (each VM)
  ────────────                                ───────────────────────
  official cloud image                        katakomba-….qcow2
        │  packer build                              │  + cloud-init user-data
        ▼                                            ▼
  + katakomba-headless package          cloud-init: write_files → /etc/katakomba-amorcage/
  + katakomba-amorcage                  katakomba-amorcage.service: providers, settings
  − machine identity                           │  then systemctl restart katakomba
        ▼                                            ▼
  sortie/katakomba-….qcow2              tunnel up, bootstrap directory erased
```

File and directory names follow the project's French naming. Glossary:
*construction* = build, *instanciation* = instantiation, *exemples* =
examples, *sortie* = output, *serveur* = server, *passerelle* = gateway,
*fournisseurs* = providers, *reglages* = settings, *exclusions* = exclusions,
*systeme* = system, *identifiants* = credentials, *numeros* = account numbers,
*gere* = managed, *pays* = countries.

---

## Contents

1. [Directory layout](#directory-layout)
2. [Building the image](#building-the-image)
3. [What the image contains](#what-the-image-contains)
4. [Instantiating: how it works](#instantiating-how-it-works)
5. [The bootstrap directory](#the-bootstrap-directory)
6. [Step by step: a server](#step-by-step-a-server)
7. [Example: a gateway](#example-a-gateway)
8. [Checking and troubleshooting](#checking-and-troubleshooting)
9. [Secrets: where they go](#secrets-where-they-go)

---

## Directory layout

```
packer/
├── README.md, README.fr.md        this document
├── plugins.pkr.hcl                required Packer plugin (qemu)
├── variables.pkr.hcl              every parameter, with its default
├── katakomba.pkr.hcl              the build: QEMU source + steps
├── actualiser-images.sh           updates the pinned base images
├── katakomba-image                the command of the katakomba-image package
├── cles/                          Ubuntu's cloud image signing key
│
├── distributions/                 ONE base distribution per file
│   ├── debian13.pkrvars.hcl
│   ├── ubuntu2404.pkrvars.hcl
│   └── ubuntu2604.pkrvars.hcl
│
├── construction/                  used ONLY to build the image
│   ├── cloud-init/                temporary SSH access for Packer
│   └── scripts/                   run in numeric order
│       ├── 00-construire-deb.sh       (on your machine) .deb package from this repository
│       ├── 10-systeme.sh              upgrade, extra packages
│       ├── 15-allegement.sh           useless packages removed, then reboot
│       ├── 20-katakomba.sh            package installation (no Recommends)
│       ├── 30-amorcage.sh             bootstrap installation (image/)
│       ├── 80-verification.sh         is everything there? otherwise the build fails
│       └── 90-nettoyage.sh            cleanup: VM identity erased, password locked
│
├── image/                         files PLACED into the image
│   ├── katakomba-amorcage             → /usr/local/sbin/
│   ├── katakomba-amorcage.service     → /etc/systemd/system/
│   └── katakomba-cles-ssh.service     → /etc/systemd/system/ (SSH host key safety net)
│
├── instanciation/                 used to CREATE a VM from the image
│   ├── fabriquer-user-data.sh         local directory → cloud-init user-data
│   └── exemples/
│       ├── serveur/                   server: user-data, meta-data
│       └── passerelle/                gateway: user-data, meta-data, network-config
│
└── sortie/                        (created, git-ignored) built images
```

Three questions, three directories: *on which base?* → `distributions/`;
*how is the image made?* → `construction/`; *how do I use it?* →
`instanciation/`.

---

## Building the image

### With the `katakomba-image` package *(v4.16.0)*

Each release publishes, next to `katakomba` and `katakomba-headless`, a
separate `katakomba-image_<version>_all.deb` package. It carries this recipe
(`/usr/share/katakomba-image/recette`), the `katakomba-headless` package of
the same version (installed into the image), and the `katakomba-image`
command. It does not depend on Katakomba, and Katakomba does not depend on
it: it installs and goes away without touching it.

```bash
sudo apt install ./katakomba-image_<version>_all.deb     # pulls QEMU, xorriso, gpgv
# Packer: from HashiCorp's repository (not in Debian or Ubuntu)

katakomba-image construire debian13                      # server image, in the current directory
katakomba-image construire ubuntu2404 passerelle --sortie ~/images
katakomba-image construire debian13 --actualiser          # if the pinned base image is gone (404)
katakomba-image construire debian13 -- -force             # anything after -- goes to packer build
katakomba-image distributions                            # debian13, ubuntu2404, ubuntu2604
katakomba-image exemples ~/mes-vm                        # commented user-data examples
katakomba-image user-data -k ~/.ssh/id_ed25519.pub -n kk-1 amorcage/ > user-data
```

The command works on a copy of the recipe, keeps downloaded base images in
`~/.cache/katakomba-image`, and names the image after the embedded package:
`katakomba-<version>-<distribution>-<mode>/`. No root needed, only access to
`/dev/kvm` (`kvm` group). The rest of this document applies as is; from a
clone of the repository, `packer/katakomba-image` works the same way, with
the package built from the repository's code.

### Requirements (Linux build machine)

| Tool | Purpose |
|---|---|
| Packer ≥ 1.10 | the build |
| `qemu-system-x86_64`, `qemu-img` | the build VM and the image |
| `xorriso` (or `genisoimage`, `mkisofs`) | the build's cloud-init CD |
| access to `/dev/kvm` | acceleration; without it, `-var accelerateur=tcg` (much slower) |
| `python3`, `dpkg-deb`, `git` | building the package from this repository (not needed with `katakomba_deb`) |
| `curl`, `gpgv` | `actualiser-images.sh` only (updating the pinned base images) |

On Debian or Ubuntu: `sudo apt install qemu-system-x86 qemu-utils xorriso dpkg-dev`, and Packer from
[HashiCorp's repository](https://developer.hashicorp.com/packer/install).

### Commands (from the repository)

From the repository root:

```bash
packer init packer/                                   # once: downloads the qemu plugin
packer build -var-file=packer/distributions/debian13.pkrvars.hcl packer/
```

Output:

```
packer/sortie/katakomba-<version>-debian13-serveur/
├── katakomba-<version>-debian13-serveur.qcow2          compressed image
└── katakomba-<version>-debian13-serveur.qcow2.sha256   sha256sum -c …
```

Variants:

```bash
# Ubuntu 24.04 / 26.04
packer build -var-file=packer/distributions/ubuntu2404.pkrvars.hcl packer/
packer build -var-file=packer/distributions/ubuntu2604.pkrvars.hcl packer/

# Gateway image (shares the tunnel on a second NIC)
packer build -var-file=packer/distributions/debian13.pkrvars.hcl -var mode=passerelle packer/

# With a released package (verify it first: main README, "Verify a download")
packer build -var-file=packer/distributions/debian13.pkrvars.hcl \
             -var katakomba_deb=$HOME/katakomba-headless_<version>_all.deb packer/
```

### Parameters

| Variable | Default | Role |
|---|---|---|
| `mode` | `serveur` | `serveur` (server): all VM traffic through the tunnel. `passerelle` (gateway): also shares the tunnel; `dnsmasq` preinstalled |
| `katakomba_deb` | *(empty)* | supplied `katakomba-headless_*.deb`; empty: built from this repository (`packaging/build-deb.sh`) |
| `paquets_supplementaires` | `["qemu-guest-agent"]` | extra packages |
| `paquets_retires` | set per distribution | packages removed as useless (see below) |
| `taille_disque` | `4G` | virtual disk size, hence the minimum disk of an instance; the instance grows it to its own disk (cloud-init) |
| `memoire`, `cpus` | `2048`, `2` | build VM only |
| `accelerateur` | `kvm` | `kvm`, `hvf` (macOS), `tcg` |
| `sans_ecran` | `true` | `false` shows the build VM console |

The variables of `distributions/*.pkrvars.hcl` (`image_source_url`,
`image_source_checksum`, `utilisateur_construction`) describe the base image.
For another base, copy one of these files.

### Pinned base images

Each `distributions/*.pkrvars.hcl` names a **dated** image and its checksum,
written in the repository: Packer checks the downloaded image against it, and
a change of base image shows up in git like any other change (as GitHub
actions pinned by hash). `packer/actualiser-images.sh` writes them:

```bash
bash packer/actualiser-images.sh                # all three distributions
bash packer/actualiser-images.sh ubuntu2404     # just one
```

- **Ubuntu**: the `SHA256SUMS` list is signed. The script checks the signature
  with `gpgv` and the key in `cles/ubuntu-cloudimage.gpg` (exported from the
  `ubuntu-keyring` package), then that the signing key's fingerprint is
  `D2EB 4462 6FDD C30B 513D 5BB7 1A5D 6C4C 7DB8 7C81` (*UEC Image Automatic
  Signing Key*).
- **Debian**: its cloud images publish no signed list; `SHA512SUMS` is read
  over HTTPS from cloud.debian.org, its only source.

It picks the most recent image published at least 7 days ago (`DELAI=n` to
change, as Dependabot's cooldown). The build then upgrades the system with
apt, whose packages are signed, so a base a few weeks old leaves nothing old
in the image. Old dated images eventually disappear from the servers: a
build failing with a 404 error means it is time to run the script again.

Both bases are the distribution's smallest official cloud image: Debian
`genericcloud` (cloud kernel, virtual drivers only) and Ubuntu `minimal`
(without the `ubuntu-server` metapackage: no bpftrace/LLVM, snapd or kernel
headers). After the upgrade the build VM reboots on the newest kernel, so the
previous one is removed instead of staying in the image.

---

## What the image contains

- Katakomba **without GUI** (`katakomba-headless`), installed by its package:
  the same procedure as a manual install (`install.sh` in package mode), with
  the `katakomba` service enabled at boot. Without a provider it exits with
  code 78 and is not restarted, so the image boots cleanly until something is
  configured.
- Tor, OpenVPN, WireGuard, iptables: checked during the build, as are the
  `wireguard` kernel module and the vsock transport (`80-verification.sh`).
- `katakomba-amorcage` and its service (see below).
- `katakomba-cles-ssh.service`: cloud-init only creates the SSH host keys on an
  instance's first boot. If they are lost (VM powered off hard right after,
  writes not yet on disk), sshd would never start again; this unit recreates
  them before sshd, and does nothing while any key exists.
- `ManageForeignRoutes=no` and `ManageForeignRoutingPolicyRules=no` for
  systemd-networkd, in both modes: otherwise each networkd restart removes the
  daemon's routes and rules, and the tunnel is cut for up to 30 s (main
  README, "Routing removed by a third party").
- With `mode=passerelle`: gateway mode recorded (`/var/lib/katakomba/passerelle`),
  `dnsmasq` present (system service disabled: the daemon runs its own).

Erased before shutdown (`90-nettoyage.sh`): `/etc/machine-id` (a managed
WireGuard slot is bound to it, so each instance gets its own), SSH host keys,
cloud-init state, Tor data and daemon state, the system Tor's state
(`/var/lib/tor`: its service runs once when installed; Katakomba's Tor has its
own directory), shell history, logs, apt lists.
The build access password is locked.


### Removed packages

Each `distributions/*.pkrvars.hcl` lists in `paquets_retires` what a headless
Katakomba VM does not need, with the reason on each line; packages missing
from a given release are skipped. Katakomba itself is installed without
Recommends (they would bring back `torsocks`, `easy-rsa`, smart card
support…), except `tor-geoipdb`, which Tor needs to exclude exit countries.

| Removed | Debian 13 | Ubuntu 24.04 / 26.04 |
|---|---|---|
| Editors, docs, bug reporting | full `vim`, man pages, `reportbug`, `apt-listchanges` | `apport` |
| Image-making tools | `cloud-utils`, `qemu-utils`, `genisoimage`, `cloud-initramfs-growroot` (cloud-init `growpart` resizes the disk) | |
| Hardware, VM-irrelevant | smart cards (`opensc`, `pcscd`) | CPU microcode (the host loads it), `ubuntu-drivers-common`, console keyboard and font, `usbutils` |
| Other | `screen`, `torsocks`, `easy-rsa` | `snapd`, LXD, release upgrader, `pollinate` (contacts Ubuntu at boot, outside the tunnel), `screen`, `torsocks` |

Kept on purpose: network diagnostic tools (`ping`, `traceroute`, `tcpdump`,
`host` on Debian), `locales` (cloud-init's locale module), `wget` (needed by
`ssh-import-id`), `vim-tiny` and `nano`, `unattended-upgrades`, and the
kernel's own sub-packages (removing them would remove the kernel).

`15-allegement.sh` refuses to run if a removal would take a vital package
along (kernel, boot loader, cloud-init, ssh, systemd, apt, Python). On Ubuntu,
the `ubuntu-cloud-minimal` metapackage goes with the removed packages: its
other dependencies are marked as manually installed first, so nothing else
follows it.

---

## Instantiating: how it works

1. Write a cloud-init **user-data** that only drops files (`write_files`) into
   `/etc/katakomba-amorcage/`, plus an SSH key.
2. On first boot, cloud-init writes them. Then `katakomba-amorcage.service`
   (ordered **after** cloud-init) applies them through the `katakomba`
   command, with the same checks and file adaptation as the GUI, and starts
   Katakomba.
3. Every applied item is erased; once all is applied, the directory is gone.
   On error, what is left to do stays in place: fix it, then run
   `sudo katakomba-amorcage`.

The service runs at every boot if it finds the directory, so it can also be
dropped later (`scp`, `virt-customize`…): cloud-init is only one way to get it
there.

---

## The bootstrap directory

```
/etc/katakomba-amorcage/
├── fournisseurs/            one directory per provider; alphabetical order is the
│   │                        priority order, the "NN-" prefix is stripped from the name
│   ├── 10-proton/
│   │   └── *.conf           WireGuard: one file per server, nothing else
│   ├── 20-ivpn/
│   │   ├── ivpn.ovpn        OpenVPN: a single .ovpn (or .zip)
│   │   ├── identifiants     username, then password, one line each;
│   │   │                    each further pair adds an account
│   │   ├── *.conf           optional: WireGuard as well
│   │   └── gere             optional: "ivpn" enables managed WireGuard
│   └── 30-mullvad/
│       ├── gere             "mullvad" (or "ivpn"): managed WireGuard, no file
│       ├── numeros          account numbers, one per line
│       └── pays             optional: NL,DE,SE | europe | all
├── reglages                 "setting value", one per line
├── exclusions               one address, network or domain per line
└── systeme                  "blocage-permanent on", "vsock on [PORT]"…
```

| File | Command run |
|---|---|
| `fournisseurs/NN-name/*.conf` only | `katakomba provider add *.conf --name name` |
| `fournisseurs/NN-name/x.ovpn` + `identifiants` | `katakomba provider add x.ovpn --name name --stdin` (+ `account add name --stdin` per further pair, `account add name *.conf`) |
| `fournisseurs/NN-name/gere` + `numeros` | `katakomba provider managed <service> --name name --stdin` |
| … `gere` next to an `.ovpn` | `katakomba provider wg-auto name on` |
| … `pays` | `katakomba provider wg-auto name countries <countries>` |
| `reglages` | `katakomba set key value key value …`: **one** command, validated as a whole |
| `exclusions` | `katakomba exclude add <line>`, line by line |
| `systeme` | `katakomba <line>`, only `blocage-permanent` (permanent block) and `vsock` |

Credentials and account numbers go **through standard input**, never as
arguments (they would show in the process list). In `reglages`,
`exclusions`, `systeme`, `gere` and `pays`, empty lines and anything after `#`
are ignored; `identifiants` and `numeros` are taken as is (a password may
contain `#` or spaces), only empty lines are skipped. An OpenVPN file must be named `.ovpn` (or be a `.zip`):
a `.conf` is always taken as WireGuard. Settings and their values are those of
the main README ("All configuration commands").

---

## Step by step: a server

Full, commented example:
[`instanciation/exemples/serveur/user-data`](instanciation/exemples/serveur/user-data),
with three providers (Proton over WireGuard, managed Mullvad, IVPN over
OpenVPN), settings, an exclusion and vsock. Remove what you do not need and
replace every `<…>`.

Short version, a single WireGuard provider:

```yaml
#cloud-config
hostname: katakomba-1
ssh_authorized_keys:
  - ssh-ed25519 AAAA… you@desk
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

That is all: no `runcmd`, the image does the rest.

### Building the user-data from your files

Rather than pasting an `.ovpn` into YAML, prepare a local directory shaped like
`/etc/katakomba-amorcage/` and let the script encode it (base64, so no YAML
indentation issue):

```bash
mkdir -p amorcage/fournisseurs/10-proton
cp ~/Downloads/nl-free-1.conf amorcage/fournisseurs/10-proton/
printf 'kill-switch on\n' > amorcage/reglages

bash packer/instanciation/fabriquer-user-data.sh -k ~/.ssh/id_ed25519.pub -n katakomba-1 amorcage/ > user-data
```

### Creating the VM

With libvirt (`virt-install` ≥ 4.0 passes cloud-init data itself):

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

Without libvirt, with plain QEMU and a "cidata" CD:

```bash
cloud-localds seed.iso user-data packer/instanciation/exemples/serveur/meta-data   # cloud-image-utils package
qemu-img create -f qcow2 -F qcow2 -b "$PWD/$IMG" katakomba-1.qcow2 10G         # the VM's own disk
qemu-system-x86_64 -enable-kvm -m 1024 -cpu host \
     -drive file=katakomba-1.qcow2,if=virtio \
     -drive file=seed.iso,media=cdrom \
     -nic user,model=virtio,hostfwd=tcp:127.0.0.1:2222-:22 \
     -device vhost-vsock-pci,guest-cid=42 \
     -nographic
```

Then `ssh -p 2222 debian@127.0.0.1` (`ubuntu@` on the Ubuntu image). The
`meta-data` file holds the `instance-id`: change it for every VM.

---

## Example: a gateway

Image built with `-var mode=passerelle`. Files:
[`instanciation/exemples/passerelle/`](instanciation/exemples/passerelle/).

- `network-config` names both NICs by MAC address: `wan0` (default route, Tor
  goes out there) and `lan0` (towards the clients, no address: Katakomba sets
  `lan-gateway` on it).
- `user-data` drops a provider, the LAN sharing settings (validated together,
  as `lan-subnet`/`lan-gateway` require), then `blocage-permanent on` and
  `vsock on`.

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

`br-clients` is the bridge the clients are attached to. On the host side, read
"Behind a NATed network" in the main README: the host must not send the
gateway's own traffic back to the gateway. From the host, the state can be
read without entering the VM:

```bash
CID=$(sudo virsh dumpxml katakomba-gw | sed -n "s/.*<cid auto='yes' address='\([0-9]*\)'.*/\1/p")
echo status | socat - VSOCK-CONNECT:$CID:51875
```

---

## Checking and troubleshooting

Inside the instance:

```bash
journalctl -u katakomba-amorcage      # what the bootstrap applied, or its error
katakomba doctor                      # all OK?
katakomba provider list
cloud-init status --long              # cloud-init itself
```

| Symptom | Usual cause |
|---|---|
| `/etc/katakomba-amorcage` still there | an error, shown in the journal (an `ERREUR` line, or the message of the `katakomba` command that failed); fix the file, run `sudo katakomba-amorcage` |
| `A provider named “…” already exists.` | item applied in an earlier run, then dropped again: remove it from the directory |
| `katakomba.service` failed with code 78 | no provider: the bootstrap found nothing (check the `write_files` paths) |
| no trace of the bootstrap | user-data not read: is the first line `#cloud-config`? was this `instance-id` already seen by this VM? |

---

## Secrets: where they go

- **Image**: none. It can be published as is.
- **user-data and `seed.iso`**: everything in clear text. Keep them out of any
  repository and delete them once the VM exists; with plain QEMU, detach
  `seed.iso` after the first boot.
- **Inside the instance**: `/etc/katakomba-amorcage/` is made root-only
  (0600/0700), then erased once applied (`shred` is best effort: on journaled
  or copy-on-write storage only removal from the file tree is guaranteed).
  Credentials then live where Katakomba keeps them (`/etc/katakomba`,
  `/var/lib/katakomba`, see "Security" in the main README). cloud-init keeps
  its own root-only copy of the user-data under `/var/lib/cloud/instances/`.
- `vsock restart secret` prints the secret: written in `systeme`, it ends up
  in the bootstrap journal. Set it by hand over SSH instead.
