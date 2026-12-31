<p align="center"><img src="assets/katakomba-banniere.png" alt="Katakomba — Svb terra liberi" width="720"></p>

# Katakomba — v5.1.0

![Python](https://img.shields.io/badge/Python-3.8+-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Ubuntu%20%7C%20Debian-orange?logo=linux)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue)](LICENSE)
![Version](https://img.shields.io/badge/Version-5.1.0-blue)
[![Tests](https://github.com/Derbosoft/Katakomba/actions/workflows/tests.yml/badge.svg)](https://github.com/Derbosoft/Katakomba/actions/workflows/tests.yml)
[![Download](https://img.shields.io/github/v/release/Derbosoft/Katakomba?label=Download%20.deb&logo=debian)](https://github.com/Derbosoft/Katakomba/releases/latest)
![Systemd](https://img.shields.io/badge/Systemd-service-lightgrey?logo=linux)

> [English documentation](README.md)

Daemon + interface graphique pour router **tout le trafic réseau via WireGuard ou OpenVPN tunnelé dans Tor** sur Ubuntu/Debian. Le daemon tourne en arrière-plan en tant que service systemd et gère automatiquement Tor, WireGuard et OpenVPN, le blocage hors tunnel (kill switch), le blocage IPv6, le partage LAN et la surveillance de connectivité. Il fonctionne aussi sur un **serveur sans écran**, configuré en ligne de commande : SSH et les services du serveur restent joignables une fois le tunnel monté.

*Katakomba s'appelait auparavant « Tor-VPN Manager » : une installation existante est migrée automatiquement (voir [Migration depuis Tor-VPN Manager](#migration-depuis-tor-vpn-manager)).*

---

## Table des matières

1. [Architecture globale](#architecture-globale)
2. [Prérequis](#prérequis)
3. [Installation](#installation)
4. [Serveur sans écran](#serveur-sans-écran)
5. [Passerelle (machine virtuelle)](#passerelle-machine-virtuelle)
6. [WireGuard à travers Tor](#wireguard-à-travers-tor)
7. [Structure du projet](#structure-du-projet)
8. [Interface graphique](#interface-graphique)
9. [CLI `katakomba`](#cli-katakomba)
10. [Fonctionnement détaillé du daemon](#fonctionnement-détaillé-du-daemon)
11. [Chaînes iptables](#chaînes-iptables)
12. [Failover et watchdog](#failover-et-watchdog)
13. [Partage LAN](#partage-lan)
14. [DNS split — Domaines locaux](#dns-split--domaines-locaux)
15. [Configuration Tor (torrc)](#configuration-tor-torrc)
16. [Réparation réseau automatique](#réparation-réseau-automatique)
17. [Format config.json](#format-configjson)
18. [Tests](#tests)
19. [Traductions](#traductions)
20. [Sécurité](#sécurité)
21. [Premiers pas](#premiers-pas)
22. [Désinstallation](#désinstallation)

---

## Architecture globale

```
Utilisateur
    │
    ├── katakomba gui          ──►  GUI (main.py → gui/app.py)
    │                              • Lit/écrit config.json et torrc
    │                              • Pilote le service via polkit
    │                              • Veille en arrière-plan, notifie les coupures
    │                              • Ne touche jamais aux processus réseau
    │
    ├── katakomba <commande>   ──►  CLI wrapper (/usr/local/bin/katakomba)
    │                              • Appelle systemctl
    │
    └── systemd              ──►  katakomba.service
                                   │
                                   └── daemon/  (root)
                                         │
                                         ├── Tor  (subprocess, port 9050/9051)
                                         │         └── torrc optionnel
                                         │
                                         ├── OpenVPN ──► SOCKS5 127.0.0.1:9050 ──► Tor ──► Internet
                                         │              (katakomba-vpn user, no privileges; tun-katakomba)
                                         │
                                         ├── WireGuard (noyau, tun-katakomba) ──► pont_wg.py ──► SOCKS5 9050 ──► Tor
                                         │              (pont sous katakomba-vpn, sans aucun droit)
                                         │
                                         ├── iptables  (kill switch, IPv6 block, LAN sharing)
                                         │
                                         └── Watchdog  (connectivité)


Flux réseau complet :
  Application → tun-katakomba → OpenVPN → SOCKS5:9050 → Tor → Relais Tor → Serveur VPN → Internet
  Application → tun-katakomba → WireGuard → pont (TCP) → SOCKS5:9050 → Tor → … → Serveur VPN → Internet
```

Le GUI et le daemon sont **entièrement découplés** : le GUI écrit uniquement des fichiers de configuration et invoque systemd. Il ne surveille aucun processus et ne peut pas interférer avec la connexion active.

---

## Prérequis

| Composant | Version minimale | Rôle |
|-----------|-----------------|------|
| Ubuntu / Debian | 24.04 / 13 | Système de base |
| Python | 3.8+ | Daemon + GUI |
| GTK 4 + libadwaita | 1.5+ | Interface graphique (`python3-gi`, `python3-gi-cairo`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`, `librsvg2-common`). Inutile sans interface (serveur) |
| tor | — | Proxy SOCKS5 et réseau Tor |
| openvpn | 2.4+ | Tunnel chiffré vers le fournisseur VPN (transport OpenVPN) |
| wireguard-tools + module noyau `wireguard` | — | Transport WireGuard (module présent dans tout noyau Linux ≥ 5.6) |
| python3-cryptography | — | Emballage VMess du pont WireGuard et clés du WireGuard géré (IVPN, Mullvad) |
| iptables, iproute2 | — | Blocage hors tunnel, routes, partage LAN (installés d'office depuis la v4.13.0 : absents des images cloud minimales) |
| dnsmasq | — | **Optionnel** — serveur DHCP du partage LAN ; obligatoire quand le partage sert le DHCP *(v4.13.0)* |
| curl | — | Mesure de débit et tests de connectivité |
| systemd + systemd-resolved | — | Gestion du service et DNS (resolved non requis en [mode passerelle](#passerelle-machine-virtuelle)) |

---

## Installation

### Par paquet `.deb` (recommandé)

Téléchargez deux fichiers depuis la **[dernière version publiée](https://github.com/Derbosoft/Katakomba/releases/latest)** : `katakomba_<version>_all.deb`, et le pont WireGuard compilé pour votre processeur, `katakomba-pont_<version>_amd64.deb` (PC) ou `katakomba-pont_<version>_arm64.deb` (ARM 64 bits ; `dpkg --print-architecture` donne le vôtre). Puis :

```bash
sudo apt install ./katakomba_<version>_all.deb ./katakomba-pont_<version>_amd64.deb   # ou _arm64.deb
```

Le pont compilé est recommandé, pas obligatoire : sans lui, Katakomba se sert de son pont en Python (voir *Pont compilé*). `apt` ne le télécharge pas de lui-même, faute de dépôt : si vous n'installez que le premier fichier, il se contente de citer `katakomba-pont` parmi les paquets recommandés.

`apt` installe les dépendances et configure tout. Ouvrez ensuite « Katakomba » dans le menu des applications : l'assistant prend le relais (voir *Premiers pas*). Les administrateurs de la machine (groupe `sudo`) reçoivent l'accès à l'interface. Pour un autre compte : `sudo katakomba autoriser <utilisateur>`. Pour qu'un compte (une supervision, un tableau de bord) puisse seulement *lire* l'état, sans aucun droit sur la configuration : `sudo katakomba autoriser <utilisateur> --statut` (v3.12.0).

> **Juste après l'installation**, fermez puis rouvrez votre session : elle a été ouverte avant que votre compte reçoive l'accès. L'interface le signale si besoin. Sur les distributions qui fournissent `sg` (Debian notamment), `katakomba gui` s'en charge sans reconnexion.

Pour un serveur ou une machine sans écran, prenez plutôt `katakomba-headless_<version>_all.deb` : voir [Serveur sans écran](#serveur-sans-écran).

**Construire les paquets** depuis les sources, sans root :
```bash
bash packaging/build-deb.sh          # → dist/katakomba_<version>_all.deb
                                     #   dist/katakomba-headless_<version>_all.deb
                                     #   dist/katakomba-image_<version>_all.deb
bash packaging/build-pont.sh         # → dist/katakomba-pont_<version>_amd64.deb
                                     #   dist/katakomba-pont_<version>_arm64.deb
                                     #   (sur un PC amd64, avec podman)
```
Les deux viennent du même code. `katakomba-headless` laisse de côté l'interface (GTK, lanceur, fiche AppStream, icône, polkit) ; du dossier `gui/`, il ne garde que `modele.py`, dont se servent les commandes de configuration. Les deux paquets se remplacent l'un l'autre (`Conflicts`/`Replaces`) : installer l'un retire l'autre et garde vos réglages. Le troisième, `katakomba-image` *(v4.16.0)*, est indépendant des deux : il fabrique des images de VM, sans exiger ni retirer Katakomba (voir [Image de VM toute prête](#passerelle-machine-virtuelle)). Le quatrième, `katakomba-pont` *(v5.0 ; arm64 depuis la v5.1)*, est le pont WireGuard compilé (voir *Pont compilé*) : il est construit dans un conteneur figé (`ubuntu:24.04` par empreinte, paquets d'Ubuntu à une date fixe, Rust et crates par empreintes), compilé sans réseau ; il ne faut donc pas Rust sur la machine, seulement `podman`.
Le champ `Maintainer` est un pseudonyme fixe, jamais repris de l'auteur du commit courant (`DEB_MAINTAINER` le remplace au besoin). Il est visible de quiconque inspecte le paquet.

Le paquet réutilise `install.sh` en « mode paquet » (`KATAKOMBA_PAQUET=1`, appelé par le `postinst`). Il n'existe donc qu'une seule procédure d'installation, et les deux voies configurent le système à l'identique.

### Vérifier un téléchargement

*(v3.11.0)* Les paquets d'une version sont construits par GitHub Actions depuis le commit du tag ([`publication.yml`](.github/workflows/publication.yml)), jamais sur un poste personnel. Trois vérifications indépendantes :

```bash
sha256sum -c SHA256SUMS --ignore-missing                                   # 1. le fichier est intact
gh attestation verify katakomba_<version>_all.deb -R Derbosoft/Katakomba   # 2. construit par ce dépôt, depuis quel commit
```

`gh attestation` demande GitHub CLI 2.49 ou plus récent (le paquet `gh` d'Ubuntu peut être plus ancien) ; les attestations sont aussi listées sur la [page Attestations](https://github.com/Derbosoft/Katakomba/attestations) du dépôt, avec le workflow et le commit d'où sort chaque paquet.

3. **Le reconstruire vous-même.** La construction est reproductible : dates fixées à celle du commit, propriétaires et droits normalisés, taille installée calculée sur le contenu. Depuis le commit du tag, `bash packaging/build-deb.sh` donne les mêmes octets que la version publiée :

```bash
git clone https://github.com/Derbosoft/Katakomba && cd Katakomba && git checkout v<version>
bash packaging/build-deb.sh && sha256sum dist/*.deb      # à comparer avec SHA256SUMS
bash packaging/build-pont.sh && sha256sum dist/*.deb     # dès la v5.0 : katakomba-pont aussi (podman)
```

Les actions GitHub utilisées par les workflows sont figées par empreinte de commit (une étiquette comme `v4` peut être déplacée vers un autre code, pas une empreinte), et Dependabot propose les mises à jour.

### Depuis les sources

```bash
sudo bash install.sh                    # avec l'interface graphique
sudo bash install.sh --sans-interface   # serveur : ni GTK, ni lanceur, ni polkit
```

L'installateur effectue **7 étapes** :

**1. Dépendances**
```bash
apt install tor openvpn python3 curl python3-gi python3-gi-cairo gir1.2-gtk-4.0 gir1.2-adw-1 librsvg2-common
```
`dnsmasq` ne sert qu'au partage LAN (désactivé par défaut) : depuis la v3.6.1 il n'est installé que s'il est déjà présent ou si le partage est configuré, plutôt qu'installé puis désactivé aussitôt. Pour l'ajouter plus tard : `sudo apt install dnsmasq`.

> **`KATAKOMBA_SKIP_APT=1` — rejouer l'installeur sans réseau (v3.6.3).** Utile quand seule l'unité systemd ou le CLI a changé sur une machine déjà installée, d'autant que le seul chemin réseau disponible peut être le tunnel que ce daemon est justement en train de monter.
>
> ```bash
> sudo KATAKOMBA_SKIP_APT=1 bash install.sh
> ```
>
> Le garde n'est pas une simple dérogation : il **vérifie que toutes les dépendances sont présentes** (`tor`, `openvpn`, `python3`, `curl`, GTK 4 et libadwaita 1.5+) et **refuse de continuer** sinon. Sauter `apt` sur une machine incomplète produirait une installation à moitié fonctionnelle, plus difficile à diagnostiquer qu'un échec franc.

**2. Répertoire de configuration**
- Crée `/etc/katakomba/` en `root:katakomba 2770` (groupe katakomba : GUI sans root)
- Crée l'utilisateur système `katakomba-vpn`, sans shell ni répertoire personnel : OpenVPN tourne sous cet utilisateur, sans aucun privilège (v3.9.0)
- Crée `/var/lib/katakomba/` (`root`, 0755) et y déplace les données Tor d'une version antérieure (guards conservés)
- Installe un **torrc par défaut** (circuits longs et stables) s'il n'en existe pas déjà un — un torrc personnalisé n'est jamais écrasé
- Migration automatique si une config d'avant la v3.2 existe dans `/root/.config/tor-vpn-manager/` ou `/opt/tor-vpn-manager/`
- Aucune écriture en root à travers un lien symbolique posé dans ce répertoire (que le groupe peut modifier)

**3. Code du programme (v3.7.0)**
- Copie le programme dans `/opt/katakomba`, propriété de `root:root` ; seul `providers/` y reste inscriptible par le groupe `katakomba`
- Reprend les `.ovpn` de l'ancien `providers/` sans rien écraser, et rend relatifs les chemins `.ovpn` absolus de `config.json`

> **Pourquoi.** Jusqu'à la v3.6.4, le service exécutait le code **depuis le clone de l'utilisateur**. N'importe quel programme lancé sous ce compte pouvait réécrire `daemon/*.py` et obtenir root au redémarrage suivant, sans mot de passe. **Après une modification du code source, relancez `sudo bash install.sh`** : le service exécute la copie de `/opt`, pas le clone.

**4. Services système**
- Active et démarre `systemd-resolved`
- **Désactive** et **arrête** le service `tor` système — le daemon gère Tor directement en subprocess pour contrôler précisément son démarrage, ses logs et son redémarrage

**5. Service systemd**
Crée `/etc/systemd/system/katakomba.service` :
- `ExecStartPre` : script de nettoyage (efface les règles orphelines d'une session précédente, sauf le blocage hors tunnel, que le daemon remplace d'un seul tenant)
- `ExecStart` : `python3 -m daemon` lancé depuis `/opt/katakomba`
- `ExecStopPost` : même script ; il ne lève le blocage hors tunnel que si le service s'arrête, pas s'il redémarre ou sort en échec *(v4.7.0)*
- `Restart=on-failure`, relance 20 s après un échec, tentatives illimitées (`StartLimitIntervalSec=0`)
- `Type=notify` + `WatchdogSec=90` : le daemon signale sa vivacité toutes les ~3s ; s'il gèle (deadlock), systemd le tue et le relance
- `KillMode=control-group` : systemd tue tout le groupe (Tor, OpenVPN, dnsmasq inclus)
- `TimeoutStopSec=30`
- `RestartPreventExitStatus=78` : sans fournisseur configuré, le daemon sort en 78 et n'est pas relancé toutes les 20 s
- `RuntimeDirectory=katakomba katakomba-vpn` : `/run/katakomba` (0700) contient le torrc validé et le pid de dnsmasq ; `/run/katakomba-vpn` (0750, groupe `katakomba-vpn`) contient le `.ovpn` validé et `auth.tmp`, lisibles par OpenVPN seul. Les deux sont supprimés par systemd à l'arrêt, même après un crash
- Durcissement (v3.11.0, exposition `systemd-analyze security` **8.7 → 3.6**) :
  - droits root limités au réseau et au changement d'utilisateur (`CapabilityBoundingSet` : `NET_ADMIN`, `NET_RAW`, `NET_BIND_SERVICE`, `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`, `DAC_READ_SEARCH`, `FOWNER`, `KILL`) : plus de chargement de module, de montage, de `ptrace`, d'accès brut aux disques ;
  - système de fichiers en lecture seule (`ProtectSystem=strict`) sauf `/etc/katakomba`, `/var/lib/katakomba`, `/run`, le drop-in DNS et les baux de dnsmasq ;
  - un seul périphérique, `/dev/net/tun` (`DevicePolicy=closed`) ;
  - `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `RestrictNamespaces`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectControlGroups`, `LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID`, en plus de `NoNewPrivileges`, `PrivateTmp`, `ProtectHome` ;
  - volontairement absents : `ProtectKernelTunables` (le daemon écrit dans `/proc/sys/net`), `ProtectProc=invisible` (il doit voir Tor, qui tourne sous `debian-tor`, pour l'arrêter), `PrivateDevices` (`/dev/net/tun`), et `User=root` (root est le défaut ; avec un `CapabilityBoundingSet` restreint, systemd 259 laisse `CAP_SETUID` hors des droits effectifs, et Tor ne pouvait plus passer à `debian-tor` : la régression de la v3.11.0, corrigée en v3.11.1).

  Blocage hors tunnel, OpenVPN sans privilège et connexions entrantes ont été vérifiés avec exactement ces droits et ce filtre d'appels système, dans un espace réseau isolé (54 contrôles) ; sans `CAP_NET_ADMIN`, ils échouent : la restriction s'appliquait bien.

**6. Hook veille/réveil**
Installe `/lib/systemd/system-sleep/katakomba-sleep` : redémarre automatiquement le daemon 3 secondes après chaque réveil de veille ou hibernation — **s'il tournait** (`try-restart` depuis la v3.7.0 ; `restart` démarrait aussi un service arrêté exprès). Sans ce hook, les circuits Tor sont périmés au réveil mais le port 9050 reste ouvert, ce qui amène OpenVPN à se reconnecter sans passer par Tor.

**7. CLI et lanceur GUI**
- Installe `/usr/local/bin/katakomba` (copie de `katakomba-cli.sh`)
- Installe l'icône et crée `/usr/share/applications/org.katakomba.Katakomba.desktop` (menu des applications, sans démarrage automatique). Il porte l'identifiant de l'application : sans cela, GNOME n'afficherait pas ses notifications. L'ancien `katakomba.desktop` est retiré
- Installe la règle polkit `/usr/share/polkit-1/rules.d/50-katakomba.rules` (connexion et déconnexion sans mot de passe pour le groupe `katakomba`) et les invites de `/usr/share/polkit-1/actions/org.katakomba.policy`

### Migration depuis Tor-VPN Manager

Katakomba s'appelait « Tor-VPN Manager » jusqu'à la v3.7.0. `install.sh` (et le paquet `.deb`, qui remplace l'ancien paquet `tor-vpn-manager`) reprend une installation existante sans rien perdre :

| Ancien | Nouveau |
|---|---|
| service `tor-vpn-manager` | service `katakomba` (redémarré si l'ancien tournait) |
| commande `tor-vpn` | commande `katakomba` |
| groupe `torvpn` | groupe `katakomba` — **même GID** : membres conservés, sessions ouvertes sans reconnexion |
| `/etc/tor-vpn-manager` | `/etc/katakomba` (réglages, comptes, torrc) |
| `/var/lib/tor-vpn-manager` | `/var/lib/katakomba` (données Tor : les guards sont conservés) |
| `/opt/tor-vpn-manager/providers` | `/opt/katakomba/providers` |
| sauvegardes `.tvpn` | sauvegardes `.katakomba` (les `.tvpn` restent importables) |

L'ancien service est arrêté en premier : son nettoyage retire ses règles iptables, son DNS split et son dnsmasq. Les chemins écrits en dur (`.ovpn` absolus dans `config.json`, `DataDirectory` du torrc) sont réécrits, sans jamais suivre un lien symbolique. L'ancienne unité, le hook de veille, la commande `tor-vpn` (seulement si c'est bien la nôtre) et le lanceur sont retirés.

> **Pare-feu en amont qui bloque tout trafic hors tunnel :** pendant la migration, le tunnel est coupé, donc `apt` ne peut rien télécharger. Les dépendances étant déjà installées, lancez : `sudo KATAKOMBA_SKIP_APT=1 bash install.sh`

---

## Serveur sans écran

*(v3.10.0)* Katakomba fonctionne aussi sur un serveur, ou toute machine sans écran : pas de GTK, configuration en ligne de commande, et **les connexions entrantes restent joignables** une fois le tunnel monté (SSH, serveur web…).

### Installer

```bash
sudo apt install ./katakomba-headless_<version>_all.deb ./katakomba-pont_<version>_amd64.deb   # ou _arm64.deb
# ou, depuis les sources :
sudo bash install.sh --sans-interface
```

### Configurer et démarrer

```bash
katakomba fournisseur ajouter ivpn.ovpn       # ou un .zip ; identifiant et mot de passe OpenVPN demandés
katakomba fournisseur ajouter nl-153.conf --name proton   # WireGuard : rien à saisir
sudo katakomba start --essai                  # s'arrête seul au bout de 5 min sans confirmation
katakomba doctor                              # tout est OK ?
sudo katakomba confirm                        # on le garde
```

Le fichier du fournisseur est adapté exactement comme par l'assistant de l'interface (TCP, fichiers annexes intégrés, scripts retirés), et le résumé des modifications s'affiche. Les identifiants sont saisis sans écho, ou lus sur l'entrée standard pour un script, **jamais en argument** (ils seraient visibles de tous dans la liste des processus) :

```bash
printf '%s\n%s\n' "$VPN_USER" "$VPN_PASS" | katakomba fournisseur ajouter ivpn.ovpn --stdin
```

**`start --essai [MIN]` : un filet de sécurité pour l'administration à distance.** Le service s'arrête de lui-même au bout de MIN minutes (5 par défaut), sauf `sudo katakomba confirm`. Si quoi que ce soit coupe votre session, l'accès revient tout seul. `katakomba start` le propose quand il détecte une session SSH. `stop` annule un essai en cours.

### Toutes les commandes de configuration

En root, ou en membre du groupe `katakomba` (sans `sudo`, comme l'interface). Les réglages sont lus au démarrage du service : chaque modification rappelle de lancer `sudo katakomba restart`.

| Commande | Effet |
|---|---|
| `fournisseur liste` | Fournisseurs par ordre de priorité, avec leur nombre de comptes |
| `fournisseur ajouter <fichier.ovpn\|.zip\|.conf…> [--name NOM] [--stdin]` | Ajoute un fournisseur, en dernière priorité : OpenVPN (`.ovpn`, `.zip`) ou WireGuard (`.conf`) |
| `fournisseur retirer <nom>` | Le retire (ses fichiers restent sur le disque) |
| `fournisseur priorite <nom> <rang>` | Le déplace dans l'ordre de bascule |
| `fournisseur managed <mullvad\|ivpn> [--name NOM] [--stdin]` | Fournisseur sans fichier, par numéro de compte, en WireGuard géré |
| `fournisseur devices <nom>` | Mullvad : appareils, places prises et échéance de chaque compte, par Tor (v4.5.0) |
| `fournisseur wg-auto <nom> on\|off` | WireGuard géré (IVPN, Mullvad) : clé enregistrée par Katakomba ; `countries NL,CH\|all`, `reserved on\|off` |
| `fournisseur random <nom> on\|off\|default` | Ordre des comptes propre à ce fournisseur : au hasard, dans l'ordre de la liste, ou `default` pour suivre `random-account` (v4.6.0) |
| `fournisseur transports <nom> <ordre\|default>` | Ordre des transports propre à ce fournisseur (`openvpn,wireguard`…), ou `default` pour suivre le réglage général |
| `compte liste\|ajouter\|retirer <fournisseur> …` | Comptes d'un fournisseur : `ajouter` demande les identifiants OpenVPN, ou ajoute des `.conf` donnés en argument ; `retirer <fournisseur> wg2` retire un fichier WireGuard |
| `exclusion liste\|ajouter\|retirer <adresse\|réseau\|domaine>` | Exclusions du tunnel et domaines locaux, mêmes contrôles que l'interface |
| `reglage` | Réglages actuels |
| `reglage <réglage> <valeur> […]` | Plusieurs paires dans une même commande sont validées ensemble *(v4.14.0)*. `kill-switch`, `block-ipv6`, `auto-reconnect`, `random-account` (`on`/`off`), `transports` (`wireguard,openvpn`, `openvpn,wireguard`, `wireguard`, `openvpn`), `local-dns` (adresse ou `aucun`), `circuit-check`, `circuit-min-kbs`, `circuit-retries`, `circuit-recheck-min` (minutes, `0` = une fois par démarrage), `primary-retry-min` (minutes, `0` = jamais) ; partage LAN *(v4.13.0)* : `lan-share`, `lan-dhcp` (`on`/`off`), `lan-iface` (carte, ou `aucun`), `lan-gateway` (adresse IPv4), `lan-subnet` (réseau IPv4) |
| `sauvegarde exporter\|restaurer <fichier.zip>` | Même format que la sauvegarde de l'interface ; l'export est en `600` (il contient les identifiants) |

Messages et aide (`katakomba help`) suivent la langue du système. Les commandes existent aussi en anglais (`provider add`, `exclude remove`, `set`, `backup`, `start --trial`…), le nom sous lequel les présente l'aide.

### Les connexions entrantes restent joignables

Une fois Internet routé dans le tunnel, la réponse à une connexion entrante partirait elle aussi dans le tunnel : elle arriverait au client depuis une autre adresse, et la session tomberait. Démarrer le service sur un serveur administré en SSH vous coupait la main.

Le daemon marque désormais les connexions entrantes et renvoie leurs réponses par la carte réseau par laquelle elles sont arrivées (voir [Connexions entrantes](#connexions-entrantes-v3100)). Seules les réponses sont concernées : elles vont à qui a contacté la machine par son adresse réelle, et la connaît donc déjà. **Tout ce que la machine émet elle-même passe toujours par le tunnel.** Une session SSH ouverte avant le démarrage du service survit à la montée du tunnel, aux reconnexions et à l'arrêt ; `katakomba doctor` le vérifie (ligne *Connexions entrantes*).

---

## Passerelle (machine virtuelle)

*(v4.13.0)* Katakomba peut tourner dans une petite machine virtuelle qui ne sert qu'à partager son tunnel : l'hôte, ou d'autres machines, n'ont alors plus que cette passerelle pour route vers Internet.

### Installer

```bash
sudo bash install.sh --sans-interface --passerelle
# par le paquet :
sudo KATAKOMBA_PASSERELLE=1 apt install ./katakomba-headless_<version>_all.deb ./katakomba-pont_<version>_amd64.deb   # ou _arm64.deb
```

`--passerelle` (retenu d'une mise à jour à l'autre, `--sans-passerelle` pour y renoncer) : ni DNS split, ni hook de veille, ni systemd-resolved requis. Les clients du partage reçoivent le DNS du VPN par la passerelle (`KATAKOMBA_LAN_DNS`), sans lui. Si resolved est tout de même actif, le DNS du VPN lui est appliqué ; sinon, la résolution de la passerelle elle-même n'est pas gérée. `katakomba doctor` en tient compte et vérifie le partage LAN.

**Image de VM toute prête** *(v4.16.0)* : le paquet `katakomba-image` fabrique une image qcow2 (serveur ou passerelle, Debian 13, Ubuntu 24.04 ou 26.04), configurée au premier démarrage par cloud-init : `katakomba-image construire debian13 passerelle`. C'est un paquet à part, publié avec chaque version : il porte la recette Packer ([`packer/`](packer/README.fr.md)) et le paquet `katakomba-headless` de la même version, qui va dans l'image. Il ne dépend pas de Katakomba, et Katakomba ne dépend pas de lui. Packer lui-même vient du dépôt de HashiCorp (absent de Debian et d'Ubuntu).

`iptables` fait partie des dépendances installées (absent des images cloud minimales). `dnsmasq` est **obligatoire** quand le partage LAN sert le DHCP : l'installation échoue sans lui. Avec des clients à adresse fixe (`lan-dhcp off`), il n'est pas nécessaire.

### Partage LAN en console

```bash
katakomba reglage lan-iface ens4          # carte vers les clients, PAS celle de la route par défaut
katakomba reglage lan-subnet 10.0.0.0/24 lan-gateway 10.0.0.1   # adresse que prend la passerelle sur cette carte
katakomba reglage lan-dhcp off            # clients à adresse fixe
katakomba reglage lan-share on
sudo katakomba restart
```

Il faut **deux cartes** : l'une porte la route par défaut (Tor sort par elle), l'autre mène aux clients. Le partage refuse la carte de la route par défaut, et retire les adresses de la carte de partage pour y poser `lan-gateway`. Un client à adresse fixe prend une adresse du sous-réseau, `lan-gateway` comme passerelle **et comme DNS**.

La passerelle doit appartenir au sous-réseau. Pour changer de sous-réseau, changez les deux dans la même commande : `katakomba reglage lan-subnet 192.168.124.0/24 lan-gateway 192.168.124.1`. Chacun seul est refusé contre l'ancienne valeur de l'autre.

### Blocage permanent

```bash
sudo katakomba blocage-permanent on       # off, status
```

Le blocage hors tunnel (sorties et routage) et le filtrage des clients du partage (`KATAKOMBA_LAN_FWD`) sont posés **dès le démarrage de la machine**, avant le réseau, par `katakomba-blocage.service`, puis gardés à l'arrêt du service, après le filet de 30 s et par `repair_network.sh`. Seuls `blocage-permanent off` et la désinstallation les retirent. Le réglage impose le blocage hors tunnel même si `kill-switch` est à `off`. Service arrêté, rien ne sort hors du tunnel sauf Tor et le réseau local, et les clients du partage ne sortent pas du tout. Vérifié sur un vrai noyau : service arrêté, adresse de la carte de partage reposée par le système, un client ne sort pas par la carte réseau.

### État lisible depuis l'hôte (vsock)

```bash
sudo katakomba vsock on [PORT]            # 51875 par défaut ; off, status
sudo katakomba vsock restart secret       # v4.14.0 : restart réservé à un secret (affiché) ; off, on
# depuis l'hôte :
echo status | socat - VSOCK-CONNECT:<CID de la VM>:51875
echo "restart $SECRET" | socat - VSOCK-CONNECT:<CID de la VM>:51875
```

Quatre commandes, une ligne de JSON en réponse : `status` (le JSON du socket d'état), `ip` (adresse de sortie, demandée par le tunnel), `doctor` (comme `katakomba doctor --json`), `restart`. Rien d'autre : ni configuration, ni arrêt, ni levée du blocage. Seul l'hôte de la machine virtuelle est servi (CID 2) ; sur une machine qui héberge elle-même des machines virtuelles, leurs connexions sont refusées. Désactivé par défaut.

vsock ne transmet pas le compte qui appelle : sur l'hôte, **tout compte** peut joindre l'écoute. Pour `restart` *(v4.14.0)* : `vsock restart off` le retire, `vsock restart secret [SECRET]` le réserve à `restart <secret>` (secret de 16 à 48 caractères `A-Z a-z 0-9 _ -`, tiré au hasard s'il n'est pas donné), `vsock restart on` le rouvre (le défaut, comme en 4.13). Gardez le secret à root seul sur l'hôte. Le réglage est dans `/var/lib/katakomba/vsock-restart`, à root seul en 600, et non dans `/etc/katakomba`, que le groupe katakomba peut modifier. S'il est abîmé, lisible par d'autres ou n'appartient pas à root, `restart` est refusé. Chaque refus est consigné (`journalctl -t katakomba-vsock`). `status`, `ip` et `doctor` restent ouverts : ils ne changent rien.

### Plusieurs passerelles, un même lot de comptes

Deux passerelles sur le même compte au même moment : le fournisseur coupe l'une des deux. Un script posé par l'administrateur, **`/usr/local/lib/katakomba/reserver-compte`**, est appelé avant l'usage de chaque compte et peut le refuser :

```
reserver-compte reserver|liberer <fournisseur> <transport> <numéro> <empreinte>
```

Code 0 : compte accordé ; tout autre code, ou pas de réponse en 30 s : refusé, le compte passe en quarantaine et le suivant est essayé. `liberer` est appelé quand le compte est quitté (changement de compte, arrêt) — au mieux : après un plantage, il ne vient pas, prévoyez une expiration de votre côté. `reserver` est rappelé à chaque reconnexion du même compte. L'empreinte (16 caractères hexadécimaux, SHA-256 de l'identifiant OpenVPN ou du nom du fichier `.conf`) est la même sur chaque passerelle qui a le même compte, sans le dévoiler. Le script et son dossier doivent appartenir à root, sans droit d'écriture pour le groupe ni les autres : sinon il est refusé, et **aucun compte n'est utilisé** tant qu'il est là. Il tourne dans le bac à sable du service : réseau local joignable (le blocage hors tunnel le laisse passer), pas de vsock, fichiers en écriture seulement sous `/run`, `/etc/katakomba` et `/var/lib/katakomba`. Le WireGuard géré (IVPN, Mullvad) n'est pas concerné : chaque machine y a sa propre clé.

### Derrière un réseau NATé

La carte de sortie de la passerelle peut être derrière le NAT de l'hôte : les routes `/32` des relais Tor et la règle `uidrange` de `debian-tor` passent par la passerelle d'origine, quelle qu'elle soit, pourvu que la route par défaut ait un `via`. Deux points sont de votre côté :

- **l'hôte ne doit pas renvoyer le trafic de la passerelle vers elle-même.** Si sa seule route par défaut mène à la passerelle, le trafic que la VM émet (Tor compris) et que l'hôte NATe repart… vers la VM : Tor dépendrait du tunnel qui dépend de lui. Il faut une route à part pour ce qui vient de la VM (règle de routage sur la carte d'entrée, ou table dédiée vers la vraie passerelle) ;
- **l'IPv6 de l'hôte** ne passe pas par le tunnel : sans route IPv6 par défaut ailleurs, rien ne sort ; sinon il sort à découvert.

Pour une carte gérée par systemd-networkd (images cloud) : `ManageForeignRoutes=no` et `ManageForeignRoutingPolicyRules=no` dans `networkd.conf`, et la carte de partage déclarée sans passerelle ni DHCP, ou `Unmanaged=yes`.

---

## WireGuard à travers Tor

*(v4.0.0)* Chaque fournisseur peut servir **WireGuard**, **OpenVPN**, ou les deux. Des fournisseurs abandonnent OpenVPN (Mullvad l'a fait en 2026) : Katakomba fait passer WireGuard dans Tor de la même façon, avec les mêmes protections.

### Le problème, et la solution

Tor ne transporte que du TCP ; WireGuard ne parle qu'UDP. Entre les deux, un **pont** (`pont_wg.py`) emballe les paquets de WireGuard dans une connexion TCP, de la façon que le fournisseur sait déballer, et la fait passer par Tor :

```
interface WireGuard (noyau, tun-katakomba) ──UDP──► pont, 127.0.0.1:51871
                                                      │  emballage du fournisseur
                                                      ▼
                                              SOCKS de Tor ──► circuit Tor ──► serveur du fournisseur (TCP)
                                                                                 │ déballage
                                                                                 ▼
                                                                            serveur WireGuard
```

Rien de ce qui entoure WireGuard n'est chiffré ni vérifié par le pont : ce n'est qu'un moyen de passer. L'authentification et le chiffrement, c'est WireGuard qui les assure, de bout en bout.

**Pont compilé** *(v5.0.0 ; arm64 depuis la v5.1.0)* : le paquet `katakomba-pont` (amd64 et arm64), recommandé mais facultatif, installe le même pont écrit en Rust (`/usr/libexec/katakomba/pont-wg`), qui prend la place de `pont_wg.py`. Pour l'ajouter à une installation existante :

```bash
sudo apt install ./katakomba-pont_<version>_amd64.deb   # ou _arm64.deb
sudo systemctl restart katakomba        # le pont est choisi à son lancement
```

Sur un banc sans Tor, il a consommé environ deux fois moins de CPU par Go et 3 à 5 fois moins de mémoire ([BENCHMARKS.fr.md](BENCHMARKS.fr.md#pont-compilé-v500)) ; à travers Tor, le débit reste celui de Tor. Il tient le même contrat, vérifié par la même série d'essais (`tests/test_pont_contrat.py`), que la CI passe au binaire même du paquet, avec un vrai tunnel WireGuard à travers lui, sur de vraies machines amd64 et arm64. Il n'a pas encore été essayé sur un Raspberry Pi. Le daemon ne le lance que si le fichier et ses dossiers appartiennent à root et ne sont modifiables que par lui. Un pont compilé refusé, muet au démarrage ou arrêté de lui-même (erreur, plantage) cède la place à `pont_wg.py`, jusqu'à sa mise à jour ou au redémarrage du service : il ne coûte jamais le tunnel. Un arrêt demandé par le service lui-même, par exemple pour tirer un nouveau circuit Tor, ne compte pas. `katakomba doctor` indique quel pont porte le tunnel, et pourquoi ce n'est pas le pont compilé quand il est installé. Pour revenir à `pont_wg.py` : `sudo apt remove katakomba-pont`, puis redémarrer le service.

### Fournisseurs et emballages

L'emballage est choisi d'après le fichier `.conf`, sans rien régler :

| Fournisseur | Emballage | Port | Fichier WireGuard | Reconnu à |
|---|---|---|---|---|
| **Proton VPN** | mode « Stealth » : TLS, trames TunSafe | TCP 443, même IP que le serveur | téléchargé sur account.protonvpn.com (offre gratuite comprise) | par défaut |
| **Mullvad** | udp-over-tcp : chaque paquet précédé de sa taille | TCP 443, même IP que le serveur | aucun : **WireGuard géré**, par numéro de compte (voir plus bas), ou générateur de configuration de mullvad.net | son DNS (10.64.0.1) ou son adresse IPv6 interne |
| **IVPN** | V2Ray : VMess sans chiffrement, déguisé en HTTP | TCP 80, adresse V2Ray du serveur | aucun : **WireGuard géré** (voir plus bas), ou créé par `ivpn.py` | ses commentaires `# Katakomba-…` |

Les formats viennent du code source publié par les fournisseurs (ProtonVPN/wireguard-go, mullvad/udp-over-tcp, ivpn/desktop-app) et de V2Ray (v2fly/v2ray-core). Proton et IVPN ont été vérifiés pour de vrai à travers Tor ; les ports udp-over-tcp de Mullvad (80, 443, 5001) acceptent les connexions venues de sorties Tor. Un réglage explicite reste possible en tête du fichier : `# Katakomba-Emballage = mullvad`, `# Katakomba-Serveur = IP:80`.

**IVPN** ne fournit pas de fichier WireGuard : son application génère une clé et l'enregistre sur le compte. Katakomba fait de même, **à travers Tor** (certificat de l'API vérifié) : c'est le **WireGuard géré**, décrit ci-dessous. Pour créer un fichier à la main, `ivpn.py` reste disponible ; il ne force jamais une session :

```bash
python3 /opt/katakomba/ivpn.py --socks 127.0.0.1:9050 --compte-katakomba 1 --pays NL --sortie ivpn-nl.conf
# numéro de compte : --compte-katakomba N (compte n° N du fournisseur « ivpn » de Katakomba),
# ou la variable IVPN_COMPTE — jamais en argument
```

Chaque fichier créé occupe une place d'appareil sur le compte IVPN.

### WireGuard géré (IVPN v4.2.0, Mullvad v4.3.0)

Avec les seuls **numéros de compte**, Katakomba enregistre **lui-même** sa clé WireGuard : aucun fichier à créer, ni à copier d'un PC à l'autre. Conçu pour un **parc de PC qui partagent des comptes** :

| Situation | Ce que fait Katakomba |
|---|---|
| Premier démarrage | Une clé neuve, enregistrée par Tor sur un compte **tiré au hasard** (un parc se répartit de lui-même) : une place d'appareil pour ce PC. Compte plein : le suivant. |
| Redémarrage, reconnexion | **Aucun appel à l'API** : même place, même clé. |
| Chaque connexion *(v4.4.0)* | **Un serveur tiré au hasard** dans les pays choisis, jamais celui de la connexion précédente : au démarrage comme à chaque reconnexion après une coupure, comme `remote-random` d'OpenVPN. La liste des serveurs (environ 100 Ko, par Tor, sans compte) n'est téléchargée qu'à une connexion, et seulement si la copie a plus de 7 jours, ou plus de 24 h après un serveur muet *(v4.4.1)* ; aucun fichier `.conf` n'est stocké. |
| Serveur qui ne répond pas | **Un autre serveur** (trois, dans des villes différentes), jamais un autre compte : la clé vaut partout. |
| Après une semaine | Clé renouvelée, étalé au hasard sur une journée. IVPN : **sur la même session**. Mullvad : **appareil neuf, l'ancien supprimé** — l'API de Mullvad ne donnant que la date de création d'un appareil, elle devient sa **preuve de vie**. Compte plein *(v4.5.0)* : la clé change **sur le même appareil**, une panne de l'API ne coûte donc rien ; sur des comptes réservés, l'appareil reste remplacé toutes les deux semaines, sinon il passerait pour mort auprès des autres PC. |
| Place supprimée ailleurs (compte remis à zéro, site, autre PC) | Constaté après un échec de connexion : nouvel enregistrement, automatique. |
| Abonnement expiré | Constaté à l'ouverture d'une place et après un échec de connexion : place rendue, un autre compte est essayé ; s'il n'en reste aucun, l'étape suivante prend le relais *(v4.5.0)*. |
| Échéance *(v4.5.0)* | Relevée à l'ouverture d'une place et à chaque renouvellement. Une place ouverte avant la v4.5.0 est complétée au démarrage par une seule requête *(v4.6.0)*, même chez un fournisseur de secours. `katakomba doctor` avertit 14 jours avant. |
| Tous les comptes pleins | Le dire et passer à OpenVPN (IVPN ; Mullvad n'en a plus), ou, si les comptes sont **réservés à Katakomba**, récupérer une place : Mullvad, appareils **de plus de 3 semaines** supprimés (PC disparus : un PC vivant renouvelle le sien chaque semaine) ; IVPN, qui ne montre pas les autres sessions, remise à zéro d'un compte (ses autres appareils sont déconnectés ; les PC Katakomba se réenregistrent seuls). |
| API injoignable, captcha | L'étape suivante prend le relais ; l'API n'est rappelée qu'après 15 min (1 h pour un captcha). |
| Image disque clonée | La place est liée à `/etc/machine-id` : le clone ouvre la sienne, sans toucher à celle de l'original. |
| Désinstallation | La place est rendue au compte. |

**Mullvad** (comptes sans mot de passe : le numéro suffit) se crée par son numéro, sans fichier. **IVPN** se gère à partir d'un fournisseur qui a déjà ses numéros de compte (les identifiants OpenVPN d'IVPN), ou se crée de même.

Interface : page Fournisseurs, bouton « Par numéro de compte » ; sous un fournisseur IVPN ou Mullvad, « WireGuard géré par Katakomba », les pays des serveurs et « Comptes réservés à Katakomba ». Console :

```bash
katakomba fournisseur managed mullvad                   # numéro demandé sans écho (ou --stdin, un par ligne)
katakomba compte ajouter mullvad                        # un compte de plus
katakomba fournisseur wg-auto ivpn on                   # IVPN : activer sur un fournisseur existant
katakomba fournisseur wg-auto mullvad countries NL,DE,SE   # pays des serveurs (all : tous)
katakomba fournisseur wg-auto mullvad countries europe     # tous les pays d'Europe (v4.4.0)
katakomba fournisseur wg-auto mullvad reserved on       # récupération des places de PC disparus
```

- **Comptes réservés** : à n'activer que si les comptes ne servent qu'à des PC Katakomba. Mullvad : l'appli officielle d'un téléphone, qui ne renouvelle pas son appareil chaque semaine, serait prise pour un PC disparu. IVPN : un téléphone serait déconnecté lors d'une remise à zéro.
- **Numéros de compte** : chez Mullvad, le numéro est l'identifiant complet du compte ; l'interface et la console n'en montrent que les 4 derniers chiffres.
- **Double authentification (IVPN)** : elle doit être désactivée sur ces comptes, sinon aucune session ne peut s'ouvrir sans vous (le journal le dit).
- **Places** : Mullvad, 5 appareils par compte ; IVPN, 5 en Standard et Plus, 10 en Pro Suite. Prévoir de la marge.
- **Séparation des droits** : les échanges avec l'API passent par `ivpn.py` ou `mullvad.py`, lancés **sans aucun droit** (ils lisent ce que le réseau renvoie) ; le numéro de compte leur est passé par l'entrée standard, jamais en argument, et ils ne voient jamais la clé privée. La place (identifiant, clé privée) vit dans `/var/lib/katakomba/<service>-session.json`, mode 0600, root ; le numéro de compte n'y figure qu'en empreinte. Le `.conf` produit passe par la même validation qu'un fichier importé.
- `katakomba doctor` affiche le compte qui porte la place, ses 4 derniers chiffres, le nom donné à l'appareil par Mullvad (celui de mullvad.net ; aussi au journal) et l'échéance. Les `.conf` éventuels du fournisseur sont ignorés tant que la gestion est active.

### Ajouter des fichiers WireGuard

```bash
katakomba fournisseur ajouter nl-free-153.conf ch-12.conf --name proton   # nouveau fournisseur
katakomba compte ajouter ivpn ivpn-nl.conf                                 # WireGuard pour un fournisseur OpenVPN
katakomba compte liste ivpn                                                # 1. … (OpenVPN), wg1. … (WireGuard)
```

Dans l'interface : l'assistant accepte des `.conf` (aucun identifiant demandé : chaque fichier contient sa clé), et la page Fournisseurs a une ligne « Ajouter des fichiers WireGuard (.conf)… » sous chaque fournisseur. Un `.conf` est reconnu à sa section `[Interface]`, pas à son extension : une configuration OpenVPN livrée en `.conf` reste traitée comme OpenVPN.

### Ordre des transports et secours

Le parcours se fait par **étapes** : un fournisseur et l'un de ses transports. Réglage `transports` (page Réglages, ou `katakomba reglage transports …`) :

| Valeur | Effet chez un fournisseur qui a les deux |
|---|---|
| `wireguard,openvpn` (défaut) | WireGuard d'abord ; OpenVPN en secours quand tous les `.conf` ont échoué |
| `openvpn,wireguard` | L'inverse |
| `wireguard` ou `openvpn` | Un seul transport ; l'autre n'est jamais essayé |

*(v4.1.0)* Un fournisseur peut avoir **son propre ordre**, qui prime sur le réglage général : ligne « Transport » du fournisseur dans la page Fournisseurs (affichée quand il sert les deux transports), ou `katakomba fournisseur transports <nom> openvpn,wireguard` (`default` pour revenir au réglage général). Utile quand un emballage est lent chez un fournisseur : par exemple WireGuard chez Proton, OpenVPN d'abord chez IVPN.

Un fournisseur qui n'a qu'un transport utilise celui-là : une configuration d'avant la v4.0.0, sans `.conf`, se comporte exactement comme avant. Dans une étape WireGuard :

- **aucune poignée de main** (serveur arrêté, clé révoquée, circuit Tor bloqué) : un second essai avec le même fichier, puis le suivant. Le fichier abandonné passe en quarantaine 15 minutes, jamais exclu ;
- **tunnel monté puis perdu** : le même fichier, après temporisation ; le suivant après 5 pertes d'affilée ;
- **WireGuard absent de la machine** (module noyau, `wg`) : l'étape OpenVPN prend le relais tout de suite.

Le tunnel est déclaré actif à la première poignée de main WireGuard, et mort quand le pont s'arrête ou que les poignées de main cessent (plus de 200 s).

### Secours et retour à la première étape

*(v4.5.0)* Un accroc passager au démarrage (API injoignable, serveurs muets) ne doit pas laisser un PC sur son secours jusqu'au prochain redémarrage. Tant que le daemon tourne sur une étape de rang inférieur, il teste l'étape WireGuard la mieux placée toutes les 30 min (40 au plus : le moment est tiré au hasard, pour qu'un parc n'y aille pas d'un seul coup). `katakomba set primary-retry-min <minutes>`, ou la page Réglages ; `0` désactive, tout comme `auto-reconnect off`.

Le test se fait **à côté du tunnel en service, jamais à sa place** : une seconde interface WireGuard (`tun-kksonde`, sans adresse ni route) et un second pont. Couper le tunnel pour essayer coûterait ses connexions ouvertes toutes les 30 minutes, pour rien si la première étape est toujours en panne. Le tunnel n'est remplacé qu'après une **poignée de main réussie**, sur le serveur qui vient de répondre : une seule coupure, au moment où elle sert. Si ce serveur ne répond plus, l'étape échoue vite et le secours reprend.

En mode géré, un test n'appelle pas l'API tant que le PC a sa place et sa liste de serveurs. Les étapes OpenVPN ne sont pas testées : les essayer prendrait une place au compte, et démontre bien plus qu'une poignée de main.

`katakomba doctor` avertit en secours, avec l'étape, depuis quand, la raison et le prochain essai. Le socket de statut donne la même chose à une supervision :

```json
{"provider": "ivpn", "transport": "openvpn", "stage_rank": 2, "stage_count": 2,
 "fallback": {"since": 1793500000, "reason": "accounts_full", "next_try": 1793501800},
 "wg_accounts": [{"service": "mullvad", "provider": "mullvad", "account": 3,
                  "tail": "0693", "device": "Happy Seal", "expires": 1801000000}]}
```

`fallback` est vide hors secours. `reason` : `module_missing`, `accounts_full`, `api_unreachable`, `captcha`, `subscription_expired`, `accounts_refused`, `servers_silent`, `connection_lost`, `config_refused`, `unknown`.

### Ce qui ne change pas

Blocage hors tunnel, routes des relais Tor hors du tunnel, retour des connexions entrantes, blocage IPv6, DNS du VPN et split DNS, exclusions, contrôle du débit du circuit, watchdog et reprise graduée (la relance légère remonte le tunnel WireGuard et son pont, sans toucher à Tor), partage LAN, réparation d'urgence, `katakomba doctor` : tout passe par le même montage du tunnel, posé par le daemon.

### Sécurité

- Le pont tourne **sans aucun droit**, sous l'utilisateur `katakomba-vpn`, comme OpenVPN : c'est lui qui analyse ce que le réseau envoie.
- Les `.conf` sont lus par liste blanche (`validation.analyser_wg`). Le daemon réécrit lui-même le fichier remis à `wg` : ni `PostUp`, ni adresse autre que le pont local. Aucun message ne recopie une valeur : une clé mal formée ne finit jamais dans le journal (`wg` recopie la clé qu'il refuse : sa sortie n'est jamais journalisée).
- La clé privée ne passe que par `/etc/wireguard/katakomba-wg.conf`, en 0600, effacée dès que `wg` l'a lue (et au démarrage, après un arrêt brutal). Ubuntu confine `wg` par AppArmor à ce seul répertoire, d'où ce choix.
- `Endpoint` doit être une adresse IP : rien n'est résolu hors de Tor.
- Les fichiers `.conf` contiennent votre clé privée : ne les partagez pas, et ne copiez jamais le même `.conf` sur deux machines (même clé : les deux connexions se coupent l'une l'autre).

### Débit et essai

Quel tunnel choisir : [WireGuard et OpenVPN à travers Tor, banc de mesure](https://github.com/Derbosoft/Katakomba/blob/main/BENCHMARKS.fr.md), sur 32 circuits Tor en Europe, en Amérique du Nord et en Asie-Pacifique.

*(v4.4.3)* Le pont démarre avant l'interface : WireGuard envoie sa première poignée de main dès l'interface levée, et ne la renvoie que 5 s plus tard si personne n'écoute. Mesuré sur de vrais relais Mullvad : environ 1 s au lieu de 6, à chaque connexion et reconnexion.

Le pont ajoute peu ; c'est le circuit Tor qui décide. Le MTU non plus ne change rien de mesurable : de 1280 à 1420, sur un même circuit, les écarts restent dans le bruit, et le défaut reste 1320. Mesures réelles, 10 Mo téléchargés : Proton entre 9 et 18 Mbit/s, IVPN entre 1 et 2 Mbit/s selon le circuit. Pour essayer un `.conf` sans rien installer ni toucher au réseau de la machine (Tor privé, espace réseau isolé, sans root) :

```bash
bash essai/essai_wg_tor.sh fichier.conf
```

---

## Structure du projet

```
katakomba/
├── main.py              Point d'entrée de l'interface (lance gui/app.py)
├── constants.py         Constantes partagées interface + daemon (chemins, config par défaut)
├── validation.py        Listes blanches : directives .ovpn, .conf WireGuard, options torrc (daemon + GUI)
├── pont_wg.py           Pont WireGuard → Tor : emballages Proton (TLS), IVPN (VMess), Mullvad (udp-over-tcp)
├── pont/                Le même pont, compilé (Rust, v5.0) : src/, conteneur/ (image de construction figée)
├── statut_vsock.py      État lisible depuis l'hôte d'une VM : status, ip, doctor, restart (vsock)
├── ivpn.py              Configuration WireGuard d'un compte IVPN, obtenue par son API à travers Tor
├── mullvad.py           Appareils WireGuard d'un compte Mullvad, par son API à travers Tor
├── essai/               essai_wg_tor.sh : essai réel d'un .conf par Tor, sans root ni installation
├── adaptation.py        Adaptation automatique d'un .ovpn de fournisseur (GUI)
├── i18n.py              Traductions : choix de la langue, lecture des catalogues po/
├── install.sh           Script d'installation Ubuntu/Debian (sources, ou mode paquet)
├── uninstall.sh         Désinstallation (katakomba uninstall, prerm du paquet)
├── packaging/           Paquets .deb : build-deb.sh, build-pont.sh, control, postinst/prerm/postrm, lanceur
├── repair_network.sh    Script de réparation réseau (nettoyage iptables, routes, DNS)
├── katakomba-cli.sh     Source du CLI — copié dans /usr/local/bin/katakomba par install.sh
├── template.ovpn        Modèle commenté pour créer un fichier .ovpn compatible
├── run-tests.sh         Lanceur de la suite de tests (+ empreinte réseau avant/après)
├── assets/              Logo (SVG + PNG), emblème, bannière, icônes symboliques (icones/)
├── polkit/              Règle polkit (connexion sans mot de passe) et invites des actions privilégiées
├── po/                  Catalogues de traduction (en, es, de, it, pt) et modèle katakomba.pot
├── outils/              Outils de développement : catalogues (traductions.py), icônes (icones.py)
│
├── daemon/              Package daemon (lancé par systemd via python3 -m daemon)
│   ├── __init__.py      Classe Daemon (agrège tous les mixins) + fonction main()
│   ├── __main__.py      Point d'entrée python3 -m daemon
│   ├── core.py          DaemonCore — état partagé, config, log, signaux, orchestration
│   ├── tor.py           TorMixin — démarrage/arrêt Tor, torrc optionnel, ControlPort
│   ├── network.py       NetworkMixin — gateway, SOCKS, protection routes Tor /32
│   ├── firewall.py      FirewallMixin — iptables/ip6tables, blocage IPv6, partage LAN, dnsmasq
│   ├── dns.py           DNSMixin — split DNS via systemd-resolved drop-in
│   ├── session.py       SessionMixin — boucle VPN : fournisseurs, transports, comptes, failover, circuit
│   ├── openvpn.py       OpenVPNMixin — transport OpenVPN
│   ├── wireguard.py     WireGuardMixin — transport WireGuard : interface, clés, pont, poignées de main
│   ├── gestion_wg.py    GestionWgMixin — WireGuard géré : session IVPN de ce PC, clé, serveurs
│   ├── permanent.py     Blocage permanent, posé au démarrage de la machine (katakomba-blocage.service)
│   └── watchdog.py      WatchdogMixin — surveillance connectivité, redémarrage complet
│
├── gui/                 Interface graphique (GTK 4 + libadwaita)
│   ├── app.py           Application : thème, icônes, contrôle d'accès
│   ├── fenetre.py       Fenêtre : barre latérale, suivi du service, mode avancé
│   ├── modele.py        Logique sans interface (config, torrc, sauvegardes, service)
│   ├── veilleur.py      Quand prévenir d'une coupure (sans interface)
│   ├── outils.py        Dialogues, tâches de fond, choix de fichiers
│   ├── page_*.py        Pages : connexion, fournisseurs, réglages, diagnostic,
│   │                    journal, exclusions, partage LAN, Tor
│   ├── assistant.py     Assistant de configuration (premier lancement)
│   └── style.css        Couleurs Katakomba
│
├── tests/               Suite de tests (unittest, aucune dépendance externe)
│   ├── helpers.py       Daemon factice + interception des commandes système
│   ├── test_network.py      routes exclues, passerelle, protection des guards
│   ├── test_tor.py          parsing ControlPort, bootstrap, NEWNYM
│   ├── test_dns.py          DNS du VPN, split DNS, revérification périodique
│   ├── test_firewall.py     blocage IPv6, partage LAN, plage DHCP
│   ├── test_openvpn.py      identifiants, qualité de circuit, reconnexion
│   ├── test_session.py      ordre des transports, secours WireGuard → OpenVPN, quarantaines
│   ├── test_wireguard.py    lecture des .conf, interface, pont, poignées de main
│   ├── test_pont_wg.py      pont : trames TunSafe, TLS, udp-over-tcp, SOCKS
│   ├── test_pont_contrat.py pont vu de l'extérieur, lancé comme par le daemon
│   ├── test_vmess.py        VMess d'IVPN, comparé à des vecteurs de V2Ray
│   ├── test_ivpn.py         API d'IVPN (sans réseau)
│   ├── test_gestion_wg.py   WireGuard géré : places, renouvellement, faux services IVPN et Mullvad
│   ├── test_mullvad.py      API de Mullvad (sans réseau)
│   ├── test_watchdog.py     connectivité, filet anti-inertie, redémarrage
│   ├── test_config_status.py  chargement de config, socket de statut
│   ├── test_core_lifecycle.py ControlPort réel, nettoyage, arrêt propre
│   ├── test_modele.py       saisies, torrc, sauvegardes, état affiché, événements
│   ├── test_interface.py    vraie fenêtre GTK sur un faux système (ignoré sans écran)
│   ├── test_veilleur.py     notifications : coupures, reprises, arrêts, silences
│   ├── test_polkit.py       règle polkit exécutée contre un faux polkit, invites
│   ├── test_i18n.py         catalogues complets, choix de la langue, textes jamais figés
│   ├── test_validation.py   listes blanches .ovpn / torrc
│   ├── test_fuzz.py         fuzzing : .ovpn lu comme OpenVPN, .conf WireGuard, options poussées, torrc, lecteurs du pont
│   ├── test_adaptation.py   adaptation automatique des fichiers de fournisseur
│   ├── test_scripts.py      syntaxe shell, unité systemd, cohérence des versions
│   └── test_safety.py       garde-fou : la suite ne touche pas au système
│
├── tests_noyau/         Vérifications sur vrai noyau, espace réseau neuf (lancer.sh)
│
└── providers/           Dossier des fichiers .ovpn et .conf par fournisseur (non versionné)
    └── <NomFournisseur>/
        ├── <fichier>.ovpn
        └── <fichier>.conf
```

**Fichiers générés à l'installation / à l'usage :**
```
/opt/katakomba/         Code déployé (root:root) ; providers/ en root:katakomba 2770

/etc/katakomba/         Écrit par le GUI (root:katakomba 2770) — jamais par le daemon
├── config.json               Configuration principale (mode 660)
└── torrc                     Configuration Tor personnalisée (mode 660, optionnel)

/run/katakomba/         Écrit par le daemon (root, 0700, volatil)
├── torrc                     Copie validée du torrc, lue par Tor
└── dnsmasq.pid               Partage LAN

/run/katakomba-vpn/     Écrit par le daemon (root:katakomba-vpn, 0750, volatil)
├── auth.tmp                  Identifiants OpenVPN temporaires (0400, au nom de katakomba-vpn, créé/supprimé à chaque connexion)
└── openvpn.conf              Copie validée du .ovpn, lue par OpenVPN (0640)

/etc/wireguard/katakomba-wg.conf   Clé de l'interface WireGuard, le temps que wg la lise (0600, effacée aussitôt)

/var/lib/katakomba/     Écrit par le daemon (root, 0755, persistant)
├── tor-routes.txt        Routes /32 Tor actives (persistance inter-redémarrages)
└── tor_data/                 Données de Tor (debian-tor, 0700)

/etc/systemd/system/katakomba.service
/etc/systemd/resolved.conf.d/katakomba-split.conf   (si DNS split activé)
/lib/systemd/system-sleep/katakomba-sleep
/usr/local/bin/katakomba
/usr/local/lib/katakomba-cleanup.sh
/usr/share/applications/org.katakomba.Katakomba.desktop
/usr/share/icons/hicolor/scalable/apps/katakomba.svg
/usr/share/polkit-1/rules.d/50-katakomba.rules
/usr/share/polkit-1/actions/org.katakomba.policy

~/.config/katakomba/interface.json          Préférences de l'interface (propres au compte)
~/.config/autostart/org.katakomba.Katakomba.desktop   (si « Lancer à l'ouverture de session »)
```

---

## Interface graphique

<p align="center"><img src="assets/captures/connexion.png" alt="Écran Connexion de Katakomba" width="720"></p>

### Lancement

```bash
katakomba gui                  # avec votre utilisateur (groupe katakomba) — jamais avec sudo
katakomba gui --arriere-plan   # sans ouvrir la fenêtre (utilisé à l'ouverture de session)
python3 main.py                # lancement direct, depuis les sources
```

L'interface est écrite en **GTK 4 et libadwaita** et suit la présentation des applications GNOME : une barre latérale mène aux pages, et tout se replie en une seule colonne quand la fenêtre est étroite. Elle est toujours sombre et volontairement sobre : des gris neutres, avec une couleur par étape du trajet (vert, violet, bleu, ambre). Le mouvement ne montre que ce qui se passe vraiment : les étapes établies brillent doucement ; pendant une connexion, l'étape en cours tourne et respire (pour Tor, un anneau suit la progression de son démarrage) et chaque étape s'illumine au moment où elle s'établit ; connecté, un paquet parcourt le trajet de temps en temps. Les animations s'arrêtent quand la fenêtre est cachée et suivent le réglage « Réduire les animations » de GNOME.

**Six langues :** français, anglais, espagnol, allemand, italien et portugais (du Brésil). L'interface suit la langue du système ; **Réglages → Interface → Langue** en impose une autre, appliquée aussitôt, sans relancer. Une langue que Katakomba ne connaît pas donne l'anglais. Le diagnostic (`katakomba doctor`) suit la même langue. Le journal du service, lui, reste en français : c'est un document technique, cité tel quel dans un rapport. Les traductions ont été faites depuis le français ; une relecture par des locuteurs natifs est la bienvenue (voir [Traductions](#traductions)).

**Tout est enregistré aussitôt :** il n'y a plus de bouton « Sauvegarder ». Quand un réglage ne s'applique qu'au prochain démarrage du service, un bandeau propose **Redémarrer maintenant**. **Se connecter, se déconnecter et redémarrer ne demandent aucun mot de passe** aux membres du groupe `katakomba`, depuis leur session locale (règle polkit, voir [Sécurité](#sécurité)). La connexion au démarrage de l'ordinateur et la réparation du réseau demandent toujours le mot de passe administrateur. L'invite dit alors ce que Katakomba veut faire, au lieu d'un générique « exécuter … en superutilisateur ». Une invite annulée n'est pas une erreur.

Sans aucun fournisseur configuré, l'**assistant de configuration** s'ouvre d'office : fichier du fournisseur, identifiants, puis connexion suivie en direct. Il reste accessible par le bouton **Ajouter** de la page Fournisseurs et par le menu principal (☰).

**Mode simple / avancé :** par défaut, la barre latérale montre *Connexion*, *Fournisseurs*, *Réglages*, *Diagnostic* et *Journal*. **Mode avancé**, dans le menu principal, ajoute *Exclusions*, *Partage LAN*, *Tor* et les réglages de qualité du circuit. Le choix est mémorisé. Une installation qui utilise déjà ces réglages (exclusions, DNS local, partage LAN, seuil de circuit modifié) démarre en mode avancé : rien n'est caché à qui s'en sert.

### Arrière-plan et notifications

**Fermer la fenêtre ne quitte pas Katakomba** : l'interface continue de suivre la connexion et prévient par une notification du bureau :

| Situation | Notification |
|---|---|
| Tunnel coupé plus de 20 s | **Connexion perdue**, avec la raison (« perte de connectivité, relance d'OpenVPN »…), mise à jour si la raison change |
| Tunnel revenu après une alerte | **Connexion rétablie**, avec la durée de la coupure, à la place de l'alerte |
| Service arrêté sans que vous l'ayez demandé | **Katakomba est arrêté**, avec un bouton **Se connecter** |
| Première connexion, fenêtre fermée | **Katakomba est connecté**, avec le fournisseur |
| Pas de tunnel 2 min après le démarrage | **Connexion toujours en cours**, avec la raison |

Toutes les notifications occupent **le même emplacement** : chacune remplace la précédente, jamais de pile de messages périmés. Les reprises rapides (la médiane mesurée est de 12 s) restent silencieuses, tout comme ce que vous venez de demander vous-même (connexion, arrêt, redémarrage, réparation). Rien n'est notifié tant que vous regardez la fenêtre. Cliquer une notification rouvre la fenêtre.

Pour quitter vraiment : menu principal → **Quitter**. Rouvrir Katakomba depuis le menu des applications ramène la fenêtre cachée. Trois réglages, propres à chaque compte, se trouvent dans **Réglages → Interface** : continuer en arrière-plan, notifications, lancement caché à l'ouverture de session.

L'interface ne mesure rien elle-même : elle lit toutes les 3 s l'état que le daemon publie déjà sur son socket, sans aucun trafic réseau.

### Page Connexion

Une carte d'état en tête : **Connecté**, **Reconnexion…** avec sa raison (circuit trop lent, relance d'OpenVPN, redémarrage complet, compte refusé), **Déconnecté**, et un seul bouton pour se connecter ou se déconnecter.

Dans la carte, **le trajet du trafic** en quatre étapes : *Cet ordinateur* → *Réseau Tor* → *le VPN* (nommé d'après le fournisseur, avec le compte utilisé) → *Internet*. Chaque étape prend la couleur de son état : cyan quand elle fonctionne, violet pendant une connexion ou une reconnexion, gris à l'arrêt, rouge en erreur. Pendant une reconnexion, on voit donc d'un coup d'œil où ça coince : Tor encore prêt, VPN en cours. Dans une fenêtre étroite, le trajet passe à la verticale et le bouton sous l'état.

Dessous, quatre chiffres : **durée de connexion**, **débit du circuit Tor** (mesuré à la connexion, avec son âge), **reprises** depuis le démarrage du service (relances légères et redémarrages complets) et **IPv6** (bloqué ou non). Puis les **derniers événements**, traduits du journal. Rien de tout cela ne génère de trafic : c'est l'état que le daemon publie déjà.

Le point de couleur à côté de *Connexion*, dans la barre latérale, résume l'état depuis n'importe quelle page.

### Page Fournisseurs

<p align="center"><img src="assets/captures/fournisseurs.png" alt="Page Fournisseurs" width="720"></p>

Gère la liste des fournisseurs VPN et leurs comptes. L'ordre de la liste définit la priorité de connexion et de failover ; chaque fournisseur se déplie pour montrer son fichier et ses comptes.

**Fournisseur :**
- Nom libre (ex : ProtonVPN, Mullvad)
- Fichier `.ovpn` associé — **adapté automatiquement** puis enregistré dans `providers/<NomFournisseur>/` (voir ci-dessous)
- Numéro de priorité ; le menu ⋯ du fournisseur le monte, le descend ou le supprime

**Adaptation automatique du fichier du fournisseur (v3.7.0) :** « Choisir… » (ou « Remplacer… ») accepte le fichier **tel que téléchargé** chez le fournisseur : un `.ovpn`, un `.conf`, plusieurs fichiers, ou le `.zip` complet. Le programme applique les règles qui le rendent utilisable à travers Tor, sans rien connaître du fournisseur. Chaque règle répond à un blocage vérifié sur OpenVPN 2.7 :

| Règle | Pourquoi |
|---|---|
| Passage en TCP (`proto tcp`, y compris quand le fichier ne précise rien) | Tor ne transporte que du TCP ; OpenVPN utilise l'UDP par défaut |
| Fichiers annexes (`ca ca.crt`, `tls-auth ta.key 1`…) intégrés au `.ovpn` | OpenVPN lit une copie depuis `/run` : les chemins relatifs n'y mènent plus |
| Scripts retirés (`up`, `down`, `script-security`…) | Refusés par le daemon, qui applique le DNS du VPN lui-même |
| Options Windows retirées (`block-outside-dns`, `register-dns`…) | « Unrecognized option » sous Linux : connexion impossible |
| Options disparues retirées (`ncp-disable`, `keysize`, `key-method`, `tls-remote`) | Fatales depuis OpenVPN 2.6/2.7 |
| `fragment`, `mtu-test` retirés | Réservés à l'UDP |
| `route-nopull` retiré | Empêcherait le VPN de pousser ses serveurs DNS |
| `client`, `dev tun` ajoutés s'ils manquent | Minimum d'un tunnel client (`redirect-gateway` n'est jamais ajouté : le serveur l'envoie, et le doublon fait avertir OpenVPN) |
| `data-ciphers …:X` ajouté quand `cipher X` n'est pas dans la liste par défaut | OpenVPN ignore `cipher` seul depuis la 2.6 (avertissement `DEPRECATED OPTION`) ; X reste négociable en dernier recours. Jamais pour un chiffrement non pris en charge comme `BF-CBC`, qui rendrait le fichier refusé |

- **Fusion :** plusieurs fichiers d'un même fournisseur (un par serveur, cas fréquent dans les archives) deviennent un seul `.ovpn` regroupant tous les `remote`, doublons retirés — à condition que tout le reste soit identique. Sinon, l'import l'explique et demande de les importer séparément.
- **Archives mêlant TCP et UDP :** seules les variantes TCP sont gardées. Un fournisseur qui ne fournit que de l'UDP est converti en TCP **sur les mêmes ports**, avec un avertissement : si la connexion échoue, c'est que ses serveurs n'acceptent pas le TCP sur ces ports.
- **Rien n'est effacé :** chaque ligne retirée reste dans le fichier, en commentaire, avec sa raison. Le résumé des modifications s'affiche avant l'enregistrement et figure aussi en tête du fichier.
- **Choix des serveurs :** aucun serveur n'est retiré. Faites le tri (pays, ports) **avant** l'import, en ne sélectionnant que les fichiers voulus.
- **Refusé :** configuration de serveur, interface TAP, fichier sans `remote`, fichier annexe introuvable. Le fichier produit passe ensuite par la même liste blanche que le daemon au démarrage du tunnel (voir *Gestion d'OpenVPN*).

**Comptes par fournisseur :**
- Chaque fournisseur peut avoir plusieurs comptes (identifiant + mot de passe)
- Stockés en base64 dans `config.json` (obfuscation simple, voir [Sécurité](#sécurité))
- Menu ⋯ de chaque compte pour l'essayer plus tôt, plus tard, ou le supprimer ; l'ordre ne sert que si `random_account` est désactivé, le daemon tirant sinon un ordre au hasard (voir [Choix du compte](#choix-du-compte--aléatoire-par-fournisseur))

**Failover automatique :** si les identifiants d'un compte sont refusés, le daemon passe au compte suivant du même fournisseur. Sur une coupure réseau, il réessaie le même compte avant de changer de fournisseur — voir [Failover et watchdog](#failover-et-watchdog).

### Page Exclusions (mode avancé)

#### DNS split — domaines locaux

Permet de router les requêtes DNS pour des domaines spécifiques vers votre serveur DNS local, tout en laissant le reste passer par le DNS du VPN.

| Champ | Description |
|-------|-------------|
| **Serveur DNS local** | IP de votre serveur DNS (ex : `192.168.50.10`) |
| **Domaines** | Domaines à router vers ce DNS (ex : `.lan`, `.local`, `.home`) |

> **Important :** le réseau contenant votre serveur DNS doit figurer dans les **IPs/Réseaux exclus** ci-dessous.

#### IPs / Réseaux exclus du tunnel

CIDRs et IPs qui contournent le tunnel et passent par la passerelle locale. Le daemon injecte `--route <ip> <mask> net_gateway` dans la commande OpenVPN.

> **Vers Internet, au plus un `/16` (v3.8.1).** Le trafic exclu sort avec votre adresse réelle. Sans limite, quatre plages `/2` suffisaient à sortir tout Internet du tunnel. Les plages privées (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`) n'ont pas de limite, et `katakomba doctor` liste chaque exclusion publique.

> **IPv4 uniquement.** `--route` est une option IPv4 ; une entrée IPv6 serait acceptée puis ignorée par OpenVPN, en laissant croire à tort que le réseau est exclu. Depuis la v3.6.1, le GUI refuse la saisie et le daemon écarte ces entrées avec un avertissement dans le journal.

**Cas d'usage typiques :**
- Réseaux joignables **via un routeur** (autres VLAN, sites distants : `10.0.20.0/24`…)
- Sous-réseau du serveur DNS s'il est derrière un routeur — **obligatoire si DNS split activé**
- **Sous-réseau d'un VPN d'accès distant** (WireGuard/OpenVPN d'administration) : sans cette exclusion, les réponses vers votre client partiraient dans le tunnel Tor et **votre session SSH/RDP serait coupée** dès l'activation du service
- NAS, imprimante réseau, serveurs locaux situés derrière le routeur

> **Les réseaux directement connectés n'ont pas à être exclus — et ne doivent pas l'être.**
>
> Le réseau de votre propre carte (ex. `192.168.50.0/24` sur `eth0`) possède déjà une route kernel `scope link` en `/24`, plus spécifique que le `redirect-gateway` du VPN (`0.0.0.0/1`) : par *longest prefix match*, il reste **de toute façon hors tunnel**.
>
> L'exclure superposerait une route `via <passerelle>` de métrique 0 qui **supplanterait la route directe** : tout le trafic vers votre propre LAN ferait alors un détour par le routeur (*hairpin*), souvent refusé — ce qui casse notamment l'accès à un serveur VPN hébergé sur ce même segment.
>
> Le daemon **détecte et ignore automatiquement** ces exclusions inutiles, avec un message dans le journal.

### Page Réglages

| Réglage | Par défaut | Description |
|---------|-----------|-------------|
| **Reconnexion automatique** | activé | Rétablit le tunnel dès qu'il tombe |
| **Choisir un compte au hasard** | activé | Parmi les comptes du fournisseur ; l'ordre des fournisseurs reste celui de la liste |
| **Se connecter au démarrage de l'ordinateur** | désactivé | `systemctl enable/disable katakomba` (mot de passe demandé) |
| **Langue** | langue du système | Français, English, Español, Deutsch, Italiano, Português ; appliquée aussitôt |
| **Continuer en arrière-plan** | activé | Fermer la fenêtre la cache ; l'interface veille sur la connexion |
| **Prévenir en cas de coupure** | activé | Notifications du bureau (voir [Arrière-plan et notifications](#arrière-plan-et-notifications)) |
| **Lancer à l'ouverture de session** | désactivé | `~/.config/autostart/org.katakomba.Katakomba.desktop`, fenêtre cachée |
| **Bloquer tout trafic hors du tunnel** | activé | Kill switch : rien ne sort par votre connexion normale, même pendant une reconnexion (voir [Blocage hors tunnel](#blocage-hors-tunnel-kill-switch--katakomba_kill-v380)) |
| **Bloquer IPv6 pendant la connexion** | activé *(v4.7.0)* | Le tunnel ne porte que l'IPv4 : tant qu'il est monté, l'IPv6 vers Internet est refusé (réseau local et voisinage IPv6 autorisés). Utile surtout si le blocage hors tunnel est désactivé |
| **Mesurer le débit à la connexion** *(avancé)* | activé | Re-tire un circuit s'il est trop lent |
| **Débit minimum** *(avancé)* | 250 KB/s | Seuil de re-tirage (≈ 2 Mbps ; l'équivalent en Mbps est affiché sous le champ) |
| **Nouveaux tirages au plus** *(avancé)* | 3 | Re-tirages avant de conserver le circuit tel quel |

Les trois réglages d'**Interface** sont propres à chaque compte (`~/.config/katakomba/interface.json`), hors de la configuration du service, et ne demandent aucun mot de passe.

**Sauvegarde :** *Exporter* écrit une archive `.katakomba` (ZIP : `config.json`, fichiers `.ovpn`, torrc) ; *Importer* la restaure, avec les mêmes contrôles que le daemon. Les anciennes sauvegardes `.tvpn` restent lisibles. Les identifiants n'y sont pas chiffrés.

**Réparer le réseau :** lance `repair_network.sh` — arrête le service, nettoie toutes les règles iptables, routes et DNS bloqués. Utile quand la connexion est totalement bloquée malgré un redémarrage du service.

### Page Partage LAN (mode avancé)

Partage le tunnel Tor+VPN avec des appareils connectés sur une deuxième interface réseau.

| Réglage | Description |
|---------|-------------|
| **Activer le partage LAN** | Interrupteur principal ; pris en compte au prochain démarrage du service |
| **Carte réseau** | Carte à utiliser (la carte qui porte l'accès Internet n'est jamais proposée, ni lo, tun*, docker*…) |
| **Adresse de la carte** | Passerelle des appareils (ex : `10.0.0.1`), vérifiée dans le sous-réseau |
| **Sous-réseau** | Plage DHCP (ex : `10.0.0.0/24`) |
| **Distribuer les adresses automatiquement** | Lance dnsmasq |

### Page Tor (mode avancé)

Permet de personnaliser la configuration de Tor via un fichier `torrc` dédié. `install.sh` en installe un par défaut (valeurs ci-dessous) ; s'il est supprimé, Tor démarre avec les paramètres minimaux intégrés au daemon.

Les valeurs par défaut privilégient des circuits longs et stables, adaptés à
un tunnel OpenVPN persistant. Chaque option reste ajustable individuellement
ci-dessous, ou via le mode expert (édition directe du torrc).

**Options configurables :**

| Option | Description |
|--------|-------------|
| `LongLivedPorts 1194,443` | Préfère des relais stables pour les ports OpenVPN |
| `LearnCircuitBuildTimeout 0` | Timeout de circuit fixe (plus prévisible) |
| `MaxCircuitDirtiness` | Durée max d'un circuit avant renouvellement (s) |
| `CircuitBuildTimeout` | Délai max de construction d'un circuit (s) |
| `NewCircuitPeriod` | Fréquence de construction de nouveaux circuits (s) |
| `KeepalivePeriod` | Envoi de cellules keepalive pour maintenir les circuits NAT |
| `NumEntryGuards` | Nombre de nœuds d'entrée (guards) |
| `GuardLifetime` | Durée de conservation des guards |
| `AvoidDiskWrites 1` | Réduit les écritures disque |
| `SafeLogging 1` | Masque les IPs dans les logs Tor |
| `ClientUseIPv6 0` | Désactive IPv6 pour Tor |
| `TestSocks 1` | Avertit si une requête DNS locale est détectée |
| `ConnectionPadding 1` | Résistance à l'analyse de trafic (↑ bande passante) |
| `ExcludeExitNodes` | Exclure des nœuds de sortie par pays (format `{us},{gb}`) |
| `StrictNodes` | Strict sur les exclusions (peut couper si aucun nœud disponible) |

**Mode expert :** zone de texte éditable affichant le torrc complet. Se met à jour en temps réel quand les options changent. Peut être édité directement pour des paramètres avancés.

**La page reflète le fichier.** À l'ouverture, les options sont lues dans le torrc (elles montraient auparavant les défauts du GUI). Une ligne qu'aucune option ne sait représenter (`ExcludeNodes`, `Bridge`, `ConnectionPadding 0`…) est **conservée telle quelle** quand on touche une option. Avant, toucher une seule option réécrivait tout le texte et effaçait ces lignes. Quitter la zone de texte recale les options sur ce qui a été tapé.

**Appliquer et redémarrer** → vérifie le torrc avec les règles du daemon (voir *Configuration Tor*), écrit `/etc/katakomba/torrc` + redémarre le service.
**Réinitialiser** → supprime le torrc + redémarre avec la config minimale du daemon.

> Les paramètres obligatoires (`SocksPort`, `ControlPort`, `CookieAuthentication`, `DataDirectory`) sont de toute façon **imposés par le daemon en ligne de commande**, qui l'emporte sur le fichier.


### Pages Diagnostic et Journal

**Diagnostic** lance `katakomba doctor` en un clic, dans la langue de l'interface (sortie `--json`), et présente un verdict en tête (« Tout est conforme », « 2 problèmes à corriger », « Reconnexion en cours ») puis chaque contrôle : routage, DNS, fuites, relais protégés, sortie réelle. **Copier le rapport** le met dans le presse-papiers, prêt à coller. Rien n'est modifié, aucun mot de passe n'est demandé.

**Journal** affiche les dernières lignes du service, rafraîchies en direct (bouton pause), une heure par ligne et les avertissements en couleur. Une **recherche**, un filtre de **gravité** (tout, avertissements et erreurs, erreurs seules) et un bouton qui **masque la routine** (connexions de contrôle de Tor, vérification des certificats, masquée par défaut) ; **Exporter** enregistre les lignes affichées dans un fichier texte.

---

## CLI `katakomba`

```bash
# Contrôle du service (requiert root)
sudo katakomba start       # Démarre le daemon
sudo katakomba stop        # Arrête le daemon
sudo katakomba restart     # Redémarre le daemon
sudo katakomba enable      # Active le démarrage automatique au boot
sudo katakomba disable     # Désactive le démarrage automatique

# Démarrage à distance : arrêt automatique au bout de 5 min sans confirmation
sudo katakomba start --essai [MIN]
sudo katakomba confirm

# Configuration, sans l'interface (root ou groupe katakomba)
katakomba fournisseur liste|ajouter|retirer|priorite …
katakomba compte liste|ajouter|retirer …
katakomba exclusion liste|ajouter|retirer …
katakomba reglage [<réglage> <valeur>]
katakomba sauvegarde exporter|restaurer <fichier.zip>

# Interface graphique
katakomba gui

# Aide, dans la langue du système
katakomba help

# Surveillance
katakomba status           # État complet : service, Tor, VPN, circuit, DNS split, IP publique
katakomba doctor           # Diagnostic des invariants — verdict OK/WARN/KO
katakomba logs [n]         # n dernières lignes de journal (défaut : 60)
katakomba follow           # Logs en direct (Ctrl+C pour quitter)
katakomba ip               # IP publique actuelle

# Passerelle (requiert root, v4.13.0)
sudo katakomba blocage-permanent on|off|status   # posé dès le démarrage, jamais levé
sudo katakomba vsock on [PORT]|off|status        # état lisible depuis l'hôte de la VM
sudo katakomba vsock restart on|off|secret [S]   # restart par vsock : ouvert, retiré, réservé à un secret
```


### `katakomba doctor` — diagnostic

Vérifie en une commande les invariants qui doivent tenir quand la connexion est saine. **Entièrement en lecture seule et sans root** : aucune commande ne modifie quoi que ce soit, aucune invite de mot de passe.

```
  [OK  ] Service                    actif
  [OK  ] Version du daemon          3.7.0
  [OK  ] Tor                        bootstrap terminé
  [OK  ] Tunnel                     tun0 depuis 17h27 (vpn-a, compte 1)
  [OK  ] Qualité du circuit         592 KB/s (~4.7 Mbps), mesuré il y a 0h03
  [OK  ] Route par défaut           default via 192.168.50.1 dev eth0 (hors tunnel)
  [OK  ] Protection des guards Tor  3/3 relais routé(s) hors tunnel
  [OK  ] Redirection du trafic      2/2 routes def1 présentes
  [OK  ] Réseaux locaux             2 réseau(x) en accès direct
  [OK  ] DNS du tunnel              10.8.0.1 · ~. · default-route
  [OK  ] DNS split                  drop-in en place
  [OK  ] Chemin des requêtes DNS    128 ms
  [OK  ] IPv6                       bloqué
  [OK  ] Sortie Internet            IP publique 203.0.113.42

  Tout est conforme.
```

Ce que chaque contrôle attrape :

| Contrôle | Panne détectée |
|----------|----------------|
| Route par défaut | pointe sur le tunnel → boucle de routage |
| Protection des guards | relais protégés par le daemon absents de la table de routage → Tor joint ses relais par le tunnel dont ils sont le support (depuis la v3.7.0, les routes `/32` d'exclusion ne sont plus comptées comme des guards) |
| Réseaux locaux | un réseau directement connecté supplanté par une route `via` (piège scope-link) → accès au segment cassé |
| DNS du tunnel | serveur, `~.` ou `default-route` manquant → requêtes publiques hors tunnel |
| Chemin des requêtes DNS | résolution trop rapide pour passer par Tor → fuite probable |
| Qualité du circuit | aucune mesure alors qu'une est attendue → contrôle à surveiller (une mesure par démarrage, son âge n'est plus signalé depuis la v4.4.3) |
| Blocage hors tunnel | activé dans les réglages mais absent → le trafic peut sortir pendant les reconnexions |
| Connexions entrantes | réponses envoyées dans le tunnel → une session SSH distante serait coupée (v3.10.0) |
| systemd-networkd | actif avec `ManageForeignRoutes` ou `ManageForeignRoutingPolicyRules` laissés à oui → à chaque redémarrage de networkd, le tunnel est coupé jusqu'à 30 s le temps que le daemon repose ses routes (avertissement, v3.13.0) |
| Exclusions vers Internet | listées en avertissement : ce trafic sort avec votre adresse réelle, et a pu être ajouté hors de l'interface |
| Sortie Internet | pas de réponse via le tunnel, ou adresse privée |

**Reconnexion en cours.** Quand le daemon reconstruit volontairement le tunnel (circuit trop lent remplacé, OpenVPN relancé après une perte de connectivité, redémarrage complet, compte refusé), le tunnel est absent quelques secondes par construction. `doctor` affiche alors la raison au lieu de faux KO, reporte les contrôles du tunnel et ne conseille **pas** de redémarrer, ce qui interromprait la reconnexion :

```
  [....] Tunnel                     reconnexion en cours depuis 3 s (circuit Tor trop lent, nouveau tirage)
  [--  ] Sortie Internet            reporté — le tunnel se reconnecte

  Reconnexion en cours (…) : les contrôles du tunnel sont reportés.
  C'est normal et passager : relancez « katakomba doctor » dans 30 s.
```

Un tunnel toujours absent au bout de 2 minutes est signalé comme une panne (KO), avec la dernière cause connue.

Code de sortie **0** si aucun KO, **1** sinon, **2** pendant une reconnexion si rien d'autre ne bloque, **3** quand le compte qui le lance n'a pas le droit de lire l'état du daemon (ni membre de `katakomba` ou `katakomba-statut`, ni root) : rien de cassé, mais rien de vérifié côté daemon (v3.12.0 ; c'était un KO et le code 1). Utilisable dans un script, une tâche planifiée ou une supervision : donnez à ce compte `sudo katakomba autoriser <utilisateur> --statut`.

---

## Fonctionnement détaillé du daemon

### Séquence de démarrage complète

```
1.  Nettoyage des règles iptables orphelines (session précédente)
2.  Pose du blocage hors tunnel (avant Tor : rien ne sort à découvert, même pendant le bootstrap)
3.  Démarrage de Tor en subprocess (avec torrc si présent)
4.  Attente du bootstrap Tor 100% (timeout 240s max)
5.  Démarrage de la boucle OpenVPN dans un thread dédié
6.  Démarrage de la boucle de monitoring dans le thread principal
```

### Gestion de Tor

Tor est lancé directement en subprocess (pas via le service système) :
```
tor --torrc-file /run/katakomba/torrc
    --SocksPort 9050  --ControlPort 9051  --CookieAuthentication 1
    --DataDirectory /var/lib/katakomba/tor_data  --Log notice stdout
    --User debian-tor
```

- **`--torrc-file`** désigne une **copie validée** du torrc (vide s'il est absent ou refusé), jamais le fichier que le groupe `katakomba` peut modifier.
- **Les paramètres vitaux viennent après**, en ligne de commande : pour Tor, elle remplace les valeurs du fichier. C'est vérifié : un torrc déclarant d'autres `ControlPort`, `DataDirectory` et `Log` est ignoré sur ces trois points. Le daemon garantit ainsi ses ports, un journal sur stdout (qu'il analyse) et un `DataDirectory` hors de portée du groupe.
- **`--User debian-tor`** (v3.7.0) : Tor démarre en root puis abandonne ses droits. Il analyse des données reçues du réseau, et une faille de son analyseur ne doit pas donner la machine entière. Le daemon attribue `tor_data/` à `debian-tor` à chaque démarrage. Si cet utilisateur manque, Tor reste en root et le journal le signale.

Si Tor crash, il est redémarré automatiquement (jusqu'à 5 fois avec délai de 15s).

### Gestion d'OpenVPN

```
openvpn
  --config            /run/katakomba-vpn/openvpn.conf   ← copie validée du .ovpn
  --auth-user-pass    /run/katakomba-vpn/auth.tmp
  --verb              3          ← requis pour le PUSH_REPLY dans la sortie
  --ping              10
  --ping-exit         60
  --connect-timeout   60         ← allongé car les circuits Tor peuvent être lents
  --connect-retry     1
  --connect-retry-max 1
  --socks-proxy       127.0.0.1 9050
  --dev tun-katakomba --dev-type tun   ← interface créée par le daemon
  --ifconfig-noexec --route-noexec     ← le daemon pose adresse et routes
  --disable-dco --dns-updown disable
```

> **Le passage par Tor est écrit en tête de la copie du `.ovpn` (v4.7.0).** OpenVPN n'applique pas à un bloc `<connection>` les options qui le suivent, et la ligne de commande vient après `--config` : avec un `.ovpn` à blocs `<connection>`, `--socks-proxy` était ignoré (« Option 'socks-proxy' … is ignored by previous <connection> blocks ») et OpenVPN joignait le serveur **sans Tor**. Avec le blocage hors tunnel, la connexion était refusée ; sans lui, le VPN montait en direct, l'adresse réelle visible du fournisseur. La copie commence désormais par `socks-proxy 127.0.0.1 9050` et les délais de connexion, qui valent pour tous les blocs, et toute ligne du fichier qui les contredirait est neutralisée. En plus, le compte `katakomba-vpn` — OpenVPN, le pont WireGuard, les assistants d'API — ne peut joindre que la boucle locale (chaînes `KATAKOMBA_VPN`), blocage hors tunnel activé ou non. Vérifié sur le vrai binaire (`tests_noyau`).

> **OpenVPN tourne sans aucun privilège (v3.9.0).** Il analyse des données reçues du réseau (TLS, messages du serveur) : une faille de sa part, ou un serveur malveillant, donnait la machine entière, puisqu'il tournait en root. Il démarre désormais directement sous l'utilisateur système `katakomba-vpn`, sans aucune capacité. Le daemon lui crée l'interface `tun-katakomba`, qui appartient à cet utilisateur : c'est tout ce dont OpenVPN a besoin pour l'ouvrir. OpenVPN ne touche plus à la configuration réseau : le daemon lit ce que le serveur a poussé (`PUSH_REPLY`) et pose lui-même l'adresse et les routes (voir *Montage du tunnel* ci-dessous). Dans la copie du `.ovpn`, les directives qui exigeraient des droits sont mises en commentaire (`user`, `group`, `dev`, `mlock`…) : les fichiers des fournisseurs pour Linux contiennent souvent `user nobody`, qui ferait échouer un OpenVPN sans privilège au démarrage. Les chemins d'un `.ovpn` (`ca /chemin`…) sont désormais lus sous `katakomba-vpn` : les fichiers réservés à root sont hors de portée.
>
> Vérifié de bout en bout sur un vrai noyau, dans un espace réseau isolé, face à un vrai serveur OpenVPN qui pousse une route malveillante : OpenVPN sans aucune capacité, tunnel monté, trafic réel à travers lui, route malveillante refusée, reconnexion sur une interface recréée, tout retiré à l'arrêt.

> **`--script-security 1` imposé, après `--config` (v3.6.4).** Aucun fichier `.ovpn` n'a besoin de scripts — le daemon applique lui-même le DNS du VPN via `resolvectl`. Autoriser l'exécution de scripts permet en revanche à quiconque peut écrire un `.ovpn` (le groupe `katakomba`) de faire exécuter du code **par le daemon, en root**, via une simple directive `up`.
>
> **La v3.6.1 se contentait de ne pas passer l'option — c'était insuffisant.** Un `.ovpn` peut déclarer `script-security 2` lui-même, et OpenVPN la prend. Le cas s'est présenté en production : un `.ovpn` de fournisseur contenait cette ligne, absente de ses configurations de référence. La protection annoncée n'était donc pas en vigueur.
>
> Vérifié empiriquement, avec une configuration contenant `script-security 2` et une directive `up` :
>
> | Invocation | Résultat |
> |---|---|
> | `openvpn --config fichier.ovpn` | **code exécuté en root** |
> | `openvpn --config fichier.ovpn --script-security 1` | bloqué |
>
> **C'est la position qui fait la sécurité** : OpenVPN traite les options dans l'ordre et inline le fichier à l'emplacement de `--config`. Une occurrence placée avant serait écrasée par le fichier. Le niveau 1 laisse passer les exécutables intégrés d'OpenVPN, dont `dns-updown`.
>
> Le daemon signale en outre toute directive `script-security` rencontrée dans un `.ovpn` : elle est désormais sans effet, mais sa présence est anormale.
>
> Les exécutables **intégrés** d'OpenVPN restent autorisés au niveau 1 : sur OpenVPN 2.6+, le hook natif `/usr/libexec/openvpn/dns-updown` continue donc de fonctionner normalement.

> **v3.7.0 — `--script-security 1` ne suffisait pas.** La directive `plugin /x.so` **charge une bibliothèque, donc exécute du code, quel que soit ce niveau**. Vérifié sur OpenVPN 2.7.0 : le constructeur de la bibliothèque s'exécute avant toute connexion. D'autres directives ont le même effet (`pkcs11-providers`, `providers`, `engine`) ou écrivent un fichier arbitraire en root (`log`, `status`, `writepid`…).
>
> Le `.ovpn` passe donc par une **liste blanche** (`validation.py`) avant chaque lancement. Une directive absente de la liste fait **refuser le fichier** : le fournisseur est ignoré et le suivant prend le relais. Les directives de script (`up`, `down`, `route-up`, `tls-verify`…) sont refusées de la même façon. Les formes détournées sont couvertes : `--plugin`, `"plugin"`, `setenv opt plugin …`, directive dans un bloc `<connection>`. Le GUI applique les mêmes règles au choix d'un `.ovpn` et à l'import d'une sauvegarde `.katakomba`.
>
> **Lire comme OpenVPN (v3.13.0).** Le contrôle doit découper le fichier exactement comme OpenVPN 2.7, sinon ce qu'il croit être une donnée de certificat peut être une directive. OpenVPN coupe les lignes sur `\n` seulement, les lit par morceaux de 255 octets, et sort d'un bloc `<ca>`… sur toute ligne qui **commence** par `</ca>`. Avant la v3.13.0, une ligne `</ca>x`, une ligne de données de plus de 255 octets terminée par `</ca>`, ou un `\r` bien placé faisaient lire à OpenVPN une directive jamais contrôlée, `plugin` compris. Ces lignes sont désormais refusées. Un fuzzer (`tests/test_fuzz.py`) confronte la validation à un modèle de la lecture d'OpenVPN, lui-même vérifié contre le vrai binaire (`tests_noyau/`).
>
> OpenVPN lit ensuite une **copie** de ce qui a été contrôlé (`/run/katakomba-vpn/openvpn.conf`), jamais le fichier d'origine, qui pourrait changer entre le contrôle et la lecture. Celui-ci est lu **sans suivre de lien symbolique**. Un lien vers `/etc/shadow` aurait sinon fait recopier ce fichier, ligne à ligne, dans les messages d'erreur d'OpenVPN, donc dans le journal. Pour la même raison, les messages du daemon ne citent jamais le contenu d'une ligne refusée.
>
> `script-security N` dans un `.ovpn` reste toléré (sans effet, signalé dans le journal).

**Montage du tunnel (v3.9.0) :**
Quand OpenVPN annonce `Initialization Sequence Completed`, le daemon lit les options poussées par le serveur et monte lui-même le tunnel, dans cet ordre :

1. **Routes des guards Tor** : routes `/32` statiques vers toutes les IP de guards Tor actifs, via la passerelle locale d'origine. Sans elles, Tor tenterait de joindre ses guards par le tunnel qui dépend d'eux, une boucle qui coupe la connexion. OpenVPN posait autrefois ses routes lui-même : le daemon devait guetter `net_addr_v4_add` dans sa sortie pour passer avant lui. Il n'y a plus de course.
2. **Adresse** (`ifconfig`, topologie `subnet` ou point à point), MTU, interface levée.
3. **Exclusions**, via la passerelle d'origine.
4. **Routes poussées**, seulement si elles passent par le tunnel, puis `0.0.0.0/1` et `128.0.0.0/1` dans le tunnel. Une route poussée via `net_gateway`, `remote_host` ou une passerelle hors du tunnel est **refusée** : un serveur malveillant pourrait sinon faire sortir du trafic par votre connexion normale et apprendre votre adresse réelle. Une route poussée qui recouvre votre réseau local ou une exclusion est aussi ignorée. `redirect-gateway` est inutile : Katakomba envoie toujours tout le trafic dans le tunnel.

Entre les étapes 3 et 4, le daemon pose le **retour des connexions entrantes** (voir plus bas) : pas une seule réponse d'une session SSH ouverte ne part dans le tunnel.

Seuls les messages d'OpenVPN lui-même sont reconnus, à leur forme exacte en début de ligne : le texte d'un message envoyé par le serveur est recopié tel quel dans la sortie, et une recherche de mot-clé laissait le serveur piloter le daemon. Quand OpenVPN s'arrête, le daemon supprime l'interface (son adresse et ses routes partent avec elle) et les routes d'exclusion : Tor rejoint ses relais par la route par défaut pour la connexion suivante. Le tunnel ne transporte que l'IPv4 : les réglages IPv6 poussés sont ignorés.

Les routes des guards sont persistées dans `/var/lib/katakomba/tor-routes.txt` et supprimées proprement à chaque arrêt.

**Routage effacé par un tiers (v3.12.1) :** systemd-networkd, à son (re)démarrage (une simple mise à jour suffit), retire les routes, les règles de routage et les adresses qu'il n'a pas posées lui-même (`ManageForeignRoutes=` et `ManageForeignRoutingPolicyRules=`, actifs par défaut). Les relais d'entrée de Tor passaient alors dans le tunnel qui dépend d'eux, et le tunnel se coupait lui-même. Toutes les 30 s, et à chaque échec de connectivité, le daemon vérifie dans la table de routage, pas dans sa mémoire, et repose ce qui manque, dans cet ordre : routes `/32` des relais, exclusions, `0.0.0.0/1` et `128.0.0.0/1`, retour des connexions entrantes, adresse de la carte de partage LAN. Une ligne `WARN` du journal dit ce qui a été reposé. Pour éviter jusqu'à cette coupure de quelques secondes sur un poste géré par networkd : `ManageForeignRoutes=no` et `ManageForeignRoutingPolicyRules=no` dans `networkd.conf`, et la carte de partage LAN déclarée `Unmanaged=yes`.

<a id="connexions-entrantes-v3100"></a>
**Connexions entrantes (v3.10.0) :**
Sans cela, la réponse à une connexion entrante (SSH, serveur web…) suivrait les routes `0/1` et `128/1` dans le tunnel, et la session tomberait. Le daemon :

1. **Marque les connexions entrantes** (table `mangle`, chaînes `KATAKOMBA_RETOUR` sur `PREROUTING` et `KATAKOMBA_RETOUR_OUT` sur `OUTPUT`, un seul bit `0x1000000` de la marque de connexion) :
   - un paquet reçu dans le sens « aller » d'une connexion, à destination de la machine, signifie que le correspondant l'a ouverte. Les connexions venues du tunnel lui-même (redirection de port d'un fournisseur) sont exclues : leurs réponses doivent y retourner ;
   - un paquet émis dans le sens « retour » marque aussi la connexion : une session SSH ouverte **avant** les règles a sa toute prochaine réponse bien routée, sans attendre un paquet du client.
     *(v4.15.1)* Seulement les vraies réponses (`--ctstate ESTABLISHED`), jamais les paquets liés. Quand une machine virtuelle ou un client du partage LAN routé par la machine envoie un paquet plus gros que le tunnel (WireGuard : MTU 1320) avec DF, la machine répond elle-même « fragmentation nécessaire ». Le noyau rattache cet ICMP à la connexion du client, dans le sens « retour ». Il marquait cette connexion : la suite du flux partait par la passerelle d'origine, où le blocage la rejetait (réinitialisation en TCP, flux UDP coupé tant qu'il vivait). Les erreurs ICMP des connexions entrantes gardent la marque : elle est posée en `PREROUTING` et leur est rendue. Signalé par un utilisateur avec des VM libvirt, mécanisme et correctif compris ; vérifié sur un vrai noyau, avec témoin.
2. **Route les paquets marqués** par deux règles : d'abord la table principale **privée de ses routes de longueur 0 et 1** (`suppress_prefixlength 1` : route par défaut, `0/1`, `128/1`) — réseaux locaux, exclusions et relais Tor restent valables —, puis la table `19265`, qui ne contient que la route par défaut d'origine.
3. Active `src_valid_mark` : le filtrage de chemin inverse strict (`rp_filter=1`) ne jette pas les paquets du client (valeur rendue au démontage du tunnel).

Les connexions que la machine ouvre elle-même ne sont jamais marquées : elles restent dans le tunnel. Tout est retiré au démontage du tunnel, ainsi que par le script de nettoyage et `repair_network.sh`. Sans passerelle d'origine, ou si le noyau refuse une règle, le tunnel monte quand même, et le journal comme `doctor` signalent le problème. Vérifié sur un vrai noyau, avec un vrai OpenVPN, dans un espace réseau isolé, avec filtrage de chemin inverse strict : une session ouverte avant le tunnel lui survit, les nouvelles connexions entrantes sont acceptées, le trafic émis par la machine vers ce même correspondant ne sort jamais hors du tunnel.

**Tor hors du tunnel (v4.4.2) :** les routes `/32` ne peuvent venir qu'après coup, car le daemon lit les connexions de Tor toutes les 30 s. Une connexion vers un nouveau relais partait donc dans le tunnel, qui dépend de Tor, puis la route `/32` la coupait : elle sortait par la carte réseau en gardant l'adresse du tunnel comme source. Tor le signalait par « Our IP address has changed ». Deux règles de routage sur l'utilisateur de Tor (`debian-tor`, priorités `30302` et `30303`) choisissent désormais la carte réseau dès l'ouverture de la connexion, donc aussi la bonne source. Ses connexions reçoivent la marque du retour : le filtrage de chemin inverse strict, qui ne connaît pas l'utilisateur, accepte ainsi leurs réponses. Les autres utilisateurs de la machine restent dans le tunnel. Les routes `/32` restent en place pour les connexions déjà ouvertes, et comme repli si ces règles ne peuvent pas être posées. `katakomba doctor` affiche l'état de cette protection et, depuis la v4.8.0, vérifie aussi son effet : aucune connexion de Tor vers un relais ne doit partir de l'adresse du tunnel, ni d'une adresse disparue avec un tunnel précédent. Une telle connexion reste figée sur sa source et fait caler les circuits qui l'empruntent. Les relais ne sont pas affichés.

Les IP des relais viennent du ControlPort (`GETINFO orconn-status`), avec `ss` en repli. **v3.7.0 :** deux défauts de lecture corrigés. Avec une seule connexion, Tor répond sur une ligne (`250-orconn-status=$FP~nom CONNECTED`), forme qui n'était pas lue. Et une erreur `552` en première ligne (relais absent du consensus) n'était pas reconnue comme fin de réponse : la lecture attendait le timeout (8 s, pendant qu'OpenVPN installe ses routes) puis perdait toute la liste.

**DNS split timing :**
Le DNS du VPN est géré nativement par le daemon : les serveurs poussés par le VPN (`PUSH_REPLY`, `dhcp-option DNS`) sont extraits de la sortie d'OpenVPN et appliqués sur l'interface tunnel via `resolvectl` (aucun script `update-resolv-conf` requis). Le DNS split est ensuite appliqué **après** `Initialization Sequence Completed` ; son drop-in systemd-resolved garde la priorité sur les domaines exclus.

**Robustesse du DNS :**
- Au démarrage, le daemon vérifie que `resolvectl` est présent et que `systemd-resolved` est actif — sinon il avertit clairement dans le journal (sans lui, la résolution DNS peut échouer ou fuir hors Tor).
- Toutes les ~30 s, il **revérifie** que la configuration DNS de l'interface tunnel est toujours en place. Si un outil tiers a redémarré `systemd-resolved` (ce qui efface la config *runtime* par interface), elle est **réappliquée automatiquement**. En temps normal c'est une simple lecture : aucune réécriture, aucun `reload` inutile.

  Depuis la v3.6.1, le contrôle porte sur les **trois** attributs posés (serveurs DNS, domaine `~.`, `default-route`) et non plus sur les seuls serveurs.

  **v3.6.3 — lecture du `default-route` à trois états.** Le format de `resolvectl status` varie selon la version de systemd : le drapeau `+DefaultRoute` de la ligne `Protocols` est présent partout, mais l'étiquette `Default Route: yes` **n'existe pas sur systemd 255** (Ubuntu 24.04). Le daemon ne lisait que l'étiquette : il en concluait que le réglage manquait et **réappliquait le DNS à chaque tick du watchdog** — 19 fois en 10 minutes sur une configuration saine, avec un `WARN` à chaque passage, et un `[KO]` permanent dans `doctor`.

  La lecture renvoie désormais **trois** états : posé, retiré, ou `None` quand aucune des deux formes n'est reconnue. L'appelant teste `is False` et non `not …` : sur `None` il **s'abstient** au lieu de conclure à l'absence. C'est cette distinction qui empêche la boucle de revenir si le format change encore ; `doctor` rend alors un `WARN` explicite plutôt qu'un `KO`. Motif : lors d'une reconnexion interne (`SIGUSR1`), le hook natif `dns-updown` d'OpenVPN 2.6+ réinstalle les serveurs mais pas nécessairement le reste — et sans `~.`, l'interface tunnel cesse d'être la destination DNS par défaut, si bien que les requêtes publiques peuvent repartir vers le DNS local, hors tunnel, sans que rien ne le signale.

**Séquence à la connexion :**
Quand `Initialization Sequence Completed` est détecté — y compris sous la forme `… With Errors`, émise quand une route ou l'interface n'a pu être posée. Jusqu'à la v3.6.4, cette variante contenait « error » et tombait dans la branche d'erreur : le tunnel fonctionnait mais n'était jamais déclaré actif (ni DNS du VPN, ni blocage IPv6, ni watchdog).
1. DNS du VPN et DNS split appliqués
2. Blocage IPv6 activé (si configuré)
3. Partage LAN démarré (si `lan_auto = true`)

### Hook veille/réveil

`/lib/systemd/system-sleep/katakomba-sleep` est appelé par le noyau à chaque événement de veille/réveil. Au réveil (`post`), il attend 3 secondes puis exécute `systemctl try-restart katakomba` : un service arrêté volontairement le reste. Ce délai laisse le temps aux interfaces réseau de se reconnecter avant que le daemon ne relance Tor.

---

## Chaînes iptables

Le daemon crée des **chaînes nommées dédiées** pour un nettoyage propre sans interférer avec d'autres règles.

### Blocage hors tunnel (kill switch) — `KATAKOMBA_KILL*` (v3.8.0)

Sans lui, chaque reconnexion (circuit trop lent remplacé, relance d'OpenVPN, redémarrage complet, bascule de compte) laissait une fenêtre, de quelques secondes à quelques minutes, pendant laquelle le trafic sortait par la connexion normale, avec l'adresse réelle.

Tant que le service tourne, le trafic sortant ne peut passer que par :

| Autorisé | Pourquoi |
|---|---|
| Le tunnel (`tun-katakomba`) et la boucle locale | Trafic normal. OpenVPN ne parle qu'à Tor sur `127.0.0.1:9050`, et lui transmet le nom du serveur VPN sans le résoudre |
| Tor lui-même, reconnu à son utilisateur `debian-tor` | Joint ses relais sans que le daemon ait à les connaître, bootstrap et redémarrages complets compris |
| Les réseaux locaux : `10/8`, `172.16/12`, `192.168/16`, lien local, multicast, diffusion ; `fe80::/10`, `fc00::/7`, `ff00::/8` | Imprimante, NAS, routeur, mDNS : ce trafic ne quitte pas le réseau local |
| Le serveur DNS local (split DNS) et les réseaux exclus | Choisis par vous pour contourner le tunnel |
| Le renouvellement du bail DHCP, la découverte de voisins IPv6 | Sans eux, la machine perdrait son adresse |
| Les réponses aux connexions **entrantes** (`--ctdir REPLY`) | Une session SSH depuis le LAN ou un VPN d'administration survit. Un simple `ESTABLISHED` laisserait continuer une connexion sortante ouverte avant le blocage |

Tout le reste est refusé sur-le-champ (reset TCP) : une application échoue aussitôt au lieu de rester bloquée. **Le DNS est refusé même vers le réseau local**, sauf vers le serveur DNS local configuré : le routeur transmettrait les requêtes à votre FAI. Les chaînes `_FWD` appliquent les mêmes règles au trafic routé (machines virtuelles, conteneurs), et les chaînes `KILL6` à l'IPv6.

**Cycle de vie.**
- Posé **avant le démarrage de Tor**, en tout ou rien : les chaînes d'une famille d'adresses sont posées d'un seul tenant (`iptables-restore`), puis branchées en tête de `OUTPUT` et `FORWARD`. Si une règle est refusée, rien n'est branché, le journal dit pourquoi, `katakomba doctor` signale un KO et le daemon réessaie toutes les 30 s.
- Gardé pendant toutes les reconnexions et les redémarrages complets.
- **Gardé quand le service redémarre ou sort en échec** *(v4.7.0)* : réveil de veille, mise à jour, Tor qui ne démarre pas, plantage, réparation d'urgence. Le service suivant remplace les chaînes par les siennes, sans instant à découvert. Avant la v4.7.0, la connexion normale revenait à chacune de ces sorties, jusqu'au lancement suivant — 20 s toutes les 4 minutes sur un réseau qui bloque Tor.
- **Revérifié toutes les 30 s** *(v4.7.0)* : si un autre outil a vidé ou rechargé les règles iptables, ou inséré les siennes au-dessus (Docker dans `FORWARD`), le blocage est reposé en tête et le journal le dit.
- Levé à l'arrêt du service (`katakomba stop`, *Se déconnecter*) : la connexion normale revient. `repair_network.sh` le lève aussi.

**Limites.**
- Entre le démarrage de la machine et celui du service, rien n'est encore posé.
- Un arrêt demandé dans la seconde qui suit un plantage (pendant l'attente de systemd) laisse le blocage posé jusqu'à 30 s : un filet le lève alors. `sudo katakomba stop` le lève toujours aussitôt.
- Avec la *Reconnexion automatique* désactivée, un tunnel tombé laisse la machine hors ligne jusqu'à la déconnexion.
- Les autres VPN de la machine continuent de fonctionner quand leur réseau est dans une plage privée (WireGuard en `10.x`, par exemple). Un réseau Tailscale (`100.64.0.0/10`) est bloqué : désactivez le blocage si vous en avez besoin.
- Si votre fournisseur VPN ne pousse aucun serveur DNS, le DNS du système (en général votre routeur) est refusé : plus aucun nom ne se résout. Le journal le signale ; configurez un DNS local (page *Exclusions*) ou désactivez le blocage.
- Il faut l'utilisateur `debian-tor`, créé par le paquet `tor`. Sans lui, le blocage ne pourrait pas laisser passer Tor seul : il n'est pas posé, et le journal signale une erreur.

Désactivable dans **Réglages → Sécurité → Bloquer tout trafic hors du tunnel** (`kill_switch` dans `config.json`).

Les règles ont été vérifiées sur un vrai noyau, dans un espace réseau isolé : Internet direct, DNS vers le routeur et IPv6 direct bloqués ; tunnel, Tor, réseau local, DNS local, exclusions et IPv6 de lien local autorisés ; tout retiré à l'arrêt.

*(v4.11.0)* Le tunnel autorisé est celui de Katakomba, `tun-katakomba`, et non plus toute interface `tun+` : le `tun0` d'un autre VPN de la machine sortait hors de Tor.

### Connexions entrantes — `KATAKOMBA_RETOUR` / `KATAKOMBA_RETOUR_OUT` (mangle, v3.10.0)

Marquent les connexions entrantes pour que leurs réponses repartent par la carte réseau d'arrivée, pas par le tunnel ; avec deux règles de routage (priorités `30300`, `30301`) et la table `19265`. Posées à la montée du tunnel, retirées à son démontage. Voir [Connexions entrantes](#connexions-entrantes-v3100). *(v4.4.2)* Marquent aussi les connexions de Tor, sorties par ses propres règles (priorités `30302`, `30303`).

### Blocage IPv6 — `KATAKOMBA_KS6` / `KATAKOMBA_KS6_FWD`

```
OUTPUT/FORWARD :
RETURN  → lo
RETURN  → tunX
RETURN  → ESTABLISHED,RELATED
DROP    → tout le reste (IPv6)
```

Protège contre les fuites IPv6 quand le fournisseur VPN ne le supporte pas.

### Partage LAN — `KATAKOMBA_LAN_FWD` (FORWARD)

```
RETURN  → <iface_lan> → tun-katakomba
DROP    → <iface_lan> → tout le reste
DROP    → tun-katakomba → <iface_lan>, sauf les réponses (ESTABLISHED,RELATED)

NAT POSTROUTING : MASQUERADE source=<subnet_lan> out=tun-katakomba
```

*(v4.12.0)* Posée d'un seul tenant (`iptables-restore`) **avant** l'activation du routage, et revérifiée toutes les 30 s avec le blocage hors tunnel : un pare-feu rechargé ne la retire plus en silence. Si elle ne peut pas être posée, le partage n'est pas activé. La règle `ESTABLISHED,RELATED` sans condition qui l'ouvrait a disparu : une connexion ouverte par le tunnel aurait pu continuer par la carte réseau. Et le tunnel n'ouvre plus rien vers les clients : le fournisseur VPN pouvait les joindre. Vérifié sur un vrai noyau, blocage hors tunnel désactivé : tunnel tombé, un client ne sort pas par la carte réseau ; un datagramme écrit dans le tunnel pour un client ne lui parvient pas.

### Entrées par le tunnel — `KATAKOMBA_TUN_IN` / `KATAKOMBA_TUN_FWD` (INPUT, FORWARD, v4.12.0)

```
RETURN  → arrivé par tun-katakomba, réponse à ce qui a été ouvert (ESTABLISHED,RELATED)
DROP    → arrivé par tun-katakomba, tout le reste
```

Le blocage hors tunnel ne filtre que ce qui **sort**. Ce qui arrivait par le tunnel n'était pas filtré du tout : le fournisseur VPN — ou un autre de ses clients, s'il ne les isole pas — joignait les services de la machine à l'adresse du tunnel (SSH, partage de fichiers, serveur web…), et les machines routées par elle (partage LAN, machines virtuelles). Un seul service suffit à reconnaître la machine : l'empreinte d'une clé SSH, comparée aux scans publics d'Internet, donne son adresse réelle.

Mêmes chaînes en IPv6 (`KATAKOMBA_TUN6_IN`, `KATAKOMBA_TUN6_FWD`). Posées avant Tor, que le blocage hors tunnel soit activé ou non, revérifiées toutes les 30 s, retirées à l'arrêt ; `katakomba doctor` signale un KO si elles manquent. Vérifié sur un vrai noyau, avec un témoin : sans elles, un service de la machine répond par le tunnel ; avec, il reste muet, et les réponses à ce que la machine ouvre reviennent.

### DNS du partage LAN — `KATAKOMBA_LAN_DNS` (nat, PREROUTING, v4.10.0)

```
DNAT    → <iface_lan>, vers <passerelle_lan>:53 (UDP et TCP) → DNS du VPN
```

Réécrite d'un seul tenant (`iptables-restore`) quand une reconnexion apporte un autre DNS. `KATAKOMBA_RETOUR` laisse passer ces requêtes sans les marquer : voir [Partage LAN](#partage-lan).

### Taille des segments TCP du partage LAN — `KATAKOMBA_LAN_MSS` (mangle, FORWARD, v4.15.0)

```
TCPMSS  → <iface_lan> vers <tunnel>, SYN TCP annonçant plus que (MTU du tunnel − 40) → ramené à (MTU du tunnel − 40)
TCPMSS  → <tunnel> vers <iface_lan>, de même (SYN-ACK du site)
```

Posée d'un seul tenant avant le routage, revérifiée toutes les 30 s avec le blocage, réécrite quand le nom ou la MTU du tunnel change. Voir [Partage LAN](#partage-lan).

### Ports WireGuard fermés au réseau — `KATAKOMBA_WG` / `KATAKOMBA_WG6` (raw, PREROUTING, v4.11.0)

```
RETURN  → arrivé par lo (le pont WireGuard)
DROP    → UDP vers 51873, 51874 (interfaces tun-katakomba et tun-kksonde)
```

Le noyau ne sait pas lier une interface WireGuard à une seule adresse : elle écoute sur toutes. Et WireGuard adopte comme adresse de son serveur la source de tout paquet authentifié. Avant la v4.11.0, qui détient la clé du serveur — le fournisseur VPN — pouvait écrire à l'adresse réelle de la machine (adresse publique, serveur) : pendant une reconnexion, le client lui répondait directement, et le blocage hors tunnel laissait passer cette réponse à une connexion « entrante » ; le tunnel quittait alors le pont, donc Tor. Tunnel monté, le même paquet suffisait à le couper : de quoi chercher l'adresse réelle par essais successifs. Derrière une box (NAT), le port n'était joignable que depuis le réseau local.

Le reste est jeté dans la table `raw`, avant tout suivi de connexion. Posées avant Tor, que le blocage hors tunnel soit activé ou non, retirées à l'arrêt ; `katakomba doctor` signale un KO si elles manquent. **Revérifiées toutes les 30 s** *(v4.11.1)*, avec le blocage hors tunnel : un pare-feu qui recharge la table `raw` ne les retire plus jusqu'au redémarrage du service. Vérifié sur un vrai noyau (`tests_noyau`) : sans elles, le client répond depuis son adresse réelle ; avec, l'endpoint reste `127.0.0.1:51871`.

---

## Failover et watchdog

### Reconnexion : deux causes, deux réponses

Quand le processus OpenVPN se termine, le daemon distingue **la nature de la rupture** avant de décider (comportement de la v3.6.1) :

| Cause détectée | Réponse | Délai |
|----------------|---------|-------|
| **Identifiants refusés** (`AUTH_FAILED` ou `SIGTERM[soft,auth-failure]`) | Compte mis en quarantaine 15 min, puis compte suivant | 3 s |
| **Tout le reste** (coupure réseau, TLS expiré, `ping-exit`) | **Même compte**, jusqu'à `RECONNECT_MAX` (5) fois | 15 s |
| Le même compte échoue 5 fois de suite | **Fournisseur suivant** | 3 s |
| Tous les comptes refusés, 1re passe | Nouvelle passe complète | 60 s |
| Tous les comptes refusés, 2e passe | Abandon → filet anti-inertie → relance systemd | — |

Le point clé : **changer de compte ne sert que si le compte est en cause.** Tous les comptes d'un fournisseur partagent le même fichier `.ovpn`, donc la même liste de serveurs — en changer n'a aucun effet sur une panne réseau ou côté serveur. Seul le changement de *fournisseur* en a.

> **Avant la v3.6.1**, toute rupture déclenchait un failover de compte. Une simple coupure réseau brûlait tous les comptes du premier fournisseur (dix, dans le cas observé) puis ceux du suivant en une trentaine de secondes (3 s d'écart), sans que la temporisation de 15 s n'entre jamais en jeu : jusqu'à 65 tentatives d'authentification en rafale sur une panne prolongée. La logique actuelle en fait 12, espacées de 15 s — moins agressif pour le fournisseur, et bien plus susceptible de réussir puisqu'une coupure réseau se répare d'elle-même.

Un défaut qui touche le fournisseur entier (`.ovpn` introuvable) fait aussi passer directement au fournisseur suivant, sans parcourir ses comptes un à un.

### Détection de panne

Le watchdog fait le point toutes les **9 secondes** (après un délai de grâce de **30 secondes** post-connexion, abrégé si le tunnel émet sans rien recevoir pendant 9 s : canal de données mort).

*(v4.9.0)* **Le trafic reçu sert de preuve.** Si le tunnel a reçu au moins 2 Ko depuis le dernier point, il est vivant : aucune sonde ne part. Ce seuil est bien au-dessus de ce qu'un tunnel mort reçoit encore : une keepalive WireGuard fait 32 octets, et les réponses à nos propres sondes moins de 500. La sonde ne part que dans le doute :

- une panne est déjà ouverte : seule une sonde la clôt ;
- le canal est muet : le tunnel émet sans rien recevoir ;
- au moins 2 Ko émis sans autant reçu ;
- rien n'a encore été vérifié pour ce tunnel ;
- tunnel au repos : une sonde de routine au plus toutes les **5 minutes**. Une panne survenue au repos se voit de toute façon dès la reprise du trafic.

Avant, la sonde partait toutes les 9 s, soit environ 800 connexions par heure vers deux résolveurs publics, à cadence fixe. C'était la signature la plus reconnaissable de Katakomba, pour le fournisseur VPN comme pour Cloudflare et Quad9. Un tunnel qui sert n'est plus sondé du tout ; au repos, il reste au plus 24 connexions par heure.

*(v4.9.1)* **Canal muet : 9 s pour de bon.** Le compteur ne repartait pas de zéro pendant les silences : trois paquets sans réponse, espacés d'une minute, faisaient un « canal muet ». Un poste au repos en a noté 635 en une journée, chacun suivi d'une sonde. Avant la v4.9.0, les réponses aux sondes toutes les 9 s le masquaient. Désormais, 6 s sans aucun trafic le remettent à zéro ; un seul tick vide reste toléré, car un SYN renvoyé double son délai à chaque essai. Une sonde qui met plus de 2 s à ouvrir sa connexion est notée au journal (« sonde lente ») : un circuit lent à répondre la passe sans rien dire.

La sonde elle-même :

1. `ip link show tunX` — l'interface existe-t-elle ?
2. Connexion TCP via `SO_BINDTODEVICE tunX` vers `1.1.1.1:443` **et** `9.9.9.9:443`, lancées **en parallèle** (5 s d'attente pour les deux ensemble) — le tunnel route-t-il vraiment ? Deux endpoints indépendants : la panne ponctuelle de l'un ne déclenche rien.

Un échec est **confirmé 3 s plus tard** (et non au cycle suivant, 9 s après). Deux échecs de suite déclenchent une **reprise graduée** (v3.7.0) :

1. **Relance d'OpenVPN seul**, sur le même compte et un circuit Tor neuf (`NEWNYM`), si le ControlPort indique que Tor est sain (`status/circuit-established=1`).
2. **Redémarrage complet** (`_full_restart()` : arrêt de Tor et d'OpenVPN, nettoyage des routes `/32`, relance) si Tor n'est pas sain, si la connectivité manque encore après la relance légère, ou si le tunnel n'est pas remonté **45 s** après elle.

Avant toute reprise, le watchdog repose le routage qu'un tiers aurait effacé (voir *Montage du tunnel*) : si quelque chose manquait, il revérifie 3 s plus tard sans rien relancer. La relance légère n'a lieu qu'**une fois par panne** : seule une connectivité réellement vérifiée clôt la panne, ni le délai de grâce ni un redémarrage complet. Chaque reprise ouvre une session chez le fournisseur, qui limite les connexions simultanées : la suivante attend **30 s**, puis 60, 120, 240, et au plus **5 min** (v3.12.1). Depuis la v3.13.0, cette série survit à la relance du daemon par systemd après une réparation d'urgence (`/var/lib/katakomba/reprises.json`, oublié après 15 min), et un retour des connexions entrantes qui n'a pas pu être reposé est retenté à chaque passage au lieu d'attendre le tunnel suivant.

> **v3.12.1.** Le délai de grâce comptait comme un succès : après chaque relance légère, le tunnel remontait, passait pour sain pendant 30 s, et la relance légère se réarmait. Sur un poste dont networkd avait effacé les routes des relais, le watchdog a relancé OpenVPN 130 fois en deux heures sans jamais passer au redémarrage complet, et trois comptes ont été refusés pour connexions simultanées épuisées.

> **Pourquoi.** Sur cinq semaines de production, les redémarrages complets représentaient **83 % du temps de coupure** (médiane 28 s), alors que Tor allait bien : il était de nouveau prêt 2 s après sa relance. C'est le tunnel qui était mort, pas Tor. Le temps partait dans la détection (deux vérifications séquentielles de 10 s, espacées de 9 s), dans l'arrêt et la relance inutiles de Tor, et dans une attente fixe de 6 s, remplacée par l'attente effective de la libération du port SOCKS. Le socket de statut expose `light_restarts` à côté de `full_restarts`.

**Commandes système bornées :** chaque appel à `ip`, `iptables`, `resolvectl`, `pkill`… est interrompu au bout de **30 s** (code 124). Une commande bloquée — verrou `xtables` tenu par un autre outil, D-Bus muet — ne gèle plus le daemon jusqu'au watchdog systemd.

**Filet anti-inertie :** les boucles Tor/OpenVPN abandonnent après un nombre borné de tentatives. Si plus aucune boucle VPN ne tourne pendant **2 minutes** (reconnexion auto active), le daemon quitte volontairement (`exit 1`) : systemd le relance intégralement (`Restart=on-failure`, tentatives illimitées). Aucune panne, même longue, ne laisse le daemon dans un état inerte définitif.

**Watchdog systemd :** la boucle de monitoring envoie `WATCHDOG=1` à systemd toutes les ~3s (`sd_notify`, également pendant l'attente du bootstrap Tor). Si le processus Python lui-même gèle — deadlock, appel système suspendu — les pings cessent et systemd tue puis relance le daemon après 90s (`WatchdogSec=90`). Chaîne de survie complète : boucles internes → filet anti-inertie → watchdog systemd.

Si la connectivité revient après un redémarrage, le compteur est remis à zéro.

### Réparation automatique d'urgence

Si **3 redémarrages complets consécutifs** échouent tous (compteur `_full_restart_count`), le watchdog déclenche `_emergency_repair()` :

```
1. Lance repair_network.sh --internal
   → nettoie iptables (IPv6 + LAN), routes OpenVPN bloquées, DNS systemd-resolved
   → ne touche pas au service systemd (le daemon reste maître)
2. sys.exit(1)
   → systemd détecte le crash et relance automatiquement le daemon (Restart=on-failure)
```

**Séquence type en cas de blocage total :**
```
[WARN] Watchdog : pas de connectivité (1/2) …
[WARN] Watchdog : pas de connectivité (2/2) …
[ERROR] Watchdog : redémarrage complet (1/3) …
[WARN] Watchdog : pas de connectivité (1/2) …
[ERROR] Watchdog : redémarrage complet (2/3) …
[WARN] Watchdog : pas de connectivité (1/2) …
[ERROR] Watchdog : redémarrage complet (3/3) …
[ERROR] 3 redémarrages échoués — lancement de repair_network.sh …
[WARN]  Réparation terminée — sortie pour relance systemd.
← systemd relance le daemon automatiquement
```

### Contrôle qualité du circuit Tor

Le circuit Tor est **tiré au sort à chaque connexion** : sa qualité varie fortement d'un tirage à l'autre (de ~100 KB/s à plusieurs Mo/s). Juste après l'établissement du tunnel, le daemon mesure le circuit *à travers* le tunnel.

*(v4.9.0)* **Par défaut, la latence seule** (`circuit_max_ms` à 1500, `circuit_min_kbs` à 0) : dix ouvertures de connexion vers `1.1.1.1:443`, quelques Ko, sans requête DNS. Le test de débit téléchargeait 4,5 Mo, et jusqu'à 9 Mo par essai, depuis `speed.cloudflare.com` à chaque démarrage. Le fournisseur VPN voyait ce nom juste après chaque connexion : une signature. Il reste disponible : `katakomba set circuit-min-kbs 250` (ou la page Réglages). Une configuration enregistrée avant la v4.9.0 garde ses valeurs, l'interface enregistrant toutes les clés : `katakomba set circuit-min-kbs 0` puis `katakomba set circuit-max-ms 1500` pour passer aux nouveaux défauts.

Avec un seuil de débit :

```
Tunnel actif → 5 s de stabilisation → latence (v4.8.0) → mesure du débit
   ├─ ≥ seuil  → circuit conservé, aucune autre mesure
   └─ < seuil  → SIGNAL NEWNYM  (force un circuit neuf)
                 → reconnexion OpenVPN (même fournisseur/compte)
                 → nouvelle mesure … jusqu'à « essais maximum »
                 → au-delà : circuit conservé (jamais de boucle)
```

Deux points de conception importants :

- **La mesure crée elle-même la demande qu'elle mesure.** Une lecture passive des compteurs d'interface serait ininterprétable : un débit faible signifierait aussi bien « le lien est lent » que « rien n'est demandé ». Ici, un résultat faible signifie sans ambiguïté que le circuit est mauvais.
- **`NEWNYM` est envoyé *avant* la reconnexion.** Il ne change pas le circuit d'une connexion déjà établie — il garantit que la *prochaine* connexion partira sur un circuit neuf. Sans lui, `MaxCircuitDirtiness` ferait réutiliser le même circuit, donc les mêmes relais lents.

**Aucune surveillance continue** : ce test ne tourne pas en tâche de fond et ne consomme rien après la connexion.

*(v4.4.1)* **Une seule fois par démarrage du daemon** : une fois le contrôle conclu (débit suffisant, mesure impossible ou plafond d'essais atteint), les reconnexions suivantes (coupure, relance par la surveillance) ne mesurent plus. Chaque mesure télécharge 4,5 Mo vers un tiers ; avec WireGuard, qui change de serveur à chaque reconnexion, elle se répétait sinon à chaque fois. **Pendant la mesure, la surveillance ne conclut pas à une panne** : la mesure sature le circuit, qui peut se taire plusieurs secondes sans être mort. Si le tunnel meurt vraiment, la mesure échoue et s'arrête au plus tard après 75 s. *(v4.6.0)* `katakomba set circuit-recheck-min <minutes>` (ou la page Réglages) mesure de nouveau **chaque nouveau circuit** : après une reconnexion ou une relance par la surveillance, et quand le pont WireGuard rouvre sa connexion à travers Tor sous un tunnel qui reste en place. Au plus une mesure par intervalle (5 minutes au minimum) ; `0`, le défaut, garde une seule mesure par démarrage. À travers Tor, un VPN voyage dans un flux TCP : les échantillons de 2 Mo passent l'essentiel de leur temps à monter en débit et sous-estiment ce qu'un long transfert obtient ; un seuil au-dessus de 250 KB/s fait rejeter la plupart des circuits.

#### Latence et seuil relatif (v4.8.0)

Le débit ne dit rien du temps de réponse : sur 44 circuits mesurés par un parc, débit et latence n'avaient **aucun lien** (corrélation ≈ 0). Un circuit à 211 ms d'ouverture de connexion débitait 257 KB/s, un autre à 673 ms en débitait 852. Le critère de débit laissait donc passer des circuits lents à répondre, ceux qui font un détour par un relais lointain. C'est ce que la navigation fait sentir.

- **Latence** (`circuit_max_ms`, `katakomba set circuit-max-ms <ms>`, 1500 par défaut depuis la v4.9.0, 0 = pas de critère) : médiane de dix ouvertures de connexion TCP à travers le tunnel, vers `1.1.1.1:443` par son adresse (`9.9.9.9:443` si la première refuse), sans requête DNS *(v4.9.0 ; avant, `speed.cloudflare.com`)*. 1500 ms est au-dessus du pire circuit du parc : seuls les circuits inutilisables sont écartés. Rien n'est envoyé, et chaque connexion est refermée aussitôt. Elle est mesurée **avant** le débit : elle coûte quelques Ko, écarte un circuit sans télécharger les 4,5 Mo, et n'est pas gonflée par les files d'attente qu'un téléchargement laisse pleines. Elle est mesurée et affichée (`katakomba status`, `doctor`) même sans critère. Repères du parc, sur 32 circuits : médiane 406 ms, 75 % sous 512 ms, 90 % sous 586 ms, pire 1 083 ms ; les circuits dont le téléchargement de test n'aboutissait pas avaient presque tous plus de 450 ms.
- **Seuil relatif** (`circuit_relative_pct`, `katakomba set circuit-relative-pct <N>`, de 0 à 50, 0 par défaut) : un circuit est remplacé s'il fait partie des N % les moins bons, en débit ou en latence, de ceux que **cette machine** a mesurés. Un seuil fixe vieillit mal quand toute la vitesse de Tor varie de 30 % en deux mois ; un seuil relatif fixe d'avance le taux de nouveaux tirages et suit la garde de la machine, qui ne change presque jamais. `circuit_min_kbs` et `circuit_max_ms` restent un plancher et un plafond : le seuil relatif ne peut que durcir, pour qu'une mauvaise garde ne fasse pas tout accepter. Avec ce mode, réglez `circuit_min_kbs` en plancher de sécurité (150 par exemple). L'historique (50 mesures au plus, 60 jours) est dans `/var/lib/katakomba/circuits.json` ; avant 10 mesures, seuls les seuils fixes jouent. À une mesure par démarrage, il faut donc quelques jours, moins avec `circuit_recheck_min`.

Les deux critères partagent `circuit_max_retries`. Rejeter les 30 % les moins bons coûte en moyenne 0,4 nouveau tirage par montée sur un critère, davantage sur deux : gardez un pourcentage modeste.

#### Comment la mesure est prise (v3.6.3)

Une requête unique mesurait le **coût d'établissement de la connexion**, pas la capacité du circuit. Relevé en conditions réelles, mesure du daemon rejouée trois fois de suite sur un circuit vieux de 9 h :

```
essai 1 : 344 KB/s        ← ouverture du flux TCP/TLS à travers Tor
essai 2 : 985 KB/s
essai 3 : 979 KB/s
```

Le premier échantillon est 2,9 × plus bas — sur un circuit parfaitement mûr. Des circuits sains étaient donc rejetés, et le démarrage s'allongeait de plusieurs minutes en re-tirages inutiles.

La mesure procède désormais ainsi :

1. **Une requête d'échauffement de 500 Ko, dont le résultat est jeté.** Elle ouvre la fenêtre de contrôle de flux du circuit Tor.
2. **Deux échantillons de 2 Mo**, dont on retient le **maximum**.

Trois choix méritent d'être explicités :

- **Le maximum, pas la moyenne.** La question posée est « ce circuit peut-il aller assez vite ? ». Un bon échantillon prouve la capacité ; la contention ne tire les mesures que vers le bas, si bien qu'une moyenne pénaliserait un circuit correct momentanément gêné.
- **Les échantillons restent à 2 Mo.** C'est contre-intuitif, mais **les réduire fausserait la mesure** : chaque `curl` ouvre une connexion TCP neuve, et un transfert court passe l'essentiel de sa vie en *slow-start*. Mesuré ici, après échauffement, sur le même circuit :

  | Échantillon | Débit mesuré |
  |---|---|
  | 500 Ko | 383 KB/s |
  | 1 Mo | 652 KB/s |
  | 2 Mo | 1061 KB/s |
  | 5 Mo | 1520 KB/s |

  Descendre à 500 Ko diviserait la mesure par ~2,8 et ferait rejeter des circuits sains — exactement le défaut corrigé. Le seuil `circuit_min_kbs` est calibré sur 2 Mo.
- **Un budget de durée total** (`_SPEED_BUDGET`, 75 s) borne l'ensemble. Sans lui, deux salves de requêtes lentes atteindraient 165 s : le contrôle durerait plus longtemps que la reconnexion qu'il est censé décider.

Empreinte réseau : **4,5 Mo par tunnel monté** (500 Ko + 2 × 2 Mo), contre 2 Mo auparavant. Le contrôle n'a lieu qu'une fois par connexion.

Résultat mesuré, même tunnel : **981 et 982 KB/s en 5,3 s**, là où la mesure à froid donnait 456 KB/s.

Exemple réel :
```
[WARN] [circuit] Débit faible : 127 KB/s (~1.0 Mbps) < 250 KB/s — nouveau tirage (1/3) …
[OK  ] [tor] Nouveau circuit demandé (NEWNYM).
[WARN] Reconnexion sur un circuit Tor neuf …
[OK  ] [circuit] Débit OK : 568 KB/s (~4.5 Mbps).
```

### Logique de failover

```
Fournisseur 1, compte tiré → autre compte de 1 → ... → Fournisseur 2, compte tiré → ...
Tous épuisés → retour au début → abandon après 5 tentatives
```

### Choix du compte : aléatoire par fournisseur

Depuis la v3.6.2, `random_account` (activé par défaut) tire **l'ordre de passage des comptes au hasard** à chaque entrée dans un fournisseur :

```
[INFO] [provider] vpn-a : ordre des comptes tiré au hasard → 7 2 9 1 5 10 3 8 4 6
[INFO] Fournisseur : vpn-a  (compte 7)
```

**L'ordre des fournisseurs n'est jamais mélangé** : il reste l'ordre de priorité de la liste. Seuls les comptes *à l'intérieur* d'un fournisseur sont tirés, et le fournisseur suivant n'est atteint qu'une fois **tous** ses comptes essayés.

Ce qui est tiré est un **ordre complet** (une permutation), pas un compte à chaque essai. La différence importe : avec un tirage indépendant à chaque tentative, « tous les comptes épuisés » n'aurait aucun sens — on pourrait retomber dix fois sur le même compte sans jamais couvrir la liste.

Deux bénéfices :

- **Répartition de l'usage.** Le compte 1 n'est plus systématiquement celui qui se connecte, ce qui évite de buter sur la limite de connexions simultanées d'un seul compte.
- **Moins de corrélation.** Le fournisseur voit une IP de sortie Tor différente à chaque fois, mais toujours le même compte : cette régularité est un motif. Le tirage la casse.

**Contrepartie, à connaître :** un compte aux identifiants périmés produit une panne *intermittente* au lieu d'être touché à coup sûr. C'est pourquoi l'ordre tiré est journalisé — sans cette ligne, un incident survenu sur un tirage donné serait impossible à reconstituer. Désactivez « Choisir un compte au hasard » (page *Réglages* → *Connexion*) pour revenir à l'ordre de la liste et rendre l'incident déterministe.

> Le tirage ne s'applique qu'au **choix** d'un compte neuf : au démarrage et sur un refus d'identifiants. Une coupure réseau continue de réessayer **le même** compte — la logique du tableau ci-dessus est inchangée.

### Quarantaine : un compte refusé n'est pas un compte mort

Le fournisseur envoie un `AUTH_FAILED` **nu, sans motif**. Ce message unique recouvre deux causes opposées :

| Cause | Nature | Bonne réponse |
|-------|--------|---------------|
| Mot de passe invalide | Définitive | Ne plus utiliser ce compte |
| Quota de connexions simultanées atteint | **Temporaire** — quelqu'un d'autre est connecté | Réessayer plus tard |

**Le daemon ne peut pas les distinguer.** Observé en production : un compte a renvoyé `AUTH_FAILED` à deux reprises, puis s'est connecté sans incident une douzaine de fois les jours suivants. Le refus était temporaire.

La réponse est donc une **quarantaine et non une exclusion** (`AUTH_COOLDOWN`, 15 min) :

```
[WARN] Compte 2 refusé (vpn-a) — mis en quarantaine 15 min (mot de passe
       invalide ou connexions simultanées épuisées).
[WARN] Failover : compte 4 (2/10 essayés) chez vpn-a
...
[INFO] [provider] vpn-a : ordre des comptes tiré au hasard → 4 10 8 1 9 6 7 3 5 2
[INFO] [provider] vpn-a : 1 compte(s) en quarantaine, essayé(s) en dernier → 2
```

Le compte puni **recule en fin d'ordre, sans jamais quitter la liste**. Conséquences :

- Un compte simplement occupé n'est plus choisi en priorité, mais **reste essayé** si tous les autres échouent aussi.
- Un compte réellement mort s'enfonce durablement en fin d'ordre : chaque nouvel échec renouvelle sa quarantaine.
- Une connexion réussie **lève immédiatement** la quarantaine du compte concerné : inutile de le pénaliser 15 min de plus une fois redevenu libre.

**Plus d'abandon dès la première passe.** Si tous les comptes de tous les fournisseurs sont refusés, le daemon attend `AUTH_PASS_DELAY` (60 s) et refait **une passe complète** (`AUTH_PASS_MAX` = 2) avant de rendre la main à systemd. Motif : « tous occupés au même instant » est transitoire. Sans cette seconde passe, le scénario aboutissait à ~145 s d'indisponibilité et à un redémarrage complet du daemon — donc à un nouveau bootstrap Tor et à des circuits neufs à re-mesurer — pour une cause qui se résout d'elle-même.

L'état est consultable :

```
katakomba doctor
  [WARN] Comptes en quarantaine     compte 2 (12 min) — essayés en dernier
```

> Le message d'abandon final ne parle plus d'« identifiants refusés » seuls : il nomme les deux causes possibles. L'ancien libellé orientait le diagnostic vers un mot de passe erroné alors que la cause la plus fréquente est le quota de connexions.

### Arrêt propre (SIGTERM / SIGINT)

```
1. SIGTERM → OpenVPN
2. SIGTERM → Tor
3. Suppression des routes /32 Tor
4. Démontage partage LAN + arrêt dnsmasq
5. Suppression chaînes ip6tables
6. Suppression drop-in DNS split
7. Levée du blocage hors tunnel (la connexion normale revient)
8. Suppression auth.tmp
```

---

## Partage LAN

Quand le partage LAN est activé :

1. IP passerelle assignée à l'interface LAN (`ip addr add`)
2. Chaîne `KATAKOMBA_LAN_FWD`, d'un seul tenant : bloque tout trafic LAN n'allant pas vers le tunnel, et tout ce que le tunnel ouvrirait vers les clients *(v4.12.0 : posée avant le routage ; sans elle, pas de partage)*
3. Routage IP activé (`sysctl net.ipv4.ip_forward=1`)
4. NAT MASQUERADE pour que le trafic LAN sorte par le tunnel
5. dnsmasq en mode `--no-daemon` : DHCP dans le sous-réseau ; les clients reçoivent la **passerelle** comme DNS *(v4.10.0)*
6. Chaîne `KATAKOMBA_LAN_DNS` (nat) : les requêtes adressées à la passerelle sont redirigées vers le DNS du VPN *(v4.7.0)*, ou `1.1.1.1` s'il n'en donne aucun, joint par le tunnel. Rien n'écoute sur la passerelle : dnsmasq ne sert pas de DNS (`--port=0`)
7. Chaîne `KATAKOMBA_LAN_MSS` (mangle) : la taille de segment TCP (MSS) annoncée par les clients, et celle que les sites leur annoncent, est ramenée à ce que le tunnel transporte *(v4.15.0, posée avant le routage)*

Si le tunnel tombe, le trafic LAN est bloqué — aucune fuite par la connexion directe.

*(v4.15.0)* **Les segments TCP des clients tiennent dans le tunnel.** La MTU du tunnel est plus petite que celle des clients (WireGuard : 1320, contre 1500 sur la carte de partage). Les clients annoncent un MSS de 1460 octets, et les sites envoient des segments de cette taille, que le tunnel ne transporte pas. L'ICMP « fragmentation nécessaire » de la passerelle se perd en route (serveur VPN, site) : la connexion se fige dès la première réponse longue. DNS, ping et petites pages HTTP passaient, HTTPS jamais. Le MSS est désormais ramené à la MTU réelle du tunnel moins 40, dans les deux sens : le SYN du client, et le SYN-ACK du site, dont la sortie est la carte de partage à 1500 (`--clamp-mss-to-pmtu` seul ne le corrigerait pas). Un MSS déjà plus petit est laissé tel quel. Si la chaîne ne peut pas être posée, le partage démarre quand même et l'erreur est au journal ; `katakomba doctor` signale un KO (ligne *Segments TCP du partage*). Signalé par un utilisateur en passerelle, avec le correctif qu'il avait posé chez lui ; vérifié sur un vrai noyau, avec témoin.

*(v4.10.0)* **Le DNS des clients suit les reconnexions.** La v4.7.0 donnait aux clients le DNS du VPN lui-même. Or chez IVPN, c'est la passerelle du sous-réseau du serveur (`10.x.20.1`) : il change à chaque serveur. Après une reconnexion, les clients gardaient l'ancien jusqu'au renouvellement de leur bail (jusqu'à 12 h) et ne résolvaient plus rien, sans une erreur au journal, la règle « interface inchangée » sautant toute mise à jour. Ils reçoivent désormais la passerelle, qui ne change pas ; seule la redirection suit le DNS du VPN (« DNS du VPN changé (a → b) » au journal). Si `conntrack` est installé, les traductions en cours vers l'ancien DNS sont effacées. Le retour des connexions entrantes (`KATAKOMBA_RETOUR`) exempte ces requêtes : il passe avant la redirection, et les aurait renvoyées vers la passerelle d'origine. Les clients branchés avant la mise à jour gardent l'ancien DNS jusqu'au renouvellement de leur bail : rebranchez-les.

Les règles des étapes 3 et 4 figent le **nom de l'interface tunnel**. Comme les `.ovpn` utilisent `dev tun` (premier device libre), ce nom peut changer au remontage du tunnel. Depuis la v3.6.1, le daemon compare l'interface mémorisée à l'interface courante et **reconstruit les règles** si elles diffèrent (avec une trace en `WARN`) : sans cela, elles pointaient dans le vide et le trafic LAN tombait sur la règle `DROP` finale — coupure totale et silencieuse jusqu'au redémarrage du service.

---

## DNS split — Domaines locaux

Permet d'accéder à des services hébergés sur votre réseau local avec un nom de domaine personnalisé **pendant que le VPN est actif**.

### Pourquoi c'est nécessaire

Sans DNS split, le `redirect-gateway def1` du VPN route tout le trafic via le tunnel — y compris les paquets vers votre DNS local, qui devient inaccessible.

Avec DNS split :
- `.lan` → votre DNS local (`192.168.50.10`)
- Tout le reste → DNS du VPN via Tor

### Configuration

**Dans la page Exclusions de l'interface :**

1. Saisir l'IP du serveur DNS local
2. Ajouter les domaines locaux (ex : `.lan`)
3. Ajouter le sous-réseau du DNS dans les IPs exclues (ex : `192.168.50.0/24`) — **étape critique**
4. Sauvegarder + Redémarrer

Le daemon génère automatiquement :

```ini
# /etc/systemd/resolved.conf.d/katakomba-split.conf
[Resolve]
DNS=192.168.50.10
Domains=~lan
```

### Vérification

```bash
resolvectl status            # voir les domaines routés
dig nas.lan            # doit résoudre via 192.168.50.10
katakomba status               # affiche "DNS split : actif (→ 192.168.50.10)"
```

---

## Configuration Tor (torrc)

`install.sh` installe `/etc/katakomba/torrc` avec les valeurs par défaut (sans écraser un fichier existant), et la page **Tor** du GUI permet de le modifier. S'il est absent, Tor démarre avec les arguments minimaux intégrés.

**Liste blanche (v3.7.0).** Tor lit le torrc au démarrage, en root, alors que le groupe `katakomba` peut l'écrire. Or `ClientTransportPlugin x exec /chemin` y fait lancer un programme. Seules les options connues et sans effet de bord sont donc acceptées : réglages de circuit, de guards et de nœuds, rembourrage, `UseBridges`/`Bridge` sans transport enfichable… Sont refusés notamment `ClientTransportPlugin`, `Log` (et son abréviation `l`), `%include`, `PidFile`, `HiddenServiceDir`, ainsi que les lignes continuées par `\`. Un torrc refusé est **ignoré en entier** : Tor démarre avec la configuration de base et le journal indique les lignes en cause. Le GUI refuse d'enregistrer un tel fichier.

### Paramètres obligatoires (toujours présents)

```ini
SocksPort 9050
ControlPort 9051
CookieAuthentication 1
DataDirectory /var/lib/katakomba/tor_data
```

(Imposés de toute façon en ligne de commande, qui l'emporte sur le fichier.)

### Valeurs par défaut (circuits longs et stables)

```ini
LongLivedPorts 1194,443
LearnCircuitBuildTimeout 0
MaxCircuitDirtiness 3600
CircuitBuildTimeout 60
NewCircuitPeriod 60
KeepalivePeriod 60
NumEntryGuards 3
GuardLifetime 2 months
AvoidDiskWrites 1
SafeLogging 1
ClientUseIPv6 0
TestSocks 1
```

Pour un anonymat renforcé, activez par exemple `ConnectionPadding 1` et
`ExcludeExitNodes {us},{gb},{ca},{au},{nz}` — toutes les options sont
ajustables dans la page Tor ou en mode expert.

### Réinitialisation

Le bouton **Réinitialiser** supprime le fichier torrc. Au prochain démarrage du service, Tor tourne avec les paramètres minimaux sans fichier de configuration externe.

---

## Réparation réseau automatique

`repair_network.sh` est le script de récupération d'urgence. Il peut être déclenché de **trois façons** :

| Déclencheur | Mode | Comportement |
|-------------|------|--------------|
| Bouton GUI "Réparer le réseau" | manuel | Arrête le service, nettoie tout, invite à redémarrer |
| `sudo bash repair_network.sh` | manuel CLI | Identique au bouton GUI |
| Watchdog (3 redémarrages échoués) | automatique | `--internal` : nettoie sans `systemctl stop`, puis `sys.exit(1)` pour relance systemd |

**Ce que le script nettoie :**

1. Processus OpenVPN et Tor résiduels **de ce programme**, reconnus à leur ligne de commande (jamais `pkill -x`, qui couperait un autre VPN ou Tor Browser)
2. Chaînes ip6tables `KATAKOMBA_KS6` / `KATAKOMBA_KS6_FWD` (blocage IPv6)
3. Chaînes iptables `KATAKOMBA_LAN_FWD`, `KATAKOMBA_LAN_DNS` (nat) et `KATAKOMBA_LAN_MSS` (mangle), dnsmasq du partage, et la règle NAT `MASQUERADE` associée
4. DNS systemd-resolved — `resolvectl revert` sur `tun0` et `tun1`, suppression du drop-in, redémarrage de `systemd-resolved`
5. Routes `/32` des relais Tor, lues dans `tor-routes.txt` — sans quoi le trafic vers ces IPs continuerait de contourner le tunnel après la réparation
6. Routes OpenVPN def1 bloquées (`0.0.0.0/1`, `128.0.0.0/1`, `default`) sur `tun0` et `tun1`
7. Vérification de connectivité finale (`ip route get 1.1.1.1`, `getent ahosts`)

> Les points 3, 5 et l'extension à `tun1` datent de la v3.6.1 : le script laissait auparavant des routes `/32` et une règle NAT orphelines, et ne traitait que `tun0` alors que les `.ovpn` utilisent `dev tun`.

---

## Format config.json

`/etc/katakomba/config.json` — mode `660 root:katakomba`.

```json
{
  "providers": [
    {
      "name": "ProtonVPN",
      "ovpn_file": "providers/ProtonVPN/server.ovpn",
      "accounts": [
        { "u": "dXNlcm5hbWU=", "p": "cGFzc3dvcmQ=" }
      ],
      "wireguard": [
        { "conf": "providers/ProtonVPN/nl-free-153.conf" }
      ],
      "transports": ["openvpn", "wireguard"],
      "wg_auto": { "service": "ivpn", "countries": ["NL", "CH"], "reserved_accounts": false }
    }
  ],
  "auto_reconnect": true,
  "random_account": true,
  "transports": ["wireguard", "openvpn"],
  "kill_switch": true,
  "block_ipv6": true,
  "excluded_ips": ["192.168.1.0/24", "192.168.50.0/24"],
  "excluded_domains": [".lan"],
  "local_dns": "192.168.50.10",
  "circuit_check": true,
  "circuit_min_kbs": 0,
  "circuit_max_retries": 3,
  "lan_iface": "",
  "lan_gateway": "10.0.0.1",
  "lan_subnet": "10.0.0.0/24",
  "lan_dhcp": true,
  "lan_auto": false,
  "autostart": false
}
```

| Clé | Type | Description |
|-----|------|-------------|
| `providers[].ovpn_file` | string | Chemin relatif au répertoire d'installation |
| `providers[].accounts[].u` | string | Identifiant en base64 |
| `providers[].accounts[].p` | string | Mot de passe en base64 |
| `providers[].wireguard[].conf` | string | Fichier WireGuard, relatif au répertoire d'installation (v4.0.0) |
| `providers[].wg_auto` | objet | Facultatif : WireGuard géré, `service` `ivpn` (v4.2.0) ou `mullvad` (v4.3.0) ; `countries` : pays des serveurs (vide : tous ; « Europe » dans l'interface ou la console en donne la liste) ; `reserved_accounts` : récupération d'une place quand tous les comptes sont pleins |
| `providers[].transports` | liste | Facultatif : ordre propre au fournisseur, mêmes valeurs que `transports`, qu'il remplace pour lui (v4.1.0) |
| `transports` | liste | Transports essayés chez chaque fournisseur, dans l'ordre : `["wireguard", "openvpn"]` (défaut), l'inverse, ou un seul (v4.0.0) |
| `excluded_ips` | liste | CIDRs/IPs passant par la passerelle locale |
| `excluded_domains` | liste | Domaines routés vers le DNS local |
| `local_dns` | string | IP du serveur DNS local |
| `kill_switch` | bool | Bloque tout trafic hors du tunnel tant que le service tourne (voir [Blocage hors tunnel](#blocage-hors-tunnel-kill-switch--katakomba_kill-v380)) |
| `primary_retry_min` | int | En secours, minutes entre deux tests de la première étape WireGuard (30 par défaut, 5 au minimum, 0 = jamais) (v4.5.0) |
| `random_account` | bool | Ordre des comptes tiré au hasard chez chaque fournisseur (l'ordre des fournisseurs reste la priorité de la liste) |
| `circuit_check` | bool | Mesure du débit à la connexion + re-tirage si circuit lent |
| `circuit_min_kbs` | int | Seuil en KB/s (250 ≈ 2 Mbps ; 0 = pas de test de débit, le défaut depuis la v4.9.0) |
| `circuit_max_ms` | int | Latence médiane maximale à l'ouverture d'une connexion, en ms (100 à 10000 ; 0 = pas de critère ; 1500 par défaut depuis la v4.9.0) (v4.8.0) |
| `circuit_relative_pct` | int | Remplacer les N % des circuits les moins bons mesurés par cette machine (0 à 50 ; 0 = seuils fixes seuls, le défaut) (v4.8.0) |
| `circuit_max_retries` | int | Re-tirages max avant de conserver le circuit |
| `circuit_recheck_min` | int | Mesurer de nouveau chaque nouveau circuit, au plus une fois par ce nombre de minutes (5 au minimum) ; `0` = une fois par démarrage, le défaut (v4.6.0) |
| `providers[].random_account` | bool | Facultatif : ordre des comptes propre au fournisseur, qui remplace `random_account` (v4.6.0) |

### Fournisseur géré, déployé par script

*(stable depuis la v4.5.0)* Un playbook peut écrire directement un fournisseur géré ; ce format ne changera pas sans migration :

```json
{
  "name": "mullvad",
  "ovpn_file": "",
  "wireguard": [],
  "accounts": [{ "u": "<numéro de compte en base64>", "p": "" }],
  "wg_auto": { "service": "mullvad", "countries": ["NL", "DE"], "reserved_accounts": true }
}
```

`u` porte le numéro de compte, en base64 ; `p` est vide chez Mullvad, et porte le mot de passe OpenVPN chez IVPN si son étape OpenVPN sert. Avec `"random_account": false`, les comptes sont essayés dans l'ordre de la liste : un playbook met le compte préféré de chaque PC en tête, et le parc évite d'essayer l'un après l'autre des comptes pleins. Posé sur le fournisseur *(v4.6.0)*, il remplace le réglage général pour ce seul fournisseur : Mullvad dans l'ordre, IVPN au hasard, sur le même PC.

---

## Tests

Le projet est couvert par une suite de **1174 tests** (`unittest`, aucune dépendance externe) :

```bash
bash run-tests.sh                 # tout
bash run-tests.sh -v              # détail test par test
bash run-tests.sh tests.test_openvpn   # un module
```

**La suite ne touche jamais au système.** `iptables`, `ip`, `resolvectl`, `systemctl`, `curl`, `openvpn`, `wg` et `tor` sont interceptés et enregistrés au lieu d'être exécutés : les tests vérifient *quelles commandes auraient été lancées*, avec quels arguments et dans quel ordre. On peut donc lancer la suite sur la machine de production, tunnel monté, sans risque. `run-tests.sh` relève une empreinte réseau avant et après pour le prouver, et `tests/test_safety.py` interdit à un futur test de contourner cette règle.

Ce qui est couvert, au-delà des chemins nominaux :

| Domaine | Exemples de cas vérifiés |
|---------|--------------------------|
| Routes exclues | IPv6 refusé, réseau directement connecté ignoré (piège scope-link), CIDR normalisé |
| ControlPort | consensus microdesc (8 champs) *et* ns (9 champs), une seule connexion pour N requêtes, plafond de 32 relais |
| DNS | serveur/domaine `~.`/default-route contrôlés séparément, abstention si l'état est illisible |
| Pare-feu | `DROP` toujours en dernière règle, refus de flusher l'uplink, reconstruction si le tunnel change de nom |
| Qualité de circuit | seuil exact, plafond d'essais, thread périmé qui ne doit pas tuer le tunnel suivant |
| Reconnexion | identifiants refusés vs coupure réseau, nombre de tentatives borné |
| Sécurité | `auth.tmp` en 0400 au nom de `katakomba-vpn` même sous umask permissif et jamais écrit à travers un lien symbolique, `plugin` et consorts refusés dans un `.ovpn`, `exec` refusé dans un torrc, aucun contenu de fichier recopié au journal, aucun identifiant dans le socket de statut, anti-path-traversal de l'import |
| Console | mêmes refus que l'interface, identifiants jamais acceptés en argument, fichiers en `660` pour le groupe, export de sauvegarde en `600` |
| Connexions entrantes | règles posées avant les routes du tunnel, en tout ou rien, retirées au démontage, connexions venues du tunnel exclues |
| Durcissement et versions | restrictions de l'unité, seulement les droits utiles, actions figées par empreinte, tag égal à la version du code, réglages de construction reproductible |
| Paquets | paquet sans interface dépourvu de dépendances graphiques, les deux variantes se remplaçant sans rien arrêter ni effacer |
| Cohérence | version identique dans `constants.py` et les deux READMEs, `--script-security 1` imposé **après** `--config` |

Plusieurs tests exercent aussi le système en **lecture seule** pour valider les parseurs contre la réalité plutôt que contre un échantillon figé (format de `/proc/net/dev`, sortie de `resolvectl status`).

**Fuzzing (v3.13.0) :** `tests/test_fuzz.py` soumet des milliers d'entrées piégées, à graines fixes et sans dépendance, à tout ce qu'un tiers peut écrire : `.ovpn`, options poussées par le serveur VPN, torrc, réglages. La règle centrale : un `.ovpn` accepté ne doit contenir, **lu comme OpenVPN le lit**, aucune directive hors liste blanche. C'est ainsi qu'ont été trouvées les failles corrigées en v3.13.0 (fin de bloc, lignes de 255 octets, et un `tun-mtu ²` poussé par le serveur qui faisait lever une exception).

**Le pont, vu de l'extérieur (v4.17.0) :** `tests/test_pont_contrat.py` lance `pont_wg.py` comme le daemon le lance, et n'observe que ce qui sort sur le réseau (faux proxy SOCKS5, faux serveurs Proton, IVPN et Mullvad écrits d'après les formats, pas d'après le pont) et dans le journal. Il vérifie le contrat dont dépend le daemon : options, lignes qu'il lit (« Écoute UDP », « Connecté », « Échec », « Connexion perdue »), connexion au premier paquet, attente qui double de 1 s jusqu'à 30 s puis revient à 1 s, paquets pris du seul port WireGuard, arrêt immédiat sur SIGTERM. Toute autre mise en œuvre du pont s'éprouve avec la même série : `KATAKOMBA_PONT=/chemin/du/pont bash run-tests.sh tests.test_pont_contrat`. Le fuzzer soumet aussi au pont ce qu'un relais de sortie Tor peut lui renvoyer : trames TunSafe et TLS, réponse HTTP et VMess, udp-over-tcp, réponse SOCKS. Le pont ne doit lever que les erreurs qu'il rattrape, et rendre ce que rend un modèle du format. Aucune des deux séries n'a trouvé de défaut dans le pont.

**Vérifications sur vrai noyau (v3.13.0) :** `tests_noyau/` exécute le vrai daemon dans un espace réseau neuf (`unshare`), jamais celui de la machine, contre un second espace qui joue le routeur et Internet. Ce sont de vraies routes, de vraies règles iptables et de vraies connexions : routage effacé par systemd-networkd puis reposé, session SSH qui survit au tunnel (filtrage de chemin inverse strict compris), blocage hors tunnel (ce qui est refusé, ce qui passe, Tor seul autorisé), blocage IPv6. Le modèle de lecture du fuzzer y est confronté au vrai binaire OpenVPN. La CI les lance en root à chaque push ; en local, sans root :

```bash
bash tests_noyau/lancer.sh -v
```

**Analyse statique (v3.12.2) :** la CI passe aussi ce que les tests ne voient pas. [ShellCheck](https://github.com/koalaman/shellcheck) contrôle les scripts bash, lancés en root. [Ruff](https://github.com/astral-sh/ruff) cherche les noms inconnus et les imports ou variables morts (règles de `ruff.toml` : des bugs, pas du style). [zizmor](https://github.com/zizmorcore/zizmor) audite les workflows, qui signent les versions publiées. Ruff et zizmor sont figés par version et par empreinte (`outils/analyse.txt`, `pip --require-hashes`), et Dependabot attend une semaine avant de proposer une nouvelle version d'action. En local :

```bash
python3 -m venv /tmp/outils && /tmp/outils/bin/pip install --require-hashes --only-binary :all: -r outils/analyse.txt
/tmp/outils/bin/ruff check . && git ls-files -z '*.sh' | xargs -0 shellcheck
```

---

## Traductions

Le texte source est **en français** : les chaînes marquées `_()` dans le code sont le texte français. Les autres langues sont dans `po/<langue>.po`, lus directement par `i18n.py` : rien à compiler, rien à générer à l'installation, aucune dépendance (ni `gettext` ni `msgfmt`).

```bash
python3 outils/traductions.py mettre-a-jour   # après avoir modifié un texte du code
python3 outils/traductions.py verifier        # manques, {champs} incohérents (code 1)
```

`mettre-a-jour` régénère `po/katakomba.pot` et ajoute aux catalogues les textes nouveaux, vides ; un texte non traduit s'affiche en anglais, puis en français. Les tests échouent tant qu'un catalogue est incomplet, qu'une traduction perd un `{champ}`, ou qu'un texte visible est écrit en dur sans `_()`.

**Ajouter une langue :** son code dans `i18n.LANGUES` (avec son nom dans cette langue), puis `po/<code>.po` à partir de `po/katakomba.pot`, en renseignant `Language` et `Plural-Forms` dans l'en-tête. Les invites polkit (`polkit/org.katakomba.policy`) et la description du lanceur (`Comment[…]`) se traduisent à part.

**Relecture bienvenue :** les traductions anglaise, espagnole, allemande, italienne et portugaise ont été faites depuis le français, sans relecture par des locuteurs natifs. Une correction se fait directement dans le `.po` de la langue.

---

## Sécurité

**Credentials VPN :** stockés en base64 dans `config.json`. C'est de l'obfuscation, **pas du chiffrement**. Le fichier est en mode `660 root:katakomba`, dans un répertoire `2770 root:katakomba`.

**Blocage hors tunnel :** tant que le service n'est pas arrêté, rien ne sort hors du tunnel, sauf Tor et le réseau local — reconnexions, redémarrages et sorties en échec compris *(v4.7.0)*. Avec le [blocage permanent](#blocage-permanent) *(v4.13.0)*, aussi service arrêté et dès le démarrage de la machine (voir [Blocage hors tunnel](#blocage-hors-tunnel-kill-switch--katakomba_kill-v380)).

**Entrées par le tunnel *(v4.12.0)* :** rien de neuf n'entre par le tunnel, que le blocage soit activé ou non. Seules passent les réponses à ce que la machine, ou un client du partage LAN, a ouvert : le fournisseur VPN ne joint ni les services de la machine ni ceux qu'elle route.

**Flux sortants (v4.9.0) :** ce que Katakomba envoie lui-même sur le réseau, et qui le voit. Pas de télémétrie, pas de vérification de mise à jour, et l'interface ne parle qu'au daemon, par un socket local.

| Flux | Qui le voit | Quand |
|---|---|---|
| Tor vers son relais d'entrée et les annuaires | FAI, réseau local | En permanence |
| Connexion au serveur VPN, à travers Tor | Nœud de sortie Tor, fournisseur | En permanence |
| API Mullvad ou IVPN, à travers Tor, certificat vérifié, sans User-Agent | Nœud de sortie (chiffré), fournisseur | WireGuard géré : ouverture d'une place, clé chaque semaine, liste des serveurs tous les 7 jours |
| Poignée de main de la sonde de retour | Fournisseur | En mode secours seulement, toutes les 30 min |
| Sonde de la surveillance : TCP vers `1.1.1.1:443`, `9.9.9.9:443`, rien d'envoyé | Fournisseur, Cloudflare, Quad9 | Dans le doute seulement ; au repos, au plus toutes les 5 min |
| Latence du circuit : dix connexions TCP vers `1.1.1.1:443` | Fournisseur, Cloudflare | Une fois par démarrage du daemon |
| Test de débit, `speed.cloudflare.com` (4,5 Mo) | Fournisseur, Cloudflare | Seulement si `circuit_min_kbs` > 0 |
| `katakomba status`, `ip`, `doctor` : `api.ipify.org` ; `doctor` : une requête DNS | Fournisseur, ipify | À la demande, par le tunnel seulement |

Depuis la v4.9.0, rien n'est plus envoyé hors de Tor par Katakomba lui-même. `doctor` comparait le résolveur du tunnel à celui de la carte réseau : cette requête partait en clair chez le FAI. `status` et `ip` demandaient l'adresse publique même sans tunnel, donc avec l'adresse réelle si le blocage hors tunnel était désactivé. Les exclusions vers Internet que vous ajoutez sortent, elles, hors du tunnel, par choix.

**auth.tmp :** créé directement en mode `400`, au nom de `katakomba-vpn` (jamais exposé à l'umask ; plus aucun droit de groupe depuis la v3.12.0, OpenVPN les signalait à chaque connexion), juste avant de lancer OpenVPN, dans `/run/katakomba-vpn` (root et OpenVPN seuls), sans jamais suivre de lien symbolique ; supprimé à l'arrêt d'OpenVPN.

**OpenVPN sans privilège (v3.9.0) :** OpenVPN tourne sous `katakomba-vpn`, sans aucune capacité ; le daemon pose l'adresse et les routes, et refuse toute route poussée qui sortirait du tunnel (voir *Montage du tunnel*).

**torrc :** mode `660 root:katakomba`, validé par liste blanche avant chaque démarrage de Tor.

**Durcissement du service (v3.11.0) :** le daemon ne garde que les droits root dont il a besoin (réseau, changement d'utilisateur), voit le système de fichiers en lecture seule hors de ses dossiers, un seul périphérique et un jeu d'appels système filtré (voir *Installation*, étape 5).

**Intégrité des versions (v3.11.0) :** paquets construits par la CI, reproductibles, avec `SHA256SUMS` et une attestation de provenance signée (voir [Vérifier un téléchargement](#vérifier-un-téléchargement)).

**Console lancée en root (v3.10.0) :** sur un serveur, les commandes de configuration sont souvent lancées avec `sudo`, dans des dossiers que le groupe `katakomba` peut modifier. Aucune écriture ne suit un lien symbolique (`O_NOFOLLOW`, fichier temporaire créé avec `O_EXCL`, renommage atomique), et l'export d'une sauvegarde ne recopie jamais un lien déposé dans `providers/`.

**Portée du groupe `katakomba` :** ce groupe existe pour que le GUI tourne **sans root**. Il donne en contrepartie l'accès en écriture à des fichiers que le daemon consomme en root (`config.json`, `torrc`, `providers/*.ovpn`). La v3.7.0 ferme les voies connues par lesquelles ce groupe pouvait obtenir root :

| Voie | Correctif |
|---|---|
| Code du daemon dans le clone de l'utilisateur | déployé dans `/opt/katakomba`, propriété de root |
| `plugin`, `providers`, `engine`… dans un `.ovpn` | liste blanche, copie validée lue par OpenVPN |
| `ClientTransportPlugin … exec` dans le torrc | liste blanche, copie validée ; Tor tourne sous `debian-tor` |
| Lien symbolique à la place d'`auth.tmp` ou du fichier de routes | fichiers du daemon dans `/run` et `/var/lib` (root seul), écriture `O_EXCL \| O_NOFOLLOW` |
| `install_dir` lu par `katakomba gui` | chemin fixe `/opt/katakomba` |
| OpenVPN en root (v3.9.0) | tourne sous `katakomba-vpn`, sans aucune capacité ; les fichiers réservés à root cités par un `.ovpn` sont hors de portée |

**v3.8.1 : le daemon ne fait plus confiance à `config.json`.** Tout programme lancé sous un compte membre peut le modifier, et l'import d'une sauvegarde le remplace. Chaque valeur utilisée par le daemon est désormais revérifiée de son côté, avec les mêmes fonctions que l'interface et l'import (`validation.py`) :

| Valeur | Risque | Contrôle |
|---|---|---|
| `excluded_ips` | Quatre plages `/2`, plus précises que les routes du tunnel, faisaient sortir tout Internet hors du tunnel, avec l'adresse réelle ; le kill switch les laissait passer | Vers Internet, au plus un `/16` ; plages privées sans limite ; `doctor` liste les exclusions publiques |
| `local_dns`, `excluded_domains` | Écrits en root dans la configuration de systemd-resolved : un retour à la ligne y ajoutait n'importe quel réglage | Une adresse IP, une syntaxe de nom de domaine stricte |
| `ovpn_file` | N'importe quel fichier de la machine lu en root | `providers/<fournisseur>/<fichier>` uniquement |
| `lan_iface` | Adresses de `lo`, `docker0`, `wg0`… vidées | Même filtre que l'interface ; l'interface doit exister |

Aussi en v3.8.1 : les serveurs DNS poussés par le VPN dont la route ne passe pas par le tunnel sont ignorés (un serveur malveillant pourrait annoncer votre routeur), et le socket de statut n'est lisible que par le groupe `katakomba` (`0660`), car il expose vos guards Tor.

**Statut en lecture seule (v3.12.0) :** le groupe `katakomba` peut aussi réécrire la configuration, blocage hors tunnel compris ; le donner à une supervision accordait bien plus que la lecture. Un second socket, `/run/katakomba-statut.sock`, sert le même JSON (et rien d'autre : il n'accepte aucune commande) au groupe `katakomba-statut`, qui n'a aucun droit sur `/etc/katakomba`. L'interface et le premier socket ne changent pas.

Le groupe reste sensible — il lit les identifiants VPN et choisit les serveurs — : n'y ajoutez que des comptes de confiance.

**Règle polkit :** les membres du groupe démarrent, arrêtent et redémarrent `katakomba.service` **sans mot de passe**, et seulement cela : depuis une session locale et active, pour ce service, pour ces trois verbes. Activer le démarrage automatique, réparer le réseau ou toucher à un autre service demande toujours le mot de passe administrateur. Arrêter le service lève le blocage hors tunnel et rend la connexion normale, par conception : un programme lancé dans votre session peut donc vous déconnecter, et l'interface signale tout arrêt que vous n'avez pas demandé. Le groupe pouvait déjà modifier tout ce que le service lit au démarrage ; il peut désormais aussi choisir quand il démarre. Pour revenir à un mot de passe à chaque connexion, supprimez `/usr/share/polkit-1/rules.d/50-katakomba.rules` (polkit le relit aussitôt).

**Scripts `.ovpn` :** l'exécution de scripts définis dans un `.ovpn` est désactivée, et un `.ovpn` qui en contient est refusé avant le lancement — supprimez la directive, le daemon gère le DNS lui-même.

**Tor comme proxy :** le serveur VPN voit l'IP d'un nœud de sortie Tor, jamais votre IP réelle. Votre FAI voit que vous utilisez Tor, mais ne sait pas que vous utilisez un VPN ni quelle destination vous atteignez.

---

## Premiers pas

1. **Téléchargez chez votre fournisseur VPN** sa configuration OpenVPN (fichier `.ovpn` ou archive `.zip`), de préférence en **TCP**. Ne gardez que les serveurs voulus.
2. **Installez le paquet** : `sudo apt install ./katakomba_<version>_all.deb` (sur un serveur : voir [Serveur sans écran](#serveur-sans-écran)).
3. **Ouvrez « Katakomba »** depuis le menu des applications. Au premier lancement, un **assistant** vous guide en trois écrans :
   - **Fournisseur** : un nom et le fichier téléchargé, adapté automatiquement ;
   - **Identifiants** : identifiant et mot de passe OpenVPN (chez beaucoup de fournisseurs, différents de ceux du site) ;
   - **Connexion** : enregistrement, démarrage, et suivi en direct jusqu'à « ✓ Connecté ».

La première connexion prend 1 à 3 minutes, le temps que Tor rejoigne son réseau. Ensuite, le service se connecte seul au démarrage de l'ordinateur.

**À savoir avant de commencer**
- **Débit** : Tor + VPN donne quelques Mbps, bien pour naviguer, moins pour de la vidéo en haute définition.
- **Fournisseur** : il doit proposer OpenVPN en **TCP**, Tor ne transporte que du TCP. Testés : iVPN, ProtonVPN.
- **Protection pendant une coupure** : le blocage hors tunnel, actif par défaut, empêche le trafic de sortir par votre connexion normale tant que le tunnel est absent, reconnexions comprises. Se déconnecter rend la connexion normale.
- **Mode avancé** (menu principal ☰) : exclusions, DNS local, partage LAN, réglages de Tor et de la qualité du circuit. Inutile pour un usage courant.

**Vérifier** : `katakomba status` (état) et `katakomba doctor` (diagnostic complet, sans root).

---

## Désinstallation

**Installé par paquet :**
```bash
sudo apt remove katakomba     # retire le programme, garde vos réglages
sudo apt purge  katakomba     # efface aussi réglages, fournisseurs et comptes
# katakomba-headless : mêmes commandes avec ce nom
```

**Installé depuis les sources :**
```bash
sudo katakomba uninstall              # garde vos réglages
sudo katakomba uninstall --purge      # efface tout
```

Dans les deux cas, le nettoyage réseau (règles pare-feu, DNS) est fait avant le retrait. Le service `tor` du système, désactivé à l'installation, n'est pas réactivé d'office : `sudo systemctl enable --now tor` si vous en avez besoin.
