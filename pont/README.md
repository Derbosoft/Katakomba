# pont-wg — le pont WireGuard compilé

Réécriture en Rust de `daemon/pont_wg.py`, même contrat : mêmes options,
même journal, mêmes protocoles (TunSafe/TLS pour Proton, VMess AEAD pour
IVPN, udp-over-tcp pour Mullvad), même cap de reconnexion.  Le daemon le
prend s'il est installé en `/usr/libexec/katakomba/pont-wg` (root, non
inscriptible) et revient à `pont_wg.py` au moindre doute (v4.18.0).

Dépendances : `openssl` (la libssl du système) et `libc`, rien d'autre.
Pas de code `unsafe`, sauf l'appel à `localtime_r` pour l'heure du journal.

## Construire et vérifier

```sh
cd pont
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Il faut `libssl-dev` (et `pkg-config`, ou `OPENSSL_LIB_DIR` et
`OPENSSL_INCLUDE_DIR`).  La version de Rust est celle de
`rust-toolchain.toml`.

Puis le contrat, vu de l'extérieur, et le vrai tunnel à travers le pont :

```sh
cd ..
KATAKOMBA_PONT=$PWD/pont/target/release/pont-wg bash run-tests.sh tests.test_pont_contrat
KATAKOMBA_PONT=$PWD/pont/target/release/pont-wg bash tests_noyau/lancer.sh -p test_wireguard.py
```

`KATAKOMBA_ESSAIS_LONGS=1` ajoute l'essai du cap des 30 s (une minute et
demie).

## Le paquet

```sh
bash packaging/build-pont.sh     # → dist/katakomba-pont_<version>_{amd64,arm64}.deb
```

Il faut podman, pas Rust.  L'image de construction (`conteneur/`) fige
tout ce qui entre dans le binaire : `ubuntu:24.04` par empreinte, paquets
d'Ubuntu à la date d'un instantané (snapshot.ubuntu.com), Rust et crates
par empreintes.  Compilation et paquet s'y font sans réseau.  Le même
commit donne le même `.deb` à l'octet près, ici comme en CI.

Mettre à jour Rust : `rust-toolchain.toml` et, dans `conteneur/preparer.sh`,
la version et les quatre empreintes (relevées après vérification de la
signature de Rust).  Base et instantané d'Ubuntu se mettent à jour ensemble
(`Dockerfile`, `INSTANTANE`).  Les crates : Dependabot.

La version du paquet est celle de Katakomba (`constants.py`), reprise dans
`Cargo.toml` et `Cargo.lock`.

En CI : job « Pont compilé » (format, Clippy, essais Rust), « Paquet .deb »
(construction, deux fois, mêmes octets), « Pont livré » (contrat et vrai
tunnel, avec le binaire du paquet), « Installation des paquets ».
