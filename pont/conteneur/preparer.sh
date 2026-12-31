#!/usr/bin/env bash
# Image de construction du pont compilé (Dockerfile, packaging/build-pont.sh).
# Seule étape avec réseau.  Tout ce qui entre dans le binaire est figé :
#
#  - la base : ubuntu:24.04 par empreinte (Dockerfile) ;
#  - ses paquets (gcc, libc6-dev, libssl-dev, dpkg-dev…) : l'archive
#    d'Ubuntu telle qu'elle était à la date INSTANTANE (snapshot.ubuntu.com),
#    signée par Ubuntu et vérifiée par apt ;
#  - Rust : les composants officiels, par empreinte SHA-256 (relevées
#    après vérification de leur signature par la clé de publication de Rust,
#    108F 6620 5EAE B0AA A8DD  5E1C 85AB 96E6 FA1B E5FE) ;
#  - les crates : Cargo.lock (empreinte de chacune), copiées dans /opt/vendor
#    pour la construction hors ligne.
#
# HTTPS de snapshot.ubuntu.com et de static.rust-lang.org : avec les
# certificats de l'hôte, prêtés le temps de la construction (podman build
# -v), jamais copiés dans l'image.  Installer ca-certificates depuis
# l'archive du jour tirerait un openssl non figé, que l'instantané ne
# pourrait plus remplacer.
#
# L'image tourne sur amd64 et compile pour amd64 et arm64 : les deux paquets
# sortent de la même machine, sans émulation.
#
# Base, instantané et Rust se mettent à jour ensemble : une base plus récente
# que l'instantané demanderait des rétrogradations qu'apt refuse.  La version
# de Rust est celle de rust-toolchain.toml (vérifié ici).
set -euo pipefail

INSTANTANE=20261215T000000Z
RUST=1.100.1
HOTE=x86_64-unknown-linux-gnu
ARM=aarch64-unknown-linux-gnu
declare -A EMPREINTE=(
    [rustc-$HOTE]=e8e8f0a79da23a7526aea34f2da59e96ea8f51e4ef5e5a3831f71f41e63a495e
    [rust-std-$HOTE]=27c6ff8ce7d6a968dc98c74e0c214a92a1e7b61d7c2b027189040bc649a4bdc1
    [cargo-$HOTE]=f0a81f7ea2e3238e85fadb3b9f5bc03111ed368697a04dd350567f6ed836d638
    [rust-std-$ARM]=0d3133492cb063e54073458f05dc59d7ec05a944f6942f47854b6aef74b6ec26
)
PREP=/preparation

if ! grep -qx "channel = \"$RUST\"" "$PREP/rust-toolchain.toml"; then
    echo "rust-toolchain.toml ne demande pas Rust $RUST : mettre à jour preparer.sh." >&2
    exit 1
fi
if [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    echo "Certificats de l'hôte absents (podman build -v …:/etc/ssl/certs/ca-certificates.crt:ro)." >&2
    exit 1
fi

# ── Paquets d'Ubuntu, à la date de l'instantané ──
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
cat > /etc/apt/sources.list.d/instantane.sources << EOF
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/$INSTANTANE/
Suites: noble noble-updates noble-security
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Check-Valid-Until: no
EOF
export DEBIAN_FRONTEND=noninteractive
dpkg --add-architecture arm64
apt-get update
apt-get install -y --no-install-recommends \
    gcc libc6-dev libssl-dev pkg-config dpkg-dev xz-utils curl \
    gcc-aarch64-linux-gnu libc6-dev:arm64 libssl-dev:arm64

# ── Rust ──
cd /tmp
for c in "rustc $HOTE" "rust-std $HOTE" "cargo $HOTE" "rust-std $ARM"; do
    read -r nom cible <<< "$c"
    f="$nom-$RUST-$cible"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$f.tar.xz" "https://static.rust-lang.org/dist/$f.tar.xz"
    echo "${EMPREINTE[$nom-$cible]}  $f.tar.xz" | sha256sum -c --strict
    tar -xJf "$f.tar.xz"
    "./$f/install.sh" --prefix=/opt/rust --disable-ldconfig > /dev/null
    rm -rf "$f" "$f.tar.xz"
done
export PATH="/opt/rust/bin:$PATH" CARGO_HOME=/opt/cargo
rustc --version
cargo --version

# ── Crates de Cargo.lock, pour la construction hors ligne ──
mkdir -p "$PREP/src"
echo 'fn main() {}' > "$PREP/src/main.rs"
(cd "$PREP" && cargo vendor --quiet --locked --versioned-dirs /opt/vendor > /dev/null)
cat > /opt/cargo/config.toml << 'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/opt/vendor"

[net]
offline = true
EOF

apt-get clean
rm -rf "$PREP" /var/lib/apt/lists/* /opt/cargo/registry /opt/cargo/git
