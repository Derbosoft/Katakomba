#!/usr/bin/env bash
# Dans l'image de construction, sans réseau (packaging/build-pont.sh) :
# compile le pont et en fait les paquets
# katakomba-pont_<version>_amd64.deb et katakomba-pont_<version>_arm64.deb.
#
#   /src     le dépôt, en lecture seule
#   /sortie  dist/ de l'hôte
#
# Reproductible, comme build-deb.sh : chemins fixes dans l'image, dates à
# SOURCE_DATE_EPOCH, propriétaires et droits normalisés, taille calculée sur
# le contenu.  Les mêmes sources dans la même image donnent les mêmes octets.
set -euo pipefail
umask 022

: "${VERSION:?}" "${MAINTAINER:?}" "${SOURCE_DATE_EPOCH:?}"
export SOURCE_DATE_EPOCH
SRC=/src
SORTIE=/sortie
T=/construction

mkdir -p "$T"
cp -r "$SRC/pont/Cargo.toml" "$SRC/pont/Cargo.lock" "$SRC/pont/src" "$T/"
VC="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$T/Cargo.toml" | head -1)"
if [ "$VC" != "$VERSION" ]; then
    echo "pont/Cargo.toml en version $VC, Katakomba en $VERSION : les aligner." >&2
    exit 1
fi

cd "$T"
# Pour arm64 : l'éditeur de liens et la libssl d'arm64 (preparer.sh).
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export PKG_CONFIG_ALLOW_CROSS_aarch64_unknown_linux_gnu=1
export PKG_CONFIG_LIBDIR_aarch64_unknown_linux_gnu=/usr/lib/aarch64-linux-gnu/pkgconfig
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc

emballer() { # architecture Debian, cible de Rust, binaire
    ARCHITECTURE=$1 CIBLE=$2 BINAIRE=$3
    P="/paquet/$ARCHITECTURE/katakomba-pont"
    DOC="$P/usr/share/doc/katakomba-pont"
    install -d "$P/DEBIAN" "$P/usr/libexec/katakomba" "$DOC/crates"
    install -m 755 "$BINAIRE" "$P/usr/libexec/katakomba/pont-wg"
    install -m 644 "$SRC/LICENSE" "$DOC/copyright"

    # Crates liées dans le binaire (ni celles de construction, ni les
    # procédures de compilation) : leur licence, MIT ou Apache-2.0, demande que
    # son texte accompagne le binaire.
    cargo tree --locked --offline --target "$CIBLE" -e normal,no-proc-macro --prefix none --format '{p}|{l}' \
        | grep -v '(\*)' | grep -v '^katakomba-pont ' | sort -u > "$T/crates"
    {
        echo "Crates Rust liées dans /usr/libexec/katakomba/pont-wg (nom, version, licence)."
        echo "Textes des licences : sous-dossier du même nom."
        echo
        while IFS='|' read -r nom licence; do
            echo "${nom/ v/ }  $licence"
        done < "$T/crates"
    } > "$DOC/crates/LISEZMOI"
    while IFS='|' read -r nom _; do
        dossier="${nom/ v/-}"
        install -d "$DOC/crates/$dossier"
        n=0
        for f in /opt/vendor/"$dossier"/{LICENSE,LICENCE,COPYING,NOTICE,COPYRIGHT}*; do
            [ -f "$f" ] || continue
            install -m 644 "$f" "$DOC/crates/$dossier/"
            n=$((n + 1))
        done
        if [ "$n" = 0 ]; then
            echo "Aucun texte de licence dans la crate $dossier." >&2
            exit 1
        fi
    done < "$T/crates"

    # Dépendances : celles des bibliothèques dont le binaire a besoin, calculées
    # comme dans un paquet Debian (libc6, libssl3t64…).
    mkdir -p "$T/shlibs/debian"
    printf 'Source: katakomba\n\nPackage: katakomba-pont\nArchitecture: %s\n' "$ARCHITECTURE" \
        > "$T/shlibs/debian/control"
    DEPENDANCES="$(cd "$T/shlibs" && DEB_HOST_ARCH="$ARCHITECTURE" dpkg-shlibdeps -O "$P/usr/libexec/katakomba/pont-wg" \
                   | sed -n 's/^shlibs:Depends=//p')"
    case "$DEPENDANCES" in
        *libssl*) ;;
        *) echo "dpkg-shlibdeps n'a pas trouvé libssl : « $DEPENDANCES »." >&2; exit 1 ;;
    esac

    # Comme emballer() de build-deb.sh.
    find "$P" -type d -exec chmod 755 {} +
    TAILLE="$(find "$P" -path "$P/DEBIAN" -prune -o -mindepth 1 -printf '%y %s\n' \
              | awk '{ t += ($1 == "f") ? int(($2 + 1023) / 1024) : 1 } END { print t + 0 }')"
    sed -e "s|@VERSION@|$VERSION|" -e "s|@MAINTAINER@|$MAINTAINER|" \
        -e "s|@TAILLE@|$TAILLE|" -e "s|@ARCHITECTURE@|$ARCHITECTURE|" -e "s|@DEPENDANCES@|$DEPENDANCES|" \
        "$SRC/packaging/control-pont.in" > "$P/DEBIAN/control"
    find "$P" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    dpkg-deb --root-owner-group -Zxz --build "$P" "$SORTIE/katakomba-pont_${VERSION}_${ARCHITECTURE}.deb" > /dev/null
    echo "Paquet construit : dist/katakomba-pont_${VERSION}_${ARCHITECTURE}.deb"
}

# amd64 : la machine elle-même.
cargo build --release --locked --offline
emballer amd64 x86_64-unknown-linux-gnu "$T/target/release/pont-wg"
cargo build --release --locked --offline --target aarch64-unknown-linux-gnu
emballer arm64 aarch64-unknown-linux-gnu "$T/target/aarch64-unknown-linux-gnu/release/pont-wg"
