# Image de construction du pont compilé : packaging/build-pont.sh la
# construit (seule étape avec réseau), puis y compile et emballe le pont sans
# réseau (construire.sh).  Ce qu'elle fige : preparer.sh.
#
# L'empreinte de la base se met à jour avec l'instantané d'Ubuntu et Rust,
# dans preparer.sh : pas de Dependabot ici.
FROM docker.io/library/ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

COPY preparer.sh rust-toolchain.toml Cargo.toml Cargo.lock /preparation/
RUN bash /preparation/preparer.sh

ENV PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    CARGO_HOME=/opt/cargo \
    LANG=C.UTF-8
