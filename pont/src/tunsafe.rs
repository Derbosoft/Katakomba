//! Trames TunSafe (Proton « Stealth »), d'après TunSafe (network_common.cpp)
//! et ProtonVPN/wireguard-go (conn/tcp_tls_utils.go) : 2 octets d'en-tête,
//! gros-boutiste ; 2 bits de type, 14 de taille.
//!
//!   0b00  normal   le paquet WireGuard complet
//!   0b10  données  un paquet de données WireGuard sans ses 16 premiers
//!                  octets, identiques au paquet précédent sauf le compteur,
//!                  qui vaut un de plus : le destinataire les reconstruit.
//!
//! Le pont n'envoie que des trames normales, mais sait lire les deux.

use std::io::Read;

use crate::erreur::{erreur, lire_exact, Resultat};

pub const TAILLE_MAX: usize = 0x3FFF;
const TYPE_NORMAL: u16 = 0b00;
const TYPE_DONNEES: u16 = 0b10;
/// Type « transport data » de WireGuard, puis 3 octets nuls.
const WG_DONNEES: &[u8] = b"\x04\x00\x00\x00";
const WG_ENTETE: usize = 16; // type, réservé, index du destinataire, compteur
const WG_PREFIXE: usize = 8; // l'en-tête sans le compteur

pub fn encadrer(paquet: &[u8]) -> Resultat<Vec<u8>> {
    if paquet.is_empty() || paquet.len() > TAILLE_MAX {
        return erreur(format!("paquet de {} octets : hors format", paquet.len()));
    }
    let mut trame = (paquet.len() as u16).to_be_bytes().to_vec();
    trame.extend_from_slice(paquet);
    Ok(trame)
}

pub struct Lecteur<R> {
    flux: R,
    prefixe: [u8; WG_PREFIXE],
    compteur: u64,
}

impl<R: Read> Lecteur<R> {
    pub fn new(flux: R) -> Self {
        Lecteur {
            flux,
            prefixe: [0; WG_PREFIXE],
            compteur: 0,
        }
    }

    pub fn paquet(&mut self) -> Resultat<Vec<u8>> {
        let e = lire_exact(&mut self.flux, 2)?;
        let entete = u16::from_be_bytes([e[0], e[1]]);
        let (genre, taille) = (entete >> 14, (entete as usize) & TAILLE_MAX);
        if taille == 0 {
            return erreur("trame vide");
        }
        match genre {
            TYPE_NORMAL => {
                let paquet = lire_exact(&mut self.flux, taille)?;
                if paquet.len() >= WG_ENTETE && paquet.starts_with(WG_DONNEES) {
                    self.prefixe.copy_from_slice(&paquet[..WG_PREFIXE]);
                    let mut c = [0u8; 8];
                    c.copy_from_slice(&paquet[WG_PREFIXE..WG_ENTETE]);
                    self.compteur = u64::from_le_bytes(c);
                }
                Ok(paquet)
            }
            TYPE_DONNEES => {
                // Le compteur n'avance que sur les paquets de données, comme
                // dans TunSafe.
                self.compteur = self.compteur.wrapping_add(1);
                let mut paquet = self.prefixe.to_vec();
                paquet.extend(self.compteur.to_le_bytes());
                paquet.extend(lire_exact(&mut self.flux, taille)?);
                Ok(paquet)
            }
            _ => erreur(format!("type de trame inconnu : {genre:#04b}")),
        }
    }
}

#[cfg(test)]
mod essais {
    use super::*;
    use crate::essais::{Alea, FauxReseau};

    fn donnees(index: u32, compteur: u64, charge: &[u8]) -> Vec<u8> {
        let mut p = WG_DONNEES.to_vec();
        p.extend(index.to_le_bytes());
        p.extend(compteur.to_le_bytes());
        p.extend(charge);
        p
    }

    /// wgToTunSafe de Proton : compresse les paquets de données qui suivent.
    struct Encodeur {
        prefixe: Vec<u8>,
        compteur: u64,
    }

    impl Encodeur {
        fn trame(&mut self, p: &[u8]) -> Vec<u8> {
            if p.len() >= 16 {
                let c = u64::from_le_bytes(p[8..16].try_into().unwrap());
                if p[..8] == self.prefixe[..] && c == self.compteur.wrapping_add(1) {
                    self.compteur = c;
                    let t = (p.len() - 16) as u16 | 0b10 << 14;
                    let mut v = t.to_be_bytes().to_vec();
                    v.extend(&p[16..]);
                    return v;
                }
                if p.starts_with(WG_DONNEES) {
                    self.prefixe = p[..8].to_vec();
                    self.compteur = c;
                }
            }
            encadrer(p).unwrap()
        }
    }

    #[test]
    fn trame_normale() {
        let p = [&[1u8, 0, 0, 0][..], &[0; 144]].concat();
        let t = encadrer(&p).unwrap();
        assert_eq!(&t[..2], b"\x00\x94");
        assert_eq!(Lecteur::new(&t[..]).paquet().unwrap(), p);
        assert!(encadrer(b"").is_err());
        assert!(encadrer(&[0; 0x4000]).is_err());
        assert!(encadrer(&[0; 0x3FFF]).is_ok());
    }

    #[test]
    fn invalides() {
        assert_eq!(
            Lecteur::new(&b"\x00\x00"[..]).paquet().unwrap_err().0,
            "trame vide"
        );
        let e = Lecteur::new(&b"\x40\x05hello"[..]).paquet().unwrap_err();
        assert_eq!(e.0, "type de trame inconnu : 0b01");
        assert!(Lecteur::new(&b"\x00\x10abc"[..]).paquet().is_err());
    }

    #[test]
    fn suites_compressees_reconstruites() {
        let mut alea = Alea::new(5);
        for _ in 0..200 {
            let mut enc = Encodeur {
                prefixe: vec![0; 8],
                compteur: 0,
            };
            let (mut paquets, mut index, mut compteur) = (vec![], 1u32, 0u64);
            for _ in 0..alea.entre(1, 40) {
                let t = alea.entre(0, 99);
                if t < 10 {
                    let mut p = vec![[1u8, 2, 3][alea.entre(0, 2)], 0, 0, 0];
                    p.extend(alea.octets_entre(0, 100));
                    paquets.push(p);
                } else if t < 15 {
                    index += 1;
                } else {
                    compteur = compteur.wrapping_add([1, 1, 1, 2, 0][alea.entre(0, 4)]);
                    paquets.push(donnees(index, compteur, &alea.octets_entre(16, 1400)));
                }
            }
            let flux: Vec<u8> = paquets.iter().flat_map(|p| enc.trame(p)).collect();
            let mut lec = Lecteur::new(FauxReseau::new(flux, 1));
            for p in &paquets {
                assert_eq!(&lec.paquet().unwrap(), p);
            }
        }
    }

    /// Lecture TunSafe écrite sans le code du lecteur : les paquets rendus
    /// avant la première trame invalide ou incomplète.
    fn modele(flux: &[u8]) -> Vec<Vec<u8>> {
        let (mut paquets, mut pos, mut prefixe, mut compteur) = (vec![], 0, vec![0u8; 8], 0u64);
        while pos + 2 <= flux.len() {
            let entete = (flux[pos] as usize) << 8 | flux[pos + 1] as usize;
            let (genre, taille) = (entete >> 14, entete & 0x3FFF);
            pos += 2;
            if taille == 0 || genre == 1 || genre == 3 || pos + taille > flux.len() {
                break;
            }
            let corps = &flux[pos..pos + taille];
            pos += taille;
            if genre == 0 {
                if taille >= 16 && corps[..4] == [4, 0, 0, 0] {
                    prefixe = corps[..8].to_vec();
                    compteur = u64::from_le_bytes(corps[8..16].try_into().unwrap());
                }
                paquets.push(corps.to_vec());
            } else {
                compteur = compteur.wrapping_add(1);
                paquets.push([&prefixe[..], &compteur.to_le_bytes(), corps].concat());
            }
        }
        paquets
    }

    fn flux_aleatoire(alea: &mut Alea) -> Vec<u8> {
        let mut flux = vec![];
        for _ in 0..alea.entre(0, 12) {
            let t = alea.entre(0, 99);
            if t < 35 {
                let corps = if alea.sur(60) {
                    let c = [alea.suivant(), u64::MAX, u64::MAX - 1][alea.entre(0, 2)];
                    [
                        WG_DONNEES,
                        &alea.octets(4),
                        &c.to_le_bytes(),
                        &alea.octets_entre(0, 28),
                    ]
                    .concat()
                } else {
                    alea.octets_entre(1, 40)
                };
                flux.extend(encadrer(&corps).unwrap());
            } else if t < 65 {
                let corps = alea.octets_entre(1, 40);
                flux.extend((corps.len() as u16 | 0b10 << 14).to_be_bytes());
                flux.extend(corps);
            } else if t < 75 {
                let corps = alea.octets_entre(0, 20);
                let genre = [0b01u16, 0b11][alea.entre(0, 1)];
                flux.extend((corps.len() as u16 | genre << 14).to_be_bytes());
                flux.extend(corps);
            } else if t < 80 {
                flux.extend([b"\x00\x00", b"\x80\x00"][alea.entre(0, 1)]);
            } else if t < 90 {
                flux.extend(alea.octets_entre(1, 6));
            } else {
                let g = [0u16, 0b10 << 14][alea.entre(0, 1)];
                flux.extend((g | alea.entre(1, 0x3FFF) as u16).to_be_bytes());
            }
        }
        if alea.sur(30) {
            flux.truncate(alea.entre(0, flux.len()));
        }
        flux
    }

    #[test]
    fn hasard_comme_le_modele() {
        for graine in 0..8 {
            let mut alea = Alea::new(2000 + graine);
            for i in 0..400 {
                let flux = flux_aleatoire(&mut alea);
                let mut lec = Lecteur::new(FauxReseau::new(flux.clone(), i));
                let mut lus = vec![];
                while let Ok(p) = lec.paquet() {
                    lus.push(p);
                }
                assert_eq!(lus, modele(&flux), "{flux:02x?}");
            }
        }
    }
}
