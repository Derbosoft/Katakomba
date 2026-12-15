//! Outils des essais : un générateur pseudo-aléatoire à graine fixe (un échec
//! se rejoue à l'identique), sans dépendance, et un faux réseau qui rend les
//! octets par morceaux de taille aléatoire.

use std::io::{self, Read};

/// xorshift64* : assez pour du fuzzing, rien de cryptographique.
pub struct Alea(u64);

impl Alea {
    pub fn new(graine: u64) -> Self {
        Alea(graine.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn suivant(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Entier de [a, b], bornes comprises.
    pub fn entre(&mut self, a: usize, b: usize) -> usize {
        a + (self.suivant() % (b - a + 1) as u64) as usize
    }

    /// Vrai `pour_cent` fois sur cent.
    pub fn sur(&mut self, pour_cent: usize) -> bool {
        self.entre(0, 99) < pour_cent
    }

    pub fn octet(&mut self) -> u8 {
        self.suivant() as u8
    }

    pub fn octets(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.octet()).collect()
    }

    /// De a à b octets aléatoires.
    pub fn octets_entre(&mut self, a: usize, b: usize) -> Vec<u8> {
        let n = self.entre(a, b);
        self.octets(n)
    }
}

/// Le côté réseau : morceaux de 1 à 64 octets, puis fin du flux.
pub struct FauxReseau {
    donnees: Vec<u8>,
    pub pos: usize,
    alea: Alea,
}

impl FauxReseau {
    pub fn new(donnees: Vec<u8>, graine: u64) -> Self {
        FauxReseau {
            donnees,
            pos: 0,
            alea: Alea::new(graine),
        }
    }
}

impl Read for FauxReseau {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf
            .len()
            .min(self.alea.entre(1, 64))
            .min(self.donnees.len() - self.pos);
        buf[..n].copy_from_slice(&self.donnees[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
