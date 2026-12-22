//! Erreurs du pont : un message, déjà prêt pour le journal.
//!
//! Tout ce que lit le pont vient du réseau : chaque lecture rend un
//! `Resultat`, et la boucle qui l'appelle décide (journal, liaison fermée).
//! Aucune erreur ne remonte en panique.

use std::fmt;
use std::io::{self, Read};

#[derive(Debug)]
pub struct Erreur(pub String);

pub type Resultat<T> = Result<T, Erreur>;

pub fn erreur<T>(message: impl Into<String>) -> Resultat<T> {
    Err(Erreur(message.into()))
}

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<io::Error> for Erreur {
    fn from(e: io::Error) -> Self {
        // Délai d'une lecture ou d'une écriture : Linux rend EAGAIN, dont le
        // texte (« Resource temporarily unavailable ») n'apprend rien.
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                Erreur("délai dépassé, pas de réponse".into())
            }
            _ => Erreur(e.to_string()),
        }
    }
}

impl From<openssl::error::ErrorStack> for Erreur {
    fn from(e: openssl::error::ErrorStack) -> Self {
        Erreur(format!("OpenSSL : {e}"))
    }
}

impl From<openssl::ssl::Error> for Erreur {
    fn from(e: openssl::ssl::Error) -> Self {
        Erreur(format!("TLS : {e}"))
    }
}

/// Exactement `n` octets, ou une erreur : la fin du flux avant eux est
/// « connexion fermée par le serveur », comme dans pont_wg.py.
pub fn lire_exact(r: &mut impl Read, n: usize) -> Resultat<Vec<u8>> {
    let mut tampon = vec![0u8; n];
    match r.read_exact(&mut tampon) {
        Ok(()) => Ok(tampon),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            erreur("connexion fermée par le serveur")
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn lecture_exacte_et_fin_du_flux() {
        let mut flux: &[u8] = b"abcde";
        assert_eq!(lire_exact(&mut flux, 3).unwrap(), b"abc");
        let e = lire_exact(&mut flux, 3).unwrap_err();
        assert_eq!(e.0, "connexion fermée par le serveur");
        assert_eq!(lire_exact(&mut flux, 0).unwrap(), b"");
    }

    #[test]
    fn delai_depasse_en_clair() {
        for genre in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            let e: Erreur = io::Error::from(genre).into();
            assert_eq!(e.0, "délai dépassé, pas de réponse");
        }
        // EAGAIN, tel que le rend un socket dont le délai de lecture expire.
        let e: Erreur = io::Error::from_raw_os_error(libc::EAGAIN).into();
        assert_eq!(e.0, "délai dépassé, pas de réponse");
        let e: Erreur = io::Error::from(io::ErrorKind::ConnectionReset).into();
        assert_ne!(e.0, "délai dépassé, pas de réponse");
    }
}
