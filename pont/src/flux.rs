//! Connexion TCP vers le serveur du fournisseur : directe (« aucun », pour
//! les essais) ou par le proxy SOCKS5 de Tor, en TCP ou par socket Unix.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use crate::erreur::{erreur, lire_exact, Erreur, Resultat};

/// Un circuit Tor neuf peut être lent.
pub const DELAI_CONNEXION: Duration = Duration::from_secs(30);

pub enum Flux {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Flux {
    pub fn cloner(&self) -> Resultat<Flux> {
        Ok(match self {
            Flux::Tcp(s) => Flux::Tcp(s.try_clone()?),
            Flux::Unix(s) => Flux::Unix(s.try_clone()?),
        })
    }

    /// Ferme dans les deux sens : débloque aussi le fil qui lit.
    pub fn fermer(&self) {
        let _ = match self {
            Flux::Tcp(s) => s.shutdown(Shutdown::Both),
            Flux::Unix(s) => s.shutdown(Shutdown::Both),
        };
    }

    pub fn delai(&self, d: Option<Duration>) -> Resultat<()> {
        match self {
            Flux::Tcp(s) => {
                s.set_read_timeout(d)?;
                s.set_write_timeout(d)?;
            }
            Flux::Unix(s) => {
                s.set_read_timeout(d)?;
                s.set_write_timeout(d)?;
            }
        }
        Ok(())
    }
}

impl Read for Flux {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Flux::Tcp(s) => s.read(buf),
            Flux::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Flux {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Flux::Tcp(s) => s.write(buf),
            Flux::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Flux::Tcp(s) => s.flush(),
            Flux::Unix(s) => s.flush(),
        }
    }
}

/// « IP:port », « [IPv6]:port » ou « nom:port ».
pub fn adresse(texte: &str) -> Resultat<(String, u16)> {
    let Some((hote, port)) = texte.rsplit_once(':') else {
        return erreur(format!("adresse sans port : {texte}"));
    };
    let hote = hote.trim_start_matches('[').trim_end_matches(']');
    match port.parse::<u16>() {
        Ok(p) if !hote.is_empty() => Ok((hote.to_string(), p)),
        _ => erreur(format!("adresse invalide : {texte}")),
    }
}

fn tcp_direct(hote: &str, port: u16) -> Resultat<TcpStream> {
    let mut derniere = Erreur(format!("{hote} : aucune adresse"));
    for a in (hote, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, DELAI_CONNEXION) {
            Ok(s) => return Ok(s),
            Err(e) => derniere = e.into(),
        }
    }
    Err(derniere)
}

pub fn connexion_tcp(socks: &str, hote: &str, port: u16) -> Resultat<Flux> {
    let flux = if socks == "aucun" {
        Flux::Tcp(tcp_direct(hote, port)?)
    } else {
        ouvrir_socks(socks, hote, port)?
    };
    if let Flux::Tcp(s) = &flux {
        s.set_nodelay(true)?;
    }
    flux.delai(Some(DELAI_CONNEXION))?;
    Ok(flux)
}

/// Demande CONNECT au proxy SOCKS5 (sans mot de passe).  Un nom d'hôte est
/// transmis tel quel : Tor le résout à la sortie.
fn ouvrir_socks(socks: &str, hote: &str, port: u16) -> Resultat<Flux> {
    let mut flux = if let Some(chemin) = socks.strip_prefix("unix:") {
        Flux::Unix(UnixStream::connect(chemin)?)
    } else {
        let (h, p) = adresse(socks)?;
        let ip: IpAddr = h
            .parse()
            .map_err(|_| Erreur(format!("proxy SOCKS : adresse IP attendue : {socks}")))?;
        Flux::Tcp(TcpStream::connect_timeout(
            &SocketAddr::new(ip, p),
            DELAI_CONNEXION,
        )?)
    };
    flux.delai(Some(DELAI_CONNEXION))?;
    flux.write_all(b"\x05\x01\x00")?;
    if lire_exact(&mut flux, 2)? != b"\x05\x00" {
        return erreur("le proxy SOCKS refuse la connexion sans mot de passe");
    }
    flux.write_all(&demande_socks(hote, port)?)?;
    lire_reponse_socks(&mut flux)?;
    Ok(flux)
}

pub fn demande_socks(hote: &str, port: u16) -> Resultat<Vec<u8>> {
    let mut d = vec![5, 1, 0];
    match hote.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            d.push(1);
            d.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            d.push(4);
            d.extend(ip.octets());
        }
        Err(_) => {
            if !hote.is_ascii() || hote.len() > 255 {
                return erreur(format!("nom d'hôte invalide pour SOCKS : {hote}"));
            }
            d.push(3);
            d.push(hote.len() as u8);
            d.extend(hote.as_bytes());
        }
    }
    d.extend(port.to_be_bytes());
    Ok(d)
}

/// Réponse à CONNECT : code, puis l'adresse liée (ignorée), lue en entier
/// pour que le flux commence juste après.
pub fn lire_reponse_socks(r: &mut impl Read) -> Resultat<()> {
    let reponse = lire_exact(r, 4)?;
    if reponse[1] != 0 {
        return erreur(format!(
            "SOCKS : échec de la connexion (code {})",
            reponse[1]
        ));
    }
    let taille = match reponse[3] {
        1 => 4,
        4 => 16,
        3 => lire_exact(r, 1)?[0] as usize,
        _ => 0,
    };
    lire_exact(r, taille + 2)?;
    Ok(())
}

#[cfg(test)]
mod essais {
    use super::*;
    use crate::essais::Alea;

    #[test]
    fn adresses() {
        assert_eq!(
            adresse("185.65.134.82:443").unwrap(),
            ("185.65.134.82".into(), 443)
        );
        assert_eq!(adresse("[2a00::1]:80").unwrap(), ("2a00::1".into(), 80));
        assert!(adresse("1.2.3.4").is_err());
        assert!(adresse("1.2.3.4:x").is_err());
        assert!(adresse(":443").is_err());
    }

    #[test]
    fn demandes() {
        assert_eq!(
            demande_socks("185.107.56.211", 443).unwrap(),
            b"\x05\x01\x00\x01\xb9\x6b\x38\xd3\x01\xbb"
        );
        assert_eq!(
            demande_socks("a.b", 80).unwrap(),
            b"\x05\x01\x00\x03\x03a.b\x00\x50"
        );
        assert_eq!(demande_socks("::1", 1).unwrap()[3], 4);
        assert!(demande_socks("é.fr", 1).is_err());
    }

    /// Réponse aléatoire : seules des erreurs ; bien formée, elle laisse le
    /// flux exactement après l'adresse liée (même propriété que le fuzzing
    /// de pont_wg.py, tests/test_fuzz.py).
    #[test]
    fn reponses_aleatoires() {
        let mut alea = Alea::new(6000);
        for _ in 0..3000 {
            let genre = [1u8, 3, 4][alea.entre(0, 2)];
            let adresse = match genre {
                1 => alea.octets(4),
                4 => alea.octets(16),
                _ => {
                    let n = alea.entre(0, 40);
                    let mut v = vec![n as u8];
                    v.extend(alea.octets(n));
                    v
                }
            };
            let mut bonne = vec![5, 0, 0, genre];
            bonne.extend(&adresse);
            bonne.extend(alea.octets(2));
            let tirage = alea.entre(0, 9);
            let (flux, intacte) = if tirage < 4 {
                let mut f = bonne.clone();
                f.extend(b"SUITE");
                (f, true)
            } else if tirage < 7 {
                let mut f = bonne.clone();
                for _ in 0..alea.entre(1, 3) {
                    let i = alea.entre(0, f.len() - 1);
                    f[i] = alea.octet();
                }
                f.truncate(alea.entre(0, f.len()));
                (f, false)
            } else {
                (alea.octets_entre(0, 30), false)
            };
            let mut lecteur: &[u8] = &flux;
            match lire_reponse_socks(&mut lecteur) {
                Ok(()) if intacte => assert_eq!(lecteur, b"SUITE"),
                Ok(()) => {}
                Err(_) => assert!(!intacte, "{flux:?}"),
            }
        }
    }
}
