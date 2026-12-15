//! Client TLS de Proton, dont OpenSSL ne touche jamais le réseau.
//!
//! Le pont lit et écrit en même temps, depuis deux fils.  OpenSSL interdit
//! d'utiliser un même objet SSL depuis deux fils, et en TLS 1.3 la lecture
//! traite des messages de session pendant que l'autre fil chiffre : un
//! pont_wg.py qui partageait un SSLSocket mourait ainsi environ une
//! connexion sur dix.  Même remède ici que dans pont_wg.py (TLSMemoire) :
//! OpenSSL ne travaille que sur des tampons en mémoire, sous un verrou jamais
//! tenu pendant une attente du réseau.  Les octets chiffrés partent dans
//! l'ordre où OpenSSL les a produits : le verrou d'envoi est pris avant de
//! rendre celui d'OpenSSL.
//!
//! Le certificat n'est pas vérifié : ce qui entoure WireGuard ne sert qu'à
//! passer, WireGuard authentifie et chiffre de bout en bout.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard};

use openssl::ssl::{ErrorCode, SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};

use crate::erreur::{erreur, Erreur, Resultat};
use crate::flux::Flux;

/// Ce qu'OpenSSL voit comme son réseau : deux tampons.  Lire un tampon vide
/// rend WouldBlock, qu'OpenSSL traduit en « il me faut des octets ».
#[derive(Default)]
struct Memoire {
    entree: Vec<u8>,
    sortie: Vec<u8>,
}

impl Read for Memoire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.entree.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.entree.len());
        buf[..n].copy_from_slice(&self.entree[..n]);
        self.entree.drain(..n);
        Ok(n)
    }
}

impl Write for Memoire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sortie.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn verrou<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Partage {
    ssl: Mutex<SslStream<Memoire>>,
    /// Le côté envoi de la socket ; son verrou ordonne les envois.
    envoi: Mutex<Flux>,
}

impl Partage {
    /// Sort ce qu'OpenSSL a produit, sous le verrou d'envoi pris AVANT de
    /// rendre celui d'OpenSSL (`ssl`, consommé ici).
    fn expedier(&self, mut ssl: MutexGuard<'_, SslStream<Memoire>>) -> Resultat<()> {
        let chiffre = std::mem::take(&mut ssl.get_mut().sortie);
        let mut envoi = verrou(&self.envoi);
        drop(ssl);
        if !chiffre.is_empty() {
            envoi.write_all(&chiffre)?;
        }
        Ok(())
    }
}

/// Moitié envoi : chiffre et envoie.
pub struct EmetteurTls {
    partage: Arc<Partage>,
}

impl EmetteurTls {
    pub fn envoyer(&self, donnees: &[u8]) -> Resultat<()> {
        let mut ssl = verrou(&self.partage.ssl);
        let mut reste = donnees;
        while !reste.is_empty() {
            let n = ssl.ssl_write(reste)?;
            reste = &reste[n..];
        }
        self.partage.expedier(ssl)
    }
}

/// Moitié lecture : un seul fil lit.  Rend le clair comme un flux ; 0 en
/// fin de connexion.
pub struct LecteurTls {
    partage: Arc<Partage>,
    brut: Flux,
    clair: Vec<u8>,
}

impl Read for LecteurTls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut morceau = [0u8; 65536];
        while self.clair.is_empty() {
            let n = self.brut.read(&mut morceau)?;
            if n == 0 {
                return Ok(0);
            }
            let mut ssl = verrou(&self.partage.ssl);
            ssl.get_mut().entree.extend_from_slice(&morceau[..n]);
            loop {
                match ssl.ssl_read(&mut morceau) {
                    Ok(0) => return Ok(0),
                    Ok(k) => self.clair.extend_from_slice(&morceau[..k]),
                    Err(e) if e.code() == ErrorCode::WANT_READ => break,
                    Err(e) if e.code() == ErrorCode::ZERO_RETURN => return Ok(0),
                    Err(e) => return Err(io::Error::other(format!("TLS : {e}"))),
                }
            }
            // Réponse éventuelle d'OpenSSL (mise à jour de clé TLS 1.3).
            self.partage
                .expedier(ssl)
                .map_err(|e| io::Error::other(e.0))?;
        }
        let n = buf.len().min(self.clair.len());
        buf[..n].copy_from_slice(&self.clair[..n]);
        self.clair.drain(..n);
        Ok(n)
    }
}

/// Poignée de main sur `brut` ; rend les deux moitiés et la version de TLS.
pub fn ouvrir(brut: Flux, sni: &str) -> Resultat<(EmetteurTls, LecteurTls, String)> {
    let mut contexte = SslConnector::builder(SslMethod::tls_client())?;
    contexte.set_verify(SslVerifyMode::NONE); // voir l'en-tête du module
    contexte.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    contexte.set_alpn_protos(b"\x02h2\x08http/1.1")?;
    let ssl = contexte
        .build()
        .configure()?
        .verify_hostname(false)
        .use_server_name_indication(true)
        .into_ssl(sni)?;
    let mut flux = SslStream::new(ssl, Memoire::default())?;
    let mut lecture = brut.cloner()?;
    let mut envoi = brut;
    let mut morceau = [0u8; 65536];
    loop {
        match flux.connect() {
            Ok(()) => break,
            Err(e) if e.code() == ErrorCode::WANT_READ => {
                let sortie = std::mem::take(&mut flux.get_mut().sortie);
                envoi.write_all(&sortie)?;
                let n = lecture.read(&mut morceau)?;
                if n == 0 {
                    return erreur("connexion fermée par le serveur");
                }
                flux.get_mut().entree.extend_from_slice(&morceau[..n]);
            }
            Err(e) => return Err(Erreur::from(e)),
        }
    }
    let sortie = std::mem::take(&mut flux.get_mut().sortie);
    envoi.write_all(&sortie)?;
    let version = flux.ssl().version_str().to_string();
    let partage = Arc::new(Partage {
        ssl: Mutex::new(flux),
        envoi: Mutex::new(envoi),
    });
    Ok((
        EmetteurTls {
            partage: partage.clone(),
        },
        LecteurTls {
            partage,
            brut: lecture,
            clair: vec![],
        },
        version,
    ))
}

#[cfg(test)]
mod essais {
    use super::*;
    use crate::essais::Alea;

    /// Ce qu'un relais de sortie peut renvoyer au ClientHello : une erreur,
    /// jamais une panique ni une attente sans fin.
    #[test]
    fn serveur_aleatoire() {
        let mut alea = Alea::new(5000);
        for _ in 0..300 {
            let t = alea.entre(0, 9);
            let flux = if t < 4 {
                let corps = alea.octets_entre(0, 300);
                let mut f = vec![
                    [0x14, 0x15, 0x16, 0x17][alea.entre(0, 3)],
                    3,
                    [1, 3, 4][alea.entre(0, 2)],
                ];
                let n = if alea.sur(50) {
                    corps.len()
                } else {
                    alea.entre(0, 0x4800)
                };
                f.extend((n as u16).to_be_bytes());
                f.extend(corps);
                f
            } else if t < 6 {
                [
                    &b"\x16\x03\x03\x00\x2c\x02\x00\x00\x28"[..],
                    &alea.octets(40),
                ]
                .concat()
            } else {
                alea.octets_entre(0, 400)
            };
            let (client, serveur) = std::os::unix::net::UnixStream::pair().unwrap();
            let mut s = serveur.try_clone().unwrap();
            let fil = std::thread::spawn(move || {
                let mut hello = [0u8; 4096];
                let n = s.read(&mut hello).unwrap_or(0);
                let _ = s.write_all(&flux);
                let _ = s.shutdown(std::net::Shutdown::Write);
                hello[..n].to_vec()
            });
            assert!(ouvrir(Flux::Unix(client), "github.com").is_err());
            assert!(fil.join().unwrap().starts_with(b"\x16\x03"), "ClientHello");
            drop(serveur);
        }
    }
}
