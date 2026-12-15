//! Les trois façons d'emballer WireGuard dans du TCP :
//!
//!   proton   TLS sur TCP 443, paquets en trames TunSafe (« Stealth »)
//!   ivpn     VMess sur TCP 80, déguisé en requête HTTP
//!   mullvad  udp-over-tcp sur TCP 443 : chaque paquet précédé de sa taille
//!            (mullvad/udp-over-tcp, src/forward_traffic.rs)
//!
//! Une liaison ouverte se sépare en deux moitiés : l'émetteur, appelé par
//! la boucle principale ; le récepteur, qui vit dans son propre fil.

use std::io::{BufReader, Write};
use std::net::IpAddr;
use std::sync::Mutex;

use crate::erreur::{erreur, lire_exact, Resultat};
use crate::flux::{adresse, connexion_tcp, Flux};
use crate::tls::{self, EmetteurTls, LecteurTls};
use crate::tunsafe::{encadrer, Lecteur};
use crate::vmess::{self, lire_entete_http, SessionVMess, HTTP_REQUETE};

/// Noms annoncés dans le TLS (SNI), repris de l'application Proton
/// (conn/server_name_utils).  Derrière Tor, seul le nœud de sortie les voit.
pub const SNI: [&str; 15] = [
    "accounts.google.com",
    "android.googleapis.com",
    "api.amazon.com",
    "cdn.ampproject.org",
    "cloudflare.com",
    "dl.google.com",
    "dns.google",
    "edge.microsoft.com",
    "fonts.googleapis.com",
    "github.com",
    "login.live.com",
    "play.googleapis.com",
    "s3.amazonaws.com",
    "www.googleapis.com",
    "www.gstatic.com",
];

/// Même nom à chaque connexion vers un serveur donné, et le même que
/// pont_wg.py : changer de pont ne change pas le SNI annoncé.
pub fn sni_pour(ip: IpAddr) -> &'static str {
    let n: u128 = match ip {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => u128::from(a),
    };
    SNI[(n % SNI.len() as u128) as usize]
}

pub enum Emballage {
    Proton {
        serveur: String,
        sni: String,
    },
    Ivpn {
        serveur: String,
        cible: (IpAddr, u16),
        uuid: [u8; 16],
        texte_cible: String,
    },
    Mullvad {
        serveur: String,
    },
}

pub trait Emetteur: Send + Sync {
    fn envoyer(&self, paquet: &[u8]) -> Resultat<()>;
    fn fermer(&self);
}

pub trait Recepteur: Send {
    fn recevoir(&mut self) -> Resultat<Vec<u8>>;
}

pub struct Liaison {
    pub emetteur: Box<dyn Emetteur>,
    pub recepteur: Box<dyn Recepteur>,
    pub detail: String,
}

impl std::fmt::Display for Emballage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Emballage::Proton { serveur, sni } => write!(f, "Proton {serveur} (TLS, SNI {sni})"),
            Emballage::Ivpn {
                serveur,
                texte_cible,
                ..
            } => {
                write!(f, "IVPN {serveur} (VMess sur TCP) → {texte_cible}")
            }
            Emballage::Mullvad { serveur } => write!(f, "Mullvad {serveur} (udp-over-tcp)"),
        }
    }
}

impl Emballage {
    pub fn ouvrir(&self, socks: &str) -> Resultat<Liaison> {
        match self {
            Emballage::Proton { serveur, sni } => {
                let (hote, port) = adresse(serveur)?;
                let brut = connexion_tcp(socks, &hote, port)?;
                let fermeture = brut.cloner()?;
                let (emetteur, lecteur, version) = tls::ouvrir(brut, sni)?;
                fermeture.delai(None)?;
                Ok(Liaison {
                    emetteur: Box::new(TunSafeEmetteur {
                        tls: emetteur,
                        fermeture,
                    }),
                    recepteur: Box::new(TunSafeRecepteur(Lecteur::new(lecteur))),
                    detail: version,
                })
            }
            Emballage::Ivpn {
                serveur,
                cible,
                uuid,
                ..
            } => {
                let (hote, port) = adresse(serveur)?;
                let mut flux = connexion_tcp(socks, &hote, port)?;
                let mut alea = vmess::alea_systeme;
                let session = SessionVMess::new(uuid, *cible, &mut alea)?;
                let mut requete = HTTP_REQUETE.to_vec();
                requete.extend(session.entete(None, &mut alea)?);
                flux.write_all(&requete)?;
                flux.delai(None)?;
                Ok(Liaison {
                    emetteur: Box::new(TailleEmetteur::new(&flux)?),
                    recepteur: Box::new(VMessRecepteur {
                        flux: BufReader::new(flux),
                        session,
                        reponse_lue: false,
                    }),
                    detail: "VMess".into(),
                })
            }
            Emballage::Mullvad { serveur } => {
                let (hote, port) = adresse(serveur)?;
                let flux = connexion_tcp(socks, &hote, port)?;
                flux.delai(None)?;
                Ok(Liaison {
                    emetteur: Box::new(TailleEmetteur::new(&flux)?),
                    recepteur: Box::new(UdpTcpRecepteur(BufReader::new(flux))),
                    detail: "udp-over-tcp".into(),
                })
            }
        }
    }
}

// ── Proton ───────────────────────────────────────────────────────────────────

struct TunSafeEmetteur {
    tls: EmetteurTls,
    fermeture: Flux,
}

impl Emetteur for TunSafeEmetteur {
    fn envoyer(&self, paquet: &[u8]) -> Resultat<()> {
        self.tls.envoyer(&encadrer(paquet)?)
    }

    fn fermer(&self) {
        self.fermeture.fermer();
    }
}

struct TunSafeRecepteur(Lecteur<LecteurTls>);

impl Recepteur for TunSafeRecepteur {
    fn recevoir(&mut self) -> Resultat<Vec<u8>> {
        self.0.paquet()
    }
}

// ── IVPN et Mullvad : 2 octets de taille, puis le paquet ─────────────────────

struct TailleEmetteur {
    flux: Mutex<Flux>,
    fermeture: Flux,
}

impl TailleEmetteur {
    fn new(flux: &Flux) -> Resultat<Self> {
        Ok(TailleEmetteur {
            flux: Mutex::new(flux.cloner()?),
            fermeture: flux.cloner()?,
        })
    }
}

impl Emetteur for TailleEmetteur {
    fn envoyer(&self, paquet: &[u8]) -> Resultat<()> {
        if paquet.is_empty() || paquet.len() > 0xFFFF {
            return erreur(format!("paquet de {} octets : hors format", paquet.len()));
        }
        let mut morceau = (paquet.len() as u16).to_be_bytes().to_vec();
        morceau.extend_from_slice(paquet);
        let mut flux = self.flux.lock().unwrap_or_else(|e| e.into_inner());
        flux.write_all(&morceau)?;
        Ok(())
    }

    fn fermer(&self) {
        self.fermeture.fermer();
    }
}

fn taille(r: &mut impl std::io::Read) -> Resultat<usize> {
    let t = lire_exact(r, 2)?;
    Ok(u16::from_be_bytes([t[0], t[1]]) as usize)
}

/// Un paquet vide est permis par le format : relayé tel quel par tcp2udp,
/// ignoré ici.
struct UdpTcpRecepteur(BufReader<Flux>);

impl Recepteur for UdpTcpRecepteur {
    fn recevoir(&mut self) -> Resultat<Vec<u8>> {
        loop {
            let n = taille(&mut self.0)?;
            if n > 0 {
                return lire_exact(&mut self.0, n);
            }
        }
    }
}

struct VMessRecepteur {
    flux: BufReader<Flux>,
    session: SessionVMess,
    reponse_lue: bool,
}

impl Recepteur for VMessRecepteur {
    fn recevoir(&mut self) -> Resultat<Vec<u8>> {
        if !self.reponse_lue {
            lire_entete_http(&mut self.flux)?;
            self.session.lire_reponse(&mut self.flux)?;
            self.reponse_lue = true;
        }
        match taille(&mut self.flux)? {
            0 => erreur("fin de la session VMess"),
            n => lire_exact(&mut self.flux, n),
        }
    }
}

#[cfg(test)]
mod essais {
    use super::*;
    use crate::essais::Alea;

    #[test]
    fn sni_comme_pont_wg() {
        // Valeurs de pont_wg.sni_pour, calculées par Python.
        assert_eq!(sni_pour("185.107.56.211".parse().unwrap()), SNI_PYTHON[0]);
        assert_eq!(sni_pour("2a07:b944::2:2".parse().unwrap()), SNI_PYTHON[1]);
        assert_eq!(sni_pour("127.0.0.1".parse().unwrap()), SNI_PYTHON[2]);
    }

    const SNI_PYTHON: [&str; 3] = ["cloudflare.com", "dns.google", "fonts.googleapis.com"];

    /// udp-over-tcp lu par morceaux : comme le modèle (tailles, paquets
    /// vides ignorés, fin tronquée).
    #[test]
    fn udp_sur_tcp_comme_le_modele() {
        let mut alea = Alea::new(3000);
        for _ in 0..2000 {
            let mut flux = vec![];
            let mut attendus = vec![];
            for _ in 0..alea.entre(0, 8) {
                let n = [0, 1, alea.entre(2, 60)][alea.entre(0, 2)];
                let p = alea.octets(n);
                flux.extend((n as u16).to_be_bytes());
                flux.extend(&p);
                if n > 0 {
                    attendus.push(p);
                }
            }
            let complet = flux.len();
            if alea.sur(30) {
                flux.truncate(alea.entre(0, flux.len()));
            }
            let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
            let envoi = flux.clone();
            let fil = std::thread::spawn(move || {
                let mut b = b;
                let _ = b.write_all(&envoi);
            });
            let mut r = UdpTcpRecepteur(BufReader::new(Flux::Unix(a)));
            let mut lus = vec![];
            fil.join().unwrap();
            while let Ok(p) = r.recevoir() {
                lus.push(p);
            }
            if flux.len() == complet {
                assert_eq!(lus, attendus);
            } else {
                assert!(attendus.starts_with(&lus));
            }
        }
    }
}
