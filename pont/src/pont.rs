//! Le pont : WireGuard du noyau ──UDP──► ce pont ──► emballage ──► Tor.
//!
//! La connexion TCP est ouverte au premier paquet, et rouverte au suivant si
//! elle tombe (circuit Tor coupé, serveur redémarré…), après une attente qui
//! double de 1 s jusqu'à 30 s et revient à 1 s dès qu'une connexion réussit.
//! Les paquets perdus entre-temps sont ceux qu'aurait perdus l'UDP :
//! WireGuard les renvoie.

use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::emballage::{Emballage, Emetteur, Recepteur};
use crate::journal;

const ATTENTE_MAX: Duration = Duration::from_secs(30);

struct Etat {
    /// Liaison en cours, et son numéro : un fil qui lit une liaison déjà
    /// remplacée ne ferme pas la nouvelle.
    liaison: Option<(u64, Arc<dyn Emetteur>)>,
    numero: u64,
    prochain_essai: Instant,
    attente: Duration,
}

pub struct Pont {
    udp: UdpSocket,
    emballage: Emballage,
    socks: String,
    /// Port UDP d'écoute de l'interface WireGuard, quand le daemon le fixe :
    /// seuls ses paquets sont pris.  Sans cela, tout compte de la machine
    /// pourrait écrire au pont et se faire adresser le trafic de retour.
    port_wg: Option<u16>,
    /// Adresse UDP de WireGuard, à qui va le retour.
    wg: Mutex<Option<SocketAddr>>,
    etat: Mutex<Etat>,
}

fn verrou<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Pont {
    pub fn new(udp: UdpSocket, emballage: Emballage, socks: String, port_wg: Option<u16>) -> Self {
        Pont {
            udp,
            emballage,
            socks,
            port_wg,
            wg: Mutex::new(None),
            etat: Mutex::new(Etat {
                liaison: None,
                numero: 0,
                prochain_essai: Instant::now(),
                attente: Duration::from_secs(1),
            }),
        }
    }

    /// WireGuard → serveur.  Boucle principale, jusqu'à SIGTERM (action par
    /// défaut : le processus s'arrête aussitôt).
    pub fn monter(self: &Arc<Self>) {
        if let Ok(a) = self.udp.local_addr() {
            journal::ecrire(&format!("Écoute UDP sur {}:{}.", a.ip(), a.port()));
        }
        let mut tampon = vec![0u8; 65535];
        loop {
            let (n, origine) = match self.udp.recv_from(&mut tampon) {
                Ok(r) => r,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            if !origine.ip().is_loopback() {
                continue; // seul WireGuard, en local, parle au pont
            }
            if self.port_wg.is_some_and(|p| origine.port() != p) {
                continue; // un autre programme de la machine
            }
            *verrou(&self.wg) = Some(origine);
            let Some((numero, liaison)) = self.connexion() else {
                continue;
            };
            if let Err(e) = liaison.envoyer(&tampon[..n]) {
                self.fermer(numero, &e.0);
            }
        }
    }

    /// La liaison en cours, ouverte au besoin ; None si en attente.  Le
    /// verrou est tenu pendant l'ouverture, comme dans pont_wg.py : les
    /// paquets attendent dans la file UDP.
    fn connexion(self: &Arc<Self>) -> Option<(u64, Arc<dyn Emetteur>)> {
        let mut etat = verrou(&self.etat);
        if let Some((n, l)) = &etat.liaison {
            return Some((*n, l.clone()));
        }
        if Instant::now() < etat.prochain_essai {
            return None;
        }
        let via = if self.socks == "aucun" {
            "accès direct".to_string()
        } else {
            format!("Tor ({})", self.socks)
        };
        journal::ecrire(&format!("Connexion : {}, via {via}…", self.emballage));
        match self.emballage.ouvrir(&self.socks) {
            Err(e) => {
                journal::ecrire(&format!("Échec : {e}"));
                etat.prochain_essai = Instant::now() + etat.attente;
                etat.attente = (etat.attente * 2).min(ATTENTE_MAX);
                None
            }
            Ok(l) => {
                journal::ecrire(&format!("Connecté ({}).", l.detail));
                etat.attente = Duration::from_secs(1);
                etat.numero += 1;
                let numero = etat.numero;
                let emetteur: Arc<dyn Emetteur> = Arc::from(l.emetteur);
                etat.liaison = Some((numero, emetteur.clone()));
                let pont = self.clone();
                let recepteur = l.recepteur;
                thread::spawn(move || pont.descendre(numero, recepteur));
                Some((numero, emetteur))
            }
        }
    }

    fn fermer(&self, numero: u64, raison: &str) {
        let liaison = {
            let mut etat = verrou(&self.etat);
            match &etat.liaison {
                Some((n, _)) if *n == numero => {
                    journal::ecrire(&format!("Connexion perdue : {raison}"));
                    etat.liaison.take()
                }
                _ => None,
            }
        };
        if let Some((_, l)) = liaison {
            l.fermer();
        }
    }

    /// Serveur → WireGuard, dans le fil de la liaison.
    fn descendre(&self, numero: u64, mut recepteur: Box<dyn Recepteur>) {
        let raison = loop {
            match recepteur.recevoir() {
                Ok(paquet) => {
                    let wg = *verrou(&self.wg);
                    if let Some(wg) = wg {
                        if let Err(e) = self.udp.send_to(&paquet, wg) {
                            break e.to_string();
                        }
                    }
                }
                Err(e) => break e.0,
            }
        };
        self.fermer(numero, &raison);
    }
}
