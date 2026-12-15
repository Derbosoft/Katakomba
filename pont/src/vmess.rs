//! IVPN : VMess sur TCP, déguisé en HTTP.
//!
//! Repris de v2fly/v2ray-core (proxy/vmess/aead, proxy/vmess/encoding,
//! transport/internet/headers/http) et de la configuration de l'application
//! d'IVPN (ivpn/desktop-app, daemon/v2r/config.go), comme pont_wg.py :
//!   - en-tête HTTP de camouflage, à l'aller comme au retour ; le serveur ne
//!     vérifie que le chemin, « / » ;
//!   - en-tête VMess « AEAD » (alterId 0), commande UDP, vers la cible ;
//!   - corps sans chiffrement (« security: none »), en morceaux : 2 octets
//!     de taille, puis un paquet WireGuard par morceau.

use std::io::Read;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::hash::{hash, MessageDigest};
use openssl::sha::sha256;
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher, Crypter, Mode};

use crate::erreur::{erreur, lire_exact, Erreur, Resultat};
use crate::journal::citer;

const VMESS_SEL: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const VMESS_VERSION: u8 = 1;
const OPTION_MORCEAUX: u8 = 0x01; // RequestOptionChunkStream
const SECU_AUCUNE: u8 = 5; // SecurityType_NONE
const CMD_UDP: u8 = 2;
pub const HTTP_REQUETE: &[u8] = b"GET / HTTP/1.1\r\n\
Host: www.inet-telecom.com\r\n\
User-Agent: Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/55.0.2883.75 Safari/537.36\r\n\
Accept-Encoding: gzip, deflate\r\n\
Connection: keep-alive\r\n\
Pragma: no-cache\r\n\
\r\n";
pub const HTTP_ENTETE_MAX: usize = 8192;

/// HMAC dont la fonction de hachage est `h` (bloc de 64 octets).
fn hmac_sur(h: &dyn Fn(&[u8]) -> [u8; 32], cle: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if cle.len() > 64 {
        k[..32].copy_from_slice(&h(cle));
    } else {
        k[..cle.len()].copy_from_slice(cle);
    }
    let interne: Vec<u8> = k
        .iter()
        .map(|o| o ^ 0x36)
        .chain(message.iter().copied())
        .collect();
    let interne = h(&interne);
    let externe: Vec<u8> = k.iter().map(|o| o ^ 0x5C).chain(interne).collect();
    h(&externe)
}

fn niveau(chemin: &[&[u8]], message: &[u8]) -> [u8; 32] {
    match chemin.split_last() {
        None => hmac_sur(&sha256, b"VMess AEAD KDF", message),
        Some((dernier, reste)) => hmac_sur(&|m| niveau(reste, m), dernier, message),
    }
}

/// KDF de VMess : HMAC emboîtés, chaque élément du chemin servant de clé à
/// un HMAC dont la fonction de hachage est le niveau précédent.
pub fn kdf(cle: &[u8], chemin: &[&[u8]]) -> [u8; 32] {
    niveau(chemin, cle)
}

fn kdf16(cle: &[u8], chemin: &[&[u8]]) -> [u8; 16] {
    kdf(cle, chemin)[..16].try_into().unwrap()
}

/// « 27de860d-5601-… » : 16 octets.  Mêmes formes que uuid.UUID de Python
/// (tirets n'importe où, accolades, préfixe urn:uuid:).
pub fn lire_uuid(texte: &str) -> Option<[u8; 16]> {
    let t = texte.replace("urn:", "").replace("uuid:", "");
    let t = t.trim_matches(|c| c == '{' || c == '}').replace('-', "");
    if t.len() != 32 || !t.bytes().all(|o| o.is_ascii_hexdigit()) {
        return None;
    }
    let mut u = [0u8; 16];
    for (i, o) in u.iter_mut().enumerate() {
        *o = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(u)
}

pub fn cle_commande(uuid: &[u8; 16]) -> Resultat<[u8; 16]> {
    let d = hash(MessageDigest::md5(), &[&uuid[..], VMESS_SEL].concat())?;
    Ok(d[..16].try_into().unwrap())
}

pub fn fnv1a32(donnees: &[u8]) -> u32 {
    donnees.iter().fold(0x811C_9DC5, |h, &o| {
        (h ^ o as u32).wrapping_mul(0x0100_0193)
    })
}

/// CRC-32 IEEE, comme zlib.crc32.
pub fn crc32(donnees: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &o in donnees {
        c ^= o as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn aes_ecb(cle: &[u8; 16], bloc: &[u8]) -> Resultat<Vec<u8>> {
    let mut c = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, cle, None)?;
    c.pad(false);
    let mut sortie = vec![0u8; bloc.len() + 16];
    let n = c.update(bloc, &mut sortie)?;
    let m = c.finalize(&mut sortie[n..])?;
    sortie.truncate(n + m);
    Ok(sortie)
}

fn gcm_sceller(cle: &[u8; 16], nonce: &[u8], clair: &[u8], aad: &[u8]) -> Resultat<Vec<u8>> {
    let mut etiquette = [0u8; 16];
    let mut c = encrypt_aead(
        Cipher::aes_128_gcm(),
        cle,
        Some(nonce),
        aad,
        clair,
        &mut etiquette,
    )?;
    c.extend(etiquette);
    Ok(c)
}

fn gcm_ouvrir(cle: &[u8; 16], nonce: &[u8], scelle: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let (chiffre, etiquette) = scelle.split_at(scelle.len().checked_sub(16)?);
    decrypt_aead(
        Cipher::aes_128_gcm(),
        cle,
        Some(nonce),
        aad,
        chiffre,
        etiquette,
    )
    .ok()
}

pub type Alea = dyn FnMut(usize) -> Vec<u8> + Send;

pub fn alea_systeme(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    openssl::rand::rand_bytes(&mut v).expect("générateur aléatoire d'OpenSSL");
    v
}

/// SealVMessAEADHeader.
pub fn sceller_entete(
    cle_cmd: &[u8; 16],
    donnees: &[u8],
    instant: u64,
    alea: &mut Alea,
) -> Resultat<Vec<u8>> {
    let mut clair = instant.to_be_bytes().to_vec();
    clair.extend(alea(4));
    let crc = crc32(&clair);
    clair.extend(crc.to_be_bytes());
    let auth_id = aes_ecb(&kdf16(cle_cmd, &[b"AES Auth ID Encryption"]), &clair)?;
    let nonce = alea(8);
    let longueur = gcm_sceller(
        &kdf16(
            cle_cmd,
            &[b"VMess Header AEAD Key_Length", &auth_id, &nonce],
        ),
        &kdf(
            cle_cmd,
            &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce],
        )[..12],
        &(donnees.len() as u16).to_be_bytes(),
        &auth_id,
    )?;
    let corps = gcm_sceller(
        &kdf16(cle_cmd, &[b"VMess Header AEAD Key", &auth_id, &nonce]),
        &kdf(cle_cmd, &[b"VMess Header AEAD Nonce", &auth_id, &nonce])[..12],
        donnees,
        &auth_id,
    )?;
    Ok([auth_id, longueur, nonce, corps].concat())
}

/// Une requête VMess UDP : en-tête à l'aller, en-tête de réponse au retour,
/// puis des morceaux dans les deux sens.
pub struct SessionVMess {
    cle_cmd: [u8; 16],
    pub cle_corps: [u8; 16],
    pub iv_corps: [u8; 16],
    pub v_reponse: u8,
    cible: (IpAddr, u16),
}

impl SessionVMess {
    pub fn new(uuid: &[u8; 16], cible: (IpAddr, u16), alea: &mut Alea) -> Resultat<Self> {
        let h = alea(33);
        Ok(SessionVMess {
            cle_cmd: cle_commande(uuid)?,
            cle_corps: h[..16].try_into().unwrap(),
            iv_corps: h[16..32].try_into().unwrap(),
            v_reponse: h[32],
            cible,
        })
    }

    pub fn entete(&self, instant: Option<u64>, alea: &mut Alea) -> Resultat<Vec<u8>> {
        let (ip, port) = self.cible;
        let bourrage = alea(1)[0] % 16;
        let mut e = vec![VMESS_VERSION];
        e.extend(self.iv_corps);
        e.extend(self.cle_corps);
        e.extend([
            self.v_reponse,
            OPTION_MORCEAUX,
            bourrage << 4 | SECU_AUCUNE,
            0,
            CMD_UDP,
        ]);
        e.extend(port.to_be_bytes()); // le port AVANT l'adresse
        match ip {
            IpAddr::V4(a) => {
                e.push(1);
                e.extend(a.octets());
            }
            IpAddr::V6(a) => {
                e.push(3);
                e.extend(a.octets());
            }
        }
        e.extend(alea(bourrage as usize));
        let f = fnv1a32(&e);
        e.extend(f.to_be_bytes());
        let t = instant.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
        sceller_entete(&self.cle_cmd, &e, t, alea)
    }

    /// DecodeResponseHeader (AEAD).
    pub fn lire_reponse(&self, r: &mut impl Read) -> Resultat<()> {
        let indechiffrable = || {
            Erreur("réponse VMess indéchiffrable (identifiant refusé, ou horloge de la machine décalée)".into())
        };
        let cle: [u8; 16] = sha256(&self.cle_corps)[..16].try_into().unwrap();
        let iv: [u8; 16] = sha256(&self.iv_corps)[..16].try_into().unwrap();
        let longueur = gcm_ouvrir(
            &kdf16(&cle, &[b"AEAD Resp Header Len Key"]),
            &kdf(&iv, &[b"AEAD Resp Header Len IV"])[..12],
            &lire_exact(r, 18)?,
            b"",
        )
        .filter(|l| l.len() == 2)
        .ok_or_else(indechiffrable)?;
        let longueur = u16::from_be_bytes([longueur[0], longueur[1]]) as usize;
        let entete = gcm_ouvrir(
            &kdf16(&cle, &[b"AEAD Resp Header Key"]),
            &kdf(&iv, &[b"AEAD Resp Header IV"])[..12],
            &lire_exact(r, longueur + 16)?,
            b"",
        )
        .ok_or_else(indechiffrable)?;
        if entete.len() < 4 || entete[0] != self.v_reponse {
            return erreur("réponse VMess inattendue");
        }
        Ok(())
    }
}

/// Lit la réponse HTTP de camouflage, jusqu'à la ligne vide.
pub fn lire_entete_http(r: &mut impl Read) -> Resultat<()> {
    let mut tampon = Vec::new();
    while !tampon.ends_with(b"\r\n\r\n") {
        if tampon.len() > HTTP_ENTETE_MAX {
            return erreur("en-tête HTTP du serveur trop long");
        }
        tampon.extend(lire_exact(r, 1)?);
    }
    let fin = tampon
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(tampon.len());
    let statut = &tampon[..fin];
    let mut avec_espace = statut.to_vec();
    avec_espace.push(b' ');
    if !avec_espace.windows(5).any(|w| w == b" 200 ") {
        let mut cite = citer(statut);
        cite.truncate(60);
        return erreur(format!("le serveur V2Ray refuse : {cite}"));
    }
    Ok(())
}

#[cfg(test)]
pub mod essais {
    use super::*;
    use crate::essais::{Alea as Hasard, FauxReseau};

    pub const UUID: &str = "27de860d-5601-412d-8b71-baa048a94b98";

    /// Ce que fait un serveur V2Ray de l'en-tête (OpenVMessAEADHeader et
    /// encoding/server.go), écrit sans le code de scellement.
    pub struct ServeurVMess {
        pub cle_cmd: [u8; 16],
    }

    pub struct Requete {
        pub iv: [u8; 16],
        pub cle: [u8; 16],
        pub v: u8,
        pub commande: u8,
        pub securite: u8,
        pub option: u8,
        pub ip: IpAddr,
        pub port: u16,
    }

    impl ServeurVMess {
        pub fn new() -> Self {
            ServeurVMess {
                cle_cmd: cle_commande(&lire_uuid(UUID).unwrap()).unwrap(),
            }
        }

        pub fn ouvrir(&self, r: &mut impl Read, maintenant: u64) -> Result<Requete, String> {
            let auth_id = lire_exact(r, 16).map_err(|e| e.0)?;
            let mut d = Crypter::new(
                Cipher::aes_128_ecb(),
                Mode::Decrypt,
                &kdf16(&self.cle_cmd, &[b"AES Auth ID Encryption"]),
                None,
            )
            .unwrap();
            d.pad(false);
            let mut clair = vec![0u8; 32];
            let n = d.update(&auth_id, &mut clair).unwrap();
            clair.truncate(n);
            if u32::from_be_bytes(clair[12..16].try_into().unwrap()) != crc32(&clair[..12]) {
                return Err("AuthID : utilisateur inconnu".into());
            }
            let t = u64::from_be_bytes(clair[..8].try_into().unwrap());
            if t.abs_diff(maintenant) > 120 {
                return Err("AuthID : horodatage hors fenêtre".into());
            }
            let lg = lire_exact(r, 18).map_err(|e| e.0)?;
            let nonce = lire_exact(r, 8).map_err(|e| e.0)?;
            let lg = gcm_ouvrir(
                &kdf16(
                    &self.cle_cmd,
                    &[b"VMess Header AEAD Key_Length", &auth_id, &nonce],
                ),
                &kdf(
                    &self.cle_cmd,
                    &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce],
                )[..12],
                &lg,
                &auth_id,
            )
            .ok_or("longueur indéchiffrable")?;
            let lg = u16::from_be_bytes([lg[0], lg[1]]) as usize;
            let e = gcm_ouvrir(
                &kdf16(&self.cle_cmd, &[b"VMess Header AEAD Key", &auth_id, &nonce]),
                &kdf(
                    &self.cle_cmd,
                    &[b"VMess Header AEAD Nonce", &auth_id, &nonce],
                )[..12],
                &lire_exact(r, lg + 16).map_err(|e| e.0)?,
                &auth_id,
            )
            .ok_or("en-tête indéchiffrable")?;
            let fin = e.len() - 4;
            if u32::from_be_bytes(e[fin..].try_into().unwrap()) != fnv1a32(&e[..fin]) {
                return Err("FNV de l'en-tête faux".into());
            }
            let (ip, taille): (IpAddr, usize) = match e[40] {
                1 => (<[u8; 4]>::try_from(&e[41..45]).unwrap().into(), 4),
                3 => (<[u8; 16]>::try_from(&e[41..57]).unwrap().into(), 16),
                f => return Err(format!("famille {f}")),
            };
            if e.len() != 41 + taille + (e[35] >> 4) as usize + 4 {
                return Err("longueur d'en-tête incohérente".into());
            }
            Ok(Requete {
                iv: e[1..17].try_into().unwrap(),
                cle: e[17..33].try_into().unwrap(),
                v: e[33],
                option: e[34],
                securite: e[35] & 0x0F,
                commande: e[37],
                port: u16::from_be_bytes([e[38], e[39]]),
                ip,
            })
        }

        pub fn reponse(requete: &Requete, v: u8) -> Vec<u8> {
            let cle: [u8; 16] = sha256(&requete.cle)[..16].try_into().unwrap();
            let iv: [u8; 16] = sha256(&requete.iv)[..16].try_into().unwrap();
            let entete = [v, 0, 0, 0];
            [
                gcm_sceller(
                    &kdf16(&cle, &[b"AEAD Resp Header Len Key"]),
                    &kdf(&iv, &[b"AEAD Resp Header Len IV"])[..12],
                    &4u16.to_be_bytes(),
                    b"",
                )
                .unwrap(),
                gcm_sceller(
                    &kdf16(&cle, &[b"AEAD Resp Header Key"]),
                    &kdf(&iv, &[b"AEAD Resp Header IV"])[..12],
                    &entete,
                    b"",
                )
                .unwrap(),
            ]
            .concat()
        }
    }

    fn maintenant() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn session(alea: &mut Alea) -> SessionVMess {
        let cible = ("95.211.198.167".parse().unwrap(), 15351);
        SessionVMess::new(&lire_uuid(UUID).unwrap(), cible, alea).unwrap()
    }

    #[test]
    fn kdf_vecteur_v2ray() {
        // proxy/vmess/aead/kdf_test.go, TestKDFValue.
        let k = kdf(
            b"Demo Key for KDF Value Test",
            &[
                b"Demo Path for KDF Value Test",
                b"Demo Path for KDF Value Test2",
                b"Demo Path for KDF Value Test3",
            ],
        );
        let hex: String = k.iter().map(|o| format!("{o:02x}")).collect();
        assert_eq!(
            hex,
            "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
        );
    }

    #[test]
    fn petites_fonctions() {
        assert_eq!(fnv1a32(b""), 0x811C9DC5);
        assert_eq!(fnv1a32(b"a"), 0xE40C292C);
        assert_eq!(crc32(b"123456789"), 0xCBF43926);
        assert_eq!(
            lire_uuid("{27DE860D5601412D8B71BAA048A94B98}"),
            lire_uuid(UUID)
        );
        assert_eq!(
            lire_uuid("urn:uuid:27de860d-5601-412d-8b71-baa048a94b98"),
            lire_uuid(UUID)
        );
        assert!(lire_uuid("27de860d-5601-412d-8b71").is_none());
        assert!(lire_uuid("zzde860d-5601-412d-8b71-baa048a94b98").is_none());
        // MD5(uuid ‖ constante), comme hashlib.md5 dans pont_wg.py.
        let hex: String = cle_commande(&lire_uuid(UUID).unwrap())
            .unwrap()
            .iter()
            .map(|o| format!("{o:02x}"))
            .collect();
        assert_eq!(hex, CLE_COMMANDE_PYTHON);
    }

    /// hashlib.md5(uuid.UUID(UUID).bytes + VMESS_SEL).hexdigest(), calculé
    /// par Python.
    const CLE_COMMANDE_PYTHON: &str = "c9d38976e13e284058482b0f02c991b0";

    #[test]
    fn entete_lu_par_le_serveur() {
        let mut alea = alea_systeme;
        let s = session(&mut alea);
        let r = ServeurVMess::new()
            .ouvrir(&mut &s.entete(None, &mut alea).unwrap()[..], maintenant())
            .unwrap();
        assert_eq!((r.ip, r.port), ("95.211.198.167".parse().unwrap(), 15351));
        assert_eq!((r.commande, r.securite, r.option), (2, 5, 1));
        assert_eq!((r.cle, r.iv, r.v), (s.cle_corps, s.iv_corps, s.v_reponse));
        let v6 = SessionVMess::new(
            &lire_uuid(UUID).unwrap(),
            ("2a00:1:2::3".parse().unwrap(), 51820),
            &mut alea,
        )
        .unwrap();
        let r = ServeurVMess::new()
            .ouvrir(&mut &v6.entete(None, &mut alea).unwrap()[..], maintenant())
            .unwrap();
        assert_eq!(r.ip, "2a00:1:2::3".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn horloge_et_identifiant() {
        let mut alea = alea_systeme;
        let s = session(&mut alea);
        let vieux = s.entete(Some(maintenant() - 600), &mut alea).unwrap();
        assert!(ServeurVMess::new()
            .ouvrir(&mut &vieux[..], maintenant())
            .is_err());
        let autre = SessionVMess::new(&[1; 16], s.cible, &mut alea).unwrap();
        let e = autre.entete(None, &mut alea).unwrap();
        assert!(ServeurVMess::new()
            .ouvrir(&mut &e[..], maintenant())
            .is_err());
    }

    #[test]
    fn entete_http() {
        lire_entete_http(&mut &b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nreste"[..])
            .unwrap();
        let e = lire_entete_http(&mut &b"HTTP/1.1 404 Not Found\r\n\r\n"[..]).unwrap_err();
        assert_eq!(e.0, "le serveur V2Ray refuse : HTTP/1.1 404 Not Found");
        let e = lire_entete_http(&mut &[b'X'; 9000][..]).unwrap_err();
        assert_eq!(e.0, "en-tête HTTP du serveur trop long");
    }

    /// Modèle : accepter si la ligne vide arrive dans les HTTP_ENTETE_MAX + 1
    /// premiers octets et si le statut contient « 200 ».
    fn modele_http(flux: &[u8]) -> bool {
        let Some(fin) = flux.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        if fin + 4 > HTTP_ENTETE_MAX + 1 {
            return false;
        }
        let tete = &flux[..fin + 4];
        let i = tete.windows(2).position(|w| w == b"\r\n").unwrap();
        let mut statut = tete[..i].to_vec();
        statut.push(b' ');
        statut.windows(5).any(|w| w == b" 200 ")
    }

    #[test]
    fn hasard_http_comme_le_modele() {
        let mut alea = Hasard::new(4000);
        let statuts: [&[u8]; 7] = [
            b"HTTP/1.1 200 OK",
            b"HTTP/1.1 404 Not Found",
            b"HTTP/1.0 200",
            b"200",
            b"HTTP/1.1 2000 x",
            b"",
            b"HTTP/1.1  200  OK",
        ];
        for i in 0..800 {
            let mut lignes = vec![if alea.sur(85) {
                statuts[alea.entre(0, 6)].to_vec()
            } else {
                alea.octets_entre(0, 30)
            }];
            for _ in 0..alea.entre(0, 5) {
                lignes.push(match alea.entre(0, 4) {
                    0 => b"Content-Type: text/plain".to_vec(),
                    1 => [&b"X: "[..], &vec![b'y'; alea.entre(0, 3000)]].concat(),
                    2 => alea.octets_entre(0, 40),
                    3 => b"\n".to_vec(),
                    _ => b"\r".to_vec(),
                });
            }
            let mut flux = lignes.join(&b"\r\n"[..]);
            flux.extend([&b"\r\n\r\n"[..], b"\r\n", b"\n\n", b""][alea.entre(0, 3)]);
            if alea.sur(10) {
                flux = [vec![b'A'; alea.entre(8000, 8300)], b"\r\n\r\n".to_vec()].concat();
            }
            flux.extend(alea.octets_entre(0, 10));
            let mut source = FauxReseau::new(flux.clone(), i);
            let accepte = lire_entete_http(&mut source).is_ok();
            assert_eq!(
                accepte,
                modele_http(&flux),
                "{:?}",
                &flux[..flux.len().min(200)]
            );
            assert!(source.pos <= HTTP_ENTETE_MAX + 1);
        }
    }

    /// Réponse intacte : acceptée ; tout octet changé dans la partie
    /// chiffrée, ou chiffrée pour une autre requête : refusée.
    #[test]
    fn reponses_alterees() {
        let mut hasard = Hasard::new(8000);
        let mut alea = alea_systeme;
        for _ in 0..400 {
            let s = session(&mut alea);
            let r = ServeurVMess::new()
                .ouvrir(&mut &s.entete(None, &mut alea).unwrap()[..], maintenant())
                .unwrap();
            let bonne = ServeurVMess::reponse(&r, r.v);
            let (flux, acceptee) = match hasard.entre(0, 3) {
                0 => (bonne.clone(), true),
                1 => {
                    let mut f = bonne.clone();
                    let i = hasard.entre(0, f.len() - 1);
                    f[i] ^= 1 << hasard.entre(0, 7);
                    (f, false)
                }
                2 => (
                    ServeurVMess::reponse(&r, r.v.wrapping_add(hasard.entre(1, 255) as u8)),
                    false,
                ),
                _ => (hasard.octets_entre(0, 80), false),
            };
            assert_eq!(s.lire_reponse(&mut &flux[..]).is_ok(), acceptee);
        }
    }
}
