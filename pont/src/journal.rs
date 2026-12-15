//! Journal : une ligne par message, « HH:MM:SS message », sur la sortie
//! d'erreur, que le daemon lit ligne à ligne (avec la sortie standard).
//!
//! Le daemon y cherche « Écoute UDP », « Connecté », « Échec » et
//! « Connexion perdue » en début de ligne.  Certains messages citent ce
//! qu'a envoyé le serveur (ligne de statut HTTP d'IVPN, en clair, qu'un
//! relais de sortie Tor peut écrire à sa guise) : rien de ce qui part au
//! journal ne doit pouvoir couper la ligne ni commander le terminal.  Seuls
//! l'ASCII imprimable et les quelques lettres des messages du pont passent ;
//! tout autre caractère devient « ? ».

use std::io::Write;

/// Caractères hors ASCII des messages du pont lui-même.
const LETTRES: &str = "àâäçéèêëîïôöùûüÿœæÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸŒÆ«»…→’–—";

pub fn neutraliser(message: &str) -> String {
    message
        .chars()
        .map(|c| {
            if (' '..='~').contains(&c) || LETTRES.contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Octets venus du réseau, pour une citation : ASCII imprimable seul.
pub fn citer(octets: &[u8]) -> String {
    octets
        .iter()
        .map(|&o| {
            if (0x20..0x7F).contains(&o) {
                o as char
            } else {
                '?'
            }
        })
        .collect()
}

/// Heure locale, comme time.strftime("%H:%M:%S") dans pont_wg.py.
#[allow(unsafe_code)]
fn heure() -> String {
    let mut t: libc::time_t = 0;
    // SAFETY : time() et localtime_r() n'écrivent que dans ces deux
    // variables locales ; localtime_r est la version sûre entre fils.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::time(&mut t);
        if libc::localtime_r(&t, &mut tm).is_null() {
            return "00:00:00".into();
        }
        tm
    };
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

pub fn ligne(message: &str) -> String {
    format!("{} {}\n", heure(), neutraliser(message))
}

/// Écrit la ligne d'un seul coup (verrou de stderr) : les fils du pont ne
/// mêlent jamais leurs lignes.
pub fn ecrire(message: &str) {
    let ligne = ligne(message);
    let mut sortie = std::io::stderr().lock();
    let _ = sortie.write_all(ligne.as_bytes());
    let _ = sortie.flush();
}

#[cfg(test)]
mod essais {
    use super::*;
    use crate::essais::Alea;

    #[test]
    fn forme_de_la_ligne() {
        let l = ligne("Écoute UDP sur 127.0.0.1:51871.");
        let b = l.as_bytes();
        assert!(b[0].is_ascii_digit() && b[2] == b':' && b[5] == b':' && b[8] == b' ');
        assert_eq!(&l[9..], "Écoute UDP sur 127.0.0.1:51871.\n");
    }

    #[test]
    fn statut_http_cite_ne_forge_pas_de_ligne() {
        let statut = b"HTTP/1.1 500 x\nConnect\xc3\xa9 (faux).\x1b[2J\x85\xe2\x80\xa8Z";
        let l = ligne(&format!("Connexion perdue : {}", citer(statut)));
        assert_eq!(l.matches('\n').count(), 1);
        assert!(!l.contains('\x1b'));
        assert!(l.contains("500 x?Connect??"));
    }

    #[test]
    fn hasard_une_ligne_imprimable() {
        let mut alea = Alea::new(7000);
        let reserve: Vec<char> =
            "aZé 200\n\r\t\0\x1b\x7f\u{85}\u{2028}\u{2029}\u{1c}\u{200e}\u{feff}Connecté"
                .chars()
                .collect();
        for _ in 0..3000 {
            let n = alea.entre(0, 30);
            let message: String = (0..n)
                .map(|_| {
                    if alea.sur(80) {
                        reserve[alea.entre(0, reserve.len() - 1)]
                    } else {
                        char::from_u32(alea.entre(0, 0x10FFFF) as u32).unwrap_or('x')
                    }
                })
                .collect();
            let l = neutraliser(&message);
            assert!(!l.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']));
            assert!(l.chars().all(|c| !c.is_control()), "{l:?}");
        }
    }
}
