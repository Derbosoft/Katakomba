//! Pont WireGuard → Tor, compilé.  Même contrat que pont_wg.py, vérifié de
//! l'extérieur par tests/test_pont_contrat.py :
//!
//!   pont-wg --emballage {proton,ivpn,mullvad} --serveur IP:port
//!           [--cible IP:port --uuid UUID] [--sni NOM]
//!           [--socks IP:port|unix:/chemin|aucun] [--ecoute IP:port]
//!           [--wireguard PORT]
//!
//! Lancé par le daemon sans aucun droit.  Les options invalides arrêtent le
//! pont avant toute écoute (code 2), comme argparse.

#![deny(unsafe_code)]

mod emballage;
mod erreur;
#[cfg(test)]
mod essais;
mod flux;
mod journal;
mod pont;
mod tls;
mod tunsafe;
mod vmess;

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::sync::Arc;

use emballage::{sni_pour, Emballage};
use flux::adresse;

const ECOUTE_DEFAUT: &str = "127.0.0.1:51820";
const USAGE: &str = "usage: pont-wg [-h] [--emballage {proton,ivpn,mullvad}] --serveur SERVEUR \
[--cible CIBLE] [--uuid UUID] [--sni SNI] [--socks SOCKS] [--ecoute ECOUTE] [--wireguard PORT]";
const AIDE: &str = "\nPont WireGuard (UDP) → Tor → WireGuard emballé dans du TCP.

options:
  -h, --help            affiche cette aide
  --emballage {proton,ivpn,mullvad}
  --serveur SERVEUR     IP:port TCP du serveur, ex. 185.107.56.211:443
  --cible CIBLE         ivpn : IP:port UDP du serveur WireGuard, derrière V2Ray
  --uuid UUID           ivpn : identifiant VMess
  --sni SNI             proton : nom TLS annoncé (choisi d'après l'IP sinon)
  --socks SOCKS         proxy SOCKS5 de Tor (IP:port ou unix:/chemin), ou « aucun »
                        pour un essai sans Tor (127.0.0.1:9050)
  --ecoute ECOUTE       adresse UDP locale pour WireGuard (127.0.0.1:51820)
  --wireguard PORT      port UDP d'écoute de l'interface WireGuard : seuls ses
                        paquets sont pris (sinon tout paquet local)";

struct Options {
    emballage: Emballage,
    socks: String,
    ecoute: SocketAddr,
    port_wg: Option<u16>,
}

fn ip_port(texte: &str, option: &str) -> Result<(IpAddr, u16), String> {
    let (h, p) = adresse(texte).map_err(|e| format!("{option} : {e}"))?;
    let ip = h
        .parse()
        .map_err(|_| format!("{option} : adresse IP attendue : {texte}"))?;
    Ok((ip, p))
}

fn lire_options(args: &[String]) -> Result<Option<Options>, String> {
    let noms = [
        "--emballage",
        "--serveur",
        "--cible",
        "--uuid",
        "--sni",
        "--socks",
        "--ecoute",
        "--wireguard",
    ];
    let mut valeurs: Vec<(&str, String)> = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-h" || a == "--help" {
            return Ok(None);
        }
        let (nom, valeur) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (a, None),
        };
        let Some(&nom) = noms.iter().find(|&&n| n == nom) else {
            return Err(format!("argument inconnu : {a}"));
        };
        let valeur = match valeur {
            Some(v) => v,
            None => {
                i += 1;
                args.get(i)
                    .cloned()
                    .ok_or(format!("{nom} : une valeur est attendue"))?
            }
        };
        valeurs.retain(|(n, _)| *n != nom);
        valeurs.push((nom, valeur));
        i += 1;
    }
    let lire = |n: &str| {
        valeurs
            .iter()
            .find(|(m, _)| *m == n)
            .map(|(_, v)| v.clone())
    };
    let serveur = lire("--serveur").ok_or("l'option --serveur est requise")?;
    let (hote, _) = adresse(&serveur).map_err(|e| format!("--serveur : {e}"))?;
    let emballage = match lire("--emballage").as_deref().unwrap_or("proton") {
        "proton" => {
            let sni = match lire("--sni") {
                Some(s) => s,
                None => sni_pour(
                    hote.parse()
                        .map_err(|_| "--serveur : adresse IP attendue (ou --sni)".to_string())?,
                )
                .to_string(),
            };
            Emballage::Proton { serveur, sni }
        }
        "ivpn" => {
            let (Some(cible), Some(uuid)) = (lire("--cible"), lire("--uuid")) else {
                return Err("emballage ivpn : --cible et --uuid sont requis".into());
            };
            Emballage::Ivpn {
                serveur,
                cible: ip_port(&cible, "--cible")?,
                uuid: vmess::lire_uuid(&uuid).ok_or("--uuid : identifiant VMess invalide")?,
                texte_cible: cible,
            }
        }
        "mullvad" => Emballage::Mullvad { serveur },
        autre => {
            return Err(format!(
                "--emballage : choix invalide : '{autre}' (proton, ivpn, mullvad)"
            ))
        }
    };
    let (ip, port) = ip_port(
        &lire("--ecoute").unwrap_or(ECOUTE_DEFAUT.into()),
        "--ecoute",
    )?;
    let port_wg = match lire("--wireguard") {
        Some(p) => Some(
            p.parse()
                .map_err(|_| format!("--wireguard : entier attendu : {p}"))?,
        ),
        None => None,
    };
    Ok(Some(Options {
        emballage,
        socks: lire("--socks").unwrap_or("127.0.0.1:9050".into()),
        ecoute: SocketAddr::new(ip, port),
        port_wg,
    }))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match lire_options(&args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            println!("{USAGE}\n{AIDE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("{USAGE}\npont-wg: erreur : {e}");
            return ExitCode::from(2);
        }
    };
    let udp = match UdpSocket::bind(options.ecoute) {
        Ok(u) => u,
        Err(e) => {
            journal::ecrire(&format!("Écoute impossible sur {} : {e}", options.ecoute));
            return ExitCode::from(1);
        }
    };
    let pont = Arc::new(pont::Pont::new(
        udp,
        options.emballage,
        options.socks,
        options.port_wg,
    ));
    pont.monter();
    ExitCode::SUCCESS
}

#[cfg(test)]
mod essais_options {
    use super::*;

    fn lire(args: &str) -> Result<Option<Options>, String> {
        lire_options(
            &args
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn comme_le_daemon() {
        let o = lire(
            "--emballage ivpn --serveur 95.211.198.169:80 --socks 127.0.0.1:9050 \
                      --ecoute 127.0.0.1:51871 --wireguard 51873 --cible 95.211.198.167:15351 \
                      --uuid 27de860d-5601-412d-8b71-baa048a94b98",
        )
        .unwrap()
        .unwrap();
        assert_eq!(o.ecoute.to_string(), "127.0.0.1:51871");
        assert_eq!(o.port_wg, Some(51873));
        assert_eq!(
            o.emballage.to_string(),
            "IVPN 95.211.198.169:80 (VMess sur TCP) → 95.211.198.167:15351"
        );
        let o = lire("--serveur=185.107.56.211:443").unwrap().unwrap();
        assert_eq!(
            o.emballage.to_string(),
            "Proton 185.107.56.211:443 (TLS, SNI cloudflare.com)"
        );
        assert_eq!(o.socks, "127.0.0.1:9050");
    }

    #[test]
    fn refusees() {
        for args in [
            "--emballage mullvad",
            "--emballage ivpn --serveur 1.2.3.4:80",
            "--emballage wireguard --serveur 1.2.3.4:1",
            "--serveur 1.2.3.4:1 --wireguard x",
            "--serveur 1.2.3.4",
            "--serveur nom:443",
            "--serveur 1.2.3.4:1 --inconnu 1",
            "--emballage ivpn --serveur 1.2.3.4:80 --cible 5.6.7.8:1 --uuid pas-un-uuid",
            "--serveur 1.2.3.4:1 --ecoute",
        ] {
            assert!(lire(args).is_err(), "{args}");
        }
        assert!(lire("--serveur nom:443 --sni a.b").unwrap().is_some());
        assert!(lire("-h").unwrap().is_none());
    }
}
