#!/usr/bin/env bash
set -euo pipefail

# ── Mode d'appel ──────────────────────────────────────────────────────────────
# Sans argument  : usage manuel — arrête le service, répare, affiche conseils
# --internal     : appelé par le daemon — skip systemctl stop, le daemon
#                  se charge de son propre arrêt puis de sys.exit(1) pour
#                  que systemd le relance via Restart=on-failure.  Le blocage
#                  hors tunnel reste posé (v4.7.0) : le service repart dans
#                  la foulée, rien ne doit sortir à découvert entre-temps.

INTERNAL=0
if [[ "${1:-}" == "--internal" ]]; then
  INTERNAL=1
fi
# Blocage permanent (v4.13.0) : le blocage hors tunnel et le filtrage des
# clients du partage LAN restent posés, réparation ou pas.  Seuls
# « sudo katakomba blocage-permanent off » et la désinstallation les lèvent.
PERMANENT=0
if [[ -e /var/lib/katakomba/blocage-permanent ]]; then
  PERMANENT=1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Relancez avec : sudo bash repair_network.sh"
  exit 1
fi

KS6_CHAIN="KATAKOMBA_KS6"
KS6_FWD_CHAIN="KATAKOMBA_KS6_FWD"
RESOLVED_DROP_IN="/etc/systemd/resolved.conf.d/katakomba-split.conf"
CONFIG_JSON="/etc/katakomba/config.json"
TOR_ROUTES_FILE="/var/lib/katakomba/tor-routes.txt"
# Emplacements d'avant la v3.7.0, encore nettoyés après une mise à jour.
LEGACY_ROUTES_FILE="/etc/katakomba/tor-routes.txt"
# tun-katakomba depuis la v3.9.0 (interface créée par le daemon) ; tun0 et
# tun1 avant, quand OpenVPN prenait la première interface libre.
TUNS=(tun-katakomba tun0 tun1)

if [[ $INTERNAL -eq 0 ]]; then
  echo "[1/8] Arrêt du service katakomba si actif..."
  systemctl stop katakomba.service 2>/dev/null || true
  sleep 1
fi

echo "[2/8] Arrêt des processus OpenVPN/WireGuard/Tor restants..."
# Uniquement ceux de ce programme, reconnus à leur ligne de commande :
# « pkill -x openvpn » couperait un autre VPN, « pkill -x tor » Tor Browser.
pkill -f -- "^openvpn .*--auth-user-pass [^ ]*katakomba(-vpn)?/auth\.tmp" 2>/dev/null || true
# Le pont : pont_wg.py, ou le pont compilé du paquet katakomba-pont (v4.18.0).
pkill -f -- "(pont_wg\.py|katakomba/pont-wg) .*--ecoute 127\.0\.0\.1:51871" 2>/dev/null || true
pkill -f -- "(pont_wg\.py|katakomba/pont-wg) .*--ecoute 127\.0\.0\.1:51872" 2>/dev/null || true
# Clé privée WireGuard d'une interface en cours de création (le daemon
# l'efface dès que wg l'a lue ; un arrêt brutal pourrait la laisser).
rm -f /etc/wireguard/katakomba-wg.conf
pkill -f -- "^tor .*katakomba/tor(rc|_data)" 2>/dev/null || true

echo "[3/8] Nettoyage du blocage hors tunnel et des règles IPv6..."
# Blocage hors tunnel (KATAKOMBA_KILL*) et garde du compte katakomba-vpn :
# service arrêté, sans tunnel, le blocage couperait tout.  Gardés quand c'est
# le daemon qui répare (--internal) : il repart aussitôt.
if [[ $INTERNAL -eq 0 ]]; then
  BLOCAGE=("iptables OUTPUT KATAKOMBA_KILL" "iptables FORWARD KATAKOMBA_KILL_FWD"
           "ip6tables OUTPUT KATAKOMBA_KILL6" "ip6tables FORWARD KATAKOMBA_KILL6_FWD")
  if [[ $PERMANENT -eq 1 ]]; then
    echo "    Blocage permanent : blocage hors tunnel gardé (sudo katakomba blocage-permanent off pour le lever)."
    BLOCAGE=()
  fi
  for c in "${BLOCAGE[@]}" \
           "iptables OUTPUT KATAKOMBA_VPN" "ip6tables OUTPUT KATAKOMBA_VPN6" \
           "iptables INPUT KATAKOMBA_TUN_IN" "iptables FORWARD KATAKOMBA_TUN_FWD" \
           "ip6tables INPUT KATAKOMBA_TUN6_IN" "ip6tables FORWARD KATAKOMBA_TUN6_FWD"; do
    # shellcheck disable=SC2086  # découpage voulu : « outil parent chaîne »
    set -- $c
    while $1 -D "$2" -j "$3" 2>/dev/null; do :; done
    $1 -F "$3" 2>/dev/null || true
    $1 -X "$3" 2>/dev/null || true
  done
  # Ports d'écoute WireGuard fermés au réseau (table raw) : l'interface part
  # avec le service, le daemon les referme à chaque lancement.
  for c in "iptables KATAKOMBA_WG" "ip6tables KATAKOMBA_WG6"; do
    # shellcheck disable=SC2086  # découpage voulu : « outil chaîne »
    set -- $c
    while $1 -t raw -D PREROUTING -j "$2" 2>/dev/null; do :; done
    $1 -t raw -F "$2" 2>/dev/null || true
    $1 -t raw -X "$2" 2>/dev/null || true
  done
  rm -f /run/katakomba-echec
fi
while ip6tables -D OUTPUT  -j "${KS6_CHAIN}" 2>/dev/null; do :; done
ip6tables -F "${KS6_CHAIN}" 2>/dev/null || true
ip6tables -X "${KS6_CHAIN}" 2>/dev/null || true
# Le jump FORWARD pointe vers la chaîne _FWD (pas KS6_CHAIN)
while ip6tables -D FORWARD -j "${KS6_FWD_CHAIN}" 2>/dev/null; do :; done
ip6tables -F "${KS6_FWD_CHAIN}" 2>/dev/null || true
ip6tables -X "${KS6_FWD_CHAIN}" 2>/dev/null || true

echo "[4/8] Nettoyage règles iptables LAN (KATAKOMBA_LAN_FWD, KATAKOMBA_LAN_DNS, KATAKOMBA_LAN_MSS + NAT)..."
if [[ $PERMANENT -eq 0 ]]; then
  while iptables -D FORWARD -j KATAKOMBA_LAN_FWD 2>/dev/null; do :; done
  iptables -F KATAKOMBA_LAN_FWD 2>/dev/null || true
  iptables -X KATAKOMBA_LAN_FWD 2>/dev/null || true
fi
# DNS des clients du partage LAN, redirigé vers celui du VPN (table nat)
while iptables -t nat -D PREROUTING -j KATAKOMBA_LAN_DNS 2>/dev/null; do :; done
iptables -t nat -F KATAKOMBA_LAN_DNS 2>/dev/null || true
iptables -t nat -X KATAKOMBA_LAN_DNS 2>/dev/null || true
# Taille des segments TCP des clients du partage LAN (table mangle)
while iptables -t mangle -D FORWARD -j KATAKOMBA_LAN_MSS 2>/dev/null; do :; done
iptables -t mangle -F KATAKOMBA_LAN_MSS 2>/dev/null || true
iptables -t mangle -X KATAKOMBA_LAN_MSS 2>/dev/null || true
# dnsmasq du partage LAN uniquement (jamais « pkill dnsmasq » : libvirt en dépend)
pkill -f /run/katakomba/dnsmasq.pid 2>/dev/null || true
pkill -f /etc/katakomba/tor-vpn-dnsmasq.pid 2>/dev/null || true
# MASQUERADE du partage LAN : sous-réseau lu dans la config, les deux tun testés
if [[ -f "${CONFIG_JSON}" ]]; then
  LAN_SUBNET=$(python3 -I -c "import json;print(json.load(open('${CONFIG_JSON}')).get('lan_subnet',''))" 2>/dev/null || true)
  if [[ -n "${LAN_SUBNET}" ]]; then
    for T in "${TUNS[@]}"; do
      while iptables -t nat -D POSTROUTING -s "${LAN_SUBNET}" -o "$T" -j MASQUERADE 2>/dev/null; do :; done
    done
  fi
fi

echo "[5/8] Nettoyage DNS systemd-resolved..."
for T in "${TUNS[@]}"; do
  resolvectl revert "$T" 2>/dev/null || true
done
rm -f "${RESOLVED_DROP_IN}"
# Mode passerelle (v4.13.0) : resolved n'y est pas forcément voulu.
[[ -e /var/lib/katakomba/passerelle ]] || systemctl restart systemd-resolved 2>/dev/null || true

echo "[6/8] Suppression des routes /32 des relais Tor..."
# Sans cela, le trafic vers ces IPs continue de contourner le tunnel après
# la réparation.  Le daemon les nettoie à son démarrage, mais ce script doit
# pouvoir rendre la main sur un système sain sans le relancer.
N=0
TROUVE=0
for F in "${TOR_ROUTES_FILE}" "${LEGACY_ROUTES_FILE}"; do
  # Fichier ordinaire uniquement : l'ancien emplacement est inscriptible par
  # le groupe katakomba, root ne lit pas à travers un lien qu'il y aurait posé.
  [[ -f "$F" && ! -L "$F" ]] || continue
  TROUVE=1
  while read -r IP; do
    # Adresses IPv4 seulement : jamais un argument arbitraire passé à « ip ».
    [[ "$IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || continue
    ip route del "${IP}/32" 2>/dev/null && N=$((N+1))
  done < "$F"
  rm -f "$F"
done
if [[ $TROUVE -eq 1 ]]; then
  echo "    ${N} route(s) /32 supprimée(s)."
else
  echo "    Aucune route persistée."
fi

echo "[7/8] Suppression des routes OpenVPN def1 bloquées..."
for T in "${TUNS[@]}"; do
  ip route del 0.0.0.0/1   dev "$T" 2>/dev/null || true
  ip route del 128.0.0.0/1 dev "$T" 2>/dev/null || true
  ip route del default     dev "$T" 2>/dev/null || true
done
ip link del dev tun-katakomba 2>/dev/null || true
ip link del dev tun-kksonde 2>/dev/null || true
# Retour des connexions entrantes (v3.10.0) : marquage et règles de routage.
for c in "PREROUTING KATAKOMBA_RETOUR" "OUTPUT KATAKOMBA_RETOUR_OUT"; do
    # shellcheck disable=SC2086  # découpage voulu : « parent chaîne »
    set -- $c
    while iptables -t mangle -D "$1" -j "$2" 2>/dev/null; do :; done
    iptables -t mangle -F "$2" 2>/dev/null || true
    iptables -t mangle -X "$2" 2>/dev/null || true
done
while ip rule del priority 30300 2>/dev/null; do :; done
while ip rule del priority 30301 2>/dev/null; do :; done
while ip rule del priority 30302 2>/dev/null; do :; done
while ip rule del priority 30303 2>/dev/null; do :; done
ip route flush table 19265 2>/dev/null || true

echo "[8/8] Vérification rapide de la connectivité..."
ip route get 1.1.1.1 2>/dev/null || true
getent ahosts example.com 2>/dev/null | head -n 3 || true

echo
echo "=== Réparation réseau terminée. ==="

if [[ $INTERNAL -eq 0 ]]; then
  echo
  echo "Le service katakomba est arrêté."
  echo "Relancez-le avec :  sudo katakomba start"
  echo
  echo "Si Internet ne revient toujours pas :"
  echo "  sudo systemctl restart NetworkManager"
fi
