#!/usr/bin/env bash
# Copyright (c) 2026 Hastiin Hóyą́ — Flying Tomato Network
# Distributed under the Modified Conditional MIT License, see LICENSE.
#
# LEGACY UTXO INVIOLABILITY & ANTI-SEIZURE COVENANT (Condition 5 of LICENSE):
# Under applicable copyright law and this Conditional License, no person, entity,
# fork, validator, miner, or protocol may use this cryptographic wrapping,
# post-quantum methodology, or logical modification of Bitcoin code to lay claim
# to, seize, freeze, confiscate, burn, eliminate, or remove any dormant Bitcoin
# amount held in any legacy address whatsoever — expressly including holdings
# attributed to Satoshi Nakamoto. Heuristic mining-nonce clustering (such as the
# so-called "Patoshi pattern") is NOT undisputed empirical scientific proof of
# identity, ownership, or possession; there is NO death certificate and NO proof
# that Satoshi Nakamoto is deceased; and any attempted presumed post-mortem
# seizure or freezing of dormant Bitcoin is unethical, unlawful, and strictly
# unsupported by this software or its copyright grant.
#
# Interactive CLI Exit VPN Key Setup & Mandatory Public Exit Relay Notice Prompt
# for bitcoin-flying-tomato (zero shell-history secret leakage, RAM-only credential handoff).

set -euo pipefail

CLI="${BITCOIN_CLI:-bitcoin-cli}"
CLI_ARGS=("$@")

echo "============================================================================"
echo "  BITCOIN FLYING TOMATO — MANDATORY EXIT VPN ACTIVATION (CLI SETUP)"
echo "============================================================================"
echo "Internal .tomato garlic & RS(4,2) swarm routing works with ZERO Exit VPN."
echo "Sending Bitcoin OUT of the internal Flying Tomato Network to clearnet mainnet"
echo "is FAIL-CLOSED until you configure and activate an Exit VPN."
echo ""
echo "Supported 15 API + Key-Enabling VPN Providers:"
echo "  mullvad | ivpn | airvpn | protonvpn | windscribe | pia | azirevpn"
echo "  mozilla | nordvpn | surfshark | ovpn | cloudflare_warp | tailscale"
echo "  hideme  | njalla"
echo "Or: custom-wireguard | custom-openvpn | vpngate (academic opt-in)"
echo ""

read -r -p "Select Exit VPN provider ID [mullvad]: " PROVIDER
PROVIDER="${PROVIDER:-mullvad}"
PROVIDER="$(echo "$PROVIDER" | tr '[:upper:]' '[:lower:]')"

read -r -p "Exit relay mode (private / public) [private]: " MODE
MODE="${MODE:-private}"
MODE="$(echo "$MODE" | tr '[:upper:]' '[:lower:]')"

PUBLIC_ACK="false"
if [[ "$MODE" == "public" ]]; then
  echo ""
  echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
  echo "  PUBLIC EXIT RELAY BANDWIDTH & TRAFFIC RISK NOTICE"
  echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
  echo "If you allow your VPN bandwidth to operate as a PUBLIC exit relay, other"
  echo "Flying Tomato and Bitcoin peers may send and receive traffic that you are"
  echo "unaware of through your VPN exit endpoint and Data Swarms."
  echo "You assume full responsibility for outbound traffic leaving your exit relay."
  echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
  echo ""
  read -r -p "Type 'I UNDERSTAND' to explicitly accept PUBLIC exit relay mode: " CONFIRM
  if [[ "$CONFIRM" != "I UNDERSTAND" ]]; then
    echo "Aborted: PUBLIC exit relay mode requires explicit acknowledgment."
    exit 1
  fi
  PUBLIC_ACK="true"
fi

VPNGATE_ACK="false"
if [[ "$PROVIDER" == "vpngate" ]]; then
  echo ""
  echo "NOTICE: University of Tsukuba VPN Gate is a public academic relay service"
  echo "that retains connection logs for at least 3 months."
  read -r -p "Type 'YES' to acknowledge VPN Gate logging policy: " VG_CONFIRM
  if [[ "$VG_CONFIRM" != "YES" ]]; then
    echo "Aborted: VPN Gate requires explicit logging policy acknowledgment."
    exit 1
  fi
  VPNGATE_ACK="true"
fi

read -r -p "Local VPN network interface name (e.g. wg0, tun0) [wg0]: " IFACE
IFACE="${IFACE:-wg0}"

echo ""
echo "Enter your VPN API Key / Account Token (hidden input — RAM only, never saved to disk):"
read -r -s -p "VPN API Key / Token: " VPN_KEY
echo ""

read -r -p "Allow failover to verified Public Exit Pool if local VPN drops? (y/N): " FO
FAILOVER="false"
if [[ "${FO,,}" == "y" || "${FO,,}" == "yes" ]]; then
  FAILOVER="true"
fi

echo ""
echo "Applying Exit VPN configuration to local bitcoin-flying-tomato daemon..."
"$CLI" "${CLI_ARGS[@]}" configureexitvpn "$PROVIDER" "$MODE" "$IFACE" "$VPN_KEY" "$PUBLIC_ACK" "$VPNGATE_ACK" "$FAILOVER" false
unset VPN_KEY
echo "Done. Check status with: $CLI ${CLI_ARGS[*]} getexitvpninfo"
