# Bitcoin Flying Tomato (`v0.01`)

<p align="center">
  <img src="src/qt/res/icons/bitcoin.png" alt="Bitcoin Flying Tomato" width="180" />
</p>

> **A quantum-resistant, garlic-routed Bitcoin full node built atop Bitcoin Core `32.99.0` with an embedded headless C++20 Flying Tomato Full Node, Dual-Mode Single-BTC Post-Quantum Bridge (`bc1p...` + `2mato1z...`), Mandatory Fail-Closed Exit VPN Egress, and hidden `0xeadd` Reed-Solomon RS(4,2) Mining Swarm Routing.**

> [!CAUTION]
> **EXPERIMENTAL CRYPTOGRAPHIC SOFTWARE — MANDATORY \$5.00 USD MICRO-TEST & NON-LIABILITY DISCLAIMER**
>
> This repository contains **experimental cryptographic software**. Even though `testnet`, `signet`, `regtest`, and automated unit/KAT test suites pass as designed, **it is each and every user's sole and exclusive responsibility** to independently audit, verify, and test their deployment before entrusting meaningful value to it.
>
> **BEFORE depositing, receiving, holding, or transferring any larger amount of Bitcoin into or out of any Flying Tomato address (`bc1p...` Mode B or `2mato1z...` Mode A), you MUST first run a live end-to-end micro-transaction test of \$5.00 USD or less in BOTH receiving AND sending functions, and confirm full backup recovery.**
>
> If any error, bug, misconfiguration, mistake in implementation, failure to follow security best practices, deployment defect, ignorance, lack of security procedures, or lack of troubleshooting ability causes loss of funds, data, privacy, or any other harm, **the Author (`Hastiin Hóyą́`) and copyright holders cannot be held liable or found to be within legal proximity to meet liable damages of any kind**. See the full binding disclaimer in [`LICENSE`](LICENSE).

---

## About Bitcoin Flying Tomato: What It Is & How Everything Works

Imagine if Bitcoin met an overly caffeinated cryptography professor who looked at Tor's single-circuit exits, glared at tomorrow's quantum computers, and said: *"Why route money through a leaky onion when you can hurl it through a post-quantum garlic swarm wrapped in Reed-Solomon armor?"*

Welcome to the **Flying Tomato Network** — a next-generation, zero-knowledge garlic-routed replacement for Tor powered by the **Decentralized Identity Naming System (DINS)** (`.tomato` domains anchored to the `05/Dec/2026` Genesis Merkle root), **FIPS 203 ML-KEM-768** + **FIPS 205 SLH-DSA-SHA2-128f** post-quantum cryptography, **VoDINS** (Voice over DINS), and self-healing **RS(4,2) 512-byte Data Swarms**.

**`bitcoin-flying-tomato`** integrates Bitcoin Core natively into that Flying Tomato ecosystem — **without forking the Bitcoin ledger and without creating a double-issued altcoin**. There is only **one Bitcoin UTXO set**, zero chainsplits, and full reverse compatibility with legacy (`1...`), P2SH (`3...`), SegWit v0 (`bc1q...`), and Taproot (`bc1p...`) addresses, augmented with opt-in post-quantum cryptographic wrapping and zero-IP-leakage garlic networking.

- **Technical White Paper (PDF):** [`whitepaper/flying-tomato-whitepaper.pdf`](whitepaper/flying-tomato-whitepaper.pdf)
- **Author & License:** Copyright (c) 2026 **Hastiin Hóyą́** — All Flying Tomato additions and cryptographic wrappers are governed by the [Modified Conditional MIT License](LICENSE); original upstream Bitcoin Core source code retains its original MIT license in [COPYING](COPYING).
- **Legacy UTXO Inviolability & Anti-Seizure Covenant (Condition 5 of [`LICENSE`](LICENSE)):** Every post-quantum feature in `bitcoin-flying-tomato` is **strictly opt-in and user-controlled**. Under Condition 5 of [`LICENSE`](LICENSE), no person, entity, fork, validator, miner, or protocol is permitted to use this cryptographic wrapping, methodology, or codebase to lay claim to, seize, freeze, confiscate, burn, invalidate, eliminate, or remove any dormant Bitcoin amount in any legacy address whatsoever — expressly including any attempt to freeze or confiscate holdings attributed to **Satoshi Nakamoto**. Heuristic mining-nonce clustering patterns (such as the so-called *"Patoshi pattern"*) are **not** undisputed empirical scientific proof of identity, ownership, or possession; there exists **no death certificate** and no proof Satoshi Nakamoto is deceased; and presumed post-mortem seizure of dormant Bitcoin is unethical, unlawful, and strictly unsupported by this software.

---

## Macro-Level System & Cryptographic Architecture (TikZ Schematic)

*Rendered directly from the standalone LaTeX/TikZ source in [`doc/bitcoin-flying-tomato-macro-architecture.tex`](doc/bitcoin-flying-tomato-macro-architecture.tex).*

![Bitcoin Flying Tomato v0.01 Macro-Level System & Cryptographic Architecture](doc/bitcoin-flying-tomato-macro-architecture.png)

---

## Deep Dive: How Every Subsystem Works

### 1. 32-Byte Master Seed & 5-Layer Sub-Nested Key Tree ([`src/crypto/pq/`](src/crypto/pq))
All post-quantum and classical primitives are implemented in **zero-dependency, self-contained C++20** (no OpenSSL consensus dependency) and byte-for-byte KAT-verified against `@noble/post-quantum@0.7.1` and `flying-tomato-full-node`:

1. **Master Seed & Domain Separation:** From a single 32-byte master seed (returned to the user by `derivepq2matoaddress` and immediately cleansed from stack memory via `memory_cleanse()`), HKDF-SHA256 derives:
   - Classical `secp256k1` signing key $sk_{\text{btc}} \rightarrow$ BIP-340 x-only pubkey $P_{\text{btc}}$
   - Flying Tomato `Ed25519` identity key $sk_{\text{ed}} \rightarrow pk_{\text{ed}} \rightarrow \texttt{childHash} = \text{SHA-512}(\text{"flying-tomato/user/v1\textbackslash 0"} \parallel pk_{\text{ed}})$
   - Per-output **FIPS 205 `SLH-DSA-SHA2-128f`** hash-based post-quantum signing keypair (`pk_slh` 32 B, `sk_slh` 64 B, `sig_slh` 17,088 B)
   - **FIPS 203 `ML-KEM-768`** lattice encapsulation keypair (`ek_kem` 1,184 B, `dk_kem` 2,400 B) committed via $H_{\text{kem}} = \text{SHA-256}(\text{"2mato/L1-ml-kem-768/v1\textbackslash 0"} \parallel ek_{\text{kem}})$
   - Per-output blinding tweak `tweak_out` and blinded identity `childBlind` (so the raw `childHash` never touches the public blockchain)
   - Immutable Layer-0 anchor $L_0 = \text{SHA-256}(\text{"2mato/L0-network/v1\textbackslash 0"} \parallel \texttt{PCH\_HEADER} \parallel \texttt{MERKLE\_GENESIS\_ROOT})$ bound to the `05/Dec/2026` Genesis Merkle root.

### 2. Dual-Mode Single-BTC Post-Quantum Bridge (Zero Fork, Zero Double Issuance)
There is **only one Bitcoin** — never a second or parallel coin. Calling `derivepq2matoaddress` produces **both** modes from the same 5-layer constituent tree:

| Mode | Address Format | Consensus Compatibility | Spend Mechanism |
| :--- | :--- | :--- | :--- |
| **Mode B (Mainnet-Safe Today)** | `bc1p...` / `tb1p...` / `bcrt1p...` (`OP_1 <32B>`) | **100% Compatible with Live Clearnet Bitcoin Mainnet Today (Zero Chainsplit)** | Tweaks $P_{\text{btc}}$ via `XOnlyPubKey::CreateTapTweak(&H_pq_commit)` where $H_{\text{pq\_commit}}$ commits to all PQ constituents (excluding $P'_{\text{btc}}$ to prevent BIP-341 sighash circularity). Any stock Bitcoin wallet can send BTC to this address today. Spending signs the BIP-341 no-annex sighash with **SLH-DSA-SHA2-128f**, packs the `17,318 B` annex `0x50 \|\| "2MTO" \|\| 0x01 \|\| opening(224B) \|\| sig_slh(17,088B)` (permitted by [`IsWitnessStandard()`](src/policy/policy.cpp) while arbitrary annexes remain rejected), and signs the BIP-341 with-annex sighash with BIP-340 Schnorr. Passes stock Bitcoin Taproot consensus AND Flying Tomato PQ verification simultaneously. |
| **Mode A (Native SegWit v2)** | `2mato1z...` / `t2mato1z...` / `r2mato1z...` + stock-wallet Bech32m alias `bc1z...` / `bcrt1z...` (`OP_2 <32B>`) | Enforced in consensus on `regtest`, `signet`, and `testnet`; **gated off on live mainnet** until soft-fork activation (`validation.cpp` & `interpreter.cpp`) | 32-byte 5-layer sub-nested witness program $W_{\text{2mato}}$. Spending supplies the exact 3-item witness stack `[sig_schnorr (64..65B), sig_slh (17,088B), opening (224B)]` verified inside `VerifyWitnessProgram()` (`SCRIPT_VERIFY_PQ2MATO`, `16` witness sigops, `'Q'` PQ signature cache). |

### 3. Embedded Headless C++20 Flying Tomato Full Node ([`src/tomato/`](src/tomato))
No external Tomato daemon and no Node.js process are required. `bitcoind` runs a complete headless C++20 Flying Tomato Full Node inside `node::NodeContext`:
- **Byte-Identical C++20 Cryptographic Core ([`crypto_ext.{h,cpp}`](src/tomato/crypto_ext.h)):** Constant-time NIST SP 800-38D AES-256-GCM built atop Bitcoin Core's `ctaes`, AES-256-CTR, RFC 5869 HKDF-SHA512, RFC-4880 CRC-24, recursive sorted-key `CanonJson`, `NodeChildOf`, `DeriveBridgeKemFromEdSecret`, `DeriveRoundLaneTags`, and `SealGarlicLayer`/`PeelGarlicLayer` — every vector verified byte-for-byte against `flying-tomato-full-node`.
- **Persistent Identity & Federated FCFS DINS DAG ([`fullnode.{h,cpp}`](src/tomato/fullnode.h)):** Persists owner-only (`0600`) `node_identity.dat`, anchors the node's `.tomato` hostname to the `05/Dec/2026` Genesis floor, binds real `<154-b32>.dins.tomato` (`NET_DINS`, BIP-155 `0x07`, 96 bytes) directly into `getnetworkinfo.localaddresses`, and guarantees **`getnetworkinfo.networks[dins].proxy == ""`** (never leaking `127.0.0.1:7656` as a public DINS address).
- **OS-Aware `.tomato` Browser Guidance:** Standard clearnet browsers cannot resolve `.tomato` addresses; `getdinsinfo` detects the host OS (`linux`, `macos`, `windows`) and provides direct links to the matching native Flying Tomato Browser.

### 4. Hybrid Post-Quantum P2P Transport (`v2-pq-tomato`)
- [`src/bip324.{h,cpp}`](src/bip324.h) and [`src/net.{h,cpp}`](src/net.cpp) upgrade BIP-324 v2 transport to **`v2-pq-tomato`**: combining `EllSwift(secp256k1) + X25519 + FIPS 203 ML-KEM-768` via backwards-compatible `TMPQ\x01` `VERSION` payloads, advertising `NODE_TOMATO_PQ`, `NODE_DINS`, and `NODE_DINS_SWARM`.
- Peers without PQ support downgrade gracefully to stock BIP-324 v2 with **zero extra round-trips**.

### 5. Hidden `0xeadd` MINER Disposition & RS(4,2) 512-Byte Garlic Data Swarms
- **Hidden Local-Only WFQ Disposition:** Every embedded Bitcoin Flying Tomato node defaults to hidden local-only disposition **`0xeadd` (`MINER`, 4× `LEDGER` priority)**. The code `0xeadd` is **never published in logs, public RPC responses, or plaintext wire packets**.
- **Rotating 16-Bit PRF Lane Masking & Cover Traffic:** Outbound cells are framed to `514 B` (`NetMsgType::DINSSWARM`) where the 2-byte lane header is derived per `(peer_session_id, epoch, round)` via `DeriveRoundLaneTags` (exact parity with `flying-tomato-full-node/distributed.mjs`), interleaved with constant-rate Class-5 cover chaff.
- **Reed-Solomon RS(4,2) over $GF(2^8)$ ([`src/dins.{h,cpp}`](src/dins.h)):** Every `CMPCTBLOCK`, `HEADERS`, `TX`, and `BLOCKTXN` sent to `NODE_DINS_SWARM` peers is striped into 4 data + 2 parity 512-byte cells (using exact `swarm.mjs` Vandermonde rows `{0x02,0x04,0x08,0x10}` and `{0x04,0x10,0x40,0x1d}`), recovering intact from any 2 dropped shards and self-healing 1 Byzantine-poisoned shard via SHA-256 piece verification.
- **Live AND Solo/Virtual Mining Coverage:** Both live P2P block propagation (`net_processing.cpp` `PushMessage`/`ProcessMessage`/`NewPoWValidBlock`) and solo/virtual/regtest mining (`generatetoaddress`, `generatetodescriptor`, `generateblock`, `submitblock`, `submitheader` in [`src/rpc/mining.cpp`](src/rpc/mining.cpp)) route every mined block through the `0xeadd` MINER RS(4,2) swarm lane and expose real-time counters in `getmininginfo.dins` and `getdinsinfo.swarm`.

### 6. Mandatory Fail-Closed Exit VPN Egress ([`src/tomato/exit_vpn.{h,cpp}`](src/tomato/exit_vpn.h))
Because there are no external clearnet Bitcoin relays trusted to see your home IP, whenever `-dins=1` is enabled, **all outbound clearnet Bitcoin egress FAILS CLOSED** (`src/netbase.cpp:ConnectDirectly()` hard-refuses every non-loopback socket) until a verified Exit VPN is active:
- **15 API + Key-Enabling VPN Providers:** Mullvad, IVPN, AirVPN, Proton VPN, Windscribe, Private Internet Access (PIA), AzireVPN, Mozilla VPN, NordVPN, Surfshark, OVPN, Cloudflare WARP, Tailscale Exit Node, Hide.me, and Njalla — plus sanitized custom WireGuard/OpenVPN (RCE directives `PreUp`/`PostUp`/`PreDown`/`PostDown`/`script-security`/`up`/`down`/`plugin` strictly rejected) and opt-in University of Tsukuba VPN Gate (requires explicit 3-month academic log acknowledgment).
- **RAM-Only Secrets & 2-Second Watchdog:** API keys/tokens are stored exclusively in cleansed RAM (never written to disk). A 2-second `CScheduler` watchdog probes the configured TUN/WireGuard interface (`wg0`/`tun0`), immediately trips the fail-closed kill-switch if the tunnel drops, and broadcasts a signed `ft-public-exit-lsa-v1` `EXIT-REVOKE` when operating in PUBLIC mode.
- **Mandatory Public Relay Risk Notice (CLI, RPC & Qt GUI):** Choosing `PUBLIC` mode shares your VPN exit bandwidth across the Flying Tomato Data Swarm. To prevent accidental exposure, PUBLIC mode is **refused** unless explicitly confirmed:
  - Interactive CLI script [`contrib/tomato-exitvpn-setup.sh`](contrib/tomato-exitvpn-setup.sh) masks VPN key entry (`read -r -s`) and requires typing `I UNDERSTAND` after displaying the full risk notice;
  - `configureexitvpn` RPC rejects `public` unless `public_relay_risk_ack=true`;
  - Qt Settings -> Network ([`src/qt/forms/optionsdialog.ui`](src/qt/forms/optionsdialog.ui)) provides a password-masked VPN key field and an initially **unchecked** Public Exit Relay risk acknowledgment checkbox.

### 7. Sovereign `btc.rpc.bridge.tomato` Integration
All 4 companion Flying Tomato node/app repositories (`flying-tomato-full-node`, `flying-tomato-full-node-mac`, `flying-tomato-full-node-windows`, `flying-tomato-android`) route `btc.rpc.bridge.tomato` over `X25519 + ML-KEM-768` garlic tunneling directly to your local `bitcoin-flying-tomato` RPC daemon on loopback (`btc_local`, zero third-party clearnet RPC needed).

---

## Pre-Deployment Mandatory \$5.00 USD Micro-Test Procedure

Before sending or receiving any meaningful Bitcoin amount:
1. **Back up your 32-byte `seed_hex` (and/or wallet descriptor) offline** and verify that re-running `derivepq2matoaddress "<seed_hex>" 0` reproduces the exact same `mainnet_safe_p2tr_address` (`bc1p...`) and `address` (`2mato1z...`).
2. **Verify your Mandatory Exit VPN & kill-switch** (`getexitvpninfo`, `getexitkillswitch wg0`) and confirm `getnetworkinfo` shows `"proxy": ""` under `"dins"` with zero unintended clearnet leaks.
3. **Send \$5.00 USD or less** into your Mode B (`bc1p...`) address and confirm receipt on-chain.
4. **Spend that exact \$5.00 USD or less output back out** to confirm end-to-end signing, broadcast over your verified Exit VPN, and confirmation before ever depositing larger sums.

---

## Build & Quick Start

### Compile (`bitcoind` + `bitcoin-cli`)
```bash
cmake -B build -G Ninja -DENABLE_WALLET=ON -DBUILD_GUI=OFF -DBUILD_TESTS=ON
cmake --build build --target bitcoind bitcoin-cli -j$(nproc)
```

### Run Embedded Headless Flying Tomato Node + `0xeadd` Mining Swarm
```bash
./build/bin/bitcoind -dins=1 -dinsswarm=1 -dinsnode=my-bitcoin.tomato -daemon
```

### Interactive CLI Exit VPN Key Setup (Masked Key Prompt + Public Risk Notice)
```bash
./contrib/tomato-exitvpn-setup.sh
```

### Key CLI Flags & RPC Commands
- **CLI Flags:** `-dins=1`, `-dinsonly=1`, `-dinsnode=<host.tomato>`, `-dinsswarm=1`, `-dinswfq=<miner|active|passive>`, `-exitvpn=<provider>`, `-exitvpnmode=<private|public>`, `-exitvpniface=<wg0|tun0>`, `-exitvpnfailover=1`, `-exitvpn-public-ack=1`, `-exitvpn-vpngate-ack=1`.
- **RPC Commands:**
  ```bash
  bitcoin-cli getdinsinfo
  bitcoin-cli resolvedins my-bitcoin.tomato
  bitcoin-cli derivepq2matoaddress
  bitcoin-cli getexitvpninfo
  bitcoin-cli configureexitvpn mullvad private wg0 "<api-key-in-ram>" false
  bitcoin-cli getexitkillswitch wg0
  bitcoin-cli getmininginfo
  ```

---

## Verification & Byte-Identical Audit Status (`v0.01`)

- **Compiler Build:** `bitcoind` + `bitcoin-cli` compiled cleanly under C++20 (`0` errors, `0` warnings).
- **Boost Test Suites (7/7 Passed — `*** No errors detected`):** `pq_flying_tomato_tests` (Phases 1–5 including byte-identical C++20 ↔ JS KATs for `AES-256-GCM`, `HKDF-SHA512`, `nodeChildOf`, `deriveBridgeKemFromEdSecret`, `DeriveRoundLaneTags`, `CanonJson`, `SignPublicExitLsa`/`VerifyPublicExitLsa`, `RS(4,2)`, `ML-KEM-768`, `SLH-DSA-SHA2-128f`, `X25519`, `Ed25519`, Mode B P2TR+Annex spend, and fail-closed Exit VPN tests), `bip324_tests`, `key_io_tests`, `net_tests`, `netbase_tests`, `script_standard_tests`, and `versionbits_tests`.
- **Live E2E (`bitcoind -regtest -dins=1 -dinsswarm=1`):** Verified `dins.proxy == ""`, `<154-b32>.dins.tomato` in `localaddresses`, `resolvedins`, `configureexitvpn` risk-notice refusal/acceptance, `getexitkillswitch`, Dual-Mode `bcrt1p...`/`r2mato1z...`/`bcrt1z...` derivation & `validateaddress`, and solo `generatetoaddress` routing through `0xeadd` RS(4,2) swarm (`blocks_mined_striped: 1`, `wfq_ledger_cells_drained: 6`, `disposition_hidden_on_wire: true`).

---

## The Flying Tomato Ecosystem (All 8 `v0.01` Repositories)

| Repository | Platform / Role |
| :--- | :--- |
| [`mickpister/bitcoin-flying-tomato`](https://github.com/mickpister/bitcoin-flying-tomato) | **This repo** — Quantum-resistant Bitcoin full node (`bc1p...` PQ annex + `2mato1z...`) with embedded headless C++20 Flying Tomato node |
| [`mickpister/flying-tomato-full-node`](https://github.com/mickpister/flying-tomato-full-node) | Linux Full Node + 14-workspace encrypted GUI (`--headless` server mode) + `btc.rpc.bridge.tomato` sovereign bridge |
| [`mickpister/flying-tomato-full-node-mac`](https://github.com/mickpister/flying-tomato-full-node-mac) | Native macOS Full Node + Swift WKWebView encrypted GUI (`--headless` mode) |
| [`mickpister/flying-tomato-full-node-windows`](https://github.com/mickpister/flying-tomato-full-node-windows) | Native Windows Full Node + WebView2 encrypted GUI (`-Headless` mode) |
| [`mickpister/flying-tomato-android`](https://github.com/mickpister/flying-tomato-android) | Resilient Offline-Capable P2P Android App (VoDINS, PQ wallet, DINS bridge, Uniswap v3) |
| [`mickpister/flying-tomato-linux-browser`](https://github.com/mickpister/flying-tomato-linux-browser) | Native Linux `.tomato` DINS & Zero-Knowledge Gopher Search Browser |
| [`mickpister/flying-tomato-mac-browser`](https://github.com/mickpister/flying-tomato-mac-browser) | Native macOS `.tomato` DINS & Zero-Knowledge Gopher Search Browser |
| [`mickpister/flying-tomato-windows-browser`](https://github.com/mickpister/flying-tomato-windows-browser) | Native Windows `.tomato` DINS & Zero-Knowledge Gopher Search Browser |

---

## Search Keywords & Topics

`bitcoin` · `bitcoin-core` · `post-quantum-bitcoin` · `quantum-resistant-bitcoin` · `flying-tomato-network` · `2mato-address` · `ml-kem-768` · `slh-dsa-sha2-128f` · `fips-203` · `fips-205` · `bip324-post-quantum` · `taproot-pq-annex` · `segwit-v2` · `dins` · `decentralized-identity-naming-system` · `garlic-routing` · `tor-alternative` · `tor-replacement` · `i2p-garlic-router` · `zero-knowledge-networking` · `reed-solomon-swarm` · `data-swarm` · `wfq-mining-disposition` · `fail-closed-exit-vpn` · `wireguard-kill-switch` · `nftables-kill-switch` · `privacy-bitcoin-node` · `sovereign-btc-rpc-bridge` · `censorship-resistant-bitcoin` · `vodins`
