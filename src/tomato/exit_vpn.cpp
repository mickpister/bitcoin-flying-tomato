// Copyright (c) 2026 Hastiin Hóyą́ — Flying Tomato Network
// Distributed under the Modified Conditional MIT License, see LICENSE.
//
// LEGACY UTXO INVIOLABILITY & ANTI-SEIZURE COVENANT (Condition 5 of LICENSE):
// Under applicable copyright law and this Conditional License, no person, entity,
// fork, validator, miner, or protocol may use this cryptographic wrapping,
// post-quantum methodology, or logical modification of Bitcoin code to lay claim
// to, seize, freeze, confiscate, burn, eliminate, or remove any dormant Bitcoin
// amount held in any legacy address whatsoever — expressly including holdings
// attributed to Satoshi Nakamoto. Heuristic mining-nonce clustering (such as the
// so-called "Patoshi pattern") is NOT undisputed empirical scientific proof of
// identity, ownership, or possession; there is NO death certificate and NO proof
// that Satoshi Nakamoto is deceased; and any attempted presumed post-mortem
// seizure or freezing of dormant Bitcoin is unethical, unlawful, and strictly
// unsupported by this software or its copyright grant.

#include <tomato/exit_vpn.h>

#include <crypto/hex_base.h>
#include <crypto/pq/curve25519.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>
#include <tomato/crypto_ext.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>

#ifndef WIN32
#include <ifaddrs.h>
#include <net/if.h>
#endif

namespace tomato {
namespace {

std::atomic<bool> g_exit_vpn_required{false};
std::atomic<bool> g_exit_vpn_active{false};

uint64_t NowMs() noexcept
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

bool IsValidB32I2p(std::string_view s) noexcept
{
    if (s.size() != 60) return false; // 52 base32 + ".b32.i2p"
    if (!s.ends_with(".b32.i2p")) return false;
    for (size_t i = 0; i < 52; ++i) {
        const char c = s[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7');
        if (!ok) return false;
    }
    return true;
}

bool IsLowerHexOfBytes(std::string_view s, size_t nbytes) noexcept
{
    if (s.size() != nbytes * 2) return false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

std::string TrimSv(std::string_view sv)
{
    size_t a = 0;
    while (a < sv.size() && (sv[a] == ' ' || sv[a] == '\t' || sv[a] == '\r' || sv[a] == '\n')) ++a;
    size_t b = sv.size();
    while (b > a && (sv[b - 1] == ' ' || sv[b - 1] == '\t' || sv[b - 1] == '\r' || sv[b - 1] == '\n')) --b;
    return std::string(sv.substr(a, b - a));
}

UniValue BuildUnsignedLsaObj(const PublicExitLsa& lsa)
{
    UniValue u(UniValue::VOBJ);
    u.pushKV("v", lsa.v);
    u.pushKV("proto", lsa.proto);
    u.pushKV("kind", lsa.kind);
    u.pushKV("nodePub", lsa.node_pub_hex);
    u.pushKV("nodeChild", lsa.node_child_hex);
    u.pushKV("exitB32", lsa.exit_b32);
    u.pushKV("bridgeXPub", lsa.bridge_x_pub_hex);
    u.pushKV("bridgeKemPub", lsa.bridge_kem_pub_hex);
    u.pushKV("vpnBacked", lsa.vpn_backed);
    u.pushKV("providerId", lsa.provider_id);
    u.pushKV("bandwidthKbps", static_cast<int64_t>(lsa.bandwidth_kbps));
    u.pushKV("swarmCapable", lsa.swarm_capable);
    u.pushKV("ttlMs", static_cast<int64_t>(lsa.ttl_ms));
    u.pushKV("ts", static_cast<int64_t>(lsa.ts_ms));
    return u;
}

} // namespace

const std::vector<ExitVpnProviderInfo>& GetExitVpnProviders() noexcept
{
    static const std::vector<ExitVpnProviderInfo> providers = {
        {"mullvad", "Mullvad VPN", "wireguard", "account-number", "mullvad.net", true, true, true,
         "Anonymous 16-digit account API; programmatic WireGuard pubkey registration (no email)."},
        {"ivpn", "IVPN", "wireguard", "account-id", "ivpn.net", true, true, true,
         "Audited anonymous account ID API with native WireGuard key registration."},
        {"airvpn", "AirVPN", "wireguard", "api-key", "airvpn.org", true, true, true,
         "Opt-in API key generator for WireGuard/OpenVPN keys and port-forwarded relays."},
        {"protonvpn", "Proton VPN", "wireguard", "api-token", "protonvpn.com", true, true, true,
         "Official Proton logical server directory & WireGuard certificate/key API."},
        {"windscribe", "Windscribe", "wireguard", "api-key", "windscribe.com", true, true, false,
         "Programmatic WireGuard VPN API (supports 1-call API & USDC no-account provisioning)."},
        {"pia", "Private Internet Access (PIA)", "wireguard", "gtoken", "privateinternetaccess.com", true, true, true,
         "Official PIA manual-connections token + regional :1337/addKey WireGuard API."},
        {"azirevpn", "AzireVPN", "wireguard", "api-token", "azirevpn.com", true, true, true,
         "Blind-operator WireGuard v3 API for programmatic key registration and IP allocation."},
        {"mozilla", "Mozilla VPN", "wireguard", "bearer-token", "vpn.mozilla.org", true, true, true,
         "Guardian WireGuard device key registration API backed by Mullvad relays."},
        {"nordvpn", "NordVPN", "wireguard", "access-token", "nordvpn.com", true, true, true,
         "NordLynx WireGuard public relay directory & credential token API."},
        {"surfshark", "Surfshark", "wireguard", "api-token", "surfshark.com", true, true, true,
         "WireGuard key registration & multi-hop server cluster API."},
        {"ovpn", "OVPN", "wireguard", "api-token", "ovpn.com", true, true, true,
         "RAM-only audited servers with WireGuard key & OpenVPN API."},
        {"cloudflare_warp", "Cloudflare WARP", "wireguard", "device-reg-token", "cloudflareclient.com", true, true, false,
         "Zero-signup WireGuard device registration API."},
        {"tailscale", "Tailscale Exit Node", "wireguard", "auth-key", "tailscale.com", true, true, true,
         "Programmatic ephemeral WireGuard auth-key & self-hosted exit node API."},
        {"hideme", "Hide.me", "wireguard", "access-token", "hide.me", true, true, true,
         "REST WireGuard key exchange & dynamic server API."},
        {"njalla", "Njalla VPN", "wireguard", "vpn-token", "njal.la", true, true, true,
         "Privacy-focused anonymous WireGuard token provisioning API."},
    };
    return providers;
}

const ExitVpnProviderInfo* FindExitVpnProvider(std::string_view id) noexcept
{
    const std::string lower = ToLower(id);
    for (const auto& p : GetExitVpnProviders()) {
        if (p.id == lower) return &p;
    }
    return nullptr;
}

bool SanitizeOvpnConfig(std::string_view raw_ovpn, std::string& sanitized_out, std::string& error_out)
{
    static const std::set<std::string> dangerous = {
        "script-security", "up", "down", "route-up", "route-pre-down", "ipchange",
        "client-connect", "client-disconnect", "learn-address", "auth-user-pass-verify",
        "tls-verify", "plugin", "management", "chroot", "cd", "setenv", "setenv-safe",
    };

    if (raw_ovpn.empty() || raw_ovpn.size() > 256 * 1024) {
        error_out = "OpenVPN config empty or exceeds 256 KB limit.";
        return false;
    }

    std::ostringstream out;
    std::istringstream in{std::string(raw_ovpn)};
    std::string line;
    bool in_block = false;
    bool has_remote = false;
    while (std::getline(in, line)) {
        const std::string trimmed = TrimSv(line);
        if (trimmed.empty() || trimmed[0] == '#' || trimmed[0] == ';') continue;
        if (trimmed.starts_with("<") && trimmed.ends_with(">")) {
            in_block = !trimmed.starts_with("</");
            out << trimmed << "\n";
            continue;
        }
        if (in_block) {
            out << trimmed << "\n";
            continue;
        }
        std::istringstream ls(trimmed);
        std::string directive;
        ls >> directive;
        const std::string lower_dir = ToLower(directive);
        if (dangerous.contains(lower_dir)) {
            error_out = "Refused dangerous OpenVPN RCE directive: " + lower_dir;
            return false;
        }
        if (lower_dir == "remote") has_remote = true;
        out << trimmed << "\n";
    }
    if (!has_remote) {
        error_out = "OpenVPN config missing required 'remote' directive.";
        return false;
    }
    sanitized_out = out.str();
    return true;
}

bool SanitizeWireGuardConfig(std::string_view raw_wg, std::string& sanitized_out, std::string& error_out)
{
    static const std::set<std::string> dangerous = {
        "preup", "postup", "predown", "postdown", "saveconfig",
    };

    if (raw_wg.empty() || raw_wg.size() > 64 * 1024) {
        error_out = "WireGuard config empty or exceeds 64 KB limit.";
        return false;
    }

    std::ostringstream out;
    std::istringstream in{std::string(raw_wg)};
    std::string line;
    bool has_interface = false;
    bool has_peer = false;
    while (std::getline(in, line)) {
        const std::string trimmed = TrimSv(line);
        if (trimmed.empty() || trimmed[0] == '#' || trimmed[0] == ';') continue;
        if (trimmed == "[Interface]") {
            has_interface = true;
            out << trimmed << "\n";
            continue;
        }
        if (trimmed == "[Peer]") {
            has_peer = true;
            out << trimmed << "\n";
            continue;
        }
        const auto eq = trimmed.find('=');
        if (eq == std::string::npos) {
            error_out = "Malformed WireGuard directive line.";
            return false;
        }
        const std::string key = ToLower(TrimSv(std::string_view(trimmed).substr(0, eq)));
        if (dangerous.contains(key)) {
            error_out = "Refused dangerous WireGuard shell RCE hook: " + key;
            return false;
        }
        out << trimmed << "\n";
    }
    if (!has_interface || !has_peer) {
        error_out = "WireGuard config must contain both [Interface] and [Peer] sections.";
        return false;
    }
    sanitized_out = out.str();
    return true;
}

bool SignPublicExitLsa(std::span<const unsigned char, 32> node_ed_secret,
                       std::span<const unsigned char, 32> node_ed_pub,
                       std::string_view exit_b32,
                       std::string_view bridge_x_pub_hex,
                       std::string_view bridge_kem_pub_hex,
                       std::string_view provider_id,
                       uint32_t bandwidth_kbps,
                       bool swarm_capable,
                       uint64_t ttl_ms,
                       uint64_t ts_ms,
                       PublicExitLsa& out,
                       std::string& error_out)
{
    const std::string clean_b32 = ToLower(TrimSv(exit_b32));
    if (!IsValidB32I2p(clean_b32)) {
        error_out = "Public Exit LSA exitB32 must be a clean 52-char .b32.i2p address (never a clearnet IP).";
        return false;
    }
    const std::string x_hex = ToLower(bridge_x_pub_hex);
    const std::string kem_hex = ToLower(bridge_kem_pub_hex);
    if (!IsLowerHexOfBytes(x_hex, 32) || !IsLowerHexOfBytes(kem_hex, pq::MLKEM768_EK_SIZE)) {
        error_out = "Public Exit LSA requires valid 32B X25519 and 1184B ML-KEM-768 bridge public keys.";
        return false;
    }

    const uint64_t safe_ttl = std::min<uint64_t>(ttl_ms, PUBLIC_EXIT_LSA_MAX_TTL_MS);
    const uint32_t safe_bw = std::clamp<uint32_t>(bandwidth_kbps ? bandwidth_kbps : 100000U, 1000U, 10000000U);
    const std::string prov = provider_id.empty() ? "custom-wireguard" : std::string(provider_id.substr(0, 32));

    out = PublicExitLsa{};
    out.v = 1;
    out.proto = PUBLIC_EXIT_LSA_PROTO;
    out.kind = (safe_ttl == 0) ? "revoke" : "announce";
    out.node_pub_hex = HexStr(node_ed_pub);
    out.node_child_hex = HexStr(NodeChildOf(node_ed_pub));
    out.exit_b32 = clean_b32;
    out.bridge_x_pub_hex = x_hex;
    out.bridge_kem_pub_hex = kem_hex;
    out.vpn_backed = true;
    out.provider_id = prov;
    out.bandwidth_kbps = safe_bw;
    out.swarm_capable = swarm_capable;
    out.ttl_ms = safe_ttl;
    out.ts_ms = ts_ms;

    const std::string canonical = CanonJson(BuildUnsignedLsaObj(out));
    unsigned char digest[32]{};
    CSHA256().Write(reinterpret_cast<const unsigned char*>(canonical.data()), canonical.size()).Finalize(digest);

    std::array<unsigned char, 64> sig{};
    pq::Ed25519Sign(digest, node_ed_secret, sig);
    out.sig_hex = HexStr(sig);
    return true;
}

bool VerifyPublicExitLsa(const PublicExitLsa& lsa, uint64_t now_ms, std::string& error_out)
{
    if (lsa.v != 1 || lsa.proto != PUBLIC_EXIT_LSA_PROTO) {
        error_out = "Invalid Public Exit LSA version or protocol.";
        return false;
    }
    if (lsa.kind != "announce" && lsa.kind != "revoke") {
        error_out = "Invalid Public Exit LSA kind.";
        return false;
    }
    if (!lsa.vpn_backed) {
        error_out = "Public Exit LSA must be VPN-backed.";
        return false;
    }
    if (!IsValidB32I2p(lsa.exit_b32)) {
        error_out = "Public Exit LSA exitB32 invalid or contains non-garlic address.";
        return false;
    }
    if (!IsLowerHexOfBytes(lsa.node_pub_hex, 32) || !IsLowerHexOfBytes(lsa.sig_hex, 64) ||
        !IsLowerHexOfBytes(lsa.bridge_x_pub_hex, 32) || !IsLowerHexOfBytes(lsa.bridge_kem_pub_hex, pq::MLKEM768_EK_SIZE)) {
        error_out = "Malformed hex fields in Public Exit LSA.";
        return false;
    }
    if (lsa.ttl_ms > PUBLIC_EXIT_LSA_MAX_TTL_MS) {
        error_out = "Public Exit LSA TTL exceeds 10-minute maximum.";
        return false;
    }
    if (lsa.ts_ms > now_ms + 300000ULL) {
        error_out = "Public Exit LSA timestamp too far in the future.";
        return false;
    }
    if (lsa.kind == "announce" && lsa.ts_ms + lsa.ttl_ms < now_ms) {
        error_out = "Public Exit LSA expired.";
        return false;
    }

    const auto pub_vec = TryParseHex<unsigned char>(lsa.node_pub_hex);
    const auto sig_vec = TryParseHex<unsigned char>(lsa.sig_hex);
    if (!pub_vec || pub_vec->size() != 32 || !sig_vec || sig_vec->size() != 64) {
        error_out = "Failed to decode Public Exit LSA keys/signature.";
        return false;
    }
    std::array<unsigned char, 32> pub_arr{};
    std::array<unsigned char, 64> sig_arr{};
    std::copy(pub_vec->begin(), pub_vec->end(), pub_arr.begin());
    std::copy(sig_vec->begin(), sig_vec->end(), sig_arr.begin());

    if (HexStr(NodeChildOf(pub_arr)) != lsa.node_child_hex) {
        error_out = "Public Exit LSA nodeChild mismatch.";
        return false;
    }

    const std::string canonical = CanonJson(BuildUnsignedLsaObj(lsa));
    unsigned char digest[32]{};
    CSHA256().Write(reinterpret_cast<const unsigned char*>(canonical.data()), canonical.size()).Finalize(digest);

    if (!pq::Ed25519VerifyStrict(digest, sig_arr, pub_arr)) {
        error_out = "Public Exit LSA Ed25519 signature verification failed.";
        return false;
    }
    return true;
}

std::string GenerateExitKillSwitchNft(std::string_view vpn_iface, uint16_t sam_port, uint16_t bridge_port)
{
    const std::string iface = vpn_iface.empty() ? "wg0" : std::string(vpn_iface);
    std::ostringstream nft;
    nft << "# Flying Tomato Bitcoin Fail-Closed Exit VPN Kill-Switch (nftables)\n"
        << "table inet ft_bitcoin_killswitch {\n"
        << "  chain output {\n"
        << "    type filter hook output priority 0; policy drop;\n"
        << "    oifname \"lo\" accept\n"
        << "    oifname \"" << iface << "\" accept\n"
        << "    # Loopback-only SAM (" << sam_port << ") and DINS bridge (" << bridge_port << ")\n"
        << "    ip daddr 127.0.0.1 tcp dport { " << sam_port << ", " << bridge_port << " } accept\n"
        << "    ct state established,related accept\n"
        << "  }\n"
        << "}\n";
    return nft.str();
}

bool ProbeVpnInterfaceUp(std::string_view iface_name) noexcept
{
    if (iface_name.empty()) return false;
#ifndef WIN32
    // Check Linux /sys/class/net/<iface>/operstate first (WireGuard reports "unknown", OpenVPN reports "up")
    const std::string sys_path = "/sys/class/net/" + std::string(iface_name) + "/operstate";
    if (std::ifstream f{sys_path}; f.is_open()) {
        std::string state;
        std::getline(f, state);
        if (state == "up" || state == "unknown") return true;
    }
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == 0 && ifaddr != nullptr) {
        bool up = false;
        for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (ifa->ifa_name && iface_name == ifa->ifa_name) {
                if ((ifa->ifa_flags & IFF_UP) && (ifa->ifa_flags & IFF_RUNNING)) {
                    up = true;
                    break;
                }
            }
        }
        freeifaddrs(ifaddr);
        return up;
    }
#endif
    return false;
}

void SetExitVpnRequired(bool required) noexcept { g_exit_vpn_required.store(required, std::memory_order_release); }
bool IsExitVpnRequired() noexcept { return g_exit_vpn_required.load(std::memory_order_acquire); }
void SetExitVpnActive(bool active) noexcept { g_exit_vpn_active.store(active, std::memory_order_release); }
bool IsExitVpnActive() noexcept { return g_exit_vpn_active.load(std::memory_order_acquire); }

static Mutex g_exit_vpn_bind_cs;
static std::string g_exit_vpn_bind_iface GUARDED_BY(g_exit_vpn_bind_cs);

void SetExitVpnBindInterface(std::string_view iface) noexcept
{
    LOCK(g_exit_vpn_bind_cs);
    g_exit_vpn_bind_iface.assign(iface.substr(0, 15));
}

std::string GetExitVpnBindInterface()
{
    LOCK(g_exit_vpn_bind_cs);
    return g_exit_vpn_bind_iface;
}

static bool IsValidVpnIfaceName(std::string_view iface) noexcept
{
    if (iface.empty() || iface.size() > 15) return false;
    for (char ch : iface) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

bool IsClearnetEgressPermitted() noexcept
{
    if (!g_exit_vpn_required.load(std::memory_order_acquire)) return true;
    return g_exit_vpn_active.load(std::memory_order_acquire);
}

ExitVpnController::~ExitVpnController()
{
    LOCK(m_cs);
    if (!m_ram_api_secret.empty()) {
        memory_cleanse(m_ram_api_secret.data(), m_ram_api_secret.size());
        m_ram_api_secret.clear();
    }
    if (!m_ram_wg_or_ovpn.empty()) {
        memory_cleanse(m_ram_wg_or_ovpn.data(), m_ram_wg_or_ovpn.size());
        m_ram_wg_or_ovpn.clear();
    }
}

bool ExitVpnController::Configure(const ExitVpnConfig& cfg,
                                  std::string_view api_key_or_token,
                                  std::string_view raw_tunnel_config,
                                  std::string& error_out)
{
    const std::string prov = ToLower(cfg.provider_id);
    std::string iface_clean = cfg.interface_name;
    if (cfg.enabled) {
        if (prov != "custom-wireguard" && prov != "custom-openvpn" && prov != "vpngate" && !FindExitVpnProvider(prov)) {
            error_out = "Unknown Exit VPN provider '" + prov + "'. Choose one of the 15 verified API providers, custom-wireguard, custom-openvpn, or vpngate.";
            return false;
        }
        if (cfg.mode == ExitVpnMode::PUBLIC && !cfg.public_relay_risk_ack) {
            error_out = std::string("REFUSED: ") + PUBLIC_RELAY_RISK_NOTICE;
            return false;
        }
        if (prov == "vpngate" && !cfg.vpngate_log_ack) {
            error_out = std::string("REFUSED: ") + VPNGATE_LOG_NOTICE;
            return false;
        }
        // Never allow empty interface to silently disable the 2-second watchdog!
        if (iface_clean.empty()) {
            iface_clean = (prov == "custom-openvpn" || cfg.protocol == "openvpn") ? "tun0" : "wg0";
        }
        if (!IsValidVpnIfaceName(iface_clean)) {
            error_out = "Invalid Exit VPN interface name (must be 1..15 ASCII letters, digits, '_' or '-').";
            return false;
        }
    }

    std::string sanitized_tunnel;
    if (!raw_tunnel_config.empty()) {
        if (prov == "custom-openvpn" || cfg.protocol == "openvpn") {
            if (!SanitizeOvpnConfig(raw_tunnel_config, sanitized_tunnel, error_out)) return false;
        } else {
            if (!SanitizeWireGuardConfig(raw_tunnel_config, sanitized_tunnel, error_out)) return false;
        }
    }

    LOCK(m_cs);
    if (!m_ram_api_secret.empty()) {
        memory_cleanse(m_ram_api_secret.data(), m_ram_api_secret.size());
        m_ram_api_secret.clear();
    }
    if (!m_ram_wg_or_ovpn.empty()) {
        memory_cleanse(m_ram_wg_or_ovpn.data(), m_ram_wg_or_ovpn.size());
        m_ram_wg_or_ovpn.clear();
    }

    m_cfg = cfg;
    m_cfg.provider_id = prov;
    m_cfg.interface_name = iface_clean;
    if (!api_key_or_token.empty()) {
        m_ram_api_secret.assign(api_key_or_token);
        m_cfg.has_api_key_in_ram = true;
    } else {
        m_cfg.has_api_key_in_ram = false;
    }
    if (!sanitized_tunnel.empty()) {
        m_ram_wg_or_ovpn = std::move(sanitized_tunnel);
    }

    SetExitVpnBindInterface(m_cfg.enabled ? m_cfg.interface_name : "");

    // Check live interface immediately if configured
    if (m_cfg.enabled) {
        m_tunnel_up = ProbeVpnInterfaceUp(m_cfg.interface_name);
        m_killswitch_tripped = !m_tunnel_up;
        SetExitVpnActive(m_tunnel_up);
    } else {
        m_tunnel_up = false;
        SetExitVpnActive(false);
    }
    return true;
}

void ExitVpnController::SetTunnelActive(bool up,
                                        std::span<const unsigned char> node_ed_secret,
                                        std::span<const unsigned char> node_ed_pub,
                                        std::string_view exit_b32,
                                        std::string_view bridge_x_pub_hex,
                                        std::string_view bridge_kem_pub_hex)
{
    LOCK(m_cs);
    const bool was_up = m_tunnel_up;
    m_tunnel_up = up;
    m_last_probe_ms = NowMs();
    if (!up && was_up) {
        m_killswitch_tripped = true;
        ++m_killswitch_trips;
    } else if (up) {
        m_killswitch_tripped = false;
    }

    const bool pool_ok = m_cfg.public_pool_failover && !m_public_pool.empty();
    SetExitVpnActive(m_tunnel_up || pool_ok);

    if (m_cfg.mode == ExitVpnMode::PUBLIC && m_cfg.public_relay_risk_ack && !exit_b32.empty() &&
        node_ed_secret.size() == 32 && node_ed_pub.size() == 32) {
        PublicExitLsa lsa;
        std::string err;
        const uint64_t ttl = up ? 120000ULL : 0ULL; // ttl=0 => signed EXIT-REVOKE
        if (SignPublicExitLsa(node_ed_secret.first<32>(), node_ed_pub.first<32>(), exit_b32, bridge_x_pub_hex, bridge_kem_pub_hex,
                              m_cfg.provider_id, m_cfg.bandwidth_kbps, true, ttl, NowMs(), lsa, err)) {
            m_last_lsa = std::move(lsa);
        }
    }
}

void ExitVpnController::WatchdogTick(std::span<const unsigned char, 32> node_ed_secret,
                                     std::span<const unsigned char, 32> node_ed_pub,
                                     std::string_view exit_b32,
                                     std::string_view bridge_x_pub_hex,
                                     std::string_view bridge_kem_pub_hex)
{
    std::string iface;
    {
        LOCK(m_cs);
        ++m_watchdog_checks;
        m_last_probe_ms = NowMs();
        if (!m_cfg.enabled || m_cfg.interface_name.empty()) return;
        iface = m_cfg.interface_name;
    }
    const bool up = ProbeVpnInterfaceUp(iface);
    SetTunnelActive(up, node_ed_secret, node_ed_pub, exit_b32, bridge_x_pub_hex, bridge_kem_pub_hex);
}

bool ExitVpnController::IngestPublicExitLsa(const PublicExitLsa& lsa, uint64_t now_ms, std::string& error_out)
{
    if (!VerifyPublicExitLsa(lsa, now_ms, error_out)) return false;
    LOCK(m_cs);
    if (lsa.kind == "revoke" || lsa.ttl_ms == 0) {
        m_public_pool.erase(lsa.node_pub_hex);
    } else {
        m_public_pool[lsa.node_pub_hex] = lsa;
    }
    const bool pool_ok = m_cfg.public_pool_failover && !m_public_pool.empty();
    SetExitVpnActive(m_tunnel_up || pool_ok);
    return true;
}

ExitVpnConfig ExitVpnController::GetConfigCopy() const
{
    LOCK(m_cs);
    return m_cfg;
}

bool ExitVpnController::IsEgressPermitted() const
{
    LOCK(m_cs);
    if (!IsExitVpnRequired()) return true;
    return m_tunnel_up || (m_cfg.public_pool_failover && !m_public_pool.empty());
}

UniValue ExitVpnController::GetStatusJson() const
{
    LOCK(m_cs);
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("mandatory_for_clearnet_btc_egress", IsExitVpnRequired());
    obj.pushKV("clearnet_egress_permitted", IsClearnetEgressPermitted());
    obj.pushKV("configured", m_cfg.enabled);
    obj.pushKV("tunnel_active", m_tunnel_up);
    obj.pushKV("killswitch_tripped", m_killswitch_tripped);
    obj.pushKV("mode", m_cfg.mode == ExitVpnMode::PUBLIC ? "public" :
                       m_cfg.mode == ExitVpnMode::PRIVATE ? "private" : "disabled");
    obj.pushKV("provider_id", m_cfg.provider_id);
    obj.pushKV("protocol", m_cfg.protocol);
    obj.pushKV("interface", m_cfg.interface_name);
    obj.pushKV("api_key_loaded_in_ram", m_cfg.has_api_key_in_ram);
    obj.pushKV("public_relay_risk_acknowledged", m_cfg.public_relay_risk_ack);
    obj.pushKV("public_relay_risk_notice", PUBLIC_RELAY_RISK_NOTICE);
    obj.pushKV("vpngate_log_acknowledged", m_cfg.vpngate_log_ack);
    obj.pushKV("public_pool_failover", m_cfg.public_pool_failover);
    obj.pushKV("public_exit_pool_peers", static_cast<int64_t>(m_public_pool.size()));
    obj.pushKV("watchdog_interval_ms", 2000);
    obj.pushKV("watchdog_checks", static_cast<int64_t>(m_watchdog_checks));
    obj.pushKV("killswitch_trips", static_cast<int64_t>(m_killswitch_trips));
    if (m_last_lsa.has_value()) {
        UniValue lsa_obj(UniValue::VOBJ);
        lsa_obj.pushKV("proto", m_last_lsa->proto);
        lsa_obj.pushKV("kind", m_last_lsa->kind);
        lsa_obj.pushKV("exit_b32", m_last_lsa->exit_b32);
        lsa_obj.pushKV("ttl_ms", static_cast<int64_t>(m_last_lsa->ttl_ms));
        lsa_obj.pushKV("sig", m_last_lsa->sig_hex);
        obj.pushKV("last_public_exit_lsa", std::move(lsa_obj));
    }
    UniValue provs(UniValue::VARR);
    for (const auto& p : GetExitVpnProviders()) {
        UniValue po(UniValue::VOBJ);
        po.pushKV("id", std::string(p.id));
        po.pushKV("name", std::string(p.name));
        po.pushKV("protocol", std::string(p.protocol));
        po.pushKV("auth_type", std::string(p.auth_type));
        po.pushKV("domain", std::string(p.domain));
        po.pushKV("api_integrated", p.api_integrated);
        po.pushKV("key_enabling", p.key_enabling);
        provs.push_back(std::move(po));
    }
    obj.pushKV("supported_api_providers", std::move(provs));
    return obj;
}

} // namespace tomato
