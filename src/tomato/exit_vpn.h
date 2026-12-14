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

#ifndef BITCOIN_TOMATO_EXIT_VPN_H
#define BITCOIN_TOMATO_EXIT_VPN_H

#include <crypto/pq/ml_kem_768.h>
#include <sync.h>
#include <univalue.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tomato {

inline constexpr char PUBLIC_EXIT_LSA_PROTO[] = "ft-public-exit-lsa-v1";
inline constexpr uint64_t PUBLIC_EXIT_LSA_MAX_TTL_MS = 10ULL * 60ULL * 1000ULL;

inline constexpr char PUBLIC_RELAY_RISK_NOTICE[] =
    "NOTICE: Enabling PUBLIC exit relay mode allows other Flying Tomato & Bitcoin peers "
    "to route their Data Swarm and Bitcoin broadcast traffic through your VPN exit relay. "
    "Other people may send and receive traffic you are unaware of through your shared bandwidth. "
    "You must explicitly confirm this notice before PUBLIC exit sharing can activate.";

inline constexpr char VPNGATE_LOG_NOTICE[] =
    "NOTICE: University of Tsukuba VPN Gate is an academic volunteer relay service that retains "
    "connection logs for at least 3 months. You must explicitly acknowledge this before enabling VPN Gate.";

enum class ExitVpnMode {
    DISABLED,
    PRIVATE,
    PUBLIC,
};

struct ExitVpnProviderInfo {
    std::string_view id;
    std::string_view name;
    std::string_view protocol;
    std::string_view auth_type;
    std::string_view domain;
    bool api_integrated;
    bool key_enabling;
    bool signup_required;
    std::string_view description;
};

struct ExitVpnConfig {
    bool enabled{false};
    ExitVpnMode mode{ExitVpnMode::PRIVATE};
    std::string provider_id;           // One of 15 API providers, custom-wireguard, custom-openvpn, or vpngate
    std::string protocol{"wireguard"}; // wireguard | openvpn
    std::string interface_name;        // e.g. wg0, tun0 (probed by 2s watchdog)
    bool public_relay_risk_ack{false}; // MUST be true for ExitVpnMode::PUBLIC
    bool vpngate_log_ack{false};       // MUST be true for provider_id == "vpngate"
    bool public_pool_failover{false};  // Allow failover to verified Public Exit Pool if private VPN drops
    uint32_t bandwidth_kbps{100000};
    bool has_api_key_in_ram{false};    // Secret key/token is NEVER written to disk
};

struct PublicExitLsa {
    int v{1};
    std::string proto{PUBLIC_EXIT_LSA_PROTO};
    std::string kind{"announce"}; // "announce" | "revoke"
    std::string node_pub_hex;
    std::string node_child_hex;
    std::string exit_b32;
    std::string bridge_x_pub_hex;
    std::string bridge_kem_pub_hex;
    bool vpn_backed{true};
    std::string provider_id;
    uint32_t bandwidth_kbps{100000};
    bool swarm_capable{true};
    uint64_t ttl_ms{60000};
    uint64_t ts_ms{0};
    std::string sig_hex;
};

/** Return the catalog of all 15 verified API + key-enabling VPN providers (exact parity with exit-vpn.mjs). */
const std::vector<ExitVpnProviderInfo>& GetExitVpnProviders() noexcept;
const ExitVpnProviderInfo* FindExitVpnProvider(std::string_view id) noexcept;

/** Sanitize a custom OpenVPN (.ovpn) config, rejecting dangerous shell/script/plugin RCE directives. */
bool SanitizeOvpnConfig(std::string_view raw_ovpn, std::string& sanitized_out, std::string& error_out);

/** Sanitize a custom WireGuard (.conf) config, rejecting PreUp/PostUp/PreDown/PostDown RCE hooks. */
bool SanitizeWireGuardConfig(std::string_view raw_wg, std::string& sanitized_out, std::string& error_out);

/** Sign a Public Exit LSA (exact byte-for-byte parity with flying-tomato-full-node/exit-vpn.mjs:signPublicExitLsa). */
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
                       std::string& error_out);

/** Verify a signed Public Exit LSA (zero clearnet IP allowed, valid Ed25519 sig, nodeChild match, TTL bounds). */
bool VerifyPublicExitLsa(const PublicExitLsa& lsa, uint64_t now_ms, std::string& error_out);

/** Generate a Linux nftables fail-closed kill-switch ruleset locking clearnet egress to `vpn_iface` + loopback. */
std::string GenerateExitKillSwitchNft(std::string_view vpn_iface, uint16_t sam_port = 7656, uint16_t bridge_port = 8787);

/** Probe whether a Linux TUN/WireGuard network interface (e.g. wg0, tun0) is currently UP and RUNNING. */
bool ProbeVpnInterfaceUp(std::string_view iface_name) noexcept;

/**
 * Global fail-closed Exit VPN egress gate checked inside netbase.cpp:ConnectDirectly().
 * When `required == true` (active under -dins=1), all non-loopback clearnet Bitcoin sockets
 * are HARD-REFUSED unless `active == true` (verified Exit VPN or Public Exit Pool failover).
 */
void SetExitVpnRequired(bool required) noexcept;
bool IsExitVpnRequired() noexcept;
void SetExitVpnActive(bool active) noexcept;
bool IsExitVpnActive() noexcept;
bool IsClearnetEgressPermitted() noexcept;
void SetExitVpnBindInterface(std::string_view iface) noexcept;
std::string GetExitVpnBindInterface();

/**
 * Thread-safe Mandatory Exit VPN Manager with 2-second watchdog support, RAM-only credential storage,
 * and verified Public Exit Pool (`ft-public-exit-lsa-v1`).
 */
class ExitVpnController
{
private:
    mutable Mutex m_cs;
    ExitVpnConfig m_cfg GUARDED_BY(m_cs);
    std::string m_ram_api_secret GUARDED_BY(m_cs); // Cleansed on update/destruction; NEVER written to disk
    std::string m_ram_wg_or_ovpn GUARDED_BY(m_cs); // Sanitized config in RAM only
    bool m_tunnel_up GUARDED_BY(m_cs){false};
    bool m_killswitch_tripped GUARDED_BY(m_cs){false};
    uint64_t m_last_probe_ms GUARDED_BY(m_cs){0};
    uint64_t m_watchdog_checks GUARDED_BY(m_cs){0};
    uint64_t m_killswitch_trips GUARDED_BY(m_cs){0};
    std::optional<PublicExitLsa> m_last_lsa GUARDED_BY(m_cs);
    std::map<std::string, PublicExitLsa> m_public_pool GUARDED_BY(m_cs);

public:
    ExitVpnController() = default;
    ~ExitVpnController();

    /** Configure Exit VPN (enforces mandatory public_relay_risk_ack for PUBLIC mode and vpngate_log_ack for VPN Gate). */
    bool Configure(const ExitVpnConfig& cfg,
                   std::string_view api_key_or_token,
                   std::string_view raw_tunnel_config,
                   std::string& error_out) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Manually toggle/simulate verified tunnel state (e.g. after CLI/VPN daemon connect or in tests). */
    void SetTunnelActive(bool up,
                         std::span<const unsigned char> node_ed_secret = {},
                         std::span<const unsigned char> node_ed_pub = {},
                         std::string_view exit_b32 = {},
                         std::string_view bridge_x_pub_hex = {},
                         std::string_view bridge_kem_pub_hex = {}) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Called every 2 seconds by CScheduler watchdog; trips kill-switch immediately if VPN interface drops. */
    void WatchdogTick(std::span<const unsigned char, 32> node_ed_secret,
                      std::span<const unsigned char, 32> node_ed_pub,
                      std::string_view exit_b32,
                      std::string_view bridge_x_pub_hex,
                      std::string_view bridge_kem_pub_hex) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Ingest a peer's signed Public Exit LSA (`announce` or `revoke`). */
    bool IngestPublicExitLsa(const PublicExitLsa& lsa, uint64_t now_ms, std::string& error_out) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Snapshot status as UniValue (zero secrets ever returned). */
    UniValue GetStatusJson() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    ExitVpnConfig GetConfigCopy() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    bool IsEgressPermitted() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
};

} // namespace tomato

#endif // BITCOIN_TOMATO_EXIT_VPN_H
