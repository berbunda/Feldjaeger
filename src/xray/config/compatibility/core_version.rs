//! Version awareness for non-blocking warnings (Roadmap §2.6 stage 0.7).
//!
//! [`CORE_FEATURES`] is the table "mask type / field → first Xray-core release that has it",
//! checked against the version Discovery read from `xray version`. A config that uses a feature
//! the installed core predates gets a warning, never a block: the user may be about to upgrade.
//!
//! Release numbers are the first `XTLS/Xray-core` release containing the PR's merge commit (verified
//! 2026-10-01 with `compare/<tag>...<commit>`), not the PR's merge date. XTLS deletes some tags and
//! releases (v26.10.10 and v26.10.17 were gone on 2026-10-21); their release commits stay in
//! `main` and their builds still report that version, so such a release still dates a feature.
//!
//! Unknown installed version (Discovery could not run `xray version`, or no session) means
//! "assume the current core": no "requires newer core" warnings, and the "ignored by Xray-core"
//! warnings keep their latest-core meaning.

use std::fmt;

/// An Xray-core release as `major.minor.patch` (Xray uses `YY.M.D` since v25).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct XrayCoreVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl XrayCoreVersion {
    pub const YEAR_END: Self = Self::new(26, 12, 31);
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Loose parse of the Discovery version string: `"26.9.30"`, `"v26.9.30"`, `"Xray 26.9.30 (…)"`.
    /// Missing minor / patch default to 0. `None` when the text has no number at all.
    pub fn parse(text: &str) -> Option<Self> {
        let start = text.find(|c: char| c.is_ascii_digit())?;
        let mut parts = text[start..].split(|c: char| !c.is_ascii_digit());
        let major = parts.next()?.parse().ok()?;
        let mut next = || parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
        let minor = next();
        let patch = next();
        Some(Self::new(major, minor, patch))
    }
}

impl fmt::Display for XrayCoreVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// The Xray-core release Feldjäger is developed and verified against (shown in the About dialog).
pub const BASELINE_XRAY_CORE: XrayCoreVersion = XrayCoreVersion::YEAR_END;

pub(crate) const DECEMBER_RELEASE: XrayCoreVersion = XrayCoreVersion::new(26, 12, 22);

/// Effect of a release boundary on an existing configuration.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReleaseEffect {
    Introduced,
    Deprecated,
    Ignored,
    Removed,
    PeerChange,
    Invalid,
    Caution,
}

/// A config feature (or a schema change) that appeared in a specific Xray-core release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreFeature {
    /// mKCP obfuscation moved to FinalMask: from this release `kcpSettings.header` / `seed` are no
    /// longer applied — a fatal "removed feature" error at load, until
    /// [`Self::KcpConfigSlimmed`] — XTLS/Xray-core#5560.
    KcpHeaderSeedRemoved,
    /// `mkcp-legacy` layer in `finalmask.udp[]`, replacing the `header-*` / `mkcp-original` /
    /// `mkcp-aes128gcm` masks of #5560 — XTLS/Xray-core#6201.
    MkcpLegacyMask,
    /// `KCPConfig` reduced to mtu / tti / capacities / cwndMultiplier / maxSendingWindow: from this
    /// release `congestion` / `readBufferSize` / `writeBufferSize` are no longer read, and
    /// `header` / `seed` are silently ignored instead of failing the load — XTLS/Xray-core#6327
    /// (the only FinalMask change between v26.9.8 and v26.9.9).
    KcpConfigSlimmed,
    /// `xmc` (Minecraft) layer in `finalmask.tcp[]` — XTLS/Xray-core#6210.
    XmcTcpMask,
    /// VLESS / Trojan outbounds without TLS / REALITY (VLESS: or `encryption`) are refused at load
    /// unless the server address is private — XTLS/Xray-core#6303 (Roadmap §4.2). Which IPs count as
    /// private follows the current core (#7249, v26.10.29) whatever the installed version:
    /// Feldjäger targets the newest Xray-core.
    PlaintextOutboundForbidden,
    /// `xmc` `profiles[]` (signed Minecraft profiles) replacing `usernames` — XTLS/Xray-core#6487.
    XmcProfilesSchema,
    /// Outbound `proxySettings` is a removed feature: `OutboundDetourConfig.Build()` refuses any
    /// outbound that has it, `streamSettings.sockopt.dialerProxy` replaces it —
    /// XTLS/Xray-core#6058 (Roadmap §4.2).
    OutboundProxySettingsRemoved,
    /// Freedom refuses `streamSettings.sockopt.addressPortStrategy` other than `none` (gate G14);
    /// v26.7.28 still loads it — XTLS/Xray-core#6058.
    FreedomAddressPortStrategyForbidden,
    /// `udphop` layer in `finalmask.udp[]`; from this release `finalmask.quicParams.udpHop` is
    /// ignored — XTLS/Xray-core#6327.
    UdpHopUdpMask,
    /// `udphop` without `sockopt`: from this release `settings.sockopt` of the layer is ignored —
    /// XTLS/Xray-core#6754.
    UdpHopSockoptRemoved,
    /// `noise` item `type: "exp"` (`packet` is an expression) — XTLS/Xray-core#6862.
    NoiseExpPacket,
    /// `xdns` object schema (`domains[]` / `resolvers[]` objects, `extraPoll`) replacing the
    /// string form — XTLS/Xray-core#6718.
    XdnsObjectSchema,
    /// TUN inbound `autoSystemDnsToGateway` (Linux) and `autoSystemWfpBlockLeak` (Windows) —
    /// XTLS/Xray-core#6773, renamed and extended by #6853 before the release.
    TunAutoSystemDnsAndLeakBlock,
    /// WireGuard outbound without `domainStrategy` (no longer read) and without the `"local"`
    /// mode of `remoteDNS`: every entry must be an IP address, anything else panics at start —
    /// XTLS/Xray-core#6771.
    WireGuardRemoteDnsIpOnly,
    /// `xdns` `domains[].names` / `resolvers[].addrs` replacing the v26.9.30 `name` / `type` +
    /// `settings.addr`, and default `types` — XTLS/Xray-core#7090.
    XdnsNamesAddrsSchema,
    /// Lua `script` in `routing` and `dns`, and `dns.servers[].id` for it — XTLS/Xray-core#6823.
    LuaScript,
    /// TLS client `tlsSettings.useSystemCA`: from this release the client trusts Xray-core's
    /// built-in root CAs by default instead of the OS store — XTLS/Xray-core#7105.
    TlsUseSystemCa,
    /// `routing.script` refuses `domainStrategy` and non-empty `rules`, `dns.script` refuses
    /// `disableFallback` / `disableFallbackIfMatch` / `enableParallelQuery` and server `domains` /
    /// `skipFallback` / `finalQuery` (XTLS/Xray-core#7132); the script is found and compiled when
    /// the router / DNS starts — `xray run -test` included — must end in `.lua` and runs sandboxed
    /// (#7136).
    LuaScriptExclusive,
    /// `xdns` DoH resolvers: `https://` in `resolvers[].addrs`, and `tlsConfig` / `quicConfig` /
    /// `worker` per resolver — XTLS/Xray-core#7140.
    XdnsDohResolver,
    /// `noise` layer `script` — a Lua `HandleNoise` instead of `noise[]` — XTLS/Xray-core#7124.
    NoiseLuaScript,
    /// `filter` layer in `finalmask.tcp[]` / `finalmask.udp[]` (source-IP filtering on the
    /// listening side) — XTLS/Xray-core#7206.
    FinalMaskFilter,
    /// TUN `autoSystemWfpBlockLeak` values `windnsclient`, `tcp/<port>`, `udp/<port>` (and `dns`
    /// standing for udp/53, tcp/53, windnsclient, tcp/853, udp/853) — XTLS/Xray-core#7288.
    TunWfpBlockLeakPorts,
    /// Freedom `finalRules.delay` / `logLevel`, and block-only field checks — #7329.
    FreedomFinalRuleDelayAndLogLevel,
    /// Extended TUN WFP selector grammar (#7315); WFP behavior itself remains Windows-only.
    TunWfpLeakSelectors,
    /// Explicit Chrome 155 uTLS fingerprint (#7135).
    Chrome155Fingerprint,
    /// Public XDRIVE beta and its transport constraints (#7352).
    XdriveBeta,
    /// VLESS and VMess protocol-level Multiplex.
    ProtocolMultiplex,
    FreedomFirewall,
    ProxyProtocolMask,
}

/// The table of Roadmap §2.6 stage 0.7, oldest first.
pub const CORE_FEATURES: &[CoreFeature] = &[
    CoreFeature::KcpHeaderSeedRemoved,
    CoreFeature::MkcpLegacyMask,
    CoreFeature::XmcTcpMask,
    CoreFeature::PlaintextOutboundForbidden,
    CoreFeature::XmcProfilesSchema,
    CoreFeature::OutboundProxySettingsRemoved,
    CoreFeature::FreedomAddressPortStrategyForbidden,
    CoreFeature::UdpHopUdpMask,
    CoreFeature::KcpConfigSlimmed,
    CoreFeature::UdpHopSockoptRemoved,
    CoreFeature::NoiseExpPacket,
    CoreFeature::XdnsObjectSchema,
    CoreFeature::TunAutoSystemDnsAndLeakBlock,
    CoreFeature::WireGuardRemoteDnsIpOnly,
    CoreFeature::XdnsNamesAddrsSchema,
    CoreFeature::LuaScript,
    CoreFeature::TlsUseSystemCa,
    CoreFeature::LuaScriptExclusive,
    CoreFeature::XdnsDohResolver,
    CoreFeature::NoiseLuaScript,
    CoreFeature::FinalMaskFilter,
    CoreFeature::TunWfpBlockLeakPorts,
    CoreFeature::FreedomFinalRuleDelayAndLogLevel,
    CoreFeature::TunWfpLeakSelectors,
    CoreFeature::Chrome155Fingerprint,
    CoreFeature::XdriveBeta,
    CoreFeature::ProtocolMultiplex,
    CoreFeature::FreedomFirewall,
    CoreFeature::ProxyProtocolMask,
];

impl CoreFeature {
    /// First Xray-core release with this feature.
    pub const fn min_version(self) -> XrayCoreVersion {
        match self {
            Self::KcpHeaderSeedRemoved => XrayCoreVersion::new(26, 1, 31),
            Self::MkcpLegacyMask => XrayCoreVersion::new(26, 6, 1),
            Self::KcpConfigSlimmed => XrayCoreVersion::new(26, 9, 9),
            Self::ProtocolMultiplex | Self::FreedomFirewall | Self::ProxyProtocolMask => {
                DECEMBER_RELEASE
            }
            Self::XmcTcpMask => XrayCoreVersion::new(26, 7, 11),
            Self::PlaintextOutboundForbidden => XrayCoreVersion::new(26, 7, 11),
            Self::XmcProfilesSchema => XrayCoreVersion::new(26, 7, 28),
            Self::OutboundProxySettingsRemoved => XrayCoreVersion::new(26, 9, 8),
            Self::FreedomAddressPortStrategyForbidden => XrayCoreVersion::new(26, 9, 8),
            Self::UdpHopUdpMask => XrayCoreVersion::new(26, 9, 9),
            Self::UdpHopSockoptRemoved => XrayCoreVersion::new(26, 9, 30),
            Self::NoiseExpPacket => XrayCoreVersion::new(26, 9, 30),
            Self::XdnsObjectSchema => XrayCoreVersion::new(26, 9, 30),
            Self::TunAutoSystemDnsAndLeakBlock => XrayCoreVersion::new(26, 9, 30),
            Self::WireGuardRemoteDnsIpOnly => XrayCoreVersion::new(26, 9, 30),
            Self::XdnsNamesAddrsSchema => XrayCoreVersion::new(26, 10, 10),
            Self::LuaScript => XrayCoreVersion::new(26, 10, 10),
            Self::TlsUseSystemCa => XrayCoreVersion::new(26, 10, 10),
            Self::LuaScriptExclusive => XrayCoreVersion::new(26, 10, 17),
            Self::XdnsDohResolver => XrayCoreVersion::new(26, 10, 17),
            Self::NoiseLuaScript => XrayCoreVersion::new(26, 10, 17),
            Self::FinalMaskFilter => XrayCoreVersion::new(26, 10, 21),
            Self::TunWfpBlockLeakPorts => XrayCoreVersion::new(26, 10, 31),
            Self::FreedomFinalRuleDelayAndLogLevel => XrayCoreVersion::new(26, 11, 9),
            Self::TunWfpLeakSelectors | Self::Chrome155Fingerprint | Self::XdriveBeta => {
                XrayCoreVersion::new(26, 11, 9)
            }
        }
    }

    /// `XTLS/Xray-core` pull request that introduced it.
    pub const fn pull_request(self) -> u32 {
        match self {
            Self::KcpHeaderSeedRemoved => 5560,
            Self::MkcpLegacyMask => 6201,
            Self::KcpConfigSlimmed => 6327,
            Self::XmcTcpMask => 6210,
            Self::PlaintextOutboundForbidden => 6303,
            Self::XmcProfilesSchema => 6487,
            Self::OutboundProxySettingsRemoved => 6058,
            Self::FreedomAddressPortStrategyForbidden => 6058,
            Self::UdpHopUdpMask => 6327,
            Self::UdpHopSockoptRemoved => 6754,
            Self::NoiseExpPacket => 6862,
            Self::XdnsObjectSchema => 6718,
            Self::TunAutoSystemDnsAndLeakBlock => 6853,
            Self::WireGuardRemoteDnsIpOnly => 6771,
            Self::XdnsNamesAddrsSchema => 7090,
            Self::LuaScript => 6823,
            Self::TlsUseSystemCa => 7105,
            Self::LuaScriptExclusive => 7132,
            Self::XdnsDohResolver => 7140,
            Self::NoiseLuaScript => 7124,
            Self::FinalMaskFilter => 7206,
            Self::TunWfpBlockLeakPorts => 7288,
            Self::FreedomFinalRuleDelayAndLogLevel => 7329,
            Self::TunWfpLeakSelectors => 7315,
            Self::Chrome155Fingerprint => 7135,
            Self::XdriveBeta => 7352,
            Self::ProtocolMultiplex => 4231,
            Self::FreedomFirewall | Self::ProxyProtocolMask => 7281,
        }
    }

    /// What the config uses, as the user sees it in JSON.
    pub const fn label(self) -> &'static str {
        match self {
            Self::KcpHeaderSeedRemoved => {
                "mKCP obfuscation in finalmask (kcpSettings.header / seed removed)"
            }
            Self::MkcpLegacyMask => "`mkcp-legacy` UDP mask",
            Self::KcpConfigSlimmed => "slimmed kcpSettings (legacy keys ignored)",
            Self::XmcTcpMask => "`xmc` TCP mask",
            Self::PlaintextOutboundForbidden => {
                "unencrypted VLESS / Trojan outbounds only to private addresses"
            }
            Self::XmcProfilesSchema => "`xmc` profiles[] (signed Minecraft profiles)",
            Self::OutboundProxySettingsRemoved => {
                "outbound chaining via `sockopt.dialerProxy` only (`proxySettings` removed)"
            }
            Self::FreedomAddressPortStrategyForbidden => {
                "Freedom without `sockopt.addressPortStrategy`"
            }
            Self::UdpHopUdpMask => "`udphop` UDP mask",
            Self::UdpHopSockoptRemoved => "`udphop` without `sockopt`",
            Self::NoiseExpPacket => "`noise` item `type: \"exp\"`",
            Self::XdnsObjectSchema => "`xdns` object schema (domains[] / resolvers[] objects)",
            Self::TunAutoSystemDnsAndLeakBlock => {
                "TUN `autoSystemDnsToGateway` / `autoSystemWfpBlockLeak`"
            }
            Self::WireGuardRemoteDnsIpOnly => {
                "WireGuard outbound without `domainStrategy`, `remoteDNS` IPs only"
            }
            Self::XdnsNamesAddrsSchema => "`xdns` names[] / addrs[] schema",
            Self::LuaScript => "Lua `script` in `routing` / `dns`, `dns.servers[].id`",
            Self::TlsUseSystemCa => "TLS `useSystemCA` (OS root CAs instead of the built-in set)",
            Self::LuaScriptExclusive => {
                "Lua `script` instead of `routing` rules / `dns` fallback options, `.lua` only"
            }
            Self::XdnsDohResolver => {
                "`xdns` DoH resolvers (https://, tlsConfig / quicConfig / worker)"
            }
            Self::NoiseLuaScript => "`noise` Lua `script` (HandleNoise)",
            Self::FinalMaskFilter => "`filter` mask (source-IP filtering)",
            Self::TunWfpBlockLeakPorts => {
                "TUN `autoSystemWfpBlockLeak` `windnsclient` / `tcp/PORT` / `udp/PORT`"
            }
            Self::FreedomFinalRuleDelayAndLogLevel => {
                "Freedom `finalRules.delay` / `logLevel` (older cores ignore these fields)"
            }
            Self::TunWfpLeakSelectors => "TUN WFP selectors (keywords, port ranges, CIDR prefixes)",
            Self::Chrome155Fingerprint => "TLS/REALITY fingerprint `hellochrome_155`",
            Self::FreedomFirewall => "Freedom firewall and block reply",
            Self::ProxyProtocolMask => "TCP proxy-protocol mask",
            Self::ProtocolMultiplex => "VLESS / VMess settings.multiplex",
            Self::XdriveBeta => "XDRIVE public beta (use the same Xray version on both ends)",
        }
    }

    /// Whether the installed core has the feature; an unknown version counts as current.
    pub fn available_in(self, core: Option<XrayCoreVersion>) -> bool {
        core.is_none_or(|version| version >= self.min_version())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_discovery_version_strings() {
        let v = XrayCoreVersion::new;
        assert_eq!(XrayCoreVersion::parse("26.9.30"), Some(v(26, 9, 30)));
        assert_eq!(XrayCoreVersion::parse("v26.7.11"), Some(v(26, 7, 11)));
        assert_eq!(
            XrayCoreVersion::parse("Xray 25.7.1 (Xray, Penetrates Everything.)"),
            Some(v(25, 7, 1))
        );
        assert_eq!(XrayCoreVersion::parse("1.8"), Some(v(1, 8, 0)));
        assert_eq!(XrayCoreVersion::parse("unknown"), None);
        assert_eq!(v(26, 9, 30).to_string(), "v26.9.30");
    }

    #[test]
    fn versions_order_numerically_not_lexically() {
        assert!(XrayCoreVersion::new(26, 9, 9) < XrayCoreVersion::new(26, 9, 30));
        assert!(XrayCoreVersion::new(26, 10, 1) > XrayCoreVersion::new(26, 9, 30));
    }

    #[test]
    fn table_is_sorted_and_boundaries_are_inclusive() {
        assert!(
            CORE_FEATURES
                .windows(2)
                .all(|w| w[0].min_version() <= w[1].min_version())
        );
        let feature = CoreFeature::UdpHopUdpMask;
        assert!(feature.available_in(None));
        assert!(feature.available_in(Some(XrayCoreVersion::new(26, 9, 9))));
        assert!(!feature.available_in(Some(XrayCoreVersion::new(26, 9, 8))));
    }
}
