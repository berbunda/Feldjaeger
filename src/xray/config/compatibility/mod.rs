//! CompatibilityGate for inbound Shell Save / Add / client mutate, and for outbound Shell Save /
//! Add.
//!
//! Save order: **G15→G9→G10→G6→G5→G1→G2→G8→G12→G3→G13** (G7 retired; G4 retired in Roadmap
//! §2.6 stage 5.1 — now a warning; G11 predicate+tests only — the Shadowsocks editor
//! it was meant for is retired, Roadmap §4.1).
//!
//! Outbound gates ([`first_failing_outbound_gate`]): **G15→G16→G14**. Discovery selects
//! the XDRIVE and protocol Multiplex rules. Unknown versions retain legacy Mux behavior.

mod core_version;
mod preflight;
pub(crate) use core_version::DECEMBER_RELEASE;
pub(crate) use matrix::removed_endpoint_key;
pub(crate) use preflight::preflight;
mod lua_script;
mod matrix;
mod open_proxy;
mod plaintext_outbound;
mod warnings;

pub use core_version::{BASELINE_XRAY_CORE, CORE_FEATURES, CoreFeature, XrayCoreVersion};
pub use lua_script::{
    dns_script_notes, dns_script_save_error, routing_script_notes, routing_script_save_error,
};
pub use matrix::{
    allowed_security_modes, allowed_stream_methods, coerce_display_stream_method,
    coerce_security_mode_for_transport, g9_hysteria_protocol_transport_ok,
    g10_hysteria_requires_tls, g11_shadowsocks_tcp_only, inbound_finalmask_chain_use,
    matrix_transport, outbound_finalmask_chain_use, selectable_stream_methods,
    transport_security_allowed, vision_active_from_inbound,
};
pub use warnings::{
    CompatibilityWarning, CompatibilityWarningId, WarningSeverity, inbound_warnings, is_netip_addr,
    outbound_warnings, with_warning_suffix,
};

use serde_json::Value;

use super::modify_error::{ConfigModifyError, ConfigModifyErrorKind, ConfigModifyResult};

/// Stable gate identifiers (design G1–G12; G13 added for Roadmap §2.5:105; G14 — the first
/// outbound gate, Roadmap §4.2; G15 — shared XDRIVE beta checks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompatibilityGateId {
    /// Reality + method not in {raw,tcp,xhttp,grpc}.
    G1,
    /// Reality destination empty / not host:port.
    G2,
    /// Vision flow with non-tcp/raw method.
    G3,
    /// Reality + non-empty finalmask.tcp (retired, Roadmap §2.6 stage 5.1 — Xray-core composes
    /// them; now [`CompatibilityWarningId::RealityProbeSeesFinalMask`]. Kept for message stability).
    G4,
    /// VLESS missing/empty decryption.
    G5,
    /// Trojan + effective security=none.
    G6,
    /// Hysteria in Add/Shell before TLS lake (retired Wave A — kept for message stability).
    G7,
    /// Reality missing privateKey / shortIds / serverNames.
    G8,
    /// Hysteria protocol ⇒ transport hysteria (wired Wave A).
    G9,
    /// Hysteria protocol/transport ⇒ security tls (wired Wave A).
    G10,
    /// Shadowsocks ⇒ editable transport raw/tcp only (gate kept; the SS editor is retired — Roadmap
    /// §4.1, 2026-10-06).
    G11,
    /// TLS mode ⇒ every certificates[] entry has file paths or PEM (verify: key optional).
    G12,
    /// Vision flow ⇒ security tls or reality (Roadmap §2.5:105).
    G13,
    /// Freedom ⇒ no `streamSettings.sockopt.addressPortStrategy` other than `none` (outbound,
    /// Xray-core v26.9.8+, [`CoreFeature::FreedomAddressPortStrategyForbidden`]; Roadmap §4.2).
    G14,
    /// XDRIVE beta settings and VLESS/encryption/Mux/port/h3 constraints (v26.11.9).
    G15,
    /// Multiplex wire types and limits since 26.12.22.
    G16,
}

impl CompatibilityGateId {
    /// Short user-facing reason (no secrets).
    pub fn message(self) -> &'static str {
        match self {
            Self::G1 => "Reality requires transport raw/tcp, xhttp, or grpc",
            Self::G2 => "Reality destination must be host:port (target or dest)",
            Self::G3 => "xtls-rprx-vision requires transport raw/tcp",
            Self::G4 => "Reality is incompatible with non-empty finalmask.tcp (retired)",
            Self::G5 => "VLESS requires non-empty settings.decryption",
            Self::G6 => "Trojan requires transport security (none is not allowed)",
            Self::G7 => "Hysteria inbound editing is not available yet (retired)",
            Self::G8 => "Reality requires privateKey, serverNames, and shortIds",
            Self::G9 => "Hysteria protocol requires transport hysteria",
            Self::G10 => "Hysteria requires security tls",
            Self::G11 => "Shadowsocks editable transport is raw/tcp only",
            Self::G12 => {
                "TLS requires each certificate entry to have file paths or PEM (key optional for usage verify)"
            }
            Self::G13 => "xtls-rprx-vision requires security tls or reality (not none)",
            Self::G14 => {
                "Freedom does not support sockopt.addressPortStrategy (Xray-core v26.9.8+ refuses to \
                 load it); remove it or set none"
            }
            Self::G16 => "Invalid settings.multiplex limits or UDP/443 policy",
            Self::G15 => {
                "XDRIVE requires valid storage settings and compatible VLESS Encryption, Mux, port and h3 settings"
            }
        }
    }
}

/// Runs all applicable gates against one inbound JSON object.
pub fn check_inbound_compatibility(inbound: &Value) -> ConfigModifyResult<()> {
    check_xdrive(inbound, super::stream::StreamDirection::Inbound)?;
    if let Some(id) = first_failing_gate(inbound) {
        return Err(ConfigModifyError::new(
            ConfigModifyErrorKind::ValidationFailed,
            id.message().to_owned(),
        ));
    }
    Ok(())
}

/// Returns the first failing gate id, if any.
///
/// Order: **G15→G9→G10→G11→G6→G5→G1→G2→G8→G12→G3→G13** (G4 retired, stage 5.1).
pub fn first_failing_gate(inbound: &Value) -> Option<CompatibilityGateId> {
    if super::stream::xdrive::validate_xdrive_entity(
        inbound,
        super::stream::StreamDirection::Inbound,
    )
    .is_err()
    {
        return Some(CompatibilityGateId::G15);
    }
    let protocol = inbound
        .get("protocol")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    let protocol_str = protocol.as_deref().unwrap_or("");
    let security = effective_security(inbound);
    let method = normalized_method(inbound);

    // G9: Hysteria protocol ⇒ transport hysteria
    if !matrix::g9_hysteria_protocol_transport_ok(protocol_str, &method) {
        return Some(CompatibilityGateId::G9);
    }

    // G10: Hysteria protocol/transport ⇒ security tls
    if !matrix::g10_hysteria_requires_tls(protocol_str, &method, &security) {
        return Some(CompatibilityGateId::G10);
    }

    // G11: Shadowsocks ⇒ transport raw/tcp only (SS editor retired, Roadmap §4.1).
    if !matrix::g11_shadowsocks_tcp_only(protocol_str, &method) {
        return Some(CompatibilityGateId::G11);
    }

    if protocol.as_deref() == Some("trojan") && security == "none" {
        return Some(CompatibilityGateId::G6);
    }

    if protocol.as_deref() == Some("vless") && !has_non_empty_decryption(inbound) {
        return Some(CompatibilityGateId::G5);
    }

    if security == "reality" && !super::stream::xdrive::xdrive_is_active(inbound) {
        if !matches!(method.as_str(), "raw" | "tcp" | "xhttp" | "grpc") {
            return Some(CompatibilityGateId::G1);
        }
        if !reality_destination_ok(inbound) {
            return Some(CompatibilityGateId::G2);
        }
        if !reality_required_fields_ok(inbound) {
            return Some(CompatibilityGateId::G8);
        }
    }

    // G12: TLS ⇒ every certificates[] entry complete (file or PEM; verify key optional)
    if security == "tls"
        && !super::stream::xdrive::xdrive_is_active(inbound)
        && !tls_certificates_ok(inbound)
    {
        return Some(CompatibilityGateId::G12);
    }

    if inbound_has_vision_flow(inbound) {
        if !matches!(method.as_str(), "raw" | "tcp") {
            return Some(CompatibilityGateId::G3);
        }
        // Vision splices at the TLS record layer — it has nothing to splice without an
        // external transport security layer (Xray docs: VLESS `security: none` warning).
        if security == "none" {
            return Some(CompatibilityGateId::G13);
        }
    }

    None
}

/// Runs all applicable outbound gates against one outbound JSON object. `core` is the installed
/// Xray-core version from Discovery; `None` = unknown, treated as the current core.
pub fn check_outbound_compatibility(
    outbound: &Value,
    core: Option<XrayCoreVersion>,
) -> ConfigModifyResult<()> {
    if core.is_some_and(|v| v >= DECEMBER_RELEASE) {
        super::stream::release::check_stream(&outbound["streamSettings"])
            .map_err(|e| ConfigModifyError::new(ConfigModifyErrorKind::ValidationFailed, e))?;
    }
    super::stream::xdrive::validate_xdrive_for_core(
        outbound,
        super::stream::StreamDirection::Outbound,
        core,
    )
    .map_err(|msg| ConfigModifyError::new(ConfigModifyErrorKind::ValidationFailed, msg))?;
    if let Some(id) = first_failing_outbound_gate(outbound, core) {
        return Err(ConfigModifyError::new(
            ConfigModifyErrorKind::ValidationFailed,
            id.message().to_owned(),
        ));
    }
    Ok(())
}

/// Returns the first failing outbound gate id, if any (see the module docs).
pub fn first_failing_outbound_gate(
    outbound: &Value,
    core: Option<XrayCoreVersion>,
) -> Option<CompatibilityGateId> {
    if super::stream::xdrive::validate_xdrive_for_core(
        outbound,
        super::stream::StreamDirection::Outbound,
        core,
    )
    .is_err()
    {
        return Some(CompatibilityGateId::G15);
    }
    if core.is_some_and(|v| v >= DECEMBER_RELEASE)
        && outbound["protocol"]
            .as_str()
            .is_some_and(|p| p.eq_ignore_ascii_case("vless") || p.eq_ignore_ascii_case("vmess"))
        && super::MultiplexDraft::parse(outbound.pointer("/settings/multiplex"))
            .values()
            .is_err()
    {
        return Some(CompatibilityGateId::G16);
    }
    if CoreFeature::FreedomAddressPortStrategyForbidden.available_in(core)
        && freedom_address_port_strategy_set(outbound)
    {
        return Some(CompatibilityGateId::G14);
    }
    None
}

fn check_xdrive(
    entity: &Value,
    direction: super::stream::StreamDirection,
) -> ConfigModifyResult<()> {
    super::stream::xdrive::validate_xdrive_entity(entity, direction)
        .map_err(|message| ConfigModifyError::new(ConfigModifyErrorKind::ValidationFailed, message))
}

/// G14: Freedom refuses a non-none addressPortStrategy; SocketConfig lowercases without trimming.
fn freedom_address_port_strategy_set(outbound: &Value) -> bool {
    let is_freedom = outbound
        .get("protocol")
        .and_then(Value::as_str)
        .is_some_and(|protocol| {
            protocol.trim().eq_ignore_ascii_case("freedom")
                || protocol.trim().eq_ignore_ascii_case("direct")
        });
    is_freedom
        && outbound
            .get("streamSettings")
            .and_then(|stream| stream.get("sockopt"))
            .and_then(|sockopt| sockopt.get("addressPortStrategy"))
            .and_then(Value::as_str)
            .is_some_and(|strategy| !strategy.is_empty() && !strategy.eq_ignore_ascii_case("none"))
}

fn tls_certificates_ok(inbound: &Value) -> bool {
    let Some(certs) = inbound
        .get("streamSettings")
        .and_then(|s| s.get("tlsSettings"))
        .and_then(|t| t.get("certificates"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    if certs.is_empty() {
        return false;
    }
    certs.iter().all(tls_certificate_entry_ok)
}

fn tls_certificate_entry_ok(entry: &Value) -> bool {
    let Some(cert) = entry.as_object() else {
        return false;
    };
    let usage = cert
        .get("usage")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("encipherment")
        .to_ascii_lowercase();
    let need_key = usage != "verify";

    let cert_file = cert
        .get("certificateFile")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let key_file = cert
        .get("keyFile")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let file_mode = !cert_file.is_empty() && (!need_key || !key_file.is_empty());

    let has_cert_pem = non_empty_string_array(cert.get("certificate"));
    let has_key_pem = non_empty_string_array(cert.get("key"));
    let pem_mode = has_cert_pem && (!need_key || has_key_pem);

    file_mode || pem_mode
}

fn non_empty_string_array(value: Option<&Value>) -> bool {
    value.and_then(Value::as_array).is_some_and(|items| {
        items
            .iter()
            .any(|item| item.as_str().map(str::trim).is_some_and(|s| !s.is_empty()))
    })
}

/// Missing/null streamSettings or missing/empty security → `none`.
pub fn effective_security(inbound: &Value) -> String {
    let Some(stream) = inbound.get("streamSettings").filter(|v| !v.is_null()) else {
        return "none".to_owned();
    };
    stream
        .get("security")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none")
        .to_ascii_lowercase()
}

/// Missing method/network → `tcp` (≡ raw for gates).
pub fn normalized_method(inbound: &Value) -> String {
    let Some(stream) = inbound.get("streamSettings").filter(|v| !v.is_null()) else {
        return "tcp".to_owned();
    };
    let raw = stream
        .get("network")
        .or_else(|| stream.get("method"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    if raw == "raw" { "tcp".to_owned() } else { raw }
}

/// Whether any client uses Vision flow (`xtls-rprx-vision` / contains `vision`).
pub fn inbound_has_vision_flow(inbound: &Value) -> bool {
    let Some(settings) = inbound.get("settings") else {
        return false;
    };
    for key in ["clients", "users"] {
        if let Some(array) = settings.get(key).and_then(Value::as_array) {
            for client in array {
                if client
                    .get("flow")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .is_some_and(|flow| {
                        !flow.is_empty()
                            && (flow.eq_ignore_ascii_case("xtls-rprx-vision")
                                || flow.to_ascii_lowercase().contains("vision"))
                    })
                {
                    return true;
                }
            }
        }
    }
    false
}

fn has_non_empty_decryption(inbound: &Value) -> bool {
    inbound
        .get("settings")
        .and_then(|s| s.get("decryption"))
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
}

fn reality_settings(inbound: &Value) -> Option<&Value> {
    inbound
        .get("streamSettings")?
        .get("realitySettings")
        .filter(|v| v.is_object())
}

fn reality_destination_ok(inbound: &Value) -> bool {
    let Some(reality) = reality_settings(inbound) else {
        return false;
    };
    let dest = reality
        .get("target")
        .or_else(|| reality.get("dest"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    is_host_port(dest)
}

fn is_host_port(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    // Accept host:port or [ipv6]:port — require a trailing :port with digits.
    match value.rsplit_once(':') {
        Some((host, port))
            if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            true
        }
        _ => false,
    }
}

fn reality_required_fields_ok(inbound: &Value) -> bool {
    let Some(reality) = reality_settings(inbound) else {
        return false;
    };
    let private_key = reality
        .get("privateKey")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if private_key.is_empty() {
        return false;
    }
    let server_names = reality
        .get("serverNames")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .any(|v| v.as_str().map(str::trim).is_some_and(|s| !s.is_empty()))
        })
        .unwrap_or(false);
    let short_ids = reality
        .get("shortIds")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .any(|v| v.as_str().map(str::trim).is_some_and(|s| !s.is_empty()))
        })
        .unwrap_or(false);
    server_names && short_ids
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn g6_rejects_trojan_without_stream_settings() {
        let inbound = json!({"protocol":"trojan","settings":{"clients":[]}});
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G6));
    }

    #[test]
    fn g6_rejects_trojan_security_none() {
        let inbound = json!({
            "protocol":"trojan",
            "streamSettings":{"security":"none","network":"tcp"}
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G6));
    }

    #[test]
    fn trojan_reality_passes_when_fields_ok() {
        let inbound = json!({
            "protocol":"trojan",
            "settings":{"clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"reality",
                "realitySettings":{
                    "target":"www.example.com:443",
                    "privateKey":"abc",
                    "serverNames":["www.example.com"],
                    "shortIds":["abcd"]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn g5_rejects_vless_without_decryption() {
        let inbound = json!({"protocol":"vless","settings":{"clients":[]}});
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G5));
    }

    #[test]
    fn g5_accepts_vless_decryption_none() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{"clients":[],"decryption":"none"}
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn g8_rejects_missing_private_key() {
        let inbound = json!({
            "protocol":"trojan",
            "streamSettings":{
                "security":"reality",
                "realitySettings":{
                    "target":"a:443",
                    "serverNames":["a"],
                    "shortIds":["01"]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G8));
    }

    #[test]
    fn g2_rejects_bad_destination() {
        let inbound = json!({
            "protocol":"trojan",
            "streamSettings":{
                "security":"reality",
                "realitySettings":{
                    "target":"no-port",
                    "privateKey":"k",
                    "serverNames":["a"],
                    "shortIds":["01"]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G2));
    }

    #[test]
    fn g3_scans_both_client_arrays() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{
                "decryption":"none",
                "clients":[{"id":"a","flow":"xtls-rprx-vision"}],
                "users":[{"id":"b"}]
            },
            "streamSettings":{"network":"xhttp","security":"none"}
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G3));
    }

    #[test]
    fn g13_rejects_vision_with_security_none() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{
                "decryption":"none",
                "clients":[{"id":"a","flow":"xtls-rprx-vision"}]
            },
            "streamSettings":{"network":"tcp","security":"none"}
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G13));
    }

    #[test]
    fn g13_passes_vision_with_tls() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{
                "decryption":"none",
                "clients":[{"id":"a","flow":"xtls-rprx-vision"}]
            },
            "streamSettings":{
                "network":"tcp",
                "security":"tls",
                "tlsSettings":{"certificates":[{"certificateFile":"/c","keyFile":"/k"}]}
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn g13_passes_vision_with_reality() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{
                "decryption":"none",
                "clients":[{"id":"a","flow":"xtls-rprx-vision"}]
            },
            "streamSettings":{
                "network":"tcp",
                "security":"reality",
                "realitySettings":{
                    "target":"www.example.com:443",
                    "privateKey":"abc",
                    "serverNames":["www.example.com"],
                    "shortIds":["abcd"]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    /// Values as `SocketConfig.Build()` reads them, checked with `xray run -test` (v26.9.30).
    #[test]
    fn g14_rejects_freedom_address_port_strategy_except_none() {
        let freedom = |strategy: Value| json!({"protocol": "Freedom", "streamSettings": {"sockopt": {"addressPortStrategy": strategy}}});
        for strategy in ["SrvPortOnly", "txtportandaddress", " none", "bogus"] {
            assert_eq!(
                first_failing_outbound_gate(&freedom(json!(strategy)), None),
                Some(CompatibilityGateId::G14),
                "{strategy:?}"
            );
        }
        for strategy in [json!("none"), json!("NONE"), json!(""), Value::Null] {
            assert_eq!(
                first_failing_outbound_gate(&freedom(strategy.clone()), None),
                None,
                "{strategy}"
            );
        }
        assert_eq!(
            first_failing_outbound_gate(&json!({"protocol": "freedom"}), None),
            None
        );
        // Other outbounds may use it.
        let vless = json!({"protocol": "vless", "streamSettings": {"sockopt": {"addressPortStrategy": "SrvPortOnly"}}});
        assert_eq!(first_failing_outbound_gate(&vless, None), None);
    }

    #[test]
    fn g14_applies_from_v26_9_8() {
        let outbound = json!({"protocol": "freedom", "streamSettings": {"sockopt": {"addressPortStrategy": "SrvPortOnly"}}});
        assert!(
            check_outbound_compatibility(&outbound, Some(XrayCoreVersion::new(26, 7, 28))).is_ok()
        );
        let error = check_outbound_compatibility(&outbound, Some(XrayCoreVersion::new(26, 9, 8)))
            .unwrap_err();
        assert_eq!(error.kind(), ConfigModifyErrorKind::ValidationFailed);
        assert_eq!(error.detail(), CompatibilityGateId::G14.message());
    }

    #[test]
    fn g3_takes_priority_over_g13_when_both_would_fail() {
        // Bad transport AND security:none simultaneously — transport (G3) is the more
        // fundamental mismatch and must be reported first.
        let inbound = json!({
            "protocol":"vless",
            "settings":{
                "decryption":"none",
                "clients":[{"id":"a","flow":"xtls-rprx-vision"}]
            },
            "streamSettings":{"network":"ws","security":"none"}
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G3));
    }

    #[test]
    fn g9_rejects_hysteria_with_tcp() {
        let inbound = json!({
            "protocol":"hysteria",
            "settings":{"version":2,"users":[]},
            "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{
                "certificates":[{"certificateFile":"/c","keyFile":"/k"}]
            }}
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G9));
    }

    #[test]
    fn g10_rejects_hysteria_without_tls() {
        let inbound = json!({
            "protocol":"hysteria",
            "settings":{"version":2,"users":[]},
            "streamSettings":{"network":"hysteria","security":"none"}
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G10));
    }

    #[test]
    fn hysteria_tls_hysteria_transport_passes() {
        let inbound = json!({
            "protocol":"hysteria",
            "settings":{"version":2,"users":[]},
            "streamSettings":{
                "network":"hysteria",
                "security":"tls",
                "tlsSettings":{
                    "certificates":[{"certificateFile":"/c.pem","keyFile":"/k.pem"}]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn g12_rejects_empty_tls_paths() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{"decryption":"none","clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"tls",
                "tlsSettings":{"certificates":[{"certificateFile":"","keyFile":"/k"}]}
            }
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G12));
    }

    #[test]
    fn g12_rejects_empty_certificates_array() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{"decryption":"none","clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"tls",
                "tlsSettings":{"certificates":[]}
            }
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G12));
    }

    #[test]
    fn g12_accepts_pem_only_certificate() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{"decryption":"none","clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"tls",
                "tlsSettings":{
                    "certificates":[{
                        "certificate":["-----BEGIN CERTIFICATE-----","abc","-----END CERTIFICATE-----"],
                        "key":["-----BEGIN PRIVATE KEY-----","xyz","-----END PRIVATE KEY-----"]
                    }]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn g12_accepts_verify_without_key() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{"decryption":"none","clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"tls",
                "tlsSettings":{
                    "certificates":[{
                        "certificateFile":"/ca.pem",
                        "usage":"verify"
                    }]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn g12_accepts_multi_entry_when_all_complete() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{"decryption":"none","clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"tls",
                "tlsSettings":{
                    "certificates":[
                        {"certificateFile":"/a.pem","keyFile":"/a.key"},
                        {"certificateFile":"/b.pem","keyFile":"/b.key","usage":"issue"}
                    ]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn g12_rejects_incomplete_second_entry() {
        let inbound = json!({
            "protocol":"vless",
            "settings":{"decryption":"none","clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"tls",
                "tlsSettings":{
                    "certificates":[
                        {"certificateFile":"/a.pem","keyFile":"/a.key"},
                        {"certificateFile":"/b.pem","keyFile":""}
                    ]
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G12));
    }

    #[test]
    fn g12_message_exists() {
        assert!(CompatibilityGateId::G12.message().contains("certificate"));
    }

    #[test]
    fn g11_blocks_shadowsocks_non_tcp_transport() {
        let inbound = json!({
            "protocol":"shadowsocks",
            "settings":{"clients":[],"network":"tcp,udp"},
            "streamSettings":{"network":"xhttp","security":"none"}
        });
        assert_eq!(first_failing_gate(&inbound), Some(CompatibilityGateId::G11));
        assert!(!g11_shadowsocks_tcp_only("shadowsocks", "xhttp"));
    }

    #[test]
    fn reality_with_top_level_finalmask_tcp_passes_gates_since_g4_retired() {
        let inbound = json!({
            "protocol":"trojan",
            "settings":{"clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"reality",
                "realitySettings":{
                    "target":"www.example.com:443",
                    "privateKey":"abc",
                    "serverNames":["www.example.com"],
                    "shortIds":["abcd"]
                },
                "finalmask":{"tcp":[{"type":"sudoku","settings":{"password":"abc"}}]}
            }
        });
        // Xray-core composes them (Roadmap §2.6 stage 5.1): a warning, not a gate.
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn reality_with_finalmask_tcp_nested_inside_reality_settings_passes_gates() {
        // Historical (buggy) shape: `finalmask` nested inside `realitySettings` is not the
        // official wire location (finalmask is a sibling of realitySettings), so it must not
        // false-positive block an otherwise-valid Reality inbound.
        let inbound = json!({
            "protocol":"trojan",
            "settings":{"clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"reality",
                "realitySettings":{
                    "target":"www.example.com:443",
                    "privateKey":"abc",
                    "serverNames":["www.example.com"],
                    "shortIds":["abcd"],
                    "finalmask":{"tcp":[{"type":"fragment","settings":{}}]}
                }
            }
        });
        assert_eq!(first_failing_gate(&inbound), None);
    }

    #[test]
    fn reality_passes_gates_when_finalmask_tcp_empty_or_absent() {
        let base = json!({
            "protocol":"trojan",
            "settings":{"clients":[]},
            "streamSettings":{
                "network":"tcp",
                "security":"reality",
                "realitySettings":{
                    "target":"www.example.com:443",
                    "privateKey":"abc",
                    "serverNames":["www.example.com"],
                    "shortIds":["abcd"]
                }
            }
        });
        assert_eq!(first_failing_gate(&base), None);

        let mut with_empty = base;
        with_empty["streamSettings"]["finalmask"] = json!({"tcp": []});
        assert_eq!(first_failing_gate(&with_empty), None);
    }
}
