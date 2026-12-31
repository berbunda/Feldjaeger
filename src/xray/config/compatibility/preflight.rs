//! Read-only release checks. Keep source indices even when Override reorders outbounds.
use super::core_version::{
    DECEMBER_RELEASE,
    ReleaseEffect::{self, *},
    XrayCoreVersion,
};
use super::{matrix::removed_endpoint_key, warnings::effect_label};
use serde_json::Value;
use std::collections::BTreeMap;

struct Entry<'a> {
    file: &'a str,
    index: usize,
    value: &'a Value,
}

fn tag(v: &Value) -> &str {
    v.get("tag").and_then(Value::as_str).unwrap_or_default()
}

fn effective<'a>(roots: &'a BTreeMap<String, Value>, section: &str) -> Vec<Entry<'a>> {
    let mut rows: Vec<Entry<'a>> = Vec::new();
    for (n, (file, root)) in roots.iter().enumerate() {
        let Some(items) = root.get(section).and_then(Value::as_array) else {
            continue;
        };
        // Xray takes the first file verbatim. Later files replace the first matching
        // tag (including ""), staging non-tail outbound additions until the file ends.
        let mut pending = Vec::new();
        let prepend = section == "outbounds" && !file.to_ascii_lowercase().contains("tail");
        for (index, value) in items.iter().enumerate() {
            let item = Entry { file, index, value };
            let key = tag(value);
            if n > 0
                && let Some(old) = rows.iter_mut().find(|r| tag(r.value) == key)
            {
                *old = item;
            } else if n > 0 && prepend {
                pending.push(item)
            } else {
                rows.push(item)
            }
        }
        if !pending.is_empty() {
            rows.splice(..0, pending);
        }
    }
    rows
}

/// Returns a hard activation block and safe, source-located messages.
pub(crate) fn preflight(
    roots: &BTreeMap<String, Value>,
    version: XrayCoreVersion,
) -> (bool, Vec<String>) {
    let mut lines = Vec::new();
    let mut blocked = false;
    let modern = version >= DECEMBER_RELEASE;
    let mut issue = |file: &str, path: String, effect: ReleaseEffect, action: &str| {
        if modern == (effect == Introduced) {
            return;
        }
        blocked |= matches!(effect, Removed | Invalid);
        lines.push(format!(
            "{file} · {path} · {version} · {} ({DECEMBER_RELEASE}) — {action}",
            effect_label(effect)
        ));
    };
    if let Some((file, _)) = roots
        .iter()
        .rev()
        .find(|(_, r)| r.get("reverse").is_some_and(|v| !v.is_null()))
    {
        issue(
            file,
            "$.reverse".into(),
            Removed,
            "Migrate root reverse manually to VLESS Reverse.",
        );
    }
    for (file, root) in roots {
        if root["env"].get("XRAY_CONE_DISABLED").is_some() {
            issue(
                file,
                "$.env.XRAY_CONE_DISABLED".into(),
                Ignored,
                "The core no longer reads this variable. Existing values are preserved.",
            );
        }
        for (i, server) in root["dns"]["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if server
                .as_str()
                .or_else(|| server["address"].as_str())
                .is_some_and(|s| {
                    let s = s.to_ascii_lowercase();
                    s.starts_with("udp://") || s.starts_with("udp+local://")
                })
            {
                issue(
                    file,
                    format!("$.dns.servers[{i}]"),
                    Introduced,
                    "Check explicit UDP DNS schemes before downgrading.",
                );
            }
        }
    }
    for section in ["outbounds", "inbounds"] {
        for Entry {
            file,
            index,
            value: v,
        } in effective(roots, section)
        {
            let base = format!("$.{section}[{index}]");
            let mut add = |suffix: &str, effect, action: &str| {
                issue(file, format!("{base}.{suffix}"), effect, action)
            };
            let stream = &v["streamSettings"];
            if modern && let Err(reason) = super::super::stream::release::check_stream(stream) {
                add("streamSettings", Invalid, &reason);
            }
            for (idx, layer) in stream["finalmask"]["udp"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                if layer["type"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("turn"))
                {
                    let location = format!("streamSettings.finalmask.udp[{idx}]");
                    add(
                        &location,
                        Introduced,
                        "TURN requires 26.12.22 and a UDP outbound.",
                    );
                    if idx != 0
                        || section == "inbounds"
                        || super::super::stream::turn::validate_turn(&layer["settings"]).is_err()
                    {
                        add(
                            &location,
                            Invalid,
                            "Use TURN on a UDP outbound with a non-empty list of authenticated servers.",
                        );
                    }
                }
            }
            for key in ["brutalUp", "brutalDown"] {
                if let Some(text) = stream["finalmask"]["quicParams"][key].as_str() {
                    use super::super::stream::QuicParamsDraft;
                    if let (Ok(old), Ok(new)) = (
                        QuicParamsDraft::bandwidth(text, false),
                        QuicParamsDraft::bandwidth(text, true),
                    ) && old != new
                    {
                        add(
                            &format!("streamSettings.finalmask.quicParams.{key}"),
                            Caution,
                            &format!(
                                "Decimal units change the rate from {old} to {new} bytes/s. Review the configured rate."
                            ),
                        );
                    }
                }
            }
            let transport_key = if stream["method"].is_null() {
                "network"
            } else {
                "method"
            };
            let transport = stream[transport_key]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if transport == "xdrive" {
                add(
                    &format!("streamSettings.{transport_key}"),
                    PeerChange,
                    "Check the XDRIVE peer version and plan rollback on both ends.",
                );
            }
            if let Some(masks) = stream["finalmask"]["tcp"].as_array() {
                for (i, mask) in masks.iter().enumerate() {
                    if mask["type"]
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case("proxy-protocol"))
                    {
                        add(
                            &format!("streamSettings.finalmask.tcp[{i}].type"),
                            Introduced,
                            "Older cores require legacy Freedom proxyProtocol.",
                        );
                    }
                    if mask["type"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("turn"))
                    {
                        add(
                            &format!("streamSettings.finalmask.tcp[{i}]"),
                            Invalid,
                            "TURN only works in finalmask.udp on an outbound.",
                        );
                    }
                    if mask["type"] == "xmc" {
                        add(
                            &format!("streamSettings.finalmask.tcp[{i}].type"),
                            PeerChange,
                            "Check the XMC peer version and plan rollback on both ends.",
                        );
                    }
                }
            }
            if section != "outbounds" {
                continue;
            }
            let protocol = v["protocol"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let settings = &v["settings"];
            if let Some(key) = removed_endpoint_key(&protocol)
                && settings.get(key).is_some()
            {
                add(
                    &format!("settings.{key}"),
                    Removed,
                    if matches!(protocol.as_str(), "vless" | "trojan" | "socks") {
                        "In Outbounds, right-click the row to review conversion. Resolve conflicts in Raw JSON."
                    } else {
                        "Review endpoints and users manually in Raw JSON. This protocol has no structured conversion."
                    },
                );
            }
            if let Some(mux) = v.get("mux") {
                add(
                    "mux",
                    Ignored,
                    if settings["multiplex"].is_object()
                        && matches!(protocol.as_str(), "vless" | "vmess")
                    {
                        "Both forms exist. Review settings.multiplex before removing legacy mux."
                    } else if mux["enabled"] == true {
                        "Enabled Mux will stop working. Review settings.multiplex for VLESS/VMess."
                    } else {
                        "Review legacy mux before updating."
                    },
                );
            }
            if matches!(protocol.as_str(), "vless" | "vmess") {
                let draft = crate::xray::config::MultiplexDraft::parse(settings.get("multiplex"));
                let drive = transport == "xdrive" && protocol == "vless";
                if let Err(message) = draft.description(drive, !settings["reverse"].is_null()) {
                    add("settings.multiplex", Invalid, &message);
                } else if protocol == "vless"
                    && matches!(transport.as_str(), "xhttp" | "splithttp")
                    && draft.values().is_ok_and(|limits| limits[0] > 0)
                {
                    add(
                        "settings.multiplex.maxInnerConns",
                        Caution,
                        "Review VLESS Multiplex over XHTTP XMUX.",
                    );
                }
            }
            match protocol.as_str() {
                "vless" | "vmess" if settings["multiplex"].is_object() => add(
                    "settings.multiplex",
                    Introduced,
                    "Use legacy mux on older cores.",
                ),
                "blackhole" | "block" => add(
                    "protocol",
                    Deprecated,
                    "Review a blocking Freedom firewall rule.",
                ),
                "freedom" | "direct" => {
                    if settings["finalRules"].is_array() {
                        add(
                            "settings.finalRules",
                            Deprecated,
                            if settings["firewall"].is_array() {
                                "firewall takes precedence. Review both arrays."
                            } else {
                                "Review migration to firewall."
                            },
                        );
                    }
                    if settings["firewall"].is_array() {
                        add(
                            "settings.firewall",
                            Introduced,
                            "Review finalRules before using this core.",
                        );
                    }
                    if matches!(settings["proxyProtocol"].as_u64(), Some(1 | 2)) {
                        add(
                            "settings.proxyProtocol",
                            Deprecated,
                            "Review proxy-protocol in streamSettings.finalmask.tcp.",
                        );
                    }
                }
                _ => {}
            }
        }
    }
    super::super::year_end::report(roots, version, &mut lines);
    (blocked, lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn december_preflight_checks_effective_stream_without_credentials() {
        let root = json!({"env":{"XRAY_CONE_DISABLED":"legacy-canary"},"dns":{"servers":["udp://127.0.0.1",{"address":"udp+local://127.0.0.1"}]},
        "outbounds":[{"protocol":"freedom","streamSettings":{"network":"xhttp","finalmask":{"quicParams":{"brutalUp":"512 kbps"},"udp":[{"type":"turn","settings":{"servers":[{"username":"private-canary"}]}}]}}}]});
        let roots = BTreeMap::from([("config.json".to_owned(), root)]);
        let (blocked, new) = preflight(&roots, DECEMBER_RELEASE);
        let text = new.join(" ");
        assert!(
            blocked
                && text.contains("64000")
                && text.contains("XRAY_CONE_DISABLED")
                && text.contains("TURN")
        );
        let (blocked, old) = preflight(&roots, XrayCoreVersion::new(26, 11, 9));
        assert!(!blocked && old.iter().filter(|s| s.contains("dns.servers")).count() == 2);
        assert!(!text.contains("canary") && !old.join(" ").contains("canary"));
    }

    #[test]
    fn removed_keys_are_scoped_and_safe() {
        for (protocol, key) in [
            ("vless", "vnext"),
            ("vmess", "vnext"),
            ("socks", "servers"),
            ("trojan", "servers"),
            ("http", "servers"),
            ("shadowsocks", "servers"),
        ] {
            let roots = BTreeMap::from([(
                "a.json".into(),
                json!({"outbounds":[{"protocol":protocol,"settings":{key:null,"address":"PRIVATE"}}]}),
            )]);
            let (block, lines) = preflight(&roots, DECEMBER_RELEASE);
            assert!(
                block
                    && lines.len() == 1
                    && lines[0].contains(key)
                    && !lines[0].contains("PRIVATE")
            );
            assert!(!preflight(&roots, XrayCoreVersion::new(26, 11, 9)).0);
        }
    }
    #[test]
    fn override_preserves_source_locations() {
        let roots = BTreeMap::from([
            (
                "01.json".into(),
                json!({"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[]}}]}),
            ),
            (
                "02.json".into(),
                json!({"outbounds":[{"tag":"b","protocol":"dns","settings":{"servers":[]}},{"tag":"a","protocol":"vless","settings":{"reverse":{}},"mux":{"enabled":true}}]}),
            ),
        ]);
        let (block, lines) = preflight(&roots, DECEMBER_RELEASE);
        assert!(
            !block
                && lines.len() == 1
                && lines[0].contains("02.json · $.outbounds[1].mux")
                && lines[0].contains("Enabled")
        );
    }
    #[test]
    fn effects_and_peer_changes() {
        let mut roots = BTreeMap::from([(
            "a.json".into(),
            json!({"inbounds":[{"streamSettings":{"network":"xdrive","finalmask":{"tcp":[{"type":"xmc"}]}}}],"outbounds":[{"protocol":"direct","settings":{"proxyProtocol":2,"finalRules":[],"firewall":[]}},{"protocol":"block"}]}),
        )]);
        let (block, lines) = preflight(&roots, DECEMBER_RELEASE);
        assert!(!block && lines.len() == 5);
        assert_eq!(
            preflight(&roots, XrayCoreVersion::new(26, 11, 9)).1.len(),
            1
        );
        roots.get_mut("a.json").unwrap()["reverse"] = json!({});
        assert!(preflight(&roots, DECEMBER_RELEASE).0);
    }
}
