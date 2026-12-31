//! VLESS settings.multiplex since Xray 26.12.22. The old outbound mux and
//! transport xmux are independent objects with different zero semantics.
use super::{MUX_XUDP_PROXY_UDP443_VALUES, OutboundMux, validate_outbound_mux};
use crate::xray::config::XrayCoreVersion;
use serde_json::{Map, Value};

const LIMITS: [(&str, i64); 4] = [
    ("maxInnerConns", i16::MAX as i64),
    ("xudpMaxInnerConns", i16::MAX as i64),
    ("maxReuseTimes", i32::MAX as i64),
    ("xudpMaxReuseTimes", i32::MAX as i64),
];
const POLICY: &str = "xudpProxyUDP443";

/// Blank inputs mean omitted keys. Untouched nulls and unknown keys stay in the source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiplexDraft {
    /// TCP pool size, XUDP pool size, TCP reuse and XUDP reuse, in that order.
    pub limits: [String; 4],
    /// Empty selects the core's reject policy.
    pub udp443: String,
    /// Wrong wire type. Preserve the original value for manual review.
    pub unsupported: bool,
    /// Existing object, including an empty one.
    pub present: bool,
}

impl MultiplexDraft {
    pub(crate) fn parse(raw: Option<&Value>) -> Self {
        let mut d = Self::default();
        let Some(raw) = raw.filter(|v| !v.is_null()) else {
            return d;
        };
        d.present = true;
        d.unsupported = !raw.is_object();
        for ((key, _), field) in LIMITS.iter().zip(&mut d.limits) {
            if let Some(value) = raw.get(*key).filter(|v| !v.is_null()) {
                if let Some(n) = value.as_i64() {
                    *field = n.to_string()
                } else {
                    d.unsupported = true;
                }
            }
        }
        if let Some(value) = raw.get(POLICY).filter(|v| !v.is_null()) {
            if let Some(text) = value.as_str() {
                d.udp443 = text.to_owned()
            } else {
                d.unsupported = true;
            }
        }
        d
    }

    pub(crate) fn values(&self) -> Result<[i64; 4], String> {
        if self.unsupported {
            return Err("settings.multiplex: invalid field type. Review Raw JSON.".into());
        }
        let mut values = [0; 4];
        for ((key, max), (text, value)) in LIMITS.iter().zip(self.limits.iter().zip(&mut values)) {
            if text.trim().is_empty() {
                continue;
            }
            *value = text
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|v| (0..=*max).contains(v))
                .ok_or_else(|| {
                    format!("settings.multiplex.{key} must be an integer from 0 to {max}.")
                })?;
        }
        if !self.udp443.is_empty() && !MUX_XUDP_PROXY_UDP443_VALUES.contains(&self.udp443.as_str())
        {
            return Err("settings.multiplex.xudpProxyUDP443 must be reject, allow or skip.".into());
        }
        Ok(values)
    }

    pub(crate) fn apply(&self, settings: &mut Map<String, Value>) -> Result<(), String> {
        let old = Self::parse(settings.get("multiplex"));
        if *self == old {
            return Ok(());
        }
        let numbers = self.values()?;
        let mut object = settings
            .get("multiplex")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (i, (key, _)) in LIMITS.iter().enumerate() {
            if self.limits[i] == old.limits[i] {
                continue;
            }
            if self.limits[i].trim().is_empty() {
                object.remove(*key);
            } else {
                object.insert((*key).into(), Value::from(numbers[i]));
            }
        }
        if self.udp443 != old.udp443 {
            if self.udp443.is_empty() {
                object.remove(POLICY);
            } else {
                object.insert(POLICY.into(), Value::String(self.udp443.clone()));
            }
        }
        if object.is_empty() {
            settings.remove("multiplex");
        } else {
            settings.insert("multiplex".into(), Value::Object(object));
        }
        Ok(())
    }

    /// Derive the effective legacy pools without changing the source. A negative XUDP
    /// value used to bypass TCP sharing, which zero cannot express in the new schema.
    pub(crate) fn from_legacy(mux: &OutboundMux, source: XrayCoreVersion) -> Result<Self, String> {
        if mux.foreign.is_some() || !mux.extras.is_empty() || validate_outbound_mux(mux).is_err() {
            return Err(
                "Legacy mux has unknown or invalid fields. Review Raw JSON before converting."
                    .into(),
            );
        }
        let behavior = mux.behavior_for_core(Some(source));
        let tcp = behavior.effective_concurrency.unwrap_or(0).max(0);
        let udp = behavior.effective_xudp_concurrency.unwrap_or(0);
        if !mux.enabled {
            if !mux.concurrency.is_empty()
                || !mux.xudp_concurrency.is_empty()
                || !mux.xudp_proxy_udp443.is_empty()
            {
                return Err("Disabled mux contains inactive settings. Review them before explicitly removing mux.".into());
            }
            return Ok(Self::default());
        }
        if udp < 0 && tcp > 0 {
            return Err("Negative xudpConcurrency bypasses TCP Mux. New zero shares TCP. Choose the UDP behavior manually.".into());
        }
        let udp = udp.max(0);
        let reuse = |n| {
            if n > 0 {
                behavior.connection_reuse_limit.to_string()
            } else {
                String::new()
            }
        };
        Ok(Self {
            limits: [tcp.to_string(), udp.to_string(), reuse(tcp), reuse(udp)],
            udp443: mux.xudp_proxy_udp443.clone(),
            ..Self::default()
        })
    }

    pub(crate) fn description(&self, xdrive: bool, reverse: bool) -> Result<String, String> {
        let [tcp, udp, reuse, xreuse] = self.values()?;
        if reverse && xdrive {
            return Ok("VLESS Reverse opens its own multiplexed connection.".into());
        }
        let active = tcp > 0 || udp > 0;
        if xdrive && active && self.udp443 == "skip" {
            return Err("settings.multiplex.xudpProxyUDP443: XDRIVE does not support skip on an active pool.".into());
        }
        if !active && !xdrive {
            return Ok("Both pools are off.".into());
        }
        let pool = |n: i64, r: i64| {
            let (size, reuse) = if xdrive {
                (n.max(128), 65535)
            } else {
                (n, if r == 0 { 1024 } else { r })
            };
            format!("{size} inner connections, reuse {reuse}")
        };
        let tcp = if tcp == 0 && !xdrive {
            "off".into()
        } else {
            pool(tcp, reuse)
        };
        let udp = if udp == 0 {
            "shares TCP".into()
        } else {
            pool(udp, xreuse)
        };
        let policy = if !active || self.udp443.is_empty() {
            "reject"
        } else {
            &self.udp443
        };
        Ok(format!("TCP {tcp} · XUDP {udp} · UDP/443 {policy}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xray::config::{
        CompatibilityWarningId, DECEMBER_RELEASE, check_outbound_compatibility, outbound_warnings,
    };
    use serde_json::json;

    #[test]
    fn multiplex_roundtrip_edits_only_requested_fields() {
        let mut settings = json!({"multiplex":{"maxInnerConns":null,"maxReuseTimes":0,"future":{"k":true}},"id":"unchanged"});
        let before = settings.clone();
        let mut draft = MultiplexDraft::parse(settings.get("multiplex"));
        draft.apply(settings.as_object_mut().unwrap()).unwrap();
        assert_eq!(settings, before);
        draft.limits[1] = "17".into();
        draft.apply(settings.as_object_mut().unwrap()).unwrap();
        let mut expected = before;
        expected["multiplex"]["xudpMaxInnerConns"] = json!(17);
        assert_eq!(settings, expected);
        assert!(
            draft
                .description(false, false)
                .unwrap()
                .contains("17 inner connections, reuse 1024")
        );
        assert!(
            draft
                .description(false, false)
                .unwrap()
                .contains("UDP/443 reject")
        );
        assert!(
            MultiplexDraft::default()
                .description(false, false)
                .unwrap()
                .contains("off")
        );
        let auto = MultiplexDraft::default().description(true, false).unwrap();
        assert!(auto.contains("128 inner connections, reuse 65535"));
        draft.limits[0] = "500".into();
        let drive = draft.description(true, false).unwrap();
        assert!(
            drive.contains("500 inner connections, reuse 65535")
                && drive.contains("128 inner connections, reuse 65535")
        );
    }

    #[test]
    fn multiplex_migration_resolves_legacy_defaults_and_refuses_ambiguity() {
        let november = XrayCoreVersion::new(26, 11, 9);
        let earlier = XrayCoreVersion::new(26, 10, 31);
        for (source, tcp, udp, expected) in [
            (november, "", "", [128, 0, 1024, 0]),
            (november, "0", "0", [128, 0, 1024, 0]),
            (november, "8", "16", [128, 16, 1024, 1024]),
            (earlier, "", "", [8, 0, 128, 0]),
            (earlier, "9", "10", [9, 10, 128, 128]),
            (november, "-1", "12", [0, 12, 0, 1024]),
            (november, "-1", "-1", [0, 0, 0, 0]),
        ] {
            let old = OutboundMux {
                enabled: true,
                concurrency: tcp.into(),
                xudp_concurrency: udp.into(),
                xudp_proxy_udp443: "allow".into(),
                ..Default::default()
            };
            let new = MultiplexDraft::from_legacy(&old, source).unwrap();
            assert_eq!(new.values().unwrap(), expected);
            let mut fields = Map::new();
            new.apply(&mut fields).unwrap();
            assert_eq!(fields["multiplex"]["xudpProxyUDP443"], "allow");
            assert!(fields["multiplex"].get("enabled").is_none());
        }
        let mut old = OutboundMux::default();
        assert_eq!(
            MultiplexDraft::from_legacy(&old, november).unwrap(),
            MultiplexDraft::default()
        );
        old.xudp_concurrency = "-1".into();
        assert!(MultiplexDraft::from_legacy(&old, november).is_err());
        old.enabled = true;
        assert!(MultiplexDraft::from_legacy(&old, november).is_err());
        old.xudp_concurrency.clear();
        old.extras.insert("future".into(), json!(1));
        assert!(MultiplexDraft::from_legacy(&old, november).is_err());
    }

    #[test]
    fn multiplex_xhttp_warning_follows_active_tcp_pool() {
        let mut v = json!({"protocol":"vless","mux":{"enabled":"foreign"},"streamSettings":{"method":"xhttp"},"settings":{"multiplex":{"maxInnerConns":1}}});
        let ids = |v: &Value| {
            outbound_warnings(v, Some(DECEMBER_RELEASE))
                .into_iter()
                .map(|w| w.id)
                .collect::<Vec<_>>()
        };
        let first = ids(&v);
        assert!(first.contains(&CompatibilityWarningId::MultiplexXhttp));
        assert!(first.contains(&CompatibilityWarningId::MuxIgnored));
        assert!(!first.contains(&CompatibilityWarningId::MuxRejected));
        v["settings"]["multiplex"] = json!({"xudpMaxInnerConns":8});
        assert!(!ids(&v).contains(&CompatibilityWarningId::MultiplexXhttp));
    }

    #[test]
    fn multiplex_limits_and_official_core_parity() {
        use crate::xray::local_xray::{local_xray_bin, local_xray_stdout};
        let version = local_xray_stdout(&["version"]).and_then(|s| XrayCoreVersion::parse(&s));
        let bin = local_xray_bin();
        let path = std::env::temp_dir().join(format!(
            "feldjaeger-multiplex-{}.json",
            uuid::Uuid::new_v4()
        ));
        let mut cases = vec![
            (json!({}), true),
            (Value::Null, true),
            (json!("bad"), false),
            (json!({"xudpProxyUDP443":"Skip"}), false),
            (json!({"maxInnerConns":1,"xudpProxyUDP443":"skip"}), true),
            (
                json!({"maxInnerConns":0,"xudpMaxInnerConns":0,"maxReuseTimes":0}),
                true,
            ),
            (
                json!({"xudpMaxInnerConns":1,"xudpProxyUDP443":"allow"}),
                true,
            ),
        ];
        for (key, max) in LIMITS {
            for (value, valid) in [
                (json!(-1), false),
                (json!(max), true),
                (json!(max + 1), false),
                (json!("1"), false),
                (Value::Null, true),
            ] {
                cases.push((json!({key:value}), valid));
            }
        }
        eprintln!("Multiplex parity: {} cases, core {version:?}", cases.len());
        for (i, (value, valid)) in cases.into_iter().enumerate() {
            let outbound = json!({"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none","multiplex":value}});
            assert_eq!(
                check_outbound_compatibility(&outbound, Some(DECEMBER_RELEASE)).is_ok(),
                valid,
                "case {i}"
            );
            assert!(
                check_outbound_compatibility(&outbound, Some(XrayCoreVersion::new(26, 11, 9)))
                    .is_ok()
            );
            if let (Some(bin), Some(version)) = (&bin, version) {
                std::fs::write(
                    &path,
                    serde_json::to_vec(&json!({"outbounds":[outbound]})).unwrap(),
                )
                .unwrap();
                let result = std::process::Command::new(bin)
                    .args(["run", "-test", "-c"])
                    .arg(&path)
                    .output()
                    .unwrap();
                assert_eq!(
                    result.status.success(),
                    valid || version < DECEMBER_RELEASE,
                    "{version} case {i}"
                );
            }
        }
        if path.exists() {
            std::fs::remove_file(path).unwrap();
        }
    }
}
