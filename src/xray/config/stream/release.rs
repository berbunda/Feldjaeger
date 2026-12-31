//! Additional stream checks for Xray 26.12.22, shared by preflight and composed edits.
//! Report only fixed field paths and reasons. A resolver may contain credentials.
use super::super::inbound_stream::validate_post_size;
use super::quic_params::{parse_quic_params, validate_quic_params};
use serde_json::Value;

fn check_quic(value: &Value, transport: &str) -> Result<(), &'static str> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    let mut draft = parse_quic_params(obj);
    draft.decimal_units = true;
    let mode = draft.congestion.to_ascii_lowercase();
    match (transport, mode.as_str()) {
        ("xdrive", "brutal" | "force-brutal") => return Err("XDRIVE supports bbr or reno."),
        ("xhttp" | "splithttp" | "xdns", "brutal") => {
            return Err("Use bbr, reno or force-brutal with a valid brutalUp.");
        }
        _ => {}
    }
    validate_quic_params(&draft).map_err(|_| {
        "Check QUIC settings. Rates use decimal units and must be zero or at least 524288 bps. force-brutal requires brutalUp."
    })
}

pub(crate) fn check_stream(stream: &Value) -> Result<(), String> {
    let method = stream["method"]
        .as_str()
        .or_else(|| stream["network"].as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let masks = &stream["finalmask"];
    let transport = if method == "xdrive" && !super::xdrive::xdrive_uses_h3(stream) {
        ""
    } else {
        method.as_str()
    };
    check_quic(&masks["quicParams"], transport)
        .map_err(|e| format!("finalmask.quicParams: {e}"))?;
    for (i, layer) in masks["udp"].as_array().into_iter().flatten().enumerate() {
        if !layer["type"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("xdns"))
        {
            continue;
        }
        for (j, resolver) in layer["settings"]["resolvers"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            check_quic(&resolver["quicConfig"], "xdns").map_err(|e| {
                format!("finalmask.udp[{i}].settings.resolvers[{j}].quicConfig: {e}")
            })?;
        }
    }
    for key in ["xhttpSettings", "splithttpSettings"] {
        let Some(settings) = stream.get(key) else {
            continue;
        };
        if settings.is_null() {
            continue;
        }
        validate_post_size(settings)
            .map_err(|_| format!("{key}.scMaxEachPostBytes requires 0 or a positive range."))?;
        let effective = settings.get("extra").unwrap_or(settings);
        if let Some(download) = effective.get("downloadSettings") {
            check_stream(download).map_err(|e| format!("{key}.downloadSettings.{e}"))?;
        }
        break;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;
    use crate::xray::config::{DECEMBER_RELEASE, XrayCoreVersion};
    use crate::xray::local_xray::{local_xray_bin, local_xray_stdout};
    use serde_json::json;

    #[test]
    fn december_bandwidth_and_transport_rules() {
        for (unit, bytes) in [
            ("kbps", 125),
            ("MB", 125_000),
            ("g", 125_000_000),
            ("tbps", 125_000_000_000),
        ] {
            assert_eq!(
                QuicParamsDraft::bandwidth(&format!("1 {unit}"), true),
                Ok(bytes)
            );
        }
        let value = json!({"brutalUp":" 512 kbps ","future":7});
        let mut draft = parse_quic_params(value.as_object().unwrap());
        assert!(validate_quic_params(&draft).is_ok());
        draft.decimal_units = true;
        assert!(validate_quic_params(&draft).is_err());
        assert_eq!(
            QuicParamsDraft::bandwidth(&draft.brutal_up, true),
            Ok(64000)
        );
        assert_eq!(quic_params_to_value(&draft), value);
        for mode in ["brutal", "force-brutal", "reno", "bbr"] {
            let cfg = json!({"congestion":mode,"brutalUp":"525 kbps"});
            assert_eq!(
                check_quic(&cfg, "xdrive").is_ok(),
                matches!(mode, "reno" | "bbr")
            );
            assert!(check_quic(&cfg, "hysteria").is_ok());
        }
    }

    #[test]
    fn december_extensions_survive_structured_edits() {
        use crate::xray::config::inbound_stream::{
            parse_xhttp, validate_xhttp_settings, xhttp_to_object,
        };
        for nested in [false, true] {
            let h2 = json!({"MaxReadFrameSize":32768,"future":[42]});
            let mut settings = json!({"h2Params":h2,"scMaxEachPostBytes":"0-0"});
            if nested {
                settings = json!({"extra":settings});
            }
            let mut draft = parse_xhttp(settings.as_object().unwrap());
            draft.core.path = "/other".into();
            validate_xhttp_settings(&draft).unwrap();
            let result = Value::Object(xhttp_to_object(&draft));
            assert_eq!(result.get("extra").unwrap_or(&result)["h2Params"], h2);
        }
        let xmc = json!({"protocolVersion":773,"paddings":[],"yggdrasil":{"api":"https://example.invalid","future":42}});
        let mut draft = parse_xmc_settings(&xmc).unwrap();
        finalmask_xmc::validate_xmc_settings(&draft, StreamDirection::Outbound).unwrap();
        draft.hostname = "local.test".into();
        let result = xmc_settings_to_value(&draft);
        for k in ["paddings", "yggdrasil", "protocolVersion"] {
            assert_eq!(result[k], xmc[k]);
        }
        let dns = json!({"domains":[{"names":["t.example.com"],"alphabet":"abcdefghijklmnopqrstuvwxyz234567","future":5}]});
        let mut draft = parse_xdns_settings(&dns).unwrap();
        draft.extra_poll = Some(1);
        assert_eq!(xdns_settings_to_value(&draft)["domains"], dns["domains"]);
    }

    #[test]
    fn turn_chain_and_privacy() {
        let settings = json!({"servers":[{"server":"turn:[::1]:3478?transport=udp","username":"user-canary","password":"pass-canary","future":42}],"other":true});
        let mut layer = FinalMaskLayerDraft {
            layer_type: "turn".into(),
            settings: settings.clone(),
        };
        let diff = crate::xray::redacted_json_diff(&json!({}), &settings);
        assert!(!format!("{diff:?}").contains("canary"));
        let mut fields = layer.turn_servers().unwrap().remove(0);
        fields[0] = "127.0.0.1".into();
        layer.update_turn_server(0, fields);
        assert_eq!(layer.settings["servers"][0]["future"], 42);
        for (chain, direction, ok) in [
            (FinalMaskChain::Udp, StreamDirection::Outbound, true),
            (FinalMaskChain::Udp, StreamDirection::Inbound, false),
            (FinalMaskChain::Tcp, StreamDirection::Outbound, false),
        ] {
            assert_eq!(
                validate_finalmask_layers(std::slice::from_ref(&layer), chain, direction).is_ok(),
                ok
            );
        }
        layer.remove_turn_server(0);
        assert!(turn::validate_turn(&layer.settings).is_err());
        layer.add_turn_server();
        assert!(turn::validate_turn(&layer.settings).is_err());
    }

    #[test]
    fn december_stream_parity() {
        let mut cases = Vec::new();
        let outbound =
            |stream: Value| json!({"outbounds":[{"protocol":"freedom","streamSettings":stream}]});
        for nested in [false, true] {
            for (size, ok) in [
                (json!(-1), false),
                (json!("-3--1"), false),
                (json!("-1-3"), false),
                (json!("5-0"), false),
                (json!("5-1"), true),
                (json!("0-5"), false),
                (json!("0-0"), true),
                (json!(0), true),
                (json!("1-5"), true),
            ] {
                let mut cfg =
                    json!({"scMaxEachPostBytes":size,"h2Params":{"MaxReadFrameSize":32768}});
                if nested {
                    cfg = json!({"extra":cfg});
                }
                let parsed =
                    crate::xray::config::inbound_stream::parse_xhttp(cfg.as_object().unwrap());
                assert_eq!(
                    crate::xray::config::inbound_stream::validate_xhttp_settings(&parsed).is_ok(),
                    ok
                );
                let stream = json!({"network":"xhttp","xhttpSettings":cfg});
                assert_eq!(check_stream(&stream).is_ok(), ok);
                cases.push((outbound(stream), true, ok));
            }
        }
        for transport in ["xhttp", "hysteria", "xdns"] {
            for (mode, up, old, new) in [
                ("brutal", "", true, transport == "hysteria"),
                ("bbr", "", true, true),
                ("reno", "", true, true),
                ("force-brutal", "", false, false),
                ("force-brutal", "512 kbps", true, false),
                ("force-brutal", "524288 bps", true, true),
            ] {
                let quic = json!({"congestion":mode,"brutalUp":up});
                let stream = if transport == "xdns" {
                    json!({"finalmask":{"udp":[{"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"alphabet":"abcdefghijklmnopqrstuvwxyz234567"}],"resolvers":[{"addrs":["udp://127.0.0.1:53"],"quicConfig":quic}]}}]}})
                } else {
                    let mut v = json!({"network":transport,"finalmask":{"quicParams":quic}});
                    if transport == "hysteria" {
                        v["hysteriaSettings"] = json!({"version":2});
                    }
                    v
                };
                assert_eq!(
                    check_stream(&stream).is_ok(),
                    new,
                    "{transport} {mode} {up}"
                );
                cases.push((outbound(stream), old, new));
            }
        }
        for scheme in ["udp", "udp+local"] {
            let addr = format!("{scheme}://127.0.0.1:53");
            for server in [json!(addr), json!({"address":addr,"port":53})] {
                cases.push((
                    json!({"dns":{"servers":[server]},"outbounds":[{"protocol":"freedom"}]}),
                    true,
                    true,
                ));
            }
        }
        for curves in [
            json!("X25519,FutureGroup"),
            json!(["X25519", "FutureGroup"]),
        ] {
            cases.push((outbound(json!({"network":"xhttp","security":"tls","tlsSettings":{"curvePreferences":curves}})),true,true));
        }
        for (servers, ok) in [
            (json!([]), false),
            (json!([null]), false),
            (json!([{"server":"127.0.0.1"}]), false),
            (
                json!([{"server":"turn:127.0.0.1?transport=tcp","username":"fixture","password":"fixture"}]),
                false,
            ),
            (
                json!([{"server":"turn:127.0.0.1","username":"fixture","password":"fixture"}]),
                true,
            ),
        ] {
            let settings = json!({"servers":servers});
            assert_eq!(turn::validate_turn(&settings).is_ok(), ok);
            cases.push((
                outbound(json!({"finalmask":{"udp":[{"type":"turn","settings":settings}]}})),
                false,
                ok,
            ));
        }
        let Some(bin) = local_xray_bin() else { return };
        let version = local_xray_stdout(&["version"])
            .and_then(|v| XrayCoreVersion::parse(&v))
            .unwrap();
        let path = std::env::temp_dir().join(format!("fj-e-{}.json", uuid::Uuid::new_v4()));
        let mut failed = vec![];
        eprintln!("{} stream cases on {version}", cases.len());
        for (idx, (config, old, new)) in cases.into_iter().enumerate() {
            std::fs::write(&path, config.to_string()).unwrap();
            let status = std::process::Command::new(&bin)
                .args(["run", "-test", "-c"])
                .arg(&path)
                .output()
                .unwrap()
                .status;
            if status.success()
                != if version >= DECEMBER_RELEASE {
                    new
                } else {
                    old
                }
            {
                failed.push(idx);
            }
        }
        let _ = std::fs::remove_file(path);
        assert!(failed.is_empty(), "Unexpected results for cases {failed:?}");
    }
}
