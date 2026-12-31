//! Explicit conversion of the three supported pre-26.12.22 endpoint formats.
use super::{apply_outbound_settings, outbound_shell_blocker, parse_outbound_settings};
use crate::xray::config::compatibility::removed_endpoint_key;
use serde_json::Value;

/// Scoped to outbound settings. DNS and TURN lists have unrelated semantics.
pub(crate) fn legacy_endpoint_key(outbound: &Value) -> Option<&'static str> {
    let protocol = outbound.get("protocol")?.as_str()?.to_ascii_lowercase();
    let key = removed_endpoint_key(&protocol)?;
    outbound.get("settings")?.get(key).map(|_| key)
}

/// A missing nested key is a no-op, including a second pass over a converted object.
/// Validate through the existing editors but copy the original field values so that
/// whitespace, explicit empty strings and unrelated settings survive migration.
pub(crate) fn flatten_legacy_endpoint(outbound: &Value) -> Result<Option<Value>, String> {
    let Some(key) = legacy_endpoint_key(outbound) else {
        return Ok(None);
    };
    let draft = parse_outbound_settings(outbound).ok_or_else(|| {
        outbound_shell_blocker(outbound)
            .unwrap_or_else(|| "This protocol requires manual migration in Raw JSON.".into())
    })?;
    let mut checked = outbound.clone();
    apply_outbound_settings(&mut checked, &draft).map_err(|e| e.message())?;
    let mut result = outbound.clone();
    let settings = result
        .get_mut("settings")
        .and_then(Value::as_object_mut)
        .ok_or("Missing settings object.")?;
    // The parsers have checked cardinality and the complete server/user key lists.
    let server = outbound["settings"][key][0]
        .as_object()
        .ok_or("Expected one server.")?;
    let user = server
        .get("users")
        .and_then(|u| u.get(0))
        .and_then(Value::as_object);
    for (field, value) in server
        .iter()
        .filter(|(k, _)| *k != "users")
        .chain(user.into_iter().flatten())
    {
        if settings.get(field).is_some_and(|v| !v.is_null()) {
            return Err("Both flat and nested fields exist. Resolve them in Raw JSON.".into());
        }
        let value = match field.as_str() {
            "port" | "level" => {
                let number = checked["settings"][field]
                    .as_u64()
                    .ok_or("Invalid endpoint port or level.")?;
                if !value.is_u64() && !value.is_string() {
                    return Err("Invalid endpoint port or level.".into());
                }
                Value::from(number)
            }
            "flow" if key == "servers" => {
                return Err("Trojan flow has no flat equivalent. Review it in Raw JSON.".into());
            }
            _ => value.clone(),
        };
        settings.insert(field.clone(), value);
    }
    settings.remove(key);
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn endpoint_conversion_is_local_and_idempotent() {
        for (protocol, key, server, expected) in [
            (
                "vless",
                "vnext",
                json!({"address":"example.org","port":443,"users":[{"id":"private-id","encryption":"none","flow":"xtls-rprx-vision","level":0,"email":"a"}]}),
                json!({"address":"example.org","port":443,"id":"private-id","encryption":"none","flow":"xtls-rprx-vision","level":0,"email":"a"}),
            ),
            (
                "trojan",
                "servers",
                json!({"address":"a","port":"443","password":" private ","level":1,"email":""}),
                json!({"address":"a","port":443,"password":" private ","level":1,"email":""}),
            ),
            (
                "socks",
                "servers",
                json!({"address":"b","port":1080,"users":[{"user":" u ","pass":" private ","email":"e","level":1}]}),
                json!({"address":"b","port":1080,"user":" u ","pass":" private ","email":"e","level":1}),
            ),
            (
                "socks",
                "servers",
                json!({"address":"a","port":1080}),
                json!({"address":"a","port":1080}),
            ),
        ] {
            let original = json!({"tag":"keep","protocol":protocol,"settings":{key:[server],"future":{"a":null}},"streamSettings":{"future":1},"mux":{"enabled":true}});
            let mut wanted = original.clone();
            wanted["settings"] = expected;
            wanted["settings"]["future"] = json!({"a":null});
            let converted = flatten_legacy_endpoint(&original).unwrap().unwrap();
            assert_eq!(converted, wanted);
            assert_eq!(flatten_legacy_endpoint(&converted), Ok(None));
        }
    }

    #[test]
    fn endpoint_conversion_rejects_ambiguous_or_lossy_forms() {
        for (protocol, key) in [
            ("vless", "vnext"),
            ("trojan", "servers"),
            ("socks", "servers"),
            ("vmess", "vnext"),
            ("http", "servers"),
            ("shadowsocks", "servers"),
        ] {
            for nested in [
                json!(null),
                json!([]),
                json!({}),
                json!([{}, {}]),
                json!([{"address":"a","port":1,"future":1}]),
            ] {
                let original = json!({"protocol":protocol,"settings":{key:nested}});
                assert!(flatten_legacy_endpoint(&original).is_err());
            }
            let mixed = json!({"protocol":protocol,"settings":{"address":"b",key:[{"address":"a","port":1}]}});
            assert!(flatten_legacy_endpoint(&mixed).is_err());
        }
        for item in [
            json!({"protocol":"dns","settings":{"servers":[{}]}}),
            json!({"protocol":"freedom","streamSettings":{"finalmask":{"udp":[{"type":"turn","settings":{"servers":[{}]}}]}}}),
        ] {
            assert_eq!(flatten_legacy_endpoint(&item), Ok(None));
        }
    }

    #[test]
    fn endpoint_parity_with_local_xray() {
        use crate::xray::config::{DECEMBER_RELEASE, XrayCoreVersion};
        use crate::xray::local_xray::{local_xray_bin, local_xray_stdout};
        let Some(bin) = local_xray_bin() else { return };
        let version = XrayCoreVersion::parse(&local_xray_stdout(&["version"]).unwrap()).unwrap();
        let path =
            std::env::temp_dir().join(format!("feldjaeger-endpoint-{}.json", uuid::Uuid::new_v4()));
        for (protocol, key, server) in [
            (
                "vless",
                "vnext",
                json!({"address":"127.0.0.1","port":443,"users":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none"}]}),
            ),
            (
                "trojan",
                "servers",
                json!({"address":"127.0.0.1","port":443,"password":"test"}),
            ),
            (
                "socks",
                "servers",
                json!({"address":"127.0.0.1","port":1080,"users":[{"user":"test","pass":"test"}]}),
            ),
        ] {
            let nested = json!({"protocol":protocol,"tag":"proxy","settings":{key:[server]}});
            let flat = flatten_legacy_endpoint(&nested).unwrap().unwrap();
            let mut mixed = flat.clone();
            mixed["settings"][key] = nested["settings"][key].clone();
            let mut null = flat.clone();
            null["settings"][key] = Value::Null;
            for (name, object, expected) in [
                ("flat", flat, true),
                ("nested", nested, version < DECEMBER_RELEASE),
                ("mixed", mixed, version < DECEMBER_RELEASE),
                ("null", null, version < DECEMBER_RELEASE),
            ] {
                std::fs::write(
                    &path,
                    serde_json::to_vec(&json!({"outbounds":[object]})).unwrap(),
                )
                .unwrap();
                let result = std::process::Command::new(&bin)
                    .args(["run", "-test", "-c"])
                    .arg(&path)
                    .output()
                    .unwrap();
                assert_eq!(
                    result.status.success(),
                    expected,
                    "{version} {protocol} {name}"
                );
            }
        }
        std::fs::remove_file(path).unwrap();
    }
}
