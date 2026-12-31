//! UDP TURN relay settings. Only patch explicitly edited fields and retain extension keys.
use super::finalmask::FinalMaskLayerDraft;
use serde_json::{Value, json};

const FIELDS: [&str; 3] = ["server", "username", "password"];

impl FinalMaskLayerDraft {
    pub fn is_turn(&self) -> bool {
        self.layer_type.trim().eq_ignore_ascii_case("turn")
    }

    pub fn turn_servers(&self) -> Option<Vec<[String; 3]>> {
        let Some(servers) = self.settings.get("servers") else {
            return Some(vec![]);
        };
        servers
            .as_array()?
            .iter()
            .map(|entry| {
                let obj = entry.as_object()?;
                if FIELDS
                    .iter()
                    .any(|key| obj.get(*key).is_some_and(|v| !v.is_string()))
                {
                    return None;
                }
                Some(FIELDS.map(|key| entry[key].as_str().unwrap_or_default().into()))
            })
            .collect()
    }
    pub fn update_turn_server(&mut self, index: usize, fields: [String; 3]) {
        if let Some(entry) = self
            .settings
            .get_mut("servers")
            .and_then(|v| v.get_mut(index))
            .and_then(Value::as_object_mut)
        {
            for (field, value) in FIELDS.into_iter().zip(fields) {
                if entry.get(field).and_then(Value::as_str).unwrap_or_default() != value {
                    entry.insert(field.into(), value.into());
                }
            }
        }
    }
    pub fn add_turn_server(&mut self) {
        if let Some(obj) = self.settings.as_object_mut()
            && let Some(entries) = obj
                .entry("servers")
                .or_insert_with(|| json!([]))
                .as_array_mut()
        {
            entries.push(json!({}));
        }
    }
    pub fn remove_turn_server(&mut self, index: usize) {
        if let Some(entries) = self
            .settings
            .get_mut("servers")
            .and_then(Value::as_array_mut)
            && index < entries.len()
        {
            entries.remove(index);
        }
    }
}

fn valid_server(server: &str) -> bool {
    let raw = server.trim().to_ascii_lowercase();
    let address = raw
        .strip_prefix("turn://")
        .or_else(|| raw.strip_prefix("turn:"))
        .unwrap_or(&raw);
    if address.contains("://")
        || ["turns:", "stun:", "stuns:"]
            .iter()
            .any(|prefix| raw.starts_with(prefix))
    {
        return false;
    }
    let (host_port, query) = address.split_once('?').unwrap_or((address, ""));
    if query
        .split('&')
        .any(|kv| kv.strip_prefix("transport=").is_some_and(|v| v != "udp"))
        || host_port.contains(['/', '@'])
    {
        return false;
    }
    if host_port.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    let (host, port) = if let Some(bracket) = host_port.strip_prefix('[') {
        let Some((host, rest)) = bracket.split_once(']') else {
            return false;
        };
        if !rest.is_empty() && !rest.starts_with(':') {
            return false;
        }
        (host, rest.strip_prefix(':'))
    } else if let Some((host, port)) = host_port.split_once(':') {
        (host, Some(port))
    } else {
        (host_port, None)
    };
    !host.is_empty()
        && (!host.contains(':') || host.parse::<std::net::Ipv6Addr>().is_ok())
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|v| v > 0))
}

pub(crate) fn validate_turn(settings: &Value) -> Result<(), String> {
    let servers = settings["servers"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or("TURN requires a non-empty servers array")?;
    for (i, s) in servers.iter().enumerate() {
        if !s["server"].as_str().is_some_and(valid_server) {
            return Err(format!(
                "servers[{i}].server requires a TURN host and optional port, UDP only"
            ));
        }
        if ["username", "password"]
            .iter()
            .any(|key| s[*key].as_str().is_none_or(str::is_empty))
        {
            return Err(format!("servers[{i}] requires username and password"));
        }
    }
    Ok(())
}
