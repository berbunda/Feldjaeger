//! Release-specific edits never enter the live model before confirmation.
use super::{XrayCoreVersion, redacted_json_diff};
use serde_json::Value;
use std::collections::BTreeMap;
type Roots = BTreeMap<String, Value>;

/// One explicit user choice, bound to a source file and JSON pointer.
#[derive(Clone, PartialEq, Eq)]
pub struct MigrationInput {
    pub file: String,
    pub pointer: String,
    pub label: &'static str,
    pub text: String,
    pub secret: bool,
    pub needs_value: bool,
    kind: Kind,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Sudoku,
    S3,
    Google,
}

/// Snapshot pinned by the confirmation dialog. Never print the credentials.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Migration {
    pub(crate) before: Roots,
    pub(crate) after: Roots,
}
impl std::fmt::Debug for Migration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Migration([redacted])")
    }
}

pub fn inputs(roots: &Roots) -> Vec<MigrationInput> {
    let mut result = Vec::new();
    for (file, root) in roots {
        for section in ["inbounds", "outbounds"] {
            for (i, v) in root[section].as_array().into_iter().flatten().enumerate() {
                let stream = &v["streamSettings"];
                let base = format!("/{section}/{i}/streamSettings");
                let mut add = |kind, pointer, label| {
                    result.push(MigrationInput {
                        file: file.clone(),
                        pointer,
                        label,
                        text: String::new(),
                        secret: kind == Kind::Sudoku,
                        needs_value: kind != Kind::Google,
                        kind,
                    })
                };
                for chain in ["tcp", "udp"] {
                    for (n, m) in stream["finalmask"][chain]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .enumerate()
                    {
                        if m["type"] == "sudoku" {
                            add(
                                Kind::Sudoku,
                                format!("{base}/finalmask/{chain}/{n}"),
                                "sudoku → tsudoku · matching peer UUID (paddingRate 0, lowEntropy false)",
                            );
                        }
                    }
                }
                let x = &stream["xdriveSettings"];
                let ptr = format!("{base}/xdriveSettings");
                match x["service"].as_str() {
                    Some("Google Drive") => add(Kind::Google, ptr, "Google Drive → google-drive"),
                    Some("s3")
                        if (!x["endpoint"].is_string()
                            && !x["remoteFolder"].as_str().is_some_and(|s| {
                                s.starts_with("http://") || s.starts_with("https://")
                            }))
                            || ["endpoint", "bucket", "pathStyle"]
                                .iter()
                                .any(|k| x["s3"].get(k).is_some()) =>
                    {
                        add(Kind::S3, ptr, "S3 bucket URL · remoteFolder → s3.prefix")
                    }
                    _ => {}
                }
            }
        }
    }
    result
}

impl Migration {
    pub fn prepare(
        roots: &Roots,
        fields: &[MigrationInput],
    ) -> Result<(Self, Vec<String>), String> {
        let expected = inputs(roots);
        if expected.len() != fields.len()
            || expected
                .iter()
                .zip(fields)
                .any(|(a, b)| a.file != b.file || a.pointer != b.pointer || a.kind != b.kind)
        {
            return Err("Configuration changed. Reopen the update dialog.".into());
        }
        let mut after = roots.clone();
        for f in fields {
            let value = after
                .get_mut(&f.file)
                .and_then(|v| v.pointer_mut(&f.pointer))
                .ok_or("Reload configuration.")?;
            match f.kind {
                Kind::Google => value["service"] = Value::from("google-drive"),
                Kind::Sudoku => {
                    uuid::Uuid::parse_str(&f.text)
                        .map_err(|_| "Enter the UUID agreed with the peer.")?;
                    let settings = &mut value["settings"];
                    if settings.is_null() {
                        *settings = serde_json::json!({});
                    }
                    let obj = settings
                        .as_object_mut()
                        .ok_or("Unsupported sudoku settings. Review raw JSON.")?;
                    for key in [
                        "ascii",
                        "customTable",
                        "custom_table",
                        "customTables",
                        "custom_tables",
                        "paddingMin",
                        "paddingMax",
                        "padding_min",
                        "padding_max",
                    ] {
                        obj.remove(key);
                    }
                    obj.insert("password".into(), Value::String(f.text.clone()));
                    value["type"] = Value::from("tsudoku");
                }
                Kind::S3 => {
                    let url = f
                        .text
                        .strip_prefix("https://")
                        .or_else(|| f.text.strip_prefix("http://"))
                        .ok_or("Enter an absolute bucket URL.")?;
                    if url.is_empty()
                        || url.starts_with('/')
                        || url.contains(['@', '?', '#'])
                        || url.contains(char::is_whitespace)
                    {
                        return Err(
                            "Use a bucket URL without credentials or query parameters.".into()
                        );
                    }
                    let obj = value.as_object_mut().ok_or("Invalid S3 settings.")?;
                    let folder = obj.remove("remoteFolder");
                    let s3 = obj
                        .entry("s3")
                        .or_insert_with(|| serde_json::json!({}))
                        .as_object_mut()
                        .ok_or("Review s3 settings in raw JSON.")?;
                    if let Some(prefix) = folder {
                        if !prefix.is_string() || s3.get("prefix").is_some_and(|p| p != &prefix) {
                            return Err("Conflicting S3 prefixes. Review raw JSON.".into());
                        }
                        s3.insert("prefix".into(), prefix);
                    }
                    for key in ["endpoint", "bucket", "pathStyle"] {
                        s3.remove(key);
                    }
                    obj.insert("endpoint".into(), Value::String(f.text.clone()));
                }
            }
        }
        let mut lines = Vec::new();
        for (file, old) in roots {
            for d in redacted_json_diff(old, &after[file]) {
                lines.push(format!(
                    "{file} · {} {} · {} → {}",
                    d.kind.label(),
                    d.path,
                    d.before.as_deref().unwrap_or("—"),
                    d.after.as_deref().unwrap_or("—")
                ));
            }
        }
        Ok((
            Self {
                before: roots.clone(),
                after,
            },
            lines,
        ))
    }
}

pub(super) fn report(roots: &Roots, version: XrayCoreVersion, lines: &mut Vec<String>) {
    let modern = version >= XrayCoreVersion::YEAR_END;
    if modern {
        for f in inputs(roots) {
            lines.push(format!(
                "{} · {} · migration required · {}",
                f.file, f.pointer, f.label
            ));
        }
    }
    for (file, root) in roots {
        for (i, r) in root["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if r.get("userLevel").is_some() {
                lines.push(format!("{file} · routing.rules[{i}].userLevel · requires 26.12.31+. A list containing 0 matches all levels."));
            }
        }
        for section in ["inbounds", "outbounds"] {
            for (i, v) in root[section].as_array().into_iter().flatten().enumerate() {
                let stream = &v["streamSettings"];
                if !modern
                    && (stream["xdriveSettings"]["service"] == "db"
                        || stream["xdriveSettings"].get("endpoint").is_some()
                        || ["tcp", "udp"].iter().any(|k| {
                            stream["finalmask"][*k]
                                .as_array()
                                .is_some_and(|a| a.iter().any(|m| m["type"] == "tsudoku"))
                        }))
                {
                    lines.push(format!(
                        "{file} · {section}[{i}].streamSettings · requires 26.12.31+."
                    ));
                }
                if !matches!(v["protocol"].as_str(), Some("vless" | "vmess")) {
                    continue;
                }
                let s = &v["settings"];
                for user in std::iter::once(s)
                    .chain(s["clients"].as_array().into_iter().flatten())
                    .chain(
                        s["vnext"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .flat_map(|x| x["users"].as_array().into_iter().flatten()),
                    )
                {
                    if let Some((_, suffix)) = user["id"].as_str().and_then(|s| s.rsplit_once(':'))
                        && suffix.chars().count() == 4
                    {
                        let warning = if suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                            "26.12.31 interprets the ID suffix as a route. Check both peers."
                        } else {
                            "26.12.31 rejects a four-character non-hex ID suffix."
                        };
                        lines.push(format!("{file} · {section}[{i}].settings · {warning}"));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn migrate_explicitly_and_preserve_unknowns() {
        let root = json!({"inbounds":[{"streamSettings":{"finalmask":{"tcp":[{"type":"sudoku","settings":{"password":"old-private","ascii":"a","extra":3}}]},"xdriveSettings":{"service":"s3","remoteFolder":"prefix","s3":{"bucket":"bucket","future":42},"secrets":["s1","s2"]}}}]});
        let roots = Roots::from([("/a".into(), root)]);
        let mut fields = inputs(&roots);
        assert!(Migration::prepare(&roots, &fields).is_err());
        fields[0].text = uuid::Uuid::nil().to_string();
        fields[1].text = "https://example.org/bucket".into();
        let (m, diff) = Migration::prepare(&roots, &fields).unwrap();
        let stream = &m.after["/a"]["inbounds"][0]["streamSettings"];
        assert_eq!(stream["finalmask"]["tcp"][0]["settings"]["extra"], 3);
        assert_eq!(
            stream["xdriveSettings"]["s3"],
            json!({"prefix":"prefix","future":42})
        );
        assert_eq!(m.before, roots);
        assert!(inputs(&m.after).is_empty());
        assert!(!diff.join("").contains("old-private"));
        assert!(!diff.join("").contains(&fields[0].text));
    }
}
