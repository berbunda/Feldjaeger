//! Test a prospective change without putting unvalidated bytes at a live config path.
use super::{CONFIG_TEST_TIMEOUT, RemoteConfigValidateHint};
use crate::xray::{ConfigModifyError, ConfigModifyErrorKind, ConfigSource};
use feldjaeger_ssh::{RemoteCommand, RemotePath, SshSession};
use std::collections::BTreeSet;

fn failed(message: &str) -> ConfigModifyError {
    ConfigModifyError::new(ConfigModifyErrorKind::XrayValidationFailed, message)
}

// Xray readConfDir enumerates names in lexical order. Repeated -c arguments
// preserve Override order and put stdin: exactly where the edited file belongs.
fn inputs_for_core(
    core: Option<crate::xray::XrayCoreVersion>,
    directory: &str,
    listing: &[u8],
    path: &str,
    remove: bool,
) -> Result<Vec<String>, ConfigModifyError> {
    let dir = directory.trim_end_matches('/');
    let in_dir = |p: &str| {
        p.rsplit_once('/').is_some_and(|(parent, name)| {
            parent == dir
                && name.rsplit_once('.').is_some_and(|(stem, ext)| {
                    !stem.is_empty() && matches!(ext, "json" | "jsonc" | "toml" | "yaml" | "yml")
                })
        })
    };
    if !in_dir(path) || !path.ends_with(".json") {
        return Err(failed(
            "Expected a JSON file in the discovered config directory.",
        ));
    }
    let mut files = BTreeSet::new();
    if !listing.is_empty() && !listing.ends_with(&[0]) {
        return Err(failed("Incomplete config directory listing."));
    }
    for entry in listing.split(|b| *b == 0).filter(|v| !v.is_empty()) {
        let name = std::str::from_utf8(entry)
            .map_err(|_| failed("Config directory contains a non-UTF-8 filename."))?;
        let modern = name.rsplit_once('/').is_some_and(|(parent, base)| {
            parent == dir
                && base.rsplit_once('.').is_some_and(|(_, ext)| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "json" | "jsonc" | "toml" | "yaml" | "yml"
                    )
                })
        });
        if modern && !in_dir(name) && core.is_none() {
            return Err(failed(
                "Ambiguous config directory. Discover the Xray version before saving.",
            ));
        }
        if in_dir(name)
            || (modern && core.is_some_and(|v| v >= crate::xray::XrayCoreVersion::YEAR_END))
        {
            files.insert(name);
        }
    }
    if remove {
        if !files.remove(path) || files.is_empty() {
            return Err(failed(
                "Cannot validate removal of a missing or last config file.",
            ));
        }
    } else {
        files.insert(path);
    }
    Ok(files
        .into_iter()
        .map(|name| {
            if name == path {
                "stdin:".into()
            } else {
                name.into()
            }
        })
        .collect())
}

pub(super) async fn validate<'a, S: SshSession + Sync>(
    session: &S,
    path: &RemotePath,
    contents: Option<&[u8]>,
    hint: &'a RemoteConfigValidateHint,
) -> Result<&'a str, ConfigModifyError> {
    let binary = hint
        .binary_path
        .as_deref()
        .filter(|s| s.starts_with('/'))
        .ok_or_else(|| failed("Run Discovery to locate Xray before saving configuration."))?;
    let error =
        |_| failed("Could not run candidate validation over SSH. No configuration was changed.");
    let mut sources = tokio::time::timeout(CONFIG_TEST_TIMEOUT, async {
        let sources = match &hint.config_source {
            ConfigSource::ConfigDirectory(directory) => {
                let dir = directory.as_str().trim_end_matches('/');
                let find = RemoteCommand::new(
                    "find",
                    vec![
                        "-H".into(),
                        if dir.is_empty() {
                            "/".into()
                        } else {
                            dir.into()
                        },
                        "-mindepth".into(),
                        "1".into(),
                        "-maxdepth".into(),
                        "1".into(),
                        "!".into(),
                        "-type".into(),
                        "d".into(),
                        "-print0".into(),
                    ],
                )
                .map_err(error)?;
                let result = session.exec(&find).await.map_err(error)?;
                if result.exit_code != 0 {
                    return Err(failed(
                        "Cannot enumerate config directory for candidate validation.",
                    ));
                }
                inputs_for_core(
                    hint.core,
                    dir,
                    &result.stdout,
                    path.as_str(),
                    contents.is_none(),
                )?
            }
            ConfigSource::SingleFile(file) if file != path => {
                return Err(failed("The edited path does not match Discovery."));
            }
            ConfigSource::SingleFile(_) if contents.is_some() => vec!["stdin:".to_owned()],
            ConfigSource::Unknown | ConfigSource::NotFound => {
                return Err(failed(
                    "Run Discovery to locate the active configuration before saving.",
                ));
            }
            _ => {
                return Err(failed(
                    "Removing a file requires a discovered config directory.",
                ));
            }
        };
        Ok(sources)
    })
    .await
    .map_err(|_| failed("Candidate enumeration timed out."))??;

    // Override checks the full path for "tail" when appending outbounds.
    // A private child directory keeps the test file outside both nonrecursive
    // loaders, even if the SSH session disappears before cleanup.
    let mut staged = None;
    if let ConfigSource::ConfigDirectory(dir) = &hint.config_source
        && path.as_str().to_ascii_lowercase().contains("tail")
        && let Some(bytes) = contents
        && let Some(input) = sources.iter_mut().find(|s| s.as_str() == "stdin:")
    {
        let private = format!(
            "{}/.feldjaeger-{}",
            dir.as_str().trim_end_matches('/'),
            uuid::Uuid::new_v4()
        );
        let name = format!("{private}/tail.json");
        let tmp = RemotePath::new(name.clone()).map_err(|_| failed("Invalid validation path."))?;
        let mkdir = RemoteCommand::new("mkdir", vec!["-m".into(), "700".into(), private.clone()])
            .map_err(error)?;
        let cleanup = RemoteCommand::new("rmdir", vec![private]).map_err(error)?;
        if session.exec(&mkdir).await.map_err(error)?.exit_code != 0 {
            return Err(failed("Cannot create private validation directory."));
        }
        if session.write_file(&tmp, bytes).await.is_err() {
            let _ = session.remove_file(&tmp).await;
            let _ = session.exec(&cleanup).await;
            return Err(failed("Cannot stage candidate configuration."));
        }
        *input = name;
        staged = Some((tmp, cleanup));
    }
    let test = tokio::time::timeout(CONFIG_TEST_TIMEOUT, async {
        let mut args = vec!["run".into(), "-test".into()];
        for input in sources {
            args.extend(["-c".into(), input]);
        }
        let command = RemoteCommand::new(binary, args).map_err(error)?;
        let result = match contents {
            Some(bytes) if staged.is_none() => session.exec_with_stdin(&command, bytes).await,
            _ => session.exec(&command).await,
        }
        .map_err(error)?;
        if result.exit_code != 0 {
            return Err(failed(
                "Xray rejected the proposed configuration. No live file was changed.",
            ));
        }
        Ok(binary)
    })
    .await;
    if let Some((tmp, cleanup)) = staged {
        session.remove_file(&tmp).await.map_err(|_| {
            failed("Cannot clean up private validation file. Live configuration unchanged.")
        })?;
        if session.exec(&cleanup).await.map_err(error)?.exit_code != 0 {
            return Err(failed("Cannot remove validation directory."));
        }
    }
    test.map_err(|_| failed("Xray candidate validation timed out. No live file was changed."))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versioned_directory_membership() {
        let listing = b"/c/.json\0/c/A.JSON\0/c/b.YmL\0/c/c.json\0/c/x.pb\0";
        let inputs = |core| inputs_for_core(core, "/c", listing, "/c/c.json", false);
        assert!(inputs(None).is_err());
        assert_eq!(
            inputs(Some(crate::xray::XrayCoreVersion::new(26, 12, 22))).unwrap(),
            ["stdin:"]
        );
        assert_eq!(
            inputs(Some(crate::xray::XrayCoreVersion::new(26, 12, 31))).unwrap(),
            ["/c/.json", "/c/A.JSON", "/c/b.YmL", "stdin:"]
        );
    }
    #[test]
    fn candidate_preserves_confdir_order_and_skips_backups() {
        let inputs = |d, l, p, r| inputs_for_core(None, d, l, p, r);
        let list = b"/c/z.yaml\0/c/2.json\0/c/1.jsonc\0/c/2.json.bak\0";
        assert_eq!(
            inputs("/c/", list, "/c/2.json", false).unwrap(),
            ["/c/1.jsonc", "stdin:", "/c/z.yaml"]
        );
        assert_eq!(
            inputs("/c", list, "/c/0.json", false).unwrap(),
            ["stdin:", "/c/1.jsonc", "/c/2.json", "/c/z.yaml"]
        );
        assert_eq!(
            inputs("/c", list, "/c/2.json", true).unwrap(),
            ["/c/1.jsonc", "/c/z.yaml"]
        );
        assert!(inputs("/c", list, "/c/../bad.json", false).is_err());
        assert!(inputs("/c", b"/c/a.json\0", "/c/a.json", true).is_err());
        assert!(inputs("/c", b"/c/a.json", "/c/b.json", false).is_err());
    }
}
