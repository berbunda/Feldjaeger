//! Recoverable update of a discovered Linux installation. No shell scripts or
//! service restarts run in the background after the SSH channel closes.
use super::*;
use crate::xray::{ConfigTestTarget, config::year_end::Migration};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const BASE: &str = "/var/lib/feldjaeger";
const PENDING: &str = "/var/lib/feldjaeger/pending";
const MANIFEST: &str = "/var/lib/feldjaeger/pending/state";
const MANUAL: &str = "Recovery stopped. Check server files and backups in /var/lib/feldjaeger/pending before retrying Discovery.";
const STALE: &str =
    "Configuration changed or incomplete. Reload all source files and review the update again.";

#[derive(Serialize, Deserialize)]
struct Change {
    path: String,
    old: String,
    new: String,
}
#[derive(Serialize, Deserialize)]
struct State {
    id: String,
    machine: String,
    unit: String,
    running: bool,
    directory: Option<String>,
    binary: Change,
    files: Vec<Change>,
}
fn remote(name: &str) -> InstallerResult<RemotePath> {
    RemotePath::new(name.to_owned()).map_err(|_| candidate_error(MANUAL))
}
fn digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
async fn hash<S: SshSession + Sync>(s: &S, name: &str) -> InstallerResult<String> {
    remote(name)?;
    let result = checked(s, "sha256sum", vec!["--".into(), name.into()], MANUAL).await?;
    let sum = result
        .stdout
        .get(..64)
        .filter(|v| v.iter().all(u8::is_ascii_hexdigit))
        .ok_or_else(|| candidate_error(MANUAL))?;
    Ok(String::from_utf8_lossy(sum).into_owned())
}
async fn verify_dir<S: SshSession + Sync>(s: &S, dir: &str) -> InstallerResult<()> {
    let meta = checked(
        s,
        "stat",
        vec!["-c".into(), "%u:%f".into(), "--".into(), dir.into()],
        MANUAL,
    )
    .await?;
    if meta.stdout != b"0:41c0\n" {
        return Err(candidate_error(MANUAL));
    }
    Ok(())
}
async fn copy<S: SshSession + Sync>(s: &S, src: &str, dst: &str) -> InstallerResult<()> {
    checked(
        s,
        "cp",
        vec!["--preserve=all".into(), "--".into(), src.into(), dst.into()],
        MANUAL,
    )
    .await?;
    Ok(())
}
async fn members<S: SshSession + Sync>(s: &S, state: &State) -> InstallerResult<()> {
    if let Some(dir) = &state.directory {
        remote(dir)?;
        let result = checked(
            s,
            "find",
            vec![
                "-H".into(),
                dir.clone(),
                "-mindepth".into(),
                "1".into(),
                "-maxdepth".into(),
                "1".into(),
                "!".into(),
                "-type".into(),
                "d".into(),
                "-print0".into(),
            ],
            STALE,
        )
        .await?;
        let actual = std::str::from_utf8(&result.stdout)
            .map_err(|_| candidate_error(STALE))?
            .split_terminator('\0')
            .filter(|p| {
                p.rsplit_once('.').is_some_and(|(_, e)| {
                    matches!(
                        e.to_ascii_lowercase().as_str(),
                        "json" | "jsonc" | "toml" | "yaml" | "yml"
                    )
                })
            })
            .collect::<BTreeSet<_>>();
        let expected = state
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect::<BTreeSet<_>>();
        if actual != expected {
            return Err(candidate_error(STALE));
        }
    }
    Ok(())
}
fn target(st: &State) -> InstallerResult<ConfigTestTarget> {
    match (&st.directory, st.files.as_slice()) {
        (Some(dir), [_, ..]) => Ok(ConfigTestTarget::ConfDir(dir.clone())),
        (None, [one]) => Ok(ConfigTestTarget::ConfigFile(one.path.clone())),
        _ => Err(candidate_error(STALE)),
    }
}
async fn test<S: SshSession + Sync>(s: &S, st: &State) -> InstallerResult<()> {
    crate::xray::run_config_test(s, &st.binary.path, &target(st)?)
        .await
        .map_err(|_| candidate_error("Configuration validation failed."))
}
async fn restore_service<S: SshSession + Sync>(
    s: &S,
    init: &SystemdManager,
    st: &State,
) -> InstallerResult<()> {
    test(s, st).await?;
    if st.running {
        init.start_service(s, &st.unit)
            .await
            .map_err(|_| candidate_error(MANUAL))?;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if init.service_state(s, &st.unit).await.ok() != Some(ServiceState::Running) {
            return Err(candidate_error(MANUAL));
        }
    }
    Ok(())
}
async fn stop<S: SshSession + Sync>(
    s: &S,
    init: &SystemdManager,
    st: &State,
) -> InstallerResult<()> {
    if !matches!(
        init.service_state(s, &st.unit).await,
        Ok(ServiceState::Inactive | ServiceState::Stopped)
    ) {
        init.stop_service(s, &st.unit)
            .await
            .map_err(|_| candidate_error(MANUAL))?;
    }
    Ok(())
}

// The final rename commits success or rollback. Losing the response after
// rename cannot replay the transaction during the next Discovery.
async fn archive<S: SshSession + Sync>(s: &S, st: &State, status: &str) -> InstallerResult<()> {
    uuid::Uuid::parse_str(&st.id).map_err(|_| candidate_error(MANUAL))?;
    checked(
        s,
        "mv",
        vec![
            "-T".into(),
            "--".into(),
            PENDING.into(),
            format!("{BASE}/{status}-{}", st.id),
        ],
        MANUAL,
    )
    .await?;
    Ok(())
}
async fn replace_binary<S: SshSession + Sync>(
    s: &S,
    path: &str,
    source: &str,
    expected: &str,
) -> InstallerResult<()> {
    let dir = format!("{path}.stage-{}", uuid::Uuid::new_v4());
    let tmp = format!("{dir}/xray");
    checked(
        s,
        "mkdir",
        vec!["-m".into(), "700".into(), "--".into(), dir.clone()],
        MANUAL,
    )
    .await?;
    let result = async {
        copy(s, source, &tmp).await?;
        // Keep the installed owner's mode, ACLs and capabilities.
        checked(
            s,
            "cp",
            vec![
                "--attributes-only".into(),
                "--preserve=mode,ownership,xattr".into(),
                "--".into(),
                path.into(),
                tmp.clone(),
            ],
            MANUAL,
        )
        .await?;
        if hash(s, &tmp).await? != expected {
            return Err(candidate_error(MANUAL));
        }
        checked(
            s,
            "mv",
            vec!["-T".into(), "--".into(), tmp.clone(), path.into()],
            MANUAL,
        )
        .await?;
        Ok(())
    }
    .await;
    if result.is_err() {
        let _ = s.remove_file(&remote(&tmp)?).await;
    }
    let _ = run_remote(s, "rmdir", vec![dir]).await;
    result
}
fn owned(c: &Change, actual: &str) -> bool {
    actual == c.old || actual == c.new
}

async fn rollback<S: SshSession + Sync>(
    s: &S,
    init: &SystemdManager,
    st: &State,
) -> InstallerResult<()> {
    if hash(s, "/etc/machine-id").await? != st.machine {
        return Err(candidate_error(MANUAL));
    }
    members(s, st).await?;
    let backup = format!("{PENDING}/binary");
    if hash(s, &backup).await? != st.binary.old
        || !owned(&st.binary, &hash(s, &st.binary.path).await?)
    {
        return Err(candidate_error(MANUAL));
    }
    for (n, f) in st.files.iter().enumerate() {
        if !owned(f, &hash(s, &f.path).await?)
            || hash(s, &format!("{PENDING}/old-{n}")).await? != f.old
        {
            return Err(candidate_error(MANUAL));
        }
    }
    // If the connection dropped before the first change (or just after a
    // successful rollback), leave the already correct service undisturbed.
    let mut unchanged = hash(s, &st.binary.path).await? == st.binary.old;
    for f in &st.files {
        unchanged &= hash(s, &f.path).await? == f.old;
    }
    let status = init
        .service_state(s, &st.unit)
        .await
        .map_err(|_| candidate_error(MANUAL))?;
    if unchanged
        && matches!(
            (st.running, status),
            (true, ServiceState::Running) | (false, ServiceState::Stopped | ServiceState::Inactive)
        )
    {
        test(s, st).await?;
        return archive(s, st, "restored").await;
    }
    stop(s, init, st).await?;
    for (n, f) in st.files.iter().enumerate() {
        let actual = hash(s, &f.path).await?;
        if actual == f.old {
            continue;
        }
        if actual != f.new {
            return Err(candidate_error(MANUAL));
        }
        let data = s
            .read_file(&remote(&format!("{PENDING}/old-{n}"))?)
            .await
            .map_err(|_| candidate_error(MANUAL))?;
        if digest(&data) != f.old {
            return Err(candidate_error(MANUAL));
        }
        s.write_file_atomic(&remote(&f.path)?, &data)
            .await
            .map_err(|_| candidate_error(MANUAL))?;
    }
    let bin = hash(s, &st.binary.path).await?;
    if bin != st.binary.old {
        if bin != st.binary.new {
            return Err(candidate_error(MANUAL));
        }
        replace_binary(s, &st.binary.path, &backup, &st.binary.old).await?;
    }
    for f in st.files.iter().chain(std::iter::once(&st.binary)) {
        if hash(s, &f.path).await? != f.old {
            return Err(candidate_error(MANUAL));
        }
    }
    restore_service(s, init, st).await?;
    archive(s, st, "restored").await
}
pub(crate) async fn recover_pending<S: SshSession + Sync>(
    s: &S,
    init: &SystemdManager,
) -> InstallerResult<()> {
    let path = remote(MANIFEST)?;
    match s.path_is_file(&path).await {
        Ok(false) => return Ok(()),
        Err(e)
            if e.message()
                .to_ascii_lowercase()
                .contains("permission denied") =>
        {
            return Ok(());
        }
        Err(_) => return Err(candidate_error(MANUAL)),
        Ok(true) => {}
    }
    verify_dir(s, BASE).await?;
    verify_dir(s, PENDING).await?;
    let data = s
        .read_file(&path)
        .await
        .map_err(|_| candidate_error(MANUAL))?;
    let st: State = serde_json::from_slice(&data).map_err(|_| candidate_error(MANUAL))?;
    info!(target:"xray","Resuming interrupted Xray rollback");
    rollback(s, init, &st).await?;
    info!(target:"xray","Restored prior Xray installation");
    Ok(())
}

fn candidate_path(prep: &str, n: usize, path: &str) -> String {
    let tail = if path.to_ascii_lowercase().contains("tail") {
        "tail"
    } else {
        ""
    };
    format!("{prep}/candidate-{n}{tail}.json")
}

pub(super) async fn apply<S: SshSession + Sync>(
    installer: &XrayInstaller,
    s: &S,
    install: &XrayInstallation,
    review: &Migration,
    binary: &str,
    layout: &ConfigTestTarget,
) -> InstallerResult<()> {
    let original = install
        .binary_path
        .as_ref()
        .ok_or_else(|| candidate_error(STALE))?
        .as_str();
    let unit = install
        .service_name
        .as_deref()
        .ok_or_else(|| candidate_error(STALE))?;
    if install
        .exec_start
        .as_deref()
        .is_some_and(|s| s.contains("-format"))
    {
        return Err(candidate_error(
            "Explicit -format requires manual compatibility review.",
        ));
    }
    if install.config_files.len() != review.before.len()
        || install
            .config_files
            .iter()
            .any(|f| !review.before.contains_key(f.as_str()))
    {
        return Err(candidate_error(STALE));
    }
    let observed = checked(s, original, vec!["version".into()], STALE).await?;
    if let Some(expected) = install
        .version
        .as_deref()
        .and_then(crate::xray::XrayCoreVersion::parse)
        && crate::xray::XrayCoreVersion::parse(&String::from_utf8_lossy(&observed.stdout))
            != Some(expected)
    {
        return Err(candidate_error(STALE));
    }
    // A rename would replace a symlink instead of its intended target.
    checked(
        s,
        "test",
        vec!["!".into(), "-L".into(), original.into()],
        "Resolve the Xray executable symlink before updating.",
    )
    .await?;
    let running = match installer.init.service_state(s, unit).await {
        Ok(ServiceState::Running) => true,
        Ok(ServiceState::Inactive | ServiceState::Stopped) => false,
        _ => {
            return Err(candidate_error(
                "Cannot determine the initial service state.",
            ));
        }
    };
    let id = uuid::Uuid::new_v4().to_string();
    let prep = format!("{BASE}/prepare-{id}");
    let mut st = State {
        id,
        machine: hash(s, "/etc/machine-id").await?,
        unit: unit.into(),
        running,
        directory: match layout {
            ConfigTestTarget::ConfDir(d) => Some(d.trim_end_matches('/').into()),
            _ => None,
        },
        binary: Change {
            path: original.into(),
            old: hash(s, original).await?,
            new: hash(s, binary).await?,
        },
        files: vec![],
    };
    checked(
        s,
        "mkdir",
        vec!["-p".into(), "-m".into(), "700".into(), BASE.into()],
        MANUAL,
    )
    .await?;
    verify_dir(s, BASE).await?;
    checked(
        s,
        "mkdir",
        vec!["-m".into(), "700".into(), prep.clone()],
        MANUAL,
    )
    .await?;
    let prepare = async {
        copy(s, original, &format!("{prep}/binary")).await?;
        if hash(s, &format!("{prep}/binary")).await? != st.binary.old {
            return Err(candidate_error(MANUAL));
        }
        let mut staged = Vec::new();
        let mut args = vec!["run".into(), "-test".into()];
        for (n, (path, old)) in review.before.iter().enumerate() {
            let p = remote(path)?;
            let bytes = s.read_file(&p).await.map_err(|_| candidate_error(STALE))?;
            if serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .as_ref()
                != Some(old)
            {
                return Err(candidate_error(STALE));
            }
            s.write_file(&remote(&format!("{prep}/old-{n}"))?, &bytes)
                .await
                .map_err(|_| candidate_error(MANUAL))?;
            let new = review
                .after
                .get(path)
                .ok_or_else(|| candidate_error(STALE))?;
            let data = if old == new {
                bytes.clone()
            } else {
                serde_json::to_vec_pretty(new).map_err(|_| candidate_error(STALE))?
            };
            let tmp = candidate_path(&prep, n, path);
            s.write_file(&remote(&tmp)?, &data)
                .await
                .map_err(|_| candidate_error(MANUAL))?;
            args.extend(["-c".into(), tmp]);
            st.files.push(Change {
                path: path.clone(),
                old: digest(&bytes),
                new: digest(&data),
            });
            staged.push(data);
        }
        if &target(&st)? != layout {
            return Err(candidate_error(STALE));
        }
        members(s, &st).await?;
        test(s, &st).await?;
        let validation = checked(
            s,
            binary,
            args,
            "Candidate rejected the proposed migration. Live files unchanged.",
        )
        .await;
        // Keep only the originals in the durable recovery set.
        for (n, f) in st.files.iter().enumerate() {
            let tmp = candidate_path(&prep, n, &f.path);
            s.remove_file(&remote(&tmp)?)
                .await
                .map_err(|_| candidate_error("Cannot remove the private validation file."))?;
        }
        validation?;
        let bytes = serde_json::to_vec(&st).map_err(|_| candidate_error(MANUAL))?;
        s.write_file(&remote(&format!("{prep}/state"))?, &bytes)
            .await
            .map_err(|_| candidate_error(MANUAL))?;
        for f in st.files.iter().chain(std::iter::once(&st.binary)) {
            if hash(s, &f.path).await? != f.old {
                return Err(candidate_error(STALE));
            }
        }
        Ok::<_, InstallerError>(staged)
    }
    .await;
    let staged = match prepare {
        Ok(data) => data,
        Err(e) => {
            // Only remove files we created during this attempt. A failed
            // publication can never take this branch.
            for (n, path) in review.before.keys().enumerate() {
                for name in [candidate_path(&prep, n, path), format!("{prep}/old-{n}")] {
                    let _ = s.remove_file(&remote(&name)?).await;
                }
            }
            for leaf in ["binary", "state"] {
                let _ = s.remove_file(&remote(&format!("{prep}/{leaf}"))?).await;
            }
            let _ = run_remote(s, "rmdir", vec![prep]).await;
            return Err(e);
        }
    };
    // A nonempty pending directory cannot be replaced by another preparation.
    checked(
        s,
        "mv",
        vec!["-T".into(), "--".into(), prep, PENDING.into()],
        MANUAL,
    )
    .await?;
    let result = async {
        stop(s, &installer.init, &st).await?;
        for (f, data) in st.files.iter().zip(staged) {
            if f.old != f.new {
                if hash(s, &f.path).await? != f.old {
                    return Err(candidate_error(STALE));
                }
                crate::remote::RemoteAdmin::new()
                    .write_config_safe(s, &remote(&f.path)?, &data)
                    .await
                    .map_err(|_| candidate_error(MANUAL))?;
            }
        }
        if hash(s, original).await? != st.binary.old {
            return Err(candidate_error(STALE));
        }
        replace_binary(s, original, binary, &st.binary.new).await?;
        members(s, &st).await?;
        for f in st.files.iter().chain(std::iter::once(&st.binary)) {
            if hash(s, &f.path).await? != f.new {
                return Err(candidate_error(STALE));
            }
        }
        restore_service(s, &installer.init, &st).await
    }
    .await;
    if result.is_err() {
        rollback(s, &installer.init, &st)
            .await
            .map_err(|_| candidate_error(MANUAL))?;
        return Err(candidate_error(
            "Update failed. Previous executable, configuration and service state restored.",
        ));
    }
    archive(s, &st, "installed").await
}

#[cfg(test)]
mod lab;
