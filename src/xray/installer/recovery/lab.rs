//! Destructive acceptance scenario restricted to the disposable loopback VM.
use super::*;
use crate::init::{InitSystemManager, ServiceState, SystemdManager};
use crate::xray::{ConfigSource, DiscoveryResult, XrayDiscoveryService};
use std::time::Duration;

use feldjaeger_ssh::{
    AuthCredentials, ConnectRequest, ConnectionProfile, HostKeyPolicy, RemoteCommand, RusshClient,
    RusshClientOptions, SshBackend,
};

const BIN: &str = "/usr/local/bin/xray";

async fn command(s: &(impl SshSession + Sync), program: &str, args: &[&str]) -> Vec<u8> {
    let c = RemoteCommand::new(program, args.iter().map(|v| v.to_string()).collect()).unwrap();
    let r = s.exec(&c).await.unwrap();
    assert_eq!(r.exit_code, 0, "{program}");
    r.stdout
}

#[tokio::test]
#[ignore = "only in the disposable Feldjaeger QEMU fixture"]
async fn year_end_systemd() {
    assert_eq!(std::env::var("FJ_YEAR_END_LAB").as_deref(), Ok("1"));
    let client = RusshClient::with_options(RusshClientOptions {
        host_key_policy: HostKeyPolicy::KnownHostsFile("target/core261231/vm/known_hosts".into()),
        connect_timeout: Duration::from_secs(30),
    });
    let request = ConnectRequest::new(
        ConnectionProfile::new("127.0.0.1", 22266, "root"),
        AuthCredentials::PrivateKey {
            key_path: "target/core261231/vm/identity".into(),
            passphrase: None,
        },
    );
    let mut s = client.connect(&request).await.unwrap();
    let path = |p: &str| RemotePath::new(p).unwrap();
    assert_eq!(
        s.read_file(&path("/opt/fj/marker")).await.unwrap(),
        b"feldjaeger-systemd-fixture-v2\n"
    );
    let manager = SystemdManager::new();

    let neighbor = path("/opt/fj/conf.d/20.json");
    let untouched = s.read_file(&neighbor).await.unwrap();
    for (unit, file, source) in [
        (
            "fj-single.service",
            "/opt/fj/config.json",
            ConfigSource::SingleFile(path("/opt/fj/config.json")),
        ),
        (
            "fj-multi.service",
            "/opt/fj/conf.d/10.json",
            ConfigSource::ConfigDirectory(path("/opt/fj/conf.d")),
        ),
    ] {
        eprintln!("Checking {unit}");
        let DiscoveryResult::Found {
            mut installation, ..
        } = XrayDiscoveryService::new().discover(&s, &manager).await
        else {
            panic!("Discovery failed")
        };

        installation.service_name = Some(unit.into());
        installation.config_source = source.clone();
        let p = path(file);
        installation.config_files = vec![p.clone()];
        if matches!(source, ConfigSource::ConfigDirectory(_)) {
            installation.config_files.push(neighbor.clone());
        }
        let mut review = Migration::default();
        for f in &installation.config_files {
            let bytes = s.read_file(f).await.unwrap();
            review
                .before
                .insert(f.as_str().into(), serde_json::from_slice(&bytes).unwrap());
        }
        review.after = review.before.clone();
        let layout = ConfigTestTarget::from_source_or_file(&source, file);
        let installer = XrayInstaller::new();
        let original = s.read_file(&p).await.unwrap();
        test_source(&s, &layout).await;
        manager.start_service(&s, unit).await.unwrap();
        let new = "/opt/fj/26.12.31";
        review.after.get_mut(file).unwrap()["inbounds"] = serde_json::json!([{"listen":"192.0.2.1","port":18345,"protocol":"tunnel","settings":{"address":"127.0.0.1","port":1234}}]);
        let error = apply(&installer, &s, &installation, &review, new, &layout)
            .await
            .unwrap_err();
        assert!(error.detail().contains("restored"), "{}", error.detail());
        assert_eq!(s.read_file(&p).await.unwrap(), original);
        assert_eq!(
            manager.service_state(&s, unit).await.unwrap(),
            ServiceState::Running
        );
        command(&s, "cmp", &["-s", BIN, "/opt/fj/26.12.22"]).await;
        review.after = review.before.clone();
        review.after.get_mut(file).unwrap()["future"] = serde_json::json!(42);
        apply(&installer, &s, &installation, &review, new, &layout)
            .await
            .unwrap();
        command(&s, "cmp", &["-s", BIN, new]).await;
        recover_pending(&s, &manager).await.unwrap();
        let listing = command(&s, "ls", &["-1", BASE]).await;
        let done = std::str::from_utf8(&listing)
            .unwrap()
            .lines()
            .find(|line| line.starts_with("installed-"))
            .unwrap();
        // Recreate loss of the connection immediately before the final rename.
        command(&s, "mv", &[&format!("{BASE}/{done}"), PENDING]).await;
        // An external edit must stop automatic rollback, even on a new SSH session.
        let migrated = s.read_file(&p).await.unwrap();
        s.write_file_atomic(&p, br#"{"external":true}"#)
            .await
            .unwrap();
        assert!(recover_pending(&s, &manager).await.is_err());
        assert_eq!(s.read_file(&p).await.unwrap(), br#"{"external":true}"#);
        s.write_file_atomic(&p, &migrated).await.unwrap();
        s.disconnect().await.unwrap();
        crate::app::run_connection_test(&client, &request)
            .await
            .unwrap();
        s = client.connect(&request).await.unwrap();
        recover_pending(&s, &manager).await.unwrap();
        assert_eq!(s.read_file(&p).await.unwrap(), original);
        assert_eq!(s.read_file(&neighbor).await.unwrap(), untouched);
        command(&s, "cmp", &["-s", BIN, "/opt/fj/26.12.22"]).await;
        manager.stop_service(&s, unit).await.unwrap();
    }
}

async fn test_source(s: &(impl SshSession + Sync), layout: &ConfigTestTarget) {
    crate::xray::run_config_test(s, BIN, layout).await.unwrap();
}
