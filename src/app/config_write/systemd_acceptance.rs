//! Destructive acceptance scenario restricted to the disposable loopback VM.
use super::*;
use crate::init::{InitSystemManager, ServiceState, SystemdManager};
use crate::xray::{DiscoveryResult, XrayDiscoveryService, backup_binary};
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

async fn switch(s: &(impl SshSession + Sync), source: &str) {
    let tmp = "/usr/local/bin/fj-candidate";
    command(s, "cp", &["--", source, tmp]).await;
    command(s, "mv", &["-T", "--", tmp, BIN]).await;
}

#[tokio::test]
#[ignore = "only in the disposable Feldjaeger QEMU fixture"]
async fn systemd_acceptance() {
    assert_eq!(
        std::env::var("FELDJAEGER_SYSTEMD_FIXTURE").as_deref(),
        Ok("1")
    );
    let client = RusshClient::with_options(RusshClientOptions {
        host_key_policy: HostKeyPolicy::KnownHostsFile("target/f-lab/known_hosts".into()),
        connect_timeout: Duration::from_secs(30),
    });
    let s = client
        .connect(&ConnectRequest::new(
            ConnectionProfile::new("127.0.0.1", 22265, "root"),
            AuthCredentials::PrivateKey {
                key_path: "target/f-lab/identity".into(),
                passphrase: None,
            },
        ))
        .await
        .unwrap();
    let path = |p: &str| RemotePath::new(p).unwrap();
    assert_eq!(
        s.read_file(&path("/opt/fj/marker")).await.unwrap(),
        b"feldjaeger-systemd-fixture-v1\n"
    );
    let manager = SystemdManager::new();
    let remote = RemoteAdmin::new();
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
        let DiscoveryResult::Found { installation, .. } =
            XrayDiscoveryService::new().discover(&s, &manager).await
        else {
            panic!("Discovery failed")
        };
        assert!(
            installation
                .version
                .as_deref()
                .is_some_and(|v| v.contains("26.11.9"))
        );
        let p = path(file);
        let hint = RemoteConfigValidateHint::from_installation(Some(&path(BIN)), &source);
        let target = ConfigTestTarget::from_source_or_file(&source, file);
        let original = s.read_file(&p).await.unwrap();
        run_config_test(&s, BIN, &target).await.unwrap();
        manager.start_service(&s, unit).await.unwrap();
        let stat = ["-c", "%i", file];
        let inode = command(&s, "stat", &stat).await;
        let error = write_config_validated(
            &remote,
            &s,
            &p,
            br#"{"outbounds":[{"protocol":"invalid"}]}"#,
            &hint,
        )
        .await
        .unwrap_err();
        assert!(error.message().contains("rejected"));
        assert_eq!(command(&s, "stat", &stat).await, inode);
        assert_eq!(s.read_file(&p).await.unwrap(), original);
        assert_eq!(
            manager.service_state(&s, unit).await.unwrap(),
            ServiceState::Running
        );
        if matches!(source, ConfigSource::ConfigDirectory(_)) {
            let tail = path("/opt/fj/conf.d/90-tail.json");
            create_confdir_file_validated(&remote, &s, &tail, b"{}", &hint)
                .await
                .unwrap();
            remove_confdir_file_validated(&remote, &s, &tail, &hint)
                .await
                .unwrap();
            assert!(!s.path_is_file(&tail).await.unwrap());
        }
        let backup = remote.backup_manager().create_backup(&s, &p).await.unwrap();
        let old = backup_binary(&s, &path(BIN)).await.unwrap();
        run_config_test(&s, "/opt/fj/26.12.22", &target)
            .await
            .unwrap();
        switch(&s, "/opt/fj/26.12.22").await;
        let good=br#"{"outbounds":[{"protocol":"freedom","tag":"direct","settings":{"firewall":[{"action":"allow"}],"future":null}}]}"#;
        write_config_validated(&remote, &s, &p, good, &hint)
            .await
            .unwrap();
        manager.restart_service(&s, unit).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            manager.service_state(&s, unit).await.unwrap(),
            ServiceState::Running
        );
        // Valid configuration, unavailable bind address. Only startup can detect this.
        let bad=br#"{"inbounds":[{"listen":"192.0.2.1","port":18345,"protocol":"tunnel","settings":{"address":"127.0.0.1","port":1234}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[]}}]}"#;
        write_config_validated(&remote, &s, &p, bad, &hint)
            .await
            .unwrap();
        let _ = manager.restart_service(&s, unit).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            manager.service_state(&s, unit).await.unwrap(),
            ServiceState::Failed
        );
        backup_binary(&s, &path(BIN)).await.unwrap();
        switch(&s, old.as_str()).await;
        let restored = s.read_file(&backup.backup_path).await.unwrap();
        write_config_validated(&remote, &s, &p, &restored, &hint)
            .await
            .unwrap();
        assert_eq!(s.read_file(&p).await.unwrap(), original);
        assert_eq!(s.read_file(&neighbor).await.unwrap(), untouched);
        command(&s, "cmp", &["-s", BIN, "/opt/fj/26.11.9"]).await;
        run_config_test(&s, BIN, &target).await.unwrap();
        manager.start_service(&s, unit).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            manager.service_state(&s, unit).await.unwrap(),
            ServiceState::Running
        );
        manager.stop_service(&s, unit).await.unwrap();
    }
}
