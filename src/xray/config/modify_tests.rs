//! Tests for VLESS client add / update / delete and write-back safety.

use std::collections::BTreeMap;
use std::future;
use std::sync::{Arc, Mutex};

use feldjaeger_ssh::{ConnectionProfile, RemotePath, SshSession};
use serde_json::Value;

use super::XrayConfigParser;
use super::editable::EditableXrayConfig;
use super::inbound_clients::InboundClientProtocol;
use super::inbound_edit::{
    InboundGeneral, InboundRef, KNOWN_DEST_OVERRIDE, SniffingSettings, SniffingWriteOutcome,
};
use super::modify::{
    AddOutboundRequest, AddOutboundShellRequest, AddUserRequest, DeleteUserRequest,
    RemoveOutboundRequest, ReplaceOutboundRequest, UpdateInboundGeneralRequest,
    UpdateInboundSniffingRequest, UpdateLogSettingsRequest, UpdateOutboundShellRequest,
    UpdateUserRequest, add_outbound, add_outbound_shell, add_user, delete_user,
    generate_client_uuid, remove_outbound, replace_outbound, update_inbound_general,
    update_inbound_sniffing, update_log_settings, update_outbound_shell, update_user,
};
use super::modify_error::ConfigModifyErrorKind;
use super::serialize::validate_serialized_json;
use super::users::extract_vless_clients;
use crate::remote::RemoteAdmin;

fn single_file_editable(json: &str) -> EditableXrayConfig {
    let parser = XrayConfigParser::new();
    let outcome = parser.parse_single_file("/etc/xray/config.json", json);
    assert!(outcome.is_success(), "{:?}", outcome.errors());
    let root: Value = serde_json::from_str(json).expect("json");
    EditableXrayConfig::from_single_file("/etc/xray/config.json", root, outcome.into_sections())
}

fn directory_editable(files: &[(&str, &str)]) -> EditableXrayConfig {
    let parser = XrayConfigParser::new();
    let owned: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect();
    let outcome = parser.parse_directory(owned.iter().map(|(p, t)| (p.as_str(), t.as_str())));
    assert!(outcome.is_success(), "{:?}", outcome.errors());
    let mut roots = BTreeMap::new();
    for (path, text) in &owned {
        roots.insert(path.clone(), serde_json::from_str(text).expect("json"));
    }
    EditableXrayConfig::new(outcome.into_sections(), roots)
}

#[test]
fn add_user_appends_client_and_generates_uuid() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-in",
                "protocol":"vless",
                "settings":{"clients":[{"id":"existing","email":"a@example.com"}],"decryption":"none"}
            }]
        }"#,
    );

    let outcome = add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "new@example.com".to_owned(),
            id: None,
            flow: None,
            level: 0,
            reverse: None,
        },
    )
    .expect("add should succeed");

    assert_eq!(outcome.source_file, "/etc/xray/config.json");
    let clients = extract_vless_clients(config.sections());
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[1].email.as_deref(), Some("new@example.com"));
    let id = clients[1].id.as_deref().expect("uuid");
    assert!(uuid::Uuid::parse_str(id).is_ok());
    assert!(clients[1].flow.is_none());

    let root = config.file_roots().get("/etc/xray/config.json").unwrap();
    let added = &root["inbounds"][0]["settings"]["clients"][1];
    assert!(added.get("flow").is_none());
    assert_eq!(added["email"], "new@example.com");
}

#[test]
fn add_user_preserves_optional_flow_when_set() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"},
                "streamSettings":{
                    "network":"tcp",
                    "security":"tls",
                    "tlsSettings":{"certificates":[{"certificateFile":"/c.pem","keyFile":"/k.pem"}]}
                }
            }]
        }"#,
    );

    add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "vision@example.com".to_owned(),
            id: Some("11111111-1111-4111-8111-111111111111".to_owned()),
            flow: Some("xtls-rprx-vision".to_owned()),
            level: 0,
            reverse: None,
        },
    )
    .expect("add");

    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert_eq!(client["flow"], "xtls-rprx-vision");
}

#[test]
fn add_user_vision_on_xhttp_rejected_by_g3() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"},
                "streamSettings":{"network":"xhttp","security":"none"}
            }]
        }"#,
    );

    let err = add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "vision@example.com".to_owned(),
            id: Some("11111111-1111-4111-8111-111111111111".to_owned()),
            flow: Some("xtls-rprx-vision".to_owned()),
            level: 0,
            reverse: None,
        },
    )
    .expect_err("Vision + xhttp must fail G3");

    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert!(
        err.detail().contains("vision") || err.detail().contains("raw/tcp"),
        "{}",
        err.detail()
    );

    let clients =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"];
    assert!(clients.as_array().is_some_and(|a| a.is_empty()));
}

#[test]
fn update_user_vision_on_xhttp_rejected_by_g3() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"keep-me","email":"old@example.com"}],
                    "decryption":"none"
                },
                "streamSettings":{"network":"xhttp","security":"none"}
            }]
        }"#,
    );

    let err = update_user(
        &mut config,
        UpdateUserRequest {
            inbound_index: 0,
            client_index: 0,
            email: "old@example.com".to_owned(),
            flow: Some("xtls-rprx-vision".to_owned()),
            level: 0,
            reverse: None,
            expected_fingerprint: None,
        },
    )
    .expect_err("Vision + xhttp must fail G3");

    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert!(client.get("flow").is_none());
}

#[test]
fn update_user_changes_email_and_flow_keeps_uuid_and_unknown_fields() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[{
                        "id":"keep-me",
                        "email":"old@example.com",
                        "flow":"xtls-rprx-vision",
                        "futureField":"keep"
                    }],
                    "decryption":"none"
                },
                "streamSettings":{
                    "network":"tcp",
                    "security":"tls",
                    "tlsSettings":{"certificates":[{"certificateFile":"/c.pem","keyFile":"/k.pem"}]}
                }
            }]
        }"#,
    );

    update_user(
        &mut config,
        UpdateUserRequest {
            inbound_index: 0,
            client_index: 0,
            email: "new@example.com".to_owned(),
            flow: Some("xtls-rprx-vision".to_owned()),
            level: 0,
            reverse: None,
            expected_fingerprint: None,
        },
    )
    .expect("update");

    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert_eq!(client["id"], "keep-me");
    assert_eq!(client["email"], "new@example.com");
    assert_eq!(client["flow"], "xtls-rprx-vision");
    assert_eq!(client["futureField"], "keep");
}

#[test]
fn update_user_clears_flow_when_empty() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"u","email":"a@example.com","flow":"xtls-rprx-vision"}],
                    "decryption":"none"
                }
            }]
        }"#,
    );

    update_user(
        &mut config,
        UpdateUserRequest {
            inbound_index: 0,
            client_index: 0,
            email: "a@example.com".to_owned(),
            flow: None,
            level: 0,
            reverse: None,
            expected_fingerprint: None,
        },
    )
    .expect("update");

    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert!(client.get("flow").is_none());
}

#[test]
fn delete_user_removes_only_selected_client() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[
                        {"id":"u1","email":"a@example.com"},
                        {"id":"u2","email":"b@example.com"},
                        {"id":"u3","email":"c@example.com"}
                    ],
                    "decryption":"none"
                }
            }]
        }"#,
    );

    delete_user(
        &mut config,
        DeleteUserRequest {
            inbound_index: 0,
            client_index: 1,
            expected_fingerprint: None,
        },
    )
    .expect("delete");

    let clients = extract_vless_clients(config.sections());
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[0].email.as_deref(), Some("a@example.com"));
    assert_eq!(clients[1].email.as_deref(), Some("c@example.com"));
}

#[test]
fn delete_missing_user_fails() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[{"id":"u1","email":"a@example.com"}],"decryption":"none"}
            }]
        }"#,
    );

    let error = delete_user(
        &mut config,
        DeleteUserRequest {
            inbound_index: 0,
            client_index: 5,
            expected_fingerprint: None,
        },
    )
    .expect_err("missing user");
    assert_eq!(error.kind(), ConfigModifyErrorKind::UserNotFound);
}

#[test]
fn unsupported_inbound_rejected() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vmess",
                "settings":{"clients":[{"id":"u1","email":"a@example.com"}]}
            }]
        }"#,
    );

    let error = add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "x@example.com".to_owned(),
            id: None,
            flow: None,
            level: 0,
            reverse: None,
        },
    )
    .expect_err("vmess unsupported");
    assert_eq!(error.kind(), ConfigModifyErrorKind::UnsupportedInbound);
    assert_eq!(error.message(), "Unsupported inbound type");
}

#[test]
fn config_directory_modifies_only_affected_file() {
    let mut config = directory_editable(&[
        (
            "/etc/xray/01-inbounds.json",
            r#"{
                "inbounds":[{
                    "tag":"vless-in",
                    "protocol":"vless",
                    "settings":{"clients":[{"id":"u1","email":"a@example.com"}],"decryption":"none"}
                }]
            }"#,
        ),
        (
            "/etc/xray/02-routing.json",
            r#"{"routing":{"domainStrategy":"AsIs","rules":[]}}"#,
        ),
    ]);

    let routing_before = config.file_roots()["/etc/xray/02-routing.json"].clone();

    let outcome = add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "b@example.com".to_owned(),
            id: Some("u2".to_owned()),
            flow: None,
            level: 0,
            reverse: None,
        },
    )
    .expect("add");

    assert_eq!(outcome.source_file, "/etc/xray/01-inbounds.json");
    assert_eq!(
        config.file_roots()["/etc/xray/02-routing.json"],
        routing_before
    );
    assert!(
        config
            .serialize_source_file("/etc/xray/02-routing.json")
            .is_ok()
    );
}

#[tokio::test]
async fn backup_created_before_write_and_backup_failure_aborts() {
    let original = RemotePath::new("/etc/xray/config.json").unwrap();
    let files = Arc::new(Mutex::new(BTreeMap::from([(
        original.as_str().to_owned(),
        br#"{"inbounds":[]}"#.to_vec(),
    )])));

    #[derive(Clone)]
    struct Session {
        profile: ConnectionProfile,
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        fail_backup_write: bool,
    }

    impl SshSession for Session {
        fn profile(&self) -> &ConnectionProfile {
            &self.profile
        }

        fn read_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<Vec<u8>>> + Send {
            let result = self
                .files
                .lock()
                .unwrap()
                .get(path.as_str())
                .cloned()
                .ok_or_else(|| {
                    feldjaeger_ssh::SshError::new(format!("file not found: {}", path.as_str()))
                });
            future::ready(result)
        }

        fn write_file(
            &self,
            path: &RemotePath,
            contents: &[u8],
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            if self.fail_backup_write && path.as_str().contains(".feldjaeger.bak.") {
                return future::ready(Err(feldjaeger_ssh::SshError::new(
                    "permission denied writing backup",
                )));
            }
            self.files
                .lock()
                .unwrap()
                .insert(path.as_str().to_owned(), contents.to_vec());
            future::ready(Ok(()))
        }

        fn write_file_atomic(
            &self,
            path: &RemotePath,
            contents: &[u8],
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            self.write_file(path, contents)
        }

        fn rename_file(
            &self,
            from: &RemotePath,
            to: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            let mut files = self.files.lock().unwrap();
            let value = files.remove(from.as_str()).unwrap();
            files.insert(to.as_str().to_owned(), value);
            future::ready(Ok(()))
        }

        fn remove_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            self.files.lock().unwrap().remove(path.as_str());
            future::ready(Ok(()))
        }

        fn path_is_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<bool>> + Send {
            let is_file = self.files.lock().unwrap().contains_key(path.as_str());
            future::ready(Ok(is_file))
        }

        fn exec(
            &self,
            _command: &feldjaeger_ssh::RemoteCommand,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<feldjaeger_ssh::ExecResult>> + Send
        {
            future::ready(Err(feldjaeger_ssh::SshError::new("unused")))
        }

        fn exec_with_stdin(
            &self,
            command: &feldjaeger_ssh::RemoteCommand,
            stdin: &[u8],
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<feldjaeger_ssh::ExecResult>> + Send
        {
            let _ = stdin;
            self.exec(command)
        }

        fn disconnect(self) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            future::ready(Ok(()))
        }
    }

    let session = Session {
        profile: ConnectionProfile::new("127.0.0.1", 22, "admin"),
        files: Arc::clone(&files),
        fail_backup_write: false,
    };
    let admin = RemoteAdmin::new();
    admin
        .write_config_safe(&session, &original, br#"{"inbounds":[{"tag":"x"}]}"#)
        .await
        .expect("write");

    {
        let stored = files.lock().unwrap();
        assert!(stored.keys().any(|key| key.contains(".feldjaeger.bak.")));
        assert_eq!(
            stored.get(original.as_str()).map(Vec::as_slice),
            Some(br#"{"inbounds":[{"tag":"x"}]}"#.as_slice())
        );
    }

    let failing = Session {
        profile: ConnectionProfile::new("127.0.0.1", 22, "admin"),
        files: Arc::new(Mutex::new(BTreeMap::from([(
            original.as_str().to_owned(),
            br#"{"inbounds":[]}"#.to_vec(),
        )]))),
        fail_backup_write: true,
    };
    let error = admin
        .write_config_safe(&failing, &original, br#"{"broken":true}"#)
        .await
        .expect_err("backup failure aborts");
    assert!(error.message().starts_with("Backup failed"));
    assert_eq!(
        failing
            .files
            .lock()
            .unwrap()
            .get(original.as_str())
            .map(Vec::as_slice),
        Some(br#"{"inbounds":[]}"#.as_slice())
    );
}

#[test]
fn invalid_serialized_config_rejected_before_upload() {
    let error = validate_serialized_json(b"not-json").expect_err("invalid");
    assert_eq!(error.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn generate_client_uuid_is_valid_v4() {
    let value = generate_client_uuid();
    let parsed = uuid::Uuid::parse_str(&value).expect("uuid");
    assert_eq!(parsed.get_version(), Some(uuid::Version::Random));
}

#[test]
fn email_conflict_rejected() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[{"id":"u1","email":"a@example.com"}],"decryption":"none"}
            }]
        }"#,
    );
    let error = add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "a@example.com".to_owned(),
            id: None,
            flow: None,
            level: 0,
            reverse: None,
        },
    )
    .expect_err("conflict");
    assert_eq!(error.kind(), ConfigModifyErrorKind::EmailConflict);
}

#[test]
fn update_log_settings_creates_missing_log_object_on_save() {
    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    assert!(config.sections().log().is_none());

    let mut settings = config.log_settings();
    assert!(!settings.section_present);
    settings.access = super::log_settings::LogOutput::File("/var/log/xray/access.log".to_owned());
    settings.log_level = super::log_settings::LogLevel::Info;
    settings.dns_log = true;

    let outcome = update_log_settings(
        &mut config,
        UpdateLogSettingsRequest {
            settings: settings.clone(),
        },
    )
    .expect("save should create log object");

    assert_eq!(outcome.source_file, "/etc/xray/config.json");
    let root = config.file_roots().get("/etc/xray/config.json").unwrap();
    assert_eq!(root["log"]["access"], "/var/log/xray/access.log");
    assert_eq!(root["log"]["logLevel"], "info");
    assert_eq!(root["log"]["dnsLog"], true);
    assert!(config.sections().log().is_some());
}

#[test]
fn update_log_settings_preserves_unknown_fields() {
    let mut config = single_file_editable(
        r#"{
            "log": {
                "loglevel": "warning",
                "futureField": true,
                "extra": {"nested": 1}
            }
        }"#,
    );
    let mut settings = config.log_settings();
    settings.log_level = super::log_settings::LogLevel::Debug;
    update_log_settings(&mut config, UpdateLogSettingsRequest { settings }).expect("update");

    let root = config.file_roots().get("/etc/xray/config.json").unwrap();
    assert_eq!(root["log"]["futureField"], true);
    assert_eq!(root["log"]["extra"]["nested"], 1);
    assert_eq!(root["log"]["loglevel"], "debug");
}

#[test]
fn modern_log_level_confdir_edit_preserves_other_files_and_resolves_aliases_explicitly() {
    let mut config = directory_editable(&[
        (
            "/cfg/01-log.json",
            r#"{"log":{"logLevel":"none","loglevel":"info","future":{"keep":true}}}"#,
        ),
        (
            "/cfg/02-outbounds.json",
            r#"{"outbounds":[{"protocol":"vless","streamSettings":{"network":"xdrive","xdriveSettings":{"secrets":["oauth-client","oauth-token"]}}}]}"#,
        ),
    ]);
    let original = config.clone();
    let settings = config.log_settings();
    let error =
        update_log_settings(&mut config, UpdateLogSettingsRequest { settings }).unwrap_err();
    assert_eq!(error.kind(), ConfigModifyErrorKind::UnsupportedLogValue);
    assert_eq!(config, original);

    let mut settings = config.log_settings();
    settings.log_level = super::log_settings::LogLevel::None;
    settings.replace_log_level_keys = true;
    let outcome = update_log_settings(&mut config, UpdateLogSettingsRequest { settings }).unwrap();
    assert_eq!(outcome.source_file, "/cfg/01-log.json");
    let root = &config.file_roots()["/cfg/01-log.json"];
    assert_eq!(root["log"]["logLevel"], "none");
    assert!(root["log"].get("loglevel").is_none());
    assert_eq!(root["log"]["future"]["keep"], true);
    assert_eq!(
        config.file_roots()["/cfg/02-outbounds.json"],
        original.file_roots()["/cfg/02-outbounds.json"]
    );
    let view = crate::xray::logs::log_config_view(config.sections().log());
    assert_eq!(view.access, crate::xray::logs::XrayLogDestination::Disabled);
    assert_eq!(view.error, crate::xray::logs::XrayLogDestination::Disabled);
}

#[test]
fn update_log_settings_rejects_invalid_path() {
    let mut config = single_file_editable(r#"{"log":{"loglevel":"warning"}}"#);
    let mut settings = config.log_settings();
    settings.access = super::log_settings::LogOutput::File("relative.log".to_owned());
    let error = update_log_settings(&mut config, UpdateLogSettingsRequest { settings })
        .expect_err("invalid path");
    assert_eq!(error.kind(), ConfigModifyErrorKind::InvalidFilePath);
}

#[test]
fn update_log_settings_rejects_invalid_custom_mask() {
    let mut config = single_file_editable(r#"{"log":{"loglevel":"warning"}}"#);
    let mut settings = config.log_settings();
    settings.mask_address = super::log_settings::MaskAddress::Custom("/12+/32".to_owned());
    let error = update_log_settings(&mut config, UpdateLogSettingsRequest { settings })
        .expect_err("invalid mask");
    assert_eq!(error.kind(), ConfigModifyErrorKind::InvalidMaskFormat);
}

#[test]
fn update_log_settings_keeps_unknown_mask_until_changed() {
    let mut config = single_file_editable(r#"{"log":{"maskAddress":"weird"}}"#);
    let settings = config.log_settings();
    assert!(matches!(
        settings.mask_address,
        super::log_settings::MaskAddress::Unknown(_)
    ));
    update_log_settings(
        &mut config,
        UpdateLogSettingsRequest {
            settings: settings.clone(),
        },
    )
    .expect("preserve unknown");
    let root = config.file_roots().get("/etc/xray/config.json").unwrap();
    assert_eq!(root["log"]["maskAddress"], "weird");
}

#[test]
fn update_log_settings_confdir_writes_owning_file_only() {
    let mut config = directory_editable(&[
        ("/cfg/01-log.json", r#"{"log":{"loglevel":"warning"}}"#),
        (
            "/cfg/02-inbounds.json",
            r#"{"inbounds":[{"protocol":"vless","settings":{"clients":[],"decryption":"none"}}]}"#,
        ),
    ]);
    let mut settings = config.log_settings();
    settings.access = super::log_settings::LogOutput::Disabled;
    let outcome =
        update_log_settings(&mut config, UpdateLogSettingsRequest { settings }).expect("update");
    assert_eq!(outcome.source_file, "/cfg/01-log.json");
    assert_eq!(
        config.file_roots().get("/cfg/01-log.json").unwrap()["log"]["access"],
        "none"
    );
    assert_eq!(
        config.file_roots().get("/cfg/02-inbounds.json").unwrap()["inbounds"][0]["protocol"],
        "vless"
    );
}

#[tokio::test]
async fn update_log_settings_backup_failure_aborts_write() {
    use crate::app::{ConnectionSecrets, run_update_log_settings};
    use crate::storage::StoredConnectionProfile;
    use feldjaeger_ssh::{AuthMethod, ConnectionProfile, SshBackend, SshSession};

    let config = single_file_editable(r#"{"log":{"loglevel":"warning","access":""}}"#);
    let original = config
        .serialize_source_file("/etc/xray/config.json")
        .expect("serialize");

    let mut settings = config.log_settings();
    settings.log_level = super::log_settings::LogLevel::Info;

    struct Backend {
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        fail_backup: bool,
    }

    impl SshBackend for Backend {
        type Session = Session;
        fn connect(
            &self,
            request: &feldjaeger_ssh::ConnectRequest,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<Self::Session>> + Send {
            let _ = request;
            future::ready(Ok(Session {
                profile: ConnectionProfile::new("127.0.0.1", 22, "admin"),
                files: Arc::clone(&self.files),
                fail_backup: self.fail_backup,
            }))
        }
    }

    struct Session {
        profile: ConnectionProfile,
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        fail_backup: bool,
    }

    impl SshSession for Session {
        fn profile(&self) -> &ConnectionProfile {
            &self.profile
        }
        fn read_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<Vec<u8>>> + Send {
            let value = self
                .files
                .lock()
                .unwrap()
                .get(path.as_str())
                .cloned()
                .unwrap_or_default();
            future::ready(Ok(value))
        }
        fn write_file(
            &self,
            path: &RemotePath,
            contents: &[u8],
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            if self.fail_backup && path.as_str().contains(".feldjaeger.bak.") {
                return future::ready(Err(feldjaeger_ssh::SshError::new("backup write denied")));
            }
            self.files
                .lock()
                .unwrap()
                .insert(path.as_str().to_owned(), contents.to_vec());
            future::ready(Ok(()))
        }
        fn write_file_atomic(
            &self,
            path: &RemotePath,
            contents: &[u8],
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            self.write_file(path, contents)
        }
        fn rename_file(
            &self,
            from: &RemotePath,
            to: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            let mut files = self.files.lock().unwrap();
            let value = files.remove(from.as_str()).unwrap();
            files.insert(to.as_str().to_owned(), value);
            future::ready(Ok(()))
        }
        fn remove_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            self.files.lock().unwrap().remove(path.as_str());
            future::ready(Ok(()))
        }
        fn path_is_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<bool>> + Send {
            let is_file = self.files.lock().unwrap().contains_key(path.as_str());
            future::ready(Ok(is_file))
        }
        fn exec(
            &self,
            _command: &feldjaeger_ssh::RemoteCommand,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<feldjaeger_ssh::ExecResult>> + Send
        {
            future::ready(Err(feldjaeger_ssh::SshError::new("unused")))
        }

        fn exec_with_stdin(
            &self,
            command: &feldjaeger_ssh::RemoteCommand,
            stdin: &[u8],
        ) -> impl std::future::Future<
            Output = feldjaeger_ssh::SshResult<feldjaeger_ssh::ExecResult>,
        > + Send {
            assert_eq!(command.args(), &["run", "-test", "-c", "stdin:"]);
            assert!(!stdin.is_empty());
            future::ready(Ok(feldjaeger_ssh::ExecResult::new(vec![], vec![], 0)))
        }

        fn disconnect(self) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            future::ready(Ok(()))
        }
    }

    let files = Arc::new(Mutex::new(BTreeMap::from([(
        "/etc/xray/config.json".to_owned(),
        original,
    )])));
    let backend = Backend {
        files: Arc::clone(&files),
        fail_backup: true,
    };
    let profile = StoredConnectionProfile {
        profile_name: "t".to_owned(),
        host: "127.0.0.1".to_owned(),
        port: 22,
        username: "admin".to_owned(),
        auth_method: AuthMethod::Password,
        private_key_path: String::new(),
    };
    let outcome = run_update_log_settings(
        &backend,
        &profile,
        &ConnectionSecrets::new(),
        &RemoteAdmin::new(),
        config,
        UpdateLogSettingsRequest { settings },
        crate::app::config_write::RemoteConfigValidateHint {
            core: None,
            binary_path: Some("/usr/local/bin/xray".into()),
            config_source: crate::xray::ConfigSource::SingleFile(
                feldjaeger_ssh::RemotePath::new("/etc/xray/config.json").unwrap(),
            ),
        },
    )
    .await;

    let error = outcome.result.expect_err("backup failure");
    assert_eq!(error.kind(), ConfigModifyErrorKind::BackupFailed);
    let stored = files.lock().unwrap();
    let content = String::from_utf8_lossy(stored.get("/etc/xray/config.json").unwrap());
    assert!(content.contains("warning"));
}

#[tokio::test]
async fn update_log_settings_detects_remote_conflict() {
    use crate::app::{ConnectionSecrets, run_update_log_settings};
    use crate::storage::StoredConnectionProfile;
    use feldjaeger_ssh::{AuthMethod, ConnectionProfile, SshBackend, SshSession};

    let config = single_file_editable(r#"{"log":{"loglevel":"warning"}}"#);
    let mut settings = config.log_settings();
    settings.log_level = super::log_settings::LogLevel::Info;

    struct Backend {
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }
    impl SshBackend for Backend {
        type Session = Session;
        fn connect(
            &self,
            request: &feldjaeger_ssh::ConnectRequest,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<Self::Session>> + Send {
            let _ = request;
            future::ready(Ok(Session {
                profile: ConnectionProfile::new("127.0.0.1", 22, "admin"),
                files: Arc::clone(&self.files),
            }))
        }
    }
    struct Session {
        profile: ConnectionProfile,
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }
    impl SshSession for Session {
        fn profile(&self) -> &ConnectionProfile {
            &self.profile
        }
        fn read_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<Vec<u8>>> + Send {
            let value = self
                .files
                .lock()
                .unwrap()
                .get(path.as_str())
                .cloned()
                .unwrap_or_default();
            future::ready(Ok(value))
        }
        fn write_file(
            &self,
            path: &RemotePath,
            contents: &[u8],
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            self.files
                .lock()
                .unwrap()
                .insert(path.as_str().to_owned(), contents.to_vec());
            future::ready(Ok(()))
        }
        fn write_file_atomic(
            &self,
            path: &RemotePath,
            contents: &[u8],
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            self.write_file(path, contents)
        }
        fn rename_file(
            &self,
            from: &RemotePath,
            to: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            let mut files = self.files.lock().unwrap();
            let value = files.remove(from.as_str()).unwrap();
            files.insert(to.as_str().to_owned(), value);
            future::ready(Ok(()))
        }
        fn remove_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            self.files.lock().unwrap().remove(path.as_str());
            future::ready(Ok(()))
        }
        fn path_is_file(
            &self,
            path: &RemotePath,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<bool>> + Send {
            let is_file = self.files.lock().unwrap().contains_key(path.as_str());
            future::ready(Ok(is_file))
        }
        fn exec(
            &self,
            _command: &feldjaeger_ssh::RemoteCommand,
        ) -> impl Future<Output = feldjaeger_ssh::SshResult<feldjaeger_ssh::ExecResult>> + Send
        {
            future::ready(Err(feldjaeger_ssh::SshError::new("unused")))
        }

        fn exec_with_stdin(
            &self,
            command: &feldjaeger_ssh::RemoteCommand,
            stdin: &[u8],
        ) -> impl std::future::Future<
            Output = feldjaeger_ssh::SshResult<feldjaeger_ssh::ExecResult>,
        > + Send {
            let _ = stdin;
            self.exec(command)
        }

        fn disconnect(self) -> impl Future<Output = feldjaeger_ssh::SshResult<()>> + Send {
            future::ready(Ok(()))
        }
    }

    let backend = Backend {
        files: Arc::new(Mutex::new(BTreeMap::from([(
            "/etc/xray/config.json".to_owned(),
            br#"{"log":{"loglevel":"error","changed":true}}"#.to_vec(),
        )]))),
    };
    let profile = StoredConnectionProfile {
        profile_name: "t".to_owned(),
        host: "127.0.0.1".to_owned(),
        port: 22,
        username: "admin".to_owned(),
        auth_method: AuthMethod::Password,
        private_key_path: String::new(),
    };
    let outcome = run_update_log_settings(
        &backend,
        &profile,
        &ConnectionSecrets::new(),
        &RemoteAdmin::new(),
        config,
        UpdateLogSettingsRequest { settings },
        crate::app::config_write::RemoteConfigValidateHint::skip(),
    )
    .await;
    let error = outcome.result.expect_err("conflict");
    assert_eq!(
        error.kind(),
        ConfigModifyErrorKind::ConfigurationChangedRemotely
    );
}

#[test]
fn log_source_view_refreshes_after_log_settings_update() {
    use crate::xray::logs::{XrayLogDestination, log_config_view};

    let mut config = single_file_editable(
        r#"{"log":{"access":"/var/log/xray/access.log","error":"","loglevel":"warning"}}"#,
    );
    let before = log_config_view(config.sections().log());
    assert!(matches!(before.access, XrayLogDestination::File { .. }));

    let mut settings = config.log_settings();
    settings.access = super::log_settings::LogOutput::Disabled;
    settings.error = super::log_settings::LogOutput::File("/var/log/xray/error.log".to_owned());
    update_log_settings(&mut config, UpdateLogSettingsRequest { settings }).expect("update");

    let after = log_config_view(config.sections().log());
    assert_eq!(after.access, XrayLogDestination::Disabled);
    assert_eq!(
        after.error,
        XrayLogDestination::File {
            path: "/var/log/xray/error.log".to_owned()
        }
    );
}

#[test]
fn add_wireguard_outbound_unique_tag() {
    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{}}]}"#,
    );
    let outbound = serde_json::json!({
        "tag": "warp",
        "protocol": "wireguard",
        "settings": {
            "secretKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address": ["172.16.0.2/32"],
            "peers": [{
                "publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "endpoint": "engage.cloudflareclient.com:2408"
            }]
        }
    });
    let outcome = add_outbound(
        &mut config,
        AddOutboundRequest {
            outbound,
            preferred_source_file: None,
        },
    )
    .expect("add");
    assert_eq!(outcome.source_file, "/etc/xray/config.json");
    assert!(config.find_outbound_index_by_tag("warp").is_some());
    assert_eq!(config.sections().outbounds().len(), 2);
    // Routing untouched.
    assert!(config.sections().routing().is_none());
}

#[test]
fn add_outbound_tag_conflict() {
    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"warp","protocol":"freedom","settings":{}}]}"#,
    );
    let outbound = serde_json::json!({
        "tag": "warp",
        "protocol": "wireguard",
        "settings": {
            "secretKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address": ["172.16.0.2/32"],
            "peers": [{
                "publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "endpoint": "engage.cloudflareclient.com:2408"
            }]
        }
    });
    let error = add_outbound(
        &mut config,
        AddOutboundRequest {
            outbound,
            preferred_source_file: None,
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), ConfigModifyErrorKind::OutboundTagConflict);
}

#[test]
fn replace_and_remove_wireguard_outbound() {
    let mut config = single_file_editable(
        r#"{
            "outbounds":[{
                "tag":"warp",
                "protocol":"wireguard",
                "settings":{
                    "secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "address":["172.16.0.2/32"],
                    "peers":[{"publicKey":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":"engage.cloudflareclient.com:2408"}]
                }
            }]
        }"#,
    );
    let replacement = serde_json::json!({
        "tag": "warp",
        "protocol": "wireguard",
        "settings": {
            "secretKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "address": ["172.16.0.2/32", "2606:4700:110::1/128"],
            "peers": [{
                "publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "endpoint": "engage.cloudflareclient.com:2408"
            }]
        }
    });
    replace_outbound(
        &mut config,
        ReplaceOutboundRequest {
            tag: "warp".to_owned(),
            outbound: replacement,
        },
    )
    .expect("replace");
    let idx = config.find_outbound_index_by_tag("warp").unwrap();
    let addresses = config.sections().outbounds()[idx]
        .value()
        .pointer("/settings/address")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    assert_eq!(addresses, 2);

    remove_outbound(
        &mut config,
        RemoveOutboundRequest {
            tag: "warp".to_owned(),
        },
    )
    .expect("remove");
    assert!(config.find_outbound_index_by_tag("warp").is_none());
}

#[test]
fn add_freedom_outbound_shell_writes_settings() {
    use super::outbound_edit::OutboundGeneral;
    use super::outbound_protocol::{
        FreedomFinalRuleDraft, FreedomSettingsDraft, OutboundSettingsDraft,
    };

    let mut config = single_file_editable(r#"{"outbounds":[]}"#);
    let mut stream = super::outbound_stream::OutboundStreamDraft::default();
    stream.sockopt.domain_strategy = "UseIP".to_owned();
    let outcome = add_outbound_shell(
        &mut config,
        AddOutboundShellRequest {
            stream,
            core_version: None,
            general: OutboundGeneral {
                tag: Some("direct".to_owned()),
                send_through: Some("0.0.0.0".to_owned()),
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::Freedom(FreedomSettingsDraft {
                redirect: "127.0.0.1:3366".to_owned(),
                user_level: 1,
                proxy_protocol: 2,
                final_rules: vec![FreedomFinalRuleDraft::new("block")],
                ..FreedomSettingsDraft::default()
            }),
            preferred_source_file: None,
        },
    )
    .expect("add freedom outbound");
    assert_eq!(outcome.source_file, "/etc/xray/config.json");
    let idx = config.find_outbound_index_by_tag("direct").expect("found");
    let outbound = config.sections().outbounds()[idx].value();
    assert_eq!(outbound["protocol"], "freedom");
    assert_eq!(outbound["sendThrough"], "0.0.0.0");
    assert!(outbound["settings"].get("domainStrategy").is_none());
    assert_eq!(
        outbound["streamSettings"],
        serde_json::json!({"sockopt": {"domainStrategy": "UseIP"}})
    );
    assert_eq!(outbound["settings"]["proxyProtocol"], 2);
    assert_eq!(
        outbound["settings"]["finalRules"],
        serde_json::json!([{"action": "block"}])
    );
    assert_eq!(outbound["settings"]["redirect"], "127.0.0.1:3366");
    assert_eq!(outbound["settings"]["userLevel"], 1);
    // The deprecated Freedom fragment / noises (Xray-core v26.10.29) are never written by Add.
    assert!(outbound["settings"].get("fragment").is_none());
    assert!(outbound["settings"].get("noises").is_none());
    // Routing untouched.
    assert!(config.sections().routing().is_none());
}

#[test]
fn update_freedom_outbound_shell_edits_settings_and_preserves_unrelated_fields() {
    use super::outbound_edit::{OutboundGeneral, OutboundRef};
    use super::outbound_protocol::{OutboundSettingsDraft, parse_outbound_settings};

    let mut config = single_file_editable(
        r#"{
            "outbounds":[{
                "tag":"direct",
                "protocol":"freedom",
                "settings":{"futureField":"keep"},
                "streamSettings":{"sockopt":{"domainStrategy":"AsIs","dialerProxy":"chain","futureSockopt":1}},
                "mux":{"enabled":true}
            }]
        }"#,
    );
    let index = config.find_outbound_index_by_tag("direct").expect("found");
    let expected_fingerprint = config
        .outbound_object_fingerprint(index)
        .expect("fingerprint");
    let settings = parse_outbound_settings(config.sections().outbounds()[index].value())
        .expect("freedom draft");
    assert!(matches!(settings, OutboundSettingsDraft::Freedom(_)));
    let mut stream =
        super::outbound_stream::parse_outbound_stream(config.sections().outbounds()[index].value());
    stream.sockopt.domain_strategy = "UseIPv4".to_owned();

    update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            stream,
            core_version: None,
            outbound_ref: OutboundRef {
                outbound_index: index,
                expected_fingerprint,
            },
            general: OutboundGeneral {
                tag: Some("direct".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings,
        },
    )
    .expect("update freedom outbound shell");

    let outbound = config.sections().outbounds()[index].value();
    assert_eq!(
        outbound["streamSettings"],
        serde_json::json!({"sockopt": {"domainStrategy": "UseIPv4", "dialerProxy": "chain", "futureSockopt": 1}})
    );
    assert!(outbound["settings"].get("domainStrategy").is_none());
    assert_eq!(outbound["settings"]["futureField"], "keep");
    assert_eq!(outbound["mux"]["enabled"], true);
}

/// Shell Save of a Freedom outbound with the legacy `settings.domainStrategy` (Roadmap §2.4:105):
/// without the explicit migration the key is preserved byte-for-byte and flagged; the migration
/// moves it into `sockopt` (or, on a conflict, keeps `sockopt` and only drops the legacy key).
#[test]
fn freedom_legacy_domain_strategy_is_preserved_then_migrated() {
    use super::compatibility::outbound_warnings;
    use super::outbound_edit::{OutboundRef, parse_outbound_general};
    use super::outbound_protocol::{
        LegacyDomainStrategyMigration, OutboundSettingsDraft, parse_outbound_settings,
    };

    let save = |raw: &str, migrate: bool| {
        let mut config = single_file_editable(raw);
        let original = config.sections().outbounds()[0].value().clone();
        let mut settings = parse_outbound_settings(&original).expect("freedom draft");
        let OutboundSettingsDraft::Freedom(draft) = &mut settings else {
            panic!("freedom draft expected");
        };
        let mut stream = super::outbound_stream::parse_outbound_stream(&original);
        let migration = migrate.then(|| draft.migrate_legacy_domain_strategy(&mut stream.sockopt));
        let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
        update_outbound_shell(
            &mut config,
            UpdateOutboundShellRequest {
                stream,
                core_version: None,
                outbound_ref: OutboundRef {
                    outbound_index: 0,
                    expected_fingerprint,
                },
                general: parse_outbound_general(&original),
                settings,
            },
        )
        .expect("save");
        (
            original,
            config.sections().outbounds()[0].value().clone(),
            migration,
        )
    };

    let legacy = r#"{"outbounds":[{"tag":"direct","protocol":"freedom",
        "settings":{"domainStrategy":"UseIPv4","redirect":":443"},
        "streamSettings":{"sockopt":{"mark":255}}}]}"#;
    let (original, untouched, _) = save(legacy, false);
    assert_eq!(untouched, original, "no migration → nothing changes");
    assert_eq!(outbound_warnings(&untouched, None).len(), 1);
    assert_eq!(
        outbound_warnings(&untouched, None)[0].location,
        "settings.domainStrategy"
    );

    let (_, migrated, migration) = save(legacy, true);
    assert_eq!(
        migration,
        Some(LegacyDomainStrategyMigration::Moved {
            value: "UseIPv4".to_owned()
        })
    );
    assert_eq!(
        migrated["settings"],
        serde_json::json!({"redirect": ":443"})
    );
    assert_eq!(
        migrated["streamSettings"]["sockopt"],
        serde_json::json!({"mark": 255, "domainStrategy": "UseIPv4"})
    );
    assert!(outbound_warnings(&migrated, None).is_empty());

    let conflict = r#"{"outbounds":[{"tag":"direct","protocol":"freedom",
        "settings":{"domainStrategy":"UseIPv4"},
        "streamSettings":{"sockopt":{"domainStrategy":"ForceIPv6"}}}]}"#;
    let (_, resolved, migration) = save(conflict, true);
    assert!(matches!(
        migration,
        Some(LegacyDomainStrategyMigration::SockoptWins { .. })
    ));
    assert_eq!(resolved["settings"], serde_json::json!({}));
    assert_eq!(
        resolved["streamSettings"]["sockopt"]["domainStrategy"],
        "ForceIPv6"
    );
}

/// Gate G14 (Roadmap §4.2): Shell Save of a Freedom outbound that keeps
/// `sockopt.addressPortStrategy` from disk is blocked on v26.9.8+ (the core would refuse the
/// whole config), passes on older cores, and passes after the explicit removal.
#[test]
fn freedom_address_port_strategy_blocks_save_until_removed() {
    use super::compatibility::{CompatibilityGateId, XrayCoreVersion};
    use super::outbound_edit::{OutboundRef, parse_outbound_general};
    use super::outbound_protocol::{OutboundSettingsDraft, parse_outbound_settings};

    let raw = r#"{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{},
        "streamSettings":{"sockopt":{"addressPortStrategy":"SrvPortOnly","mark":255}}}]}"#;
    let save = |core_version: Option<XrayCoreVersion>, remove: bool| {
        let mut config = single_file_editable(raw);
        let original = config.sections().outbounds()[0].value().clone();
        let settings = parse_outbound_settings(&original).expect("freedom draft");
        assert!(matches!(settings, OutboundSettingsDraft::Freedom(_)));
        let mut stream = super::outbound_stream::parse_outbound_stream(&original);
        if remove {
            assert_eq!(
                stream.remove_address_port_strategy().as_deref(),
                Some("SrvPortOnly")
            );
        }
        let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
        update_outbound_shell(
            &mut config,
            UpdateOutboundShellRequest {
                outbound_ref: OutboundRef {
                    outbound_index: 0,
                    expected_fingerprint,
                },
                general: parse_outbound_general(&original),
                settings,
                stream,
                core_version,
            },
        )
        .map(|_| config.sections().outbounds()[0].value().clone())
    };

    let blocked = save(None, false).unwrap_err();
    assert_eq!(blocked.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert_eq!(blocked.detail(), CompatibilityGateId::G14.message());
    assert!(save(Some(XrayCoreVersion::new(26, 9, 30)), false).is_err());

    let old_core = save(Some(XrayCoreVersion::new(26, 7, 28)), false).expect("older core loads it");
    assert_eq!(
        old_core["streamSettings"]["sockopt"]["addressPortStrategy"],
        "SrvPortOnly"
    );

    let saved = save(None, true).expect("save after removal");
    assert_eq!(
        saved["streamSettings"],
        serde_json::json!({"sockopt": {"mark": 255}})
    );
}

/// Outbound `sockopt` editor (Roadmap §4.2): in one Save, the General tab's `proxySettings` →
/// `dialerProxy` migration and socket option edits both land — the editor merges only the keys
/// it changed. Setting `addressPortStrategy` on Freedom through the editor hits gate G14.
#[test]
fn outbound_sockopt_edit_merges_with_the_proxy_settings_migration() {
    use super::compatibility::{CompatibilityGateId, XrayCoreVersion};
    use super::outbound_edit::{OutboundRef, parse_outbound_general};
    use super::outbound_protocol::parse_outbound_settings;
    use super::outbound_stream::parse_outbound_stream;

    let raw = r#"{"outbounds":[
        {"tag":"direct","protocol":"freedom","settings":{},"proxySettings":{"tag":"tor"},
         "streamSettings":{"sockopt":{"tcpFastOpen":true}}},
        {"tag":"tor","protocol":"socks","settings":{"address":"127.0.0.1","port":9050}}]}"#;
    let save = |edit: fn(&mut super::outbound_stream::OutboundStreamDraft),
                core: Option<XrayCoreVersion>| {
        let mut config = single_file_editable(raw);
        let original = config.sections().outbounds()[0].value().clone();
        let mut general = parse_outbound_general(&original);
        general.migrate_proxy_settings();
        let mut stream = parse_outbound_stream(&original);
        edit(&mut stream);
        let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
        update_outbound_shell(
            &mut config,
            UpdateOutboundShellRequest {
                outbound_ref: OutboundRef {
                    outbound_index: 0,
                    expected_fingerprint,
                },
                general,
                settings: parse_outbound_settings(&original).expect("freedom draft"),
                stream,
                core_version: core,
            },
        )
        .map(|_| config.sections().outbounds()[0].value().clone())
    };

    let saved = save(
        |stream| {
            stream.sockopt.mark = Some(5);
            stream.sockopt.interface = "eth1".to_owned();
        },
        None,
    )
    .expect("save");
    assert!(saved.get("proxySettings").is_none());
    assert_eq!(
        saved["streamSettings"],
        serde_json::json!({"sockopt": {"tcpFastOpen": true, "dialerProxy": "tor", "mark": 5, "interface": "eth1"}})
    );

    // A dialerProxy typed in the editor wins over the migrated tag.
    let chosen = save(
        |stream| stream.sockopt.dialer_proxy = "other".to_owned(),
        None,
    )
    .expect("save");
    assert_eq!(chosen["streamSettings"]["sockopt"]["dialerProxy"], "other");

    let set_strategy: fn(&mut super::outbound_stream::OutboundStreamDraft) =
        |stream| stream.sockopt.address_port_strategy = "SrvPortOnly".to_owned();
    let blocked = save(set_strategy, None).unwrap_err();
    assert_eq!(blocked.detail(), CompatibilityGateId::G14.message());
    save(set_strategy, Some(XrayCoreVersion::new(26, 7, 28))).expect("older core accepts it");
}

#[test]
fn update_freedom_outbound_shell_fingerprint_mismatch_rejected() {
    use super::outbound_edit::{OutboundGeneral, OutboundRef};
    use super::outbound_protocol::OutboundSettingsDraft;

    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{}}]}"#,
    );
    let error = update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint: "stale".to_owned(),
            },
            general: OutboundGeneral {
                tag: Some("direct".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::freedom_default(),
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), ConfigModifyErrorKind::FingerprintMismatch);
}

#[test]
fn update_freedom_outbound_shell_rejects_tag_rename() {
    use super::outbound_edit::{OutboundGeneral, OutboundRef};
    use super::outbound_protocol::OutboundSettingsDraft;

    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{}}]}"#,
    );
    let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
    let error = update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint,
            },
            general: OutboundGeneral {
                tag: Some("direct-renamed".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::freedom_default(),
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn add_blackhole_outbound_shell_writes_settings() {
    use super::outbound_edit::OutboundGeneral;
    use super::outbound_protocol::OutboundSettingsDraft;

    let mut config = single_file_editable(r#"{"outbounds":[]}"#);
    let outcome = add_outbound_shell(
        &mut config,
        AddOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            general: OutboundGeneral {
                tag: Some("block".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::Blackhole {
                response_type: "http".to_owned(),
                custom_response_data: String::new(),
                response_extras: Default::default(),
            },
            preferred_source_file: None,
        },
    )
    .expect("add blackhole outbound");
    assert_eq!(outcome.source_file, "/etc/xray/config.json");
    let idx = config.find_outbound_index_by_tag("block").expect("found");
    let outbound = config.sections().outbounds()[idx].value();
    assert_eq!(outbound["protocol"], "blackhole");
    assert_eq!(outbound["settings"]["response"]["type"], "http");
}

#[test]
fn update_blackhole_outbound_shell_edits_settings_and_preserves_unrelated_fields() {
    use super::outbound_edit::{OutboundGeneral, OutboundRef};
    use super::outbound_protocol::OutboundSettingsDraft;

    let mut config = single_file_editable(
        r#"{
            "outbounds":[{
                "tag":"block",
                "protocol":"blackhole",
                "settings":{"response":{"type":"none"},"futureField":"keep"},
                "mux":{"enabled":true}
            }]
        }"#,
    );
    let index = config.find_outbound_index_by_tag("block").expect("found");
    let expected_fingerprint = config
        .outbound_object_fingerprint(index)
        .expect("fingerprint");

    update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            outbound_ref: OutboundRef {
                outbound_index: index,
                expected_fingerprint,
            },
            general: OutboundGeneral {
                tag: Some("block".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::Blackhole {
                response_type: "http".to_owned(),
                custom_response_data: String::new(),
                response_extras: Default::default(),
            },
        },
    )
    .expect("update blackhole outbound shell");

    let outbound = config.sections().outbounds()[index].value();
    assert_eq!(outbound["settings"]["response"]["type"], "http");
    assert_eq!(outbound["settings"]["futureField"], "keep");
    assert_eq!(outbound["mux"]["enabled"], true);
}

#[test]
fn add_dns_outbound_shell_writes_settings() {
    use super::outbound_edit::OutboundGeneral;
    use super::outbound_protocol::{DnsRuleDraft, OutboundSettingsDraft};

    let mut config = single_file_editable(r#"{"outbounds":[]}"#);
    let outcome = add_outbound_shell(
        &mut config,
        AddOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            general: OutboundGeneral {
                tag: Some("dns-out".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::Dns {
                rewrite_network: "udp".to_owned(),
                rewrite_address: "1.1.1.1".to_owned(),
                rewrite_port: "53".to_owned(),
                user_level: 1,
                rules: vec![DnsRuleDraft {
                    action: "return".to_owned(),
                    q_type: String::new(),
                    r_code: 5,
                    domain: vec!["domain:example.com".to_owned()],
                    extras: Default::default(),
                }],
            },
            preferred_source_file: None,
        },
    )
    .expect("add dns outbound");
    assert_eq!(outcome.source_file, "/etc/xray/config.json");
    let idx = config.find_outbound_index_by_tag("dns-out").expect("found");
    let outbound = config.sections().outbounds()[idx].value();
    assert_eq!(outbound["protocol"], "dns");
    assert_eq!(outbound["settings"]["rewriteNetwork"], "udp");
    assert_eq!(outbound["settings"]["rewriteAddress"], "1.1.1.1");
    assert_eq!(outbound["settings"]["rewritePort"], 53);
    assert_eq!(outbound["settings"]["userLevel"], 1);
    assert_eq!(outbound["settings"]["rules"][0]["action"], "return");
    assert_eq!(outbound["settings"]["rules"][0]["rCode"], 5);
    // Routing untouched.
    assert!(config.sections().routing().is_none());
}

#[test]
fn update_dns_outbound_shell_edits_settings_and_preserves_unrelated_fields() {
    use super::outbound_edit::{OutboundGeneral, OutboundRef};
    use super::outbound_protocol::OutboundSettingsDraft;

    let mut config = single_file_editable(
        r#"{
            "outbounds":[{
                "tag":"dns-out",
                "protocol":"dns",
                "settings":{"rewriteNetwork":"tcp","futureField":"keep"},
                "mux":{"enabled":true}
            }]
        }"#,
    );
    let index = config.find_outbound_index_by_tag("dns-out").expect("found");
    let expected_fingerprint = config
        .outbound_object_fingerprint(index)
        .expect("fingerprint");

    update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            outbound_ref: OutboundRef {
                outbound_index: index,
                expected_fingerprint,
            },
            general: OutboundGeneral {
                tag: Some("dns-out".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::Dns {
                rewrite_network: "udp".to_owned(),
                rewrite_address: String::new(),
                rewrite_port: String::new(),
                user_level: 0,
                rules: Vec::new(),
            },
        },
    )
    .expect("update dns outbound shell");

    let outbound = config.sections().outbounds()[index].value();
    assert_eq!(outbound["settings"]["rewriteNetwork"], "udp");
    assert_eq!(outbound["settings"]["futureField"], "keep");
    assert_eq!(outbound["mux"]["enabled"], true);
}

#[test]
fn update_dns_outbound_shell_fingerprint_mismatch_rejected() {
    use super::outbound_edit::{OutboundGeneral, OutboundRef};
    use super::outbound_protocol::OutboundSettingsDraft;

    let mut config =
        single_file_editable(r#"{"outbounds":[{"tag":"dns-out","protocol":"dns","settings":{}}]}"#);
    let error = update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint: "stale".to_owned(),
            },
            general: OutboundGeneral {
                tag: Some("dns-out".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::dns_default(),
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), ConfigModifyErrorKind::FingerprintMismatch);
}

#[test]
fn update_dns_outbound_shell_rejects_tag_rename() {
    use super::outbound_edit::{OutboundGeneral, OutboundRef};
    use super::outbound_protocol::OutboundSettingsDraft;

    let mut config =
        single_file_editable(r#"{"outbounds":[{"tag":"dns-out","protocol":"dns","settings":{}}]}"#);
    let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
    let error = update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            stream: Default::default(),
            core_version: None,
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint,
            },
            general: OutboundGeneral {
                tag: Some("dns-out-renamed".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: OutboundSettingsDraft::dns_default(),
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn lake1_ambiguous_clients_and_users_rejected() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"u1","email":"a@example.com"}],
                    "users":[{"id":"u2","email":"b@example.com"}],
                    "decryption":"none"
                }
            }]
        }"#,
    );

    let error = add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "c@example.com".to_owned(),
            id: None,
            flow: None,
            level: 0,
            reverse: None,
        },
    )
    .expect_err("ambiguous");
    assert_eq!(error.kind(), ConfigModifyErrorKind::AmbiguousClientsArray);
}

#[test]
fn lake1_fingerprint_mismatch_rejects_update() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"u1","email":"a@example.com","futureField":"keep"}],
                    "decryption":"none"
                }
            }]
        }"#,
    );

    let error = update_user(
        &mut config,
        UpdateUserRequest {
            inbound_index: 0,
            client_index: 0,
            email: "b@example.com".to_owned(),
            flow: None,
            level: 0,
            reverse: None,
            expected_fingerprint: Some("deadbeef".to_owned()),
        },
    )
    .expect_err("stale fingerprint");
    assert_eq!(error.kind(), ConfigModifyErrorKind::FingerprintMismatch);

    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert_eq!(client["email"], "a@example.com");
    assert_eq!(client["futureField"], "keep");
}

#[test]
fn lake1_fingerprint_match_allows_update() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"u1","email":"a@example.com"}],
                    "decryption":"none"
                }
            }]
        }"#,
    );
    let fingerprint = config.client_fingerprint(0, 0).expect("fingerprint");

    update_user(
        &mut config,
        UpdateUserRequest {
            inbound_index: 0,
            client_index: 0,
            email: "b@example.com".to_owned(),
            flow: None,
            level: 0,
            reverse: None,
            expected_fingerprint: Some(fingerprint),
        },
    )
    .expect("update");

    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert_eq!(client["email"], "b@example.com");
}

#[test]
fn lake1_level_round_trip_on_add_and_update() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );

    add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "lvl@example.com".to_owned(),
            id: Some("11111111-1111-4111-8111-111111111111".to_owned()),
            flow: None,
            level: 2,
            reverse: None,
        },
    )
    .expect("add");

    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert_eq!(client["level"], 2);

    update_user(
        &mut config,
        UpdateUserRequest {
            inbound_index: 0,
            client_index: 0,
            email: "lvl@example.com".to_owned(),
            flow: None,
            level: 5,
            reverse: None,
            expected_fingerprint: None,
        },
    )
    .expect("update");

    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert_eq!(client["level"], 5);
}

#[test]
fn lake1_users_array_key_preserved() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "users":[{"id":"u1","email":"a@example.com"}],
                    "decryption":"none"
                }
            }]
        }"#,
    );

    add_user(
        &mut config,
        AddUserRequest {
            inbound_index: 0,
            email: "b@example.com".to_owned(),
            id: Some("u2".to_owned()),
            flow: None,
            level: 0,
            reverse: None,
        },
    )
    .expect("add");

    let settings = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"];
    assert!(settings.get("clients").is_none());
    assert_eq!(settings["users"].as_array().map(Vec::len), Some(2));
    assert_eq!(settings["users"][1]["email"], "b@example.com");
}

#[test]
fn ib_l1_trojan_client_add_strips_flow() {
    use super::modify::{AddInboundClientRequest, add_inbound_client};
    use crate::xray::secret::SecretString;

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"trojan",
                "settings":{"clients":[{"password":"secret","email":"t@example.com"}]}
            }]
        }"#,
    );

    add_inbound_client(
        &mut config,
        AddInboundClientRequest::Trojan {
            inbound_index: 0,
            email: "x@example.com".to_owned(),
            password: SecretString::new("new-pass"),
            level: 0,
        },
    )
    .expect("trojan add enabled");

    let clients =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"];
    assert_eq!(clients.as_array().map(Vec::len), Some(2));
    assert_eq!(clients[1]["email"], "x@example.com");
    assert_eq!(clients[1]["password"], "new-pass");
    assert!(clients[1].get("flow").is_none());
}

fn shell_ref(config: &EditableXrayConfig, inbound_index: usize) -> InboundRef {
    let location = config.locate_inbound(inbound_index).expect("locate");
    let protocol = config.sections().inbounds()[inbound_index]
        .value()
        .get("protocol")
        .and_then(Value::as_str)
        .and_then(InboundClientProtocol::from_wire)
        .expect("tier-2 protocol");
    let expected_fingerprint = config
        .inbound_object_fingerprint(inbound_index)
        .expect("fingerprint");
    InboundRef {
        location,
        protocol,
        expected_fingerprint,
    }
}

#[test]
fn shell_general_preserves_clients_reality_and_custom_fields() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-in",
                "protocol":"vless",
                "listen":"0.0.0.0",
                "port":443,
                "customField":"keep-me",
                "settings":{"clients":[{"id":"u1","email":"a@example.com"}],"decryption":"none"},
                "streamSettings":{
                    "network":"tcp",
                    "security":"reality",
                    "realitySettings":{"serverNames":["example.com"],"privateKey":"secret"}
                }
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);

    update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("vless-renamed".to_owned()),
                listen: Some("127.0.0.1".to_owned()),
                port: Some(8443),
            },
        },
    )
    .expect("general update");

    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["tag"], "vless-renamed");
    assert_eq!(inbound["listen"], "127.0.0.1");
    assert_eq!(inbound["port"], 8443);
    assert_eq!(inbound["customField"], "keep-me");
    assert_eq!(inbound["settings"]["clients"][0]["id"], "u1");
    assert_eq!(
        inbound["streamSettings"]["realitySettings"]["privateKey"],
        "secret"
    );
    assert_eq!(
        inbound["streamSettings"]["realitySettings"]["serverNames"][0],
        "example.com"
    );
}

#[test]
fn shell_general_empty_tag_omits_key() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"old",
                "protocol":"vless",
                "port":443,
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("   ".to_owned()),
                listen: None,
                port: Some(443),
            },
        },
    )
    .expect("update");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert!(inbound.get("tag").is_none());
}

#[test]
fn shell_general_coerces_decimal_string_port_to_number() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "port":"8443",
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: None,
                listen: None,
                port: Some(8443),
            },
        },
    )
    .expect("update");
    let port = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["port"];
    assert!(port.is_number());
    assert_eq!(port.as_u64(), Some(8443));
}

#[test]
fn shell_general_preserves_non_scalar_port() {
    // Range / array / mixed-list `port` shapes are preserved byte-for-byte, never coerced into
    // a scalar (Roadmap §3:118): General Save must still succeed for tag/listen even though the
    // draft's `port` field cannot represent the on-disk shape.
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"old",
                "protocol":"vless",
                "port":[443,8443,"9000-9010"],
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("renamed".to_owned()),
                listen: Some("127.0.0.1".to_owned()),
                port: None,
            },
        },
    )
    .expect("general update preserves non-scalar port");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["tag"], "renamed");
    assert_eq!(inbound["listen"], "127.0.0.1");
    assert_eq!(inbound["port"], serde_json::json!([443, 8443, "9000-9010"]));
}

#[test]
fn shell_general_rejects_invalid_listen() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let error = update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: None,
                listen: Some(":::".to_owned()),
                port: None,
            },
        },
    )
    .expect_err("bad listen");
    assert_eq!(error.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn shell_general_hard_blocks_duplicate_tag() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[
                {"tag":"a","protocol":"vless","settings":{"clients":[],"decryption":"none"}},
                {"tag":"b","protocol":"vless","settings":{"clients":[],"decryption":"none"}}
            ]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 1);
    let error = update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("a".to_owned()),
                listen: None,
                port: None,
            },
        },
    )
    .expect_err("duplicate");
    assert_eq!(error.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert!(error.message().contains("already in use"));
}

#[test]
fn shell_general_stale_fingerprint_aborts() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let mut inbound_ref = shell_ref(&config, 0);
    inbound_ref.expected_fingerprint = "deadbeef".to_owned();
    let error = update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("x".to_owned()),
                listen: None,
                port: None,
            },
        },
    )
    .expect_err("stale");
    assert_eq!(error.kind(), ConfigModifyErrorKind::FingerprintMismatch);
    assert!(error.message().contains("inbound"));
}

#[test]
fn shell_rejects_non_tier2_protocol() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vmess",
                "settings":{}
            }]
        }"#,
    );
    let location = config.locate_inbound(0).expect("locate");
    let error = update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref: InboundRef {
                location,
                protocol: InboundClientProtocol::Vless,
                expected_fingerprint: "00".to_owned(),
            },
            general: InboundGeneral {
                tag: Some("ss".to_owned()),
                listen: None,
                port: None,
            },
        },
    )
    .expect_err("unsupported");
    assert_eq!(error.kind(), ConfigModifyErrorKind::UnsupportedInbound);
}

#[test]
fn shell_edit_works_despite_ambiguous_clients_array() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"ambiguous",
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"u1","email":"a@example.com"}],
                    "users":[{"id":"u2","email":"b@example.com"}],
                    "decryption":"none"
                }
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("ambiguous-ok".to_owned()),
                listen: None,
                port: None,
            },
        },
    )
    .expect("shell must not hit AmbiguousClientsArray");
    assert_eq!(
        config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["tag"],
        "ambiguous-ok"
    );
}

#[test]
fn shell_trojan_general_enabled() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"trojan-in",
                "protocol":"trojan",
                "port":443,
                "settings":{"clients":[{"password":"secret","email":"t@example.com"}]}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("trojan-renamed".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(8443),
            },
        },
    )
    .expect("trojan shell");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["tag"], "trojan-renamed");
    assert_eq!(inbound["settings"]["clients"][0]["password"], "secret");
}

#[test]
fn shell_sniffing_absent_defaults_is_no_write() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let before = config
        .serialize_source_file("/etc/xray/config.json")
        .unwrap();
    let inbound_ref = shell_ref(&config, 0);
    let (outcome, write) = update_inbound_sniffing(
        &mut config,
        UpdateInboundSniffingRequest {
            inbound_ref,
            sniffing: SniffingSettings::default(),
        },
    )
    .expect("no-write ok");
    assert_eq!(write, SniffingWriteOutcome::NoWrite);
    assert_eq!(outcome.serialized, before);
    assert!(
        config.file_roots()["/etc/xray/config.json"]["inbounds"][0]
            .get("sniffing")
            .is_none()
    );
}

#[test]
fn shell_sniffing_creates_minimal_object_when_enabled() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let (_, write) = update_inbound_sniffing(
        &mut config,
        UpdateInboundSniffingRequest {
            inbound_ref,
            sniffing: SniffingSettings {
                enabled: Some(true),
                dest_override: vec!["http".to_owned(), "tls".to_owned()],
                metadata_only: Some(false),
                route_only: Some(true),
                extras: Default::default(),
                unknown_dest_override: Vec::new(),
            },
        },
    )
    .expect("create");
    assert_eq!(write, SniffingWriteOutcome::Written);
    let sniffing = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["sniffing"];
    assert_eq!(sniffing["enabled"], true);
    assert_eq!(sniffing["routeOnly"], true);
    assert_eq!(sniffing["destOverride"], serde_json::json!(["http", "tls"]));
}

#[test]
fn shell_sniffing_preserves_unknown_dest_and_extras() {
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{"clients":[{"id":"u1"}],"decryption":"none"},
                "sniffing":{
                    "enabled":true,
                    "destOverride":["http","custom"],
                    "domainsExcluded":["example.com"]
                }
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let mut sniffing =
        super::inbound_edit::parse_sniffing_settings(config.sections().inbounds()[0].value());
    assert_eq!(sniffing.dest_override, vec!["http".to_owned()]);
    assert_eq!(sniffing.unknown_dest_override, vec!["custom".to_owned()]);
    sniffing.dest_override = vec!["http".to_owned(), "tls".to_owned()];

    update_inbound_sniffing(
        &mut config,
        UpdateInboundSniffingRequest {
            inbound_ref,
            sniffing,
        },
    )
    .expect("patch");

    let sniffing = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["sniffing"];
    assert_eq!(
        sniffing["destOverride"],
        serde_json::json!(["http", "tls", "custom"])
    );
    assert_eq!(sniffing["domainsExcluded"][0], "example.com");
    assert_eq!(
        config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0]["id"],
        "u1"
    );
    assert_eq!(KNOWN_DEST_OVERRIDE[0], "http");
}

#[test]
fn shell_general_confdir_writes_only_owning_file() {
    let mut config = directory_editable(&[
        (
            "/etc/xray/01.json",
            r#"{"inbounds":[{"tag":"a","protocol":"vless","settings":{"clients":[],"decryption":"none"}}]}"#,
        ),
        (
            "/etc/xray/02.json",
            r#"{"inbounds":[{"tag":"b","protocol":"vless","port":443,"settings":{"clients":[],"decryption":"none"}}]}"#,
        ),
    ]);
    let before_a = config.serialize_source_file("/etc/xray/01.json").unwrap();
    let inbound_ref = shell_ref(&config, 1);
    let outcome = update_inbound_general(
        &mut config,
        UpdateInboundGeneralRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("b2".to_owned()),
                listen: None,
                port: Some(8443),
            },
        },
    )
    .expect("update");
    assert_eq!(outcome.source_file, "/etc/xray/02.json");
    assert_eq!(
        config.serialize_source_file("/etc/xray/01.json").unwrap(),
        before_a
    );
    assert_eq!(
        config.file_roots()["/etc/xray/02.json"]["inbounds"][0]["tag"],
        "b2"
    );
}

#[test]
fn shell_users_fingerprint_regression_still_works() {
    // CRITICAL: client fingerprint path must remain intact after shared json_value_fingerprint.
    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"u1","email":"a@example.com","futureField":"keep"}],
                    "decryption":"none"
                }
            }]
        }"#,
    );
    let fingerprint = config.client_fingerprint(0, 0).expect("fp");
    update_user(
        &mut config,
        UpdateUserRequest {
            inbound_index: 0,
            client_index: 0,
            email: "b@example.com".to_owned(),
            flow: None,
            level: 0,
            reverse: None,
            expected_fingerprint: Some(fingerprint),
        },
    )
    .expect("update");
    let client =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"][0];
    assert_eq!(client["email"], "b@example.com");
    assert_eq!(client["futureField"], "keep");
}

#[test]
fn ib_l1_add_vless_writes_default_stream() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Vless,
            general: InboundGeneral {
                tag: Some("vless-new".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol_draft: InboundProtocolDraft::vless_default(),
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: None,
            preferred_source_file: None,
        },
    )
    .expect("add vless");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["protocol"], "vless");
    assert_eq!(inbound["settings"]["decryption"], "none");
    assert_eq!(inbound["streamSettings"]["network"], "tcp");
    assert_eq!(
        inbound["settings"]["clients"].as_array().map(Vec::len),
        Some(0)
    );
}

#[test]
fn ib_l1_add_trojan_requires_reality() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    let err = add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Trojan,
            general: InboundGeneral {
                tag: Some("tr".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol_draft: InboundProtocolDraft::trojan_default(),
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: None,
            preferred_source_file: None,
        },
    )
    .expect_err("trojan without reality");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn ib_l1_add_trojan_with_reality_ok() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{
        InboundSecurityDraft, InboundSecurityMode, RealitySettingsDraft,
    };
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Trojan,
            general: InboundGeneral {
                tag: Some("tr".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol_draft: InboundProtocolDraft::trojan_default(),
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Reality,
                reality: RealitySettingsDraft {
                    destination: "www.example.com:443".to_owned(),
                    private_key: "k".to_owned(),
                    server_names: vec!["www.example.com".to_owned()],
                    short_ids: vec!["abcd".to_owned()],
                    ..RealitySettingsDraft::default()
                },
                ..Default::default()
            }),
            preferred_source_file: None,
        },
    )
    .expect("add trojan");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["streamSettings"]["security"], "reality");
    assert_eq!(inbound["streamSettings"]["network"], "tcp");
    assert_eq!(
        inbound["streamSettings"]["realitySettings"]["privateKey"],
        "k"
    );
}

#[test]
fn ib_l1_shell_preserves_both_client_arrays_byte_identical() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::parse_inbound_stream;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"ambiguous",
                "protocol":"vless",
                "settings":{
                    "clients":[{"id":"u1","email":"a@example.com","keep":true}],
                    "users":[{"id":"u2","email":"b@example.com","keep":1}],
                    "decryption":"none"
                }
            }]
        }"#,
    );
    let before_clients =
        config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"].clone();
    let before_users =
        config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["users"].clone();
    let inbound_ref = shell_ref(&config, 0);
    let stream = parse_inbound_stream(&config.file_roots()["/etc/xray/config.json"]["inbounds"][0]);
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("ambiguous-ok".to_owned()),
                listen: None,
                port: None,
            },
            protocol: InboundProtocolDraft::Vless {
                decryption: "none".to_owned(),
                fallbacks: Vec::new(),
            },
            stream,
            sniffing: SniffingSettings::default(),
            security: None,
        },
    )
    .expect("shell");
    let settings = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"];
    assert_eq!(settings["clients"], before_clients);
    assert_eq!(settings["users"], before_users);
    assert_eq!(
        config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["tag"],
        "ambiguous-ok"
    );
}

#[test]
fn ib_l4_vless_shell_save_with_reality() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{
        InboundSecurityDraft, InboundSecurityMode, RealitySettingsDraft,
    };
    use super::inbound_stream::parse_inbound_stream;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-in",
                "protocol":"vless",
                "listen":"0.0.0.0",
                "port":443,
                "settings":{"clients":[{"id":"u1","email":"a@example.com"}],"decryption":"none"},
                "streamSettings":{"network":"tcp","security":"none"}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let stream = parse_inbound_stream(&config.file_roots()["/etc/xray/config.json"]["inbounds"][0]);
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("vless-in".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol: InboundProtocolDraft::Vless {
                decryption: "none".to_owned(),
                fallbacks: Vec::new(),
            },
            stream,
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Reality,
                reality: RealitySettingsDraft {
                    destination: "www.example.com:443".to_owned(),
                    private_key: "vless-pk".to_owned(),
                    server_names: vec!["www.example.com".to_owned()],
                    short_ids: vec!["abcd".to_owned()],
                    ..RealitySettingsDraft::default()
                },
                ..Default::default()
            }),
        },
    )
    .expect("vless shell reality");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["streamSettings"]["security"], "reality");
    assert_eq!(
        inbound["streamSettings"]["realitySettings"]["privateKey"],
        "vless-pk"
    );
    assert_eq!(inbound["settings"]["clients"][0]["email"], "a@example.com");
}

#[test]
fn finalmask_tcp_ok_with_tls_security() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{
        CertificateDraft, InboundSecurityDraft, InboundSecurityMode, TlsSettingsDraft,
    };
    use super::inbound_stream::{FinalMaskLayerDraft, InboundStreamDraft};
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    let mut stream = InboundStreamDraft::default();
    stream.finalmask_tcp = vec![FinalMaskLayerDraft {
        layer_type: "fragment".to_owned(),
        settings: serde_json::json!({"packets": "tlshello", "length": "100-200"}),
    }];
    stream.write_finalmask_tcp = true;
    add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Vless,
            general: InboundGeneral {
                tag: Some("vless-fm".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol_draft: InboundProtocolDraft::vless_default(),
            stream,
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Tls,
                tls: TlsSettingsDraft {
                    certificates: vec![CertificateDraft {
                        certificate_file: "/c.pem".to_owned(),
                        key_file: "/k.pem".to_owned(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ..Default::default()
            }),
            preferred_source_file: None,
        },
    )
    .expect("vless add with tls + finalmask.tcp");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(
        inbound["streamSettings"]["finalmask"]["tcp"][0]["type"],
        "fragment"
    );
}

/// Roadmap §2.6 stage 5.1: Xray-core composes REALITY and `finalmask.tcp` (the mask wraps the
/// socket, REALITY runs on top), so Add succeeds; a probe-facing layer only gets a warning.
#[test]
fn finalmask_tcp_with_reality_security_is_added_and_warned() {
    use super::compatibility::{CompatibilityWarningId, inbound_warnings};
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{
        InboundSecurityDraft, InboundSecurityMode, RealitySettingsDraft,
    };
    use super::inbound_stream::{FinalMaskLayerDraft, InboundStreamDraft};
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    let mut stream = InboundStreamDraft::default();
    stream.method = Some(super::inbound_stream::StreamMethod::Tcp);
    stream.finalmask_tcp = vec![
        FinalMaskLayerDraft {
            layer_type: "fragment".to_owned(),
            settings: serde_json::json!({"length": "100-200"}),
        },
        FinalMaskLayerDraft {
            layer_type: "sudoku".to_owned(),
            settings: serde_json::json!({"password": "abc"}),
        },
    ];
    stream.write_finalmask_tcp = true;
    add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Vless,
            general: InboundGeneral {
                tag: Some("vless-fm-reality".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol_draft: InboundProtocolDraft::vless_default(),
            stream,
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Reality,
                reality: RealitySettingsDraft {
                    destination: "www.example.com:443".to_owned(),
                    private_key: "k".to_owned(),
                    server_names: vec!["www.example.com".to_owned()],
                    short_ids: vec!["abcd".to_owned()],
                    ..RealitySettingsDraft::default()
                },
                ..Default::default()
            }),
            preferred_source_file: None,
        },
    )
    .expect("reality + finalmask.tcp is a valid Xray config");

    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["streamSettings"]["security"], "reality");
    assert_eq!(
        inbound["streamSettings"]["finalmask"]["tcp"][1]["type"],
        "sudoku"
    );
    let found: Vec<_> = inbound_warnings(inbound, None)
        .into_iter()
        .map(|w| (w.id, w.location))
        .collect();
    assert_eq!(
        found,
        vec![(
            CompatibilityWarningId::RealityProbeSeesFinalMask,
            "streamSettings.finalmask.tcp[1].type".to_owned(),
        )],
        "only the probe-facing sudoku layer, not fragment"
    );
}

/// The G4 gate also ran after every client mutation, so a working REALITY inbound with
/// `finalmask.tcp` on disk could not even get a new user (Roadmap §2.6 stage 5.1).
#[test]
fn client_add_on_reality_inbound_with_finalmask_tcp_is_not_blocked() {
    use super::modify::{AddInboundClientRequest, add_inbound_client};
    use crate::xray::secret::SecretString;

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"trojan",
                "port":443,
                "settings":{"clients":[{"password":"secret","email":"t@example.com"}]},
                "streamSettings":{
                    "network":"tcp",
                    "security":"reality",
                    "realitySettings":{
                        "target":"www.example.com:443",
                        "privateKey":"abc",
                        "serverNames":["www.example.com"],
                        "shortIds":["abcd"]
                    },
                    "finalmask":{"tcp":[{"type":"xmc","settings":{"password":"p"}}]}
                }
            }]
        }"#,
    );
    add_inbound_client(
        &mut config,
        AddInboundClientRequest::Trojan {
            inbound_index: 0,
            email: "x@example.com".to_owned(),
            password: SecretString::new("new-pass"),
            level: 0,
        },
    )
    .expect("client add on reality + finalmask.tcp");
    let clients =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["clients"];
    assert_eq!(clients.as_array().map(Vec::len), Some(2));
}

#[test]
fn ib_l4_vless_add_with_security_none_ok() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{InboundSecurityDraft, InboundSecurityMode};
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Vless,
            general: InboundGeneral {
                tag: Some("vless-none".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol_draft: InboundProtocolDraft::vless_default(),
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::None,
                ..Default::default()
            }),
            preferred_source_file: None,
        },
    )
    .expect("add vless none");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["protocol"], "vless");
    assert_eq!(inbound["streamSettings"]["network"], "tcp");
}

#[test]
fn ib_l4_g6_blocks_trojan_add_with_security_none() {
    use super::compatibility::CompatibilityGateId;
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{InboundSecurityDraft, InboundSecurityMode};
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    let err = add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Trojan,
            general: InboundGeneral {
                tag: Some("tr-none".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol_draft: InboundProtocolDraft::trojan_default(),
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::None,
                ..Default::default()
            }),
            preferred_source_file: None,
        },
    )
    .expect_err("trojan none blocked");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert_eq!(err.detail(), CompatibilityGateId::G6.message());
}

#[test]
fn wave_c2_shell_save_requires_tls_alpn_for_fallbacks() {
    use super::inbound_fallbacks::{FallbackDest, FallbackObject};
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{
        CertificateDraft, InboundSecurityDraft, InboundSecurityMode, TlsSettingsDraft,
    };
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};
    use super::modify_error::ConfigModifyErrorKind;

    let config_json = r#"{
            "inbounds":[{
                "tag":"vless-fb",
                "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"},
                "streamSettings":{
                    "network":"tcp",
                    "security":"tls",
                    "tlsSettings":{
                        "certificates":[{"certificateFile":"/c.pem","keyFile":"/k.pem"}]
                    }
                }
            }]
        }"#;
    let protocol = InboundProtocolDraft::Vless {
        decryption: "none".to_owned(),
        fallbacks: vec![
            FallbackObject {
                dest: FallbackDest::Port(80),
                ..Default::default()
            },
            FallbackObject {
                dest: FallbackDest::TcpAddr("127.0.0.1:8080".into()),
                alpn: "h2".into(),
                path: "/".into(),
                xver: 1,
                ..Default::default()
            },
        ],
    };
    let file_cert = || CertificateDraft {
        certificate_file: "/c.pem".into(),
        key_file: "/k.pem".into(),
        ..Default::default()
    };

    {
        let mut config = single_file_editable(config_json);
        let inbound_ref = shell_ref(&config, 0);
        let err = update_inbound_shell(
            &mut config,
            UpdateInboundShellRequest {
                inbound_ref,
                general: InboundGeneral {
                    tag: Some("vless-fb".to_owned()),
                    listen: None,
                    port: None,
                },
                protocol: protocol.clone(),
                stream: InboundStreamDraft::default(),
                sniffing: SniffingSettings::default(),
                security: Some(InboundSecurityDraft {
                    mode: InboundSecurityMode::Tls,
                    tls: TlsSettingsDraft {
                        certificates: vec![file_cert()],
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            },
        )
        .expect_err("empty alpn blocked");
        assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
        assert!(err.message().contains("alpn"));
    }

    let mut config = single_file_editable(config_json);
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("vless-fb".to_owned()),
                listen: None,
                port: None,
            },
            protocol,
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Tls,
                tls: TlsSettingsDraft {
                    certificates: vec![file_cert()],
                    alpn: vec!["h2".into(), "http/1.1".into()],
                    ..Default::default()
                },
                ..Default::default()
            }),
        },
    )
    .expect("shell with fallbacks + alpn");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(
        inbound["settings"]["fallbacks"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(inbound["settings"]["fallbacks"][0]["dest"], 80);
    assert_eq!(
        inbound["settings"]["fallbacks"][1]["dest"],
        "127.0.0.1:8080"
    );
    assert_eq!(inbound["settings"]["fallbacks"][1]["xver"], 1);
    assert_eq!(
        inbound["streamSettings"]["tlsSettings"]["alpn"],
        serde_json::json!(["h2", "http/1.1"])
    );
}

#[test]
fn wave_c2_shell_save_strips_fallbacks_on_ws() {
    use super::inbound_fallbacks::{FallbackDest, FallbackObject};
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_security::{
        CertificateDraft, InboundSecurityDraft, InboundSecurityMode, TlsSettingsDraft,
    };
    use super::inbound_stream::{InboundStreamDraft, StreamMethod, WsStreamSettings};
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-ws",
                "protocol":"vless",
                "settings":{
                    "clients":[],
                    "decryption":"none",
                    "fallbacks":[{"dest":80}]
                },
                "streamSettings":{
                    "network":"tcp",
                    "security":"tls",
                    "tlsSettings":{
                        "certificates":[{"certificateFile":"/c.pem","keyFile":"/k.pem"}]
                    }
                }
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let mut stream = InboundStreamDraft::default();
    stream.method = Some(StreamMethod::Ws);
    stream.ws = WsStreamSettings::default();
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("vless-ws".to_owned()),
                listen: None,
                port: None,
            },
            protocol: InboundProtocolDraft::Vless {
                decryption: "none".to_owned(),
                fallbacks: vec![FallbackObject {
                    dest: FallbackDest::Port(80),
                    ..Default::default()
                }],
            },
            stream,
            sniffing: SniffingSettings::default(),
            security: Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Tls,
                tls: TlsSettingsDraft {
                    certificates: vec![CertificateDraft {
                        certificate_file: "/c.pem".into(),
                        key_file: "/k.pem".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ..Default::default()
            }),
        },
    )
    .expect("shell ws strips fallbacks");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert!(inbound["settings"].get("fallbacks").is_none());
    assert_eq!(inbound["streamSettings"]["network"], "websocket");
}

#[test]
fn hysteria_client_add_appends_to_users_array() {
    use super::modify::{AddInboundClientRequest, add_inbound_client};
    use crate::xray::secret::SecretString;

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"hysteria",
                "settings":{"version":2,"users":[{"auth":"existing","email":"a@example.com"}]}
            }]
        }"#,
    );

    add_inbound_client(
        &mut config,
        AddInboundClientRequest::Hysteria {
            inbound_index: 0,
            email: "b@example.com".to_owned(),
            auth: SecretString::new("new-auth"),
            level: 3,
        },
    )
    .expect("hysteria add");

    let settings = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"];
    assert!(settings.get("clients").is_none());
    let users = settings["users"].as_array().expect("users array");
    assert_eq!(users.len(), 2);
    assert_eq!(users[1]["auth"], "new-auth");
    assert_eq!(users[1]["email"], "b@example.com");
    assert_eq!(users[1]["level"], 3);
}

#[test]
fn hysteria_client_add_rejects_empty_auth() {
    use super::modify::{AddInboundClientRequest, add_inbound_client};
    use crate::xray::secret::SecretString;

    let mut config = single_file_editable(
        r#"{"inbounds":[{"protocol":"hysteria","settings":{"version":2,"users":[]}}]}"#,
    );

    let err = add_inbound_client(
        &mut config,
        AddInboundClientRequest::Hysteria {
            inbound_index: 0,
            email: "a@example.com".to_owned(),
            auth: SecretString::new("   "),
            level: 0,
        },
    )
    .expect_err("empty auth");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn hysteria_client_add_rejects_duplicate_email() {
    use super::modify::{AddInboundClientRequest, add_inbound_client};
    use crate::xray::secret::SecretString;

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"hysteria",
                "settings":{"version":2,"users":[{"auth":"x","email":"dup@example.com"}]}
            }]
        }"#,
    );

    let err = add_inbound_client(
        &mut config,
        AddInboundClientRequest::Hysteria {
            inbound_index: 0,
            email: "dup@example.com".to_owned(),
            auth: SecretString::new("auth2"),
            level: 0,
        },
    )
    .expect_err("duplicate email");
    assert_eq!(err.kind(), ConfigModifyErrorKind::EmailConflict);
}

#[test]
fn hysteria_client_update_preserves_auth_on_preserve_draft() {
    use super::inbound_clients::SecretFieldDraft;
    use super::modify::{UpdateInboundClientRequest, update_inbound_client};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"hysteria",
                "settings":{"version":2,"users":[{"auth":"keep-me","email":"a@example.com","level":0}]}
            }]
        }"#,
    );

    update_inbound_client(
        &mut config,
        UpdateInboundClientRequest::Hysteria {
            inbound_index: 0,
            client_index: 0,
            email: "renamed@example.com".to_owned(),
            auth: SecretFieldDraft::Preserve,
            level: 2,
            expected_fingerprint: None,
        },
    )
    .expect("update");

    let user = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["users"][0];
    assert_eq!(user["auth"], "keep-me");
    assert_eq!(user["email"], "renamed@example.com");
    assert_eq!(user["level"], 2);
}

#[test]
fn hysteria_client_update_replaces_auth() {
    use super::inbound_clients::SecretFieldDraft;
    use super::modify::{UpdateInboundClientRequest, update_inbound_client};
    use crate::xray::secret::SecretString;

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"hysteria",
                "settings":{"version":2,"users":[{"auth":"old","email":"a@example.com"}]}
            }]
        }"#,
    );

    update_inbound_client(
        &mut config,
        UpdateInboundClientRequest::Hysteria {
            inbound_index: 0,
            client_index: 0,
            email: "a@example.com".to_owned(),
            auth: SecretFieldDraft::Replace(SecretString::new("new-auth")),
            level: 0,
            expected_fingerprint: None,
        },
    )
    .expect("update");

    let user = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["users"][0];
    assert_eq!(user["auth"], "new-auth");
}

#[test]
fn hysteria_client_delete_by_index() {
    use super::modify::{DeleteUserRequest, delete_user};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "protocol":"hysteria",
                "settings":{"version":2,"users":[
                    {"auth":"a","email":"a@example.com"},
                    {"auth":"b","email":"b@example.com"}
                ]}
            }]
        }"#,
    );

    delete_user(
        &mut config,
        DeleteUserRequest {
            inbound_index: 0,
            client_index: 0,
            expected_fingerprint: None,
        },
    )
    .expect("delete");

    let users = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["settings"]["users"];
    assert_eq!(users.as_array().map(Vec::len), Some(1));
    assert_eq!(users[0]["email"], "b@example.com");
}

#[test]
fn delete_inbound_removes_from_merged_and_file_root() {
    use super::modify::{DeleteInboundRequest, delete_inbound};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[
                {
                    "tag":"keep",
                    "protocol":"vless",
                    "port":443,
                    "settings":{"clients":[],"decryption":"none"}
                },
                {
                    "tag":"drop",
                    "protocol":"vless",
                    "port":8443,
                    "settings":{"clients":[],"decryption":"none"}
                }
            ]
        }"#,
    );
    let fingerprint = config.inbound_object_fingerprint(1).expect("fingerprint");
    delete_inbound(
        &mut config,
        DeleteInboundRequest {
            inbound_index: 1,
            expected_fingerprint: Some(fingerprint),
        },
    )
    .expect("delete");
    assert_eq!(config.sections().inbounds().len(), 1);
    let tags: Vec<_> = config.file_roots()["/etc/xray/config.json"]["inbounds"]
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v["tag"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(tags, vec!["keep".to_owned()]);
}

#[test]
fn delete_unsupported_inbound_ok() {
    use super::modify::{DeleteInboundRequest, delete_inbound};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vmess-in",
                "protocol":"vmess",
                "port":10086,
                "settings":{"clients":[]}
            }]
        }"#,
    );
    let fingerprint = config.inbound_object_fingerprint(0).expect("fingerprint");
    delete_inbound(
        &mut config,
        DeleteInboundRequest {
            inbound_index: 0,
            expected_fingerprint: Some(fingerprint),
        },
    )
    .expect("delete vmess");
    assert!(config.sections().inbounds().is_empty());
}

#[test]
fn delete_inbound_blocked_by_routing_inbound_tag() {
    use super::modify::{DeleteInboundRequest, delete_inbound};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vmess-in",
                "protocol":"vmess",
                "port":10086,
                "settings":{"clients":[]}
            }],
            "routing":{
                "rules":[{"inboundTag":["vmess-in"],"outboundTag":"direct"}]
            }
        }"#,
    );
    let err = delete_inbound(
        &mut config,
        DeleteInboundRequest {
            inbound_index: 0,
            expected_fingerprint: None,
        },
    )
    .expect_err("blocked");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert!(err.message().contains("inboundTag"));
    assert_eq!(config.sections().inbounds().len(), 1);
}

#[test]
fn delete_outbound_ok_and_blocked_by_refs() {
    use super::modify::{DeleteOutboundRequest, delete_outbound};

    let mut blocked = single_file_editable(
        r#"{
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"block","protocol":"blackhole"}
            ],
            "routing":{
                "rules":[{"outboundTag":"block","type":"field","protocol":["bittorrent"]}],
                "balancers":[{"tag":"b1","selector":["dir"]}]
            }
        }"#,
    );
    let err = delete_outbound(
        &mut blocked,
        DeleteOutboundRequest {
            outbound_index: 1,
            expected_fingerprint: None,
        },
    )
    .expect_err("block referenced");
    assert!(err.message().contains("outboundTag"));

    let err = delete_outbound(
        &mut blocked,
        DeleteOutboundRequest {
            outbound_index: 0,
            expected_fingerprint: None,
        },
    )
    .expect_err("direct matched by balancer prefix");
    assert!(err.message().contains("selector"));

    let mut clean = single_file_editable(
        r#"{
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"block","protocol":"blackhole"}
            ]
        }"#,
    );
    delete_outbound(
        &mut clean,
        DeleteOutboundRequest {
            outbound_index: 1,
            expected_fingerprint: None,
        },
    )
    .expect("delete block");
    assert_eq!(clean.sections().outbounds().len(), 1);
}

#[test]
fn delete_inbound_fingerprint_mismatch() {
    use super::modify::{DeleteInboundRequest, delete_inbound};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-in",
                "protocol":"vless",
                "port":443,
                "settings":{"clients":[],"decryption":"none"}
            }]
        }"#,
    );
    let err = delete_inbound(
        &mut config,
        DeleteInboundRequest {
            inbound_index: 0,
            expected_fingerprint: Some("stale".to_owned()),
        },
    )
    .expect_err("mismatch");
    assert_eq!(err.kind(), ConfigModifyErrorKind::FingerprintMismatch);
    assert_eq!(config.sections().inbounds().len(), 1);
}

#[test]
fn replace_inbound_raw_json_replaces_whole_object() {
    use super::modify::{ReplaceInboundRawJsonRequest, replace_inbound_raw_json};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[
                {"tag":"keep-me","protocol":"vless","port":1, "settings":{"clients":[],"decryption":"none"}},
                {"tag":"ss-in","protocol":"shadowsocks","port":8388,"settings":{"method":"aes-256-gcm","password":"old"}}
            ]
        }"#,
    );
    let new_value = serde_json::json!({
        "tag": "ss-in-renamed",
        "protocol": "shadowsocks",
        "port": 9999,
        "settings": {"method": "aes-256-gcm", "password": "new", "network": "tcp,udp"}
    });
    let outcome = replace_inbound_raw_json(
        &mut config,
        ReplaceInboundRawJsonRequest {
            inbound_index: 1,
            expected_fingerprint: None,
            new_value: new_value.clone(),
        },
    )
    .expect("replace");
    assert!(!outcome.serialized.is_empty());

    let inbounds = config.sections().inbounds();
    assert_eq!(inbounds.len(), 2);
    assert_eq!(inbounds[0].value()["tag"], "keep-me");
    assert_eq!(*inbounds[1].value(), new_value);
    let root_inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][1];
    assert_eq!(*root_inbound, new_value);
}

#[test]
fn replace_inbound_raw_json_works_for_unsupported_protocol() {
    // The whole point of the raw JSON escape hatch: protocols with no structured Shell editor
    // (Shadowsocks here) can still be edited, unlike `update_inbound_shell`.
    use super::modify::{ReplaceInboundRawJsonRequest, replace_inbound_raw_json};

    let mut config = single_file_editable(
        r#"{"inbounds":[{"tag":"ss","protocol":"shadowsocks","port":1,"settings":{}}]}"#,
    );
    let result = replace_inbound_raw_json(
        &mut config,
        ReplaceInboundRawJsonRequest {
            inbound_index: 0,
            expected_fingerprint: None,
            new_value: serde_json::json!({"tag": "ss", "protocol": "shadowsocks", "port": 2, "settings": {}}),
        },
    );
    assert!(result.is_ok());
    assert_eq!(config.sections().inbounds()[0].value()["port"], 2);
}

#[test]
fn replace_inbound_raw_json_fingerprint_mismatch() {
    use super::modify::{ReplaceInboundRawJsonRequest, replace_inbound_raw_json};

    let mut config = single_file_editable(
        r#"{"inbounds":[{"tag":"in","protocol":"vless","port":443,"settings":{"clients":[],"decryption":"none"}}]}"#,
    );
    let err = replace_inbound_raw_json(
        &mut config,
        ReplaceInboundRawJsonRequest {
            inbound_index: 0,
            expected_fingerprint: Some("stale".to_owned()),
            new_value: serde_json::json!({"tag": "in", "protocol": "vless", "port": 444}),
        },
    )
    .expect_err("mismatch");
    assert_eq!(err.kind(), ConfigModifyErrorKind::FingerprintMismatch);
    assert_eq!(config.sections().inbounds()[0].value()["port"], 443);
}

#[test]
fn replace_inbound_raw_json_rejects_non_object() {
    use super::modify::{ReplaceInboundRawJsonRequest, replace_inbound_raw_json};

    let mut config = single_file_editable(
        r#"{"inbounds":[{"tag":"in","protocol":"vless","port":443,"settings":{"clients":[],"decryption":"none"}}]}"#,
    );
    let err = replace_inbound_raw_json(
        &mut config,
        ReplaceInboundRawJsonRequest {
            inbound_index: 0,
            expected_fingerprint: None,
            new_value: serde_json::json!([1, 2, 3]),
        },
    )
    .expect_err("non-object");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn replace_inbound_raw_json_rejects_duplicate_tag() {
    use super::modify::{ReplaceInboundRawJsonRequest, replace_inbound_raw_json};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[
                {"tag":"a","protocol":"vless","port":1,"settings":{"clients":[],"decryption":"none"}},
                {"tag":"b","protocol":"vless","port":2,"settings":{"clients":[],"decryption":"none"}}
            ]
        }"#,
    );
    let err = replace_inbound_raw_json(
        &mut config,
        ReplaceInboundRawJsonRequest {
            inbound_index: 1,
            expected_fingerprint: None,
            new_value: serde_json::json!({"tag": "a", "protocol": "vless", "port": 2}),
        },
    )
    .expect_err("duplicate tag");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
}

#[test]
fn replace_outbound_raw_json_replaces_whole_object() {
    use super::modify::{ReplaceOutboundRawJsonRequest, replace_outbound_raw_json};

    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"vmess-out","protocol":"vmess","settings":{}}]}"#,
    );
    let new_value =
        serde_json::json!({"tag": "vmess-out", "protocol": "vmess", "settings": {"vnext": []}});
    replace_outbound_raw_json(
        &mut config,
        ReplaceOutboundRawJsonRequest {
            outbound_index: 1,
            expected_fingerprint: None,
            new_value: new_value.clone(),
        },
    )
    .expect("replace");
    assert_eq!(*config.sections().outbounds()[1].value(), new_value);
}

#[test]
fn replace_outbound_raw_json_fingerprint_mismatch() {
    use super::modify::{ReplaceOutboundRawJsonRequest, replace_outbound_raw_json};

    let mut config =
        single_file_editable(r#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#);
    let err = replace_outbound_raw_json(
        &mut config,
        ReplaceOutboundRawJsonRequest {
            outbound_index: 0,
            expected_fingerprint: Some("stale".to_owned()),
            new_value: serde_json::json!({"tag": "direct2", "protocol": "freedom"}),
        },
    )
    .expect_err("mismatch");
    assert_eq!(err.kind(), ConfigModifyErrorKind::FingerprintMismatch);
    assert_eq!(config.sections().outbounds()[0].value()["tag"], "direct");
}

#[test]
fn duplicate_inbound_appends_unique_tag_copy() {
    use super::modify::{DuplicateInboundRequest, duplicate_inbound};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-in",
                "protocol":"vless",
                "port":443,
                "listen":"0.0.0.0",
                "settings":{"clients":[{"id":"a","email":"a@example.com"}],"decryption":"none"},
                "streamSettings":{"network":"tcp","security":"none"}
            }]
        }"#,
    );
    duplicate_inbound(&mut config, DuplicateInboundRequest { inbound_index: 0 })
        .expect("duplicate");
    assert_eq!(config.sections().inbounds().len(), 2);
    let inbounds = config.file_roots()["/etc/xray/config.json"]["inbounds"]
        .as_array()
        .expect("array");
    assert_eq!(inbounds[0]["tag"], "vless-in");
    assert_eq!(inbounds[1]["tag"], "vless-in-copy");
    assert_eq!(inbounds[1]["port"], 443);
    assert_eq!(
        inbounds[1]["settings"]["clients"][0]["email"],
        "a@example.com"
    );

    duplicate_inbound(&mut config, DuplicateInboundRequest { inbound_index: 0 })
        .expect("second duplicate");
    let inbounds = config.file_roots()["/etc/xray/config.json"]["inbounds"]
        .as_array()
        .expect("array");
    assert_eq!(inbounds[2]["tag"], "vless-in-copy-2");
}

#[test]
fn duplicate_outbound_appends_unique_tag_copy() {
    use super::modify::{DuplicateOutboundRequest, duplicate_outbound};

    let mut config = single_file_editable(
        r#"{
            "outbounds":[{
                "tag":"direct",
                "protocol":"freedom",
                "settings":{},
                "streamSettings":{"sockopt":{"domainStrategy":"UseIP"}}
            }]
        }"#,
    );
    duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect("duplicate");
    assert_eq!(config.sections().outbounds().len(), 2);
    let outbounds = config.file_roots()["/etc/xray/config.json"]["outbounds"]
        .as_array()
        .expect("array");
    assert_eq!(outbounds[0]["tag"], "direct");
    assert_eq!(outbounds[1]["tag"], "direct-copy");
    assert_eq!(
        outbounds[1]["streamSettings"]["sockopt"]["domainStrategy"],
        "UseIP"
    );

    duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect("second duplicate");
    let outbounds = config.file_roots()["/etc/xray/config.json"]["outbounds"]
        .as_array()
        .expect("array");
    assert_eq!(outbounds[2]["tag"], "direct-copy-2");
}

#[test]
fn duplicate_outbound_rejects_non_shell_protocol() {
    use super::modify::{DuplicateOutboundRequest, duplicate_outbound};

    // wireguard, not vless: vless joined the shell-editable whitelist with the reverse-proxy
    // Outbound Shell (Roadmap §2.1:58) — duplicate is a raw JSON clone, so it works for VLESS
    // regardless of legacy vnext[] vs. flat settings form (unlike Edit, which is content-gated;
    // see `outbound_protocol::vless::is_legacy_vnext_form`).
    let mut config = single_file_editable(
        r#"{
            "outbounds":[{
                "tag":"wg-out",
                "protocol":"wireguard",
                "settings":{"peers":[]}
            }]
        }"#,
    );
    let err = duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect_err("not shell-editable");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert_eq!(config.sections().outbounds().len(), 1);
}

/// Roadmap §4.2 "Outbounds Shell: Loopback": Add writes only what was set, Edit keeps unknown
/// `settings` / `sniffing` keys, Duplicate accepts the protocol.
#[test]
fn loopback_outbound_shell_add_edit_duplicate() {
    use super::modify::{DuplicateOutboundRequest, duplicate_outbound};
    use super::outbound_edit::{OutboundGeneral, OutboundRef, parse_outbound_general};
    use super::outbound_protocol::{OutboundSettingsDraft, parse_outbound_settings};
    use super::outbound_stream::parse_outbound_stream;

    let mut config = single_file_editable(r#"{"outbounds":[]}"#);
    let OutboundSettingsDraft::Loopback(mut draft) = OutboundSettingsDraft::loopback_default()
    else {
        panic!("loopback draft expected");
    };
    draft.inbound_tag = "repeat".to_owned();
    draft.sniffing.enabled = Some(true);
    draft.sniffing.dest_override = vec!["tls".to_owned()];
    add_outbound_shell(
        &mut config,
        AddOutboundShellRequest {
            general: OutboundGeneral {
                tag: Some("lb".to_owned()),
                ..OutboundGeneral::default()
            },
            settings: OutboundSettingsDraft::Loopback(draft),
            stream: Default::default(),
            core_version: None,
            preferred_source_file: None,
        },
    )
    .expect("add loopback");
    let added = config.sections().outbounds()[0].value().clone();
    assert_eq!(
        added,
        serde_json::json!({"protocol": "loopback", "tag": "lb",
            "settings": {"inboundTag": "repeat", "sniffing": {"enabled": true, "destOverride": ["tls"]}}})
    );

    // Edit: change the tag only — sniffing (with a key the editor does not own) stays as it is.
    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"lb","protocol":"loopback","settings":{"inboundTag":"repeat",
            "sniffing":{"enabled":true,"domainsExcluded":["courier.push.apple.com"]},"future":1}}]}"#,
    );
    let original = config.sections().outbounds()[0].value().clone();
    let mut settings = parse_outbound_settings(&original).expect("loopback is shell-editable");
    let OutboundSettingsDraft::Loopback(draft) = &mut settings else {
        panic!("loopback draft expected");
    };
    draft.inbound_tag = "again".to_owned();
    let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
    update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint,
            },
            general: parse_outbound_general(&original),
            settings,
            stream: parse_outbound_stream(&original),
            core_version: None,
        },
    )
    .expect("edit loopback");
    let edited = config.sections().outbounds()[0].value();
    assert_eq!(edited["settings"]["inboundTag"], "again");
    assert_eq!(
        edited["settings"]["sniffing"],
        original["settings"]["sniffing"]
    );
    assert_eq!(edited["settings"]["future"], 1);

    duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect("duplicate loopback");
    assert_eq!(config.sections().outbounds().len(), 2);
}

/// Roadmap §4.2 "Outbounds Shell: Trojan": Add writes the flat form (with a Mux draft), Edit keeps
/// unknown `settings` keys and an untouched `mux`, Duplicate accepts the protocol.
#[test]
fn trojan_outbound_shell_add_edit_duplicate() {
    use super::modify::{DuplicateOutboundRequest, duplicate_outbound};
    use super::outbound_edit::{OutboundGeneral, OutboundMux, OutboundRef, parse_outbound_general};
    use super::outbound_protocol::{OutboundSettingsDraft, parse_outbound_settings};
    use super::outbound_stream::parse_outbound_stream;

    let mut config = single_file_editable(r#"{"outbounds":[]}"#);
    let OutboundSettingsDraft::Trojan(mut draft) = OutboundSettingsDraft::trojan_default() else {
        panic!("trojan draft expected");
    };
    draft.address = "10.0.0.1".to_owned();
    draft.port = "443".to_owned();
    draft.password = "secret".to_owned();
    let mux = OutboundMux {
        enabled: true,
        concurrency: "4".to_owned(),
        ..OutboundMux::default()
    };
    add_outbound_shell(
        &mut config,
        AddOutboundShellRequest {
            general: OutboundGeneral {
                tag: Some("tj".to_owned()),
                mux: Some(mux),
                ..OutboundGeneral::default()
            },
            settings: OutboundSettingsDraft::Trojan(draft),
            stream: Default::default(),
            core_version: None,
            preferred_source_file: None,
        },
    )
    .expect("add trojan");
    assert_eq!(
        config.sections().outbounds()[0].value().clone(),
        serde_json::json!({"protocol": "trojan", "tag": "tj",
            "settings": {"address": "10.0.0.1", "port": 443, "password": "secret"},
            "mux": {"enabled": true, "concurrency": 4}})
    );

    // Edit: new password; an unknown settings key and the mux stay as they are.
    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"tj","protocol":"trojan","settings":{"address":"10.0.0.1",
            "port":443,"password":"old","future":1},"mux":{"enabled":true,"xudpConcurrency":8}}]}"#,
    );
    let original = config.sections().outbounds()[0].value().clone();
    let mut settings = parse_outbound_settings(&original).expect("trojan is shell-editable");
    let OutboundSettingsDraft::Trojan(draft) = &mut settings else {
        panic!("trojan draft expected");
    };
    draft.password = "new".to_owned();
    let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
    update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint,
            },
            general: parse_outbound_general(&original),
            settings,
            stream: parse_outbound_stream(&original),
            core_version: None,
        },
    )
    .expect("edit trojan");
    let edited = config.sections().outbounds()[0].value();
    assert_eq!(edited["settings"]["password"], "new");
    assert_eq!(edited["settings"]["future"], 1);
    assert_eq!(edited["mux"], original["mux"]);

    duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect("duplicate trojan");
    assert_eq!(config.sections().outbounds().len(), 2);
}

/// Roadmap §4.2 "Outbounds Shell: Hysteria": Add writes `version` 2 plus the hysteria transport
/// with TLS without the stream being touched; Edit keeps unknown keys; Duplicate accepts it.
#[test]
fn hysteria_outbound_shell_add_edit_duplicate() {
    use super::modify::{DuplicateOutboundRequest, duplicate_outbound};
    use super::outbound_edit::{OutboundGeneral, OutboundRef, parse_outbound_general};
    use super::outbound_protocol::{OutboundSettingsDraft, parse_outbound_settings};
    use super::outbound_stream::{OutboundStreamDraft, parse_outbound_stream};

    let mut config = single_file_editable(r#"{"outbounds":[]}"#);
    let OutboundSettingsDraft::Hysteria(mut draft) = OutboundSettingsDraft::hysteria_default()
    else {
        panic!("hysteria draft expected");
    };
    draft.address = "example.com".to_owned();
    draft.port = "443".to_owned();
    let mut stream = OutboundStreamDraft::default_for_protocol("hysteria");
    stream.hysteria.auth = "secret".to_owned();
    add_outbound_shell(
        &mut config,
        AddOutboundShellRequest {
            general: OutboundGeneral {
                tag: Some("hy".to_owned()),
                ..OutboundGeneral::default()
            },
            settings: OutboundSettingsDraft::Hysteria(draft),
            stream,
            core_version: None,
            preferred_source_file: None,
        },
    )
    .expect("add hysteria");
    let added = config.sections().outbounds()[0].value().clone();
    assert_eq!(
        added["settings"],
        serde_json::json!({"version": 2, "address": "example.com", "port": 443})
    );
    assert_eq!(added["streamSettings"]["network"], "hysteria");
    assert_eq!(added["streamSettings"]["security"], "tls");
    assert_eq!(added["streamSettings"]["hysteriaSettings"]["version"], 2);
    assert_eq!(
        added["streamSettings"]["hysteriaSettings"]["auth"],
        "secret"
    );
    assert!(
        crate::xray::outbound_warnings(&added, None).is_empty(),
        "a complete Hysteria outbound"
    );

    // Edit: new port; the unknown settings key stays.
    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"hy","protocol":"hysteria","settings":{"version":2,"address":"a",
            "port":443,"future":1},"streamSettings":{"network":"hysteria","security":"tls",
            "hysteriaSettings":{"version":2,"auth":"p"}}}]}"#,
    );
    let original = config.sections().outbounds()[0].value().clone();
    let mut settings = parse_outbound_settings(&original).expect("hysteria is shell-editable");
    let OutboundSettingsDraft::Hysteria(draft) = &mut settings else {
        panic!("hysteria draft expected");
    };
    draft.port = "8443".to_owned();
    let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
    update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint,
            },
            general: parse_outbound_general(&original),
            settings,
            stream: parse_outbound_stream(&original),
            core_version: None,
        },
    )
    .expect("edit hysteria");
    let edited = config.sections().outbounds()[0].value();
    assert_eq!(edited["settings"]["port"], 8443);
    assert_eq!(edited["settings"]["future"], 1);
    assert_eq!(edited["streamSettings"], original["streamSettings"]);

    duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect("duplicate hysteria");
    assert_eq!(config.sections().outbounds().len(), 2);
}

/// Roadmap §4.2 "Outbounds Shell: Socks": Add writes the flat form for a local chain (Tor), Edit
/// converts the `servers[]` form, Duplicate accepts the protocol.
#[test]
fn socks_outbound_shell_add_edit_duplicate() {
    use super::modify::{DuplicateOutboundRequest, duplicate_outbound};
    use super::outbound_edit::{OutboundGeneral, OutboundRef, parse_outbound_general};
    use super::outbound_protocol::{OutboundSettingsDraft, parse_outbound_settings};
    use super::outbound_stream::parse_outbound_stream;

    let mut config = single_file_editable(r#"{"outbounds":[]}"#);
    let OutboundSettingsDraft::Socks(mut draft) = OutboundSettingsDraft::socks_default() else {
        panic!("socks draft expected");
    };
    draft.address = "127.0.0.1".to_owned();
    draft.port = "9050".to_owned();
    add_outbound_shell(
        &mut config,
        AddOutboundShellRequest {
            general: OutboundGeneral {
                tag: Some("tor".to_owned()),
                ..OutboundGeneral::default()
            },
            settings: OutboundSettingsDraft::Socks(draft),
            stream: Default::default(),
            core_version: None,
            preferred_source_file: None,
        },
    )
    .expect("add socks");
    assert_eq!(
        config.sections().outbounds()[0].value().clone(),
        serde_json::json!({"protocol": "socks", "tag": "tor", "settings": {"address": "127.0.0.1", "port": 9050}})
    );

    // Edit: the servers[] form is rewritten flat, with its single user.
    let mut config = single_file_editable(
        r#"{"outbounds":[{"tag":"tor","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1",
            "port":1080,"users":[{"user":"u","pass":"p"}]}]}}]}"#,
    );
    let original = config.sections().outbounds()[0].value().clone();
    let settings = parse_outbound_settings(&original).expect("convertible servers[]");
    let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
    update_outbound_shell(
        &mut config,
        UpdateOutboundShellRequest {
            outbound_ref: OutboundRef {
                outbound_index: 0,
                expected_fingerprint,
            },
            general: parse_outbound_general(&original),
            settings,
            stream: parse_outbound_stream(&original),
            core_version: None,
        },
    )
    .expect("edit socks");
    assert_eq!(
        config.sections().outbounds()[0].value()["settings"],
        serde_json::json!({"address": "127.0.0.1", "port": 1080, "user": "u", "pass": "p"})
    );

    duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect("duplicate socks");
    assert_eq!(config.sections().outbounds().len(), 2);
}

#[test]
fn duplicate_outbound_allows_vless_legacy_vnext_form() {
    use super::modify::{DuplicateOutboundRequest, duplicate_outbound};

    // Duplicate is a raw JSON clone (no structured parsing), so it succeeds even for the legacy
    // vnext[] form that the Outbound Shell's Edit path treats as unsupported.
    let mut config = single_file_editable(
        r#"{
            "outbounds":[{
                "tag":"vless-out",
                "protocol":"vless",
                "settings":{"vnext":[{"address":"a","port":443,"users":[{"id":"u"}]}]}
            }]
        }"#,
    );
    duplicate_outbound(&mut config, DuplicateOutboundRequest { outbound_index: 0 })
        .expect("duplicate succeeds for any vless settings shape");
    assert_eq!(config.sections().outbounds().len(), 2);
}

#[test]
fn rename_outbound_tag_updates_tag_and_warns_on_refs() {
    use super::modify::{RenameOutboundTagRequest, rename_outbound_tag};

    let mut config = single_file_editable(
        r#"{
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"block","protocol":"blackhole"}
            ],
            "routing":{
                "rules":[{"outboundTag":"block","type":"field","protocol":["bittorrent"]}],
                "balancers":[{"tag":"b1","selector":["dir"]}]
            }
        }"#,
    );

    let result = rename_outbound_tag(
        &mut config,
        RenameOutboundTagRequest {
            outbound_index: 0,
            expected_fingerprint: None,
            new_tag: "direct-2".to_owned(),
        },
    )
    .expect("rename direct (balancer-referenced)");
    assert_eq!(result.old_tag, "direct");
    assert_eq!(result.new_tag, "direct-2");
    assert!(
        result
            .stale_references
            .iter()
            .any(|r| r.contains("selector"))
    );
    let outbounds = config.file_roots()["/etc/xray/config.json"]["outbounds"]
        .as_array()
        .expect("array");
    assert_eq!(outbounds[0]["tag"], "direct-2");

    let result = rename_outbound_tag(
        &mut config,
        RenameOutboundTagRequest {
            outbound_index: 1,
            expected_fingerprint: None,
            new_tag: "block-2".to_owned(),
        },
    )
    .expect("rename block (rule-referenced)");
    assert_eq!(result.old_tag, "block");
    assert_eq!(result.new_tag, "block-2");
    assert!(
        result
            .stale_references
            .iter()
            .any(|r| r.contains("outboundTag"))
    );
}

#[test]
fn rename_outbound_tag_rejects_conflicting_tag() {
    use super::modify::{RenameOutboundTagRequest, rename_outbound_tag};

    let mut config = single_file_editable(
        r#"{
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"block","protocol":"blackhole"}
            ]
        }"#,
    );
    let err = rename_outbound_tag(
        &mut config,
        RenameOutboundTagRequest {
            outbound_index: 0,
            expected_fingerprint: None,
            new_tag: "block".to_owned(),
        },
    )
    .expect_err("conflict");
    assert_eq!(err.kind(), ConfigModifyErrorKind::OutboundTagConflict);
    let outbounds = config.file_roots()["/etc/xray/config.json"]["outbounds"]
        .as_array()
        .expect("array");
    assert_eq!(outbounds[0]["tag"], "direct");
}

#[test]
fn rename_outbound_tag_fingerprint_mismatch() {
    use super::modify::{RenameOutboundTagRequest, rename_outbound_tag};

    let mut config = single_file_editable(
        r#"{
            "outbounds":[{"tag":"direct","protocol":"freedom"}]
        }"#,
    );
    let err = rename_outbound_tag(
        &mut config,
        RenameOutboundTagRequest {
            outbound_index: 0,
            expected_fingerprint: Some("stale".to_owned()),
            new_tag: "direct-2".to_owned(),
        },
    )
    .expect_err("mismatch");
    assert_eq!(err.kind(), ConfigModifyErrorKind::FingerprintMismatch);
    let outbounds = config.file_roots()["/etc/xray/config.json"]["outbounds"]
        .as_array()
        .expect("array");
    assert_eq!(outbounds[0]["tag"], "direct");
}

#[test]
fn tunnel_from_wire_only_not_dokodemo_door() {
    assert_eq!(
        InboundClientProtocol::from_wire("tunnel"),
        Some(InboundClientProtocol::Tunnel)
    );
    assert_eq!(InboundClientProtocol::from_wire("dokodemo-door"), None);
    assert!(InboundClientProtocol::Tunnel.shell_edit_enabled());
    assert!(!InboundClientProtocol::Tunnel.mutate_enabled());
}

#[test]
fn add_tunnel_inbound_writes_protocol_tunnel() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::{InboundStreamDraft, StreamMethod};
    use super::modify::{AddInboundRequest, add_inbound};

    let mut config = single_file_editable(r#"{"inbounds":[]}"#);
    add_inbound(
        &mut config,
        AddInboundRequest {
            protocol: InboundClientProtocol::Tunnel,
            general: InboundGeneral {
                tag: Some("tun-in".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(10085),
            },
            protocol_draft: InboundProtocolDraft::tunnel_default(),
            stream: InboundStreamDraft {
                method: Some(StreamMethod::Tcp),
                ..Default::default()
            },
            sniffing: SniffingSettings::default(),
            security: None,
            preferred_source_file: None,
        },
    )
    .expect("add tunnel");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["protocol"], "tunnel");
    assert_eq!(inbound["settings"]["allowedNetwork"], "tcp");
    assert_eq!(inbound["settings"]["rewriteAddress"], "localhost");
    assert_eq!(inbound["settings"]["followRedirect"], false);
    assert_eq!(inbound["settings"]["userLevel"], 0);
    assert!(inbound["settings"].get("clients").is_none());
    assert!(inbound["settings"].get("portMap").is_none());
    assert_eq!(inbound["streamSettings"]["network"], "tcp");
}

#[test]
fn tunnel_shell_save_preserves_stream_and_unknown_settings() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"tun-in",
                "protocol":"tunnel",
                "port":10085,
                "listen":"127.0.0.1",
                "settings":{
                    "allowedNetwork":"tcp",
                    "rewriteAddress":"localhost",
                    "followRedirect":false,
                    "userLevel":0,
                    "futureField":"keep"
                },
                "streamSettings":{"network":"tcp","security":"none","sockopt":{"tproxy":"redirect"}}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("tun-in".to_owned()),
                listen: Some("127.0.0.1".to_owned()),
                port: Some(10085),
            },
            protocol: InboundProtocolDraft::Tunnel {
                allowed_network: "tcp,udp".to_owned(),
                rewrite_address: "1.1.1.1".to_owned(),
                rewrite_port: Some(53),
                port_map: vec![("5555".to_owned(), ":8888".to_owned())],
                follow_redirect: true,
                user_level: 1,
            },
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: None,
        },
    )
    .expect("shell save");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["settings"]["allowedNetwork"], "tcp,udp");
    assert_eq!(inbound["settings"]["rewriteAddress"], "1.1.1.1");
    assert_eq!(inbound["settings"]["rewritePort"], 53);
    assert_eq!(inbound["settings"]["followRedirect"], true);
    assert_eq!(inbound["settings"]["portMap"]["5555"], ":8888");
    assert_eq!(inbound["settings"]["futureField"], "keep");
    assert_eq!(inbound["streamSettings"]["sockopt"]["tproxy"], "redirect");
}

#[test]
fn tunnel_shell_save_preserves_non_scalar_port() {
    // Tunnel inbounds commonly bind a port range for transparent proxying (tproxy); the
    // composed Shell Save must not block on it nor coerce it to scalar (Roadmap §3:118).
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::InboundStreamDraft;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"tun-in",
                "protocol":"tunnel",
                "port":"20000-20010",
                "listen":"127.0.0.1",
                "settings":{
                    "allowedNetwork":"tcp",
                    "followRedirect":false,
                    "userLevel":0
                },
                "streamSettings":{"network":"tcp","security":"none","sockopt":{"tproxy":"tproxy"}}
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("tun-in-renamed".to_owned()),
                listen: Some("127.0.0.1".to_owned()),
                port: None,
            },
            protocol: InboundProtocolDraft::Tunnel {
                allowed_network: "tcp,udp".to_owned(),
                rewrite_address: "127.0.0.1".to_owned(),
                rewrite_port: None,
                port_map: Vec::new(),
                follow_redirect: true,
                user_level: 0,
            },
            stream: InboundStreamDraft::default(),
            sniffing: SniffingSettings::default(),
            security: None,
        },
    )
    .expect("shell save preserves non-scalar port");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["tag"], "tun-in-renamed");
    assert_eq!(inbound["port"], "20000-20010");
    assert_eq!(inbound["settings"]["allowedNetwork"], "tcp,udp");
}

#[test]
fn tunnel_shell_save_edits_tproxy_and_preserves_other_stream_fields() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::parse_inbound_stream;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"tun-in",
                "protocol":"tunnel",
                "port":10085,
                "listen":"127.0.0.1",
                "settings":{
                    "allowedNetwork":"tcp",
                    "rewriteAddress":"localhost",
                    "followRedirect":false,
                    "userLevel":0
                },
                "streamSettings":{
                    "network":"tcp",
                    "security":"none",
                    "sockopt":{"tproxy":"redirect","acceptProxyProtocol":true},
                    "futureStreamField":"keep"
                }
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let mut stream =
        parse_inbound_stream(&config.file_roots()["/etc/xray/config.json"]["inbounds"][0]);
    assert!(stream.write_sockopt);
    stream.sockopt.tproxy = "tproxy".to_owned();
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("tun-in".to_owned()),
                listen: Some("127.0.0.1".to_owned()),
                port: Some(10085),
            },
            protocol: InboundProtocolDraft::Tunnel {
                allowed_network: "tcp".to_owned(),
                rewrite_address: "localhost".to_owned(),
                rewrite_port: None,
                port_map: Vec::new(),
                follow_redirect: false,
                user_level: 0,
            },
            stream,
            sniffing: SniffingSettings::default(),
            security: None,
        },
    )
    .expect("tunnel tproxy shell save");
    let stream_settings =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["streamSettings"];
    assert_eq!(stream_settings["sockopt"]["tproxy"], "tproxy");
    assert_eq!(stream_settings["sockopt"]["acceptProxyProtocol"], true);
    assert_eq!(stream_settings["network"], "tcp");
    assert_eq!(stream_settings["security"], "none");
    assert_eq!(stream_settings["futureStreamField"], "keep");
}

/// Roadmap §2.6 stage 4.2: a Tunnel with `allowedNetwork: udp` listens through `udp.ListenUDP`, which
/// wraps the socket with `finalmask.udp` — Tunnel Shell Save writes the chain and nothing else.
#[test]
fn tunnel_shell_save_writes_finalmask_udp_and_preserves_other_stream_fields() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::{FinalMaskLayerDraft, parse_inbound_stream};
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"dns-in",
                "protocol":"tunnel",
                "port":5353,
                "listen":"127.0.0.1",
                "settings":{"allowedNetwork":"udp","rewriteAddress":"1.1.1.1","rewritePort":53},
                "streamSettings":{
                    "network":"tcp",
                    "security":"none",
                    "sockopt":{"tproxy":"off"},
                    "futureStreamField":"keep"
                }
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let mut stream =
        parse_inbound_stream(&config.file_roots()["/etc/xray/config.json"]["inbounds"][0]);
    stream.finalmask_udp = vec![FinalMaskLayerDraft {
        layer_type: "salamander".to_owned(),
        settings: serde_json::json!({"password": "secret-pw"}),
    }];
    stream.write_finalmask_udp = true;
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("dns-in".to_owned()),
                listen: Some("127.0.0.1".to_owned()),
                port: Some(5353),
            },
            protocol: InboundProtocolDraft::Tunnel {
                allowed_network: "udp".to_owned(),
                rewrite_address: "1.1.1.1".to_owned(),
                rewrite_port: Some(53),
                port_map: Vec::new(),
                follow_redirect: false,
                user_level: 0,
            },
            stream,
            sniffing: SniffingSettings::default(),
            security: None,
        },
    )
    .expect("tunnel finalmask shell save");
    let stream_settings =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["streamSettings"];
    assert_eq!(stream_settings["finalmask"]["udp"][0]["type"], "salamander");
    assert_eq!(
        stream_settings["finalmask"]["udp"][0]["settings"]["password"],
        "secret-pw"
    );
    assert!(stream_settings["finalmask"].get("tcp").is_none());
    assert_eq!(stream_settings["sockopt"]["tproxy"], "off");
    assert_eq!(stream_settings["network"], "tcp");
    assert_eq!(stream_settings["security"], "none");
    assert_eq!(stream_settings["futureStreamField"], "keep");
}

#[test]
fn sockopt_shell_save_edits_field_and_preserves_unknown_field() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::parse_inbound_stream;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-sockopt",
                "protocol":"vless",
                "listen":"0.0.0.0",
                "port":443,
                "settings":{"clients":[],"decryption":"none"},
                "streamSettings":{
                    "network":"tcp",
                    "security":"none",
                    "sockopt":{"tproxy":"off","acceptProxyProtocol":false,"futureField":"keep-me"}
                }
            }]
        }"#,
    );
    let inbound_ref = shell_ref(&config, 0);
    let mut stream =
        parse_inbound_stream(&config.file_roots()["/etc/xray/config.json"]["inbounds"][0]);
    assert!(stream.write_sockopt);
    stream.sockopt.tproxy = "redirect".to_owned();
    stream.sockopt.accept_proxy_protocol = true;
    update_inbound_shell(
        &mut config,
        UpdateInboundShellRequest {
            inbound_ref,
            general: InboundGeneral {
                tag: Some("vless-sockopt".to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol: InboundProtocolDraft::Vless {
                decryption: "none".to_owned(),
                fallbacks: Vec::new(),
            },
            stream,
            sniffing: SniffingSettings::default(),
            security: None,
        },
    )
    .expect("vless sockopt shell save");
    let sockopt =
        &config.file_roots()["/etc/xray/config.json"]["inbounds"][0]["streamSettings"]["sockopt"];
    assert_eq!(sockopt["tproxy"], "redirect");
    assert_eq!(sockopt["acceptProxyProtocol"], true);
    assert_eq!(sockopt["futureField"], "keep-me");
}

/// Roadmap §2.6 stage 3.3: XHTTP over HTTP/3 (TLS ALPN exactly ["h3"]) has no `brutal`
/// congestion — Xray-core accepts the config and panics on every connection — so Shell Save
/// refuses it; the same `quicParams` is fine once ALPN no longer selects HTTP/3.
#[test]
fn shell_save_refuses_brutal_congestion_on_xhttp3_only() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::parse_inbound_stream;
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let config_with = |alpn: &str| {
        single_file_editable(&format!(
            r#"{{
                "inbounds":[{{
                    "tag":"vless-xh3",
                    "protocol":"vless",
                    "listen":"0.0.0.0",
                    "port":443,
                    "settings":{{"clients":[],"decryption":"none"}},
                    "streamSettings":{{
                        "network":"xhttp",
                        "xhttpSettings":{{"path":"/x"}},
                        "security":"tls",
                        "tlsSettings":{{"alpn":{alpn},"certificates":[{{"certificateFile":"/c.pem","keyFile":"/k.pem"}}]}},
                        "finalmask":{{"quicParams":{{"congestion":"bbr"}}}}
                    }}
                }}]
            }}"#
        ))
    };
    let save = |config: &mut super::editable::EditableXrayConfig, congestion: &str| {
        let inbound_ref = shell_ref(config, 0);
        let mut stream =
            parse_inbound_stream(&config.file_roots()["/etc/xray/config.json"]["inbounds"][0]);
        assert!(stream.write_quic_params);
        stream.quic_params.congestion = congestion.to_owned();
        update_inbound_shell(
            config,
            UpdateInboundShellRequest {
                inbound_ref,
                general: InboundGeneral {
                    tag: Some("vless-xh3".to_owned()),
                    listen: Some("0.0.0.0".to_owned()),
                    port: Some(443),
                },
                protocol: InboundProtocolDraft::Vless {
                    decryption: "none".to_owned(),
                    fallbacks: Vec::new(),
                },
                stream,
                sniffing: SniffingSettings::default(),
                security: None,
            },
        )
    };

    let mut h3 = config_with(r#"["h3"]"#);
    let error = save(&mut h3, "brutal").unwrap_err();
    assert!(
        error.to_string().contains(
            "streamSettings.finalmask.quicParams.congestion \"brutal\" is not supported on XHTTP/3"
        ),
        "{error}"
    );
    assert_eq!(
        h3.file_roots()["/etc/xray/config.json"]["inbounds"][0]["streamSettings"]["finalmask"]["quicParams"]
            ["congestion"],
        "bbr",
        "a refused Save leaves the inbound as it was"
    );
    save(&mut h3, "force-brutal").expect_err("force-brutal still needs brutalUp");
    save(&mut h3, "reno").expect("reno is fine on XHTTP/3");

    let mut h2 = config_with(r#"["h2"]"#);
    save(&mut h2, "brutal").expect("XHTTP over TCP never reads quicParams");
}

/// Roadmap §2.6 stage 0.5: a non-object `finalmask` survives a Shell Save untouched (no
/// `_preserved` wrapper), and a FinalMask edit over it is rejected instead of overwriting it.
#[test]
fn shell_save_keeps_foreign_finalmask_and_rejects_editing_it() {
    use super::inbound_protocol::InboundProtocolDraft;
    use super::inbound_stream::{FinalMaskLayerDraft, parse_inbound_stream};
    use super::modify::{UpdateInboundShellRequest, update_inbound_shell};

    let mut config = single_file_editable(
        r#"{
            "inbounds":[{
                "tag":"vless-foreign-fm",
                "protocol":"vless",
                "listen":"0.0.0.0",
                "port":443,
                "settings":{"clients":[],"decryption":"none"},
                "streamSettings":{"network":"tcp","security":"none","finalmask":"legacy-string"}
            }]
        }"#,
    );
    let request = |config: &EditableXrayConfig, tag: &str| {
        let stream =
            parse_inbound_stream(&config.file_roots()["/etc/xray/config.json"]["inbounds"][0]);
        assert!(stream.finalmask_foreign);
        UpdateInboundShellRequest {
            inbound_ref: shell_ref(config, 0),
            general: InboundGeneral {
                tag: Some(tag.to_owned()),
                listen: Some("0.0.0.0".to_owned()),
                port: Some(443),
            },
            protocol: InboundProtocolDraft::Vless {
                decryption: "none".to_owned(),
                fallbacks: Vec::new(),
            },
            stream,
            sniffing: SniffingSettings::default(),
            security: None,
        }
    };

    // An unrelated edit (tag rename) saves and leaves `finalmask` exactly as it was.
    let rename = request(&config, "vless-renamed");
    update_inbound_shell(&mut config, rename).expect("shell save");
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["tag"], "vless-renamed");
    assert_eq!(inbound["streamSettings"]["finalmask"], "legacy-string");

    // A FinalMask edit is rejected; the on-disk value is still not wrapped or replaced.
    let mut edit = request(&config, "vless-renamed");
    edit.stream.finalmask_udp = vec![FinalMaskLayerDraft {
        layer_type: "salamander".to_owned(),
        settings: serde_json::json!({"password": "p"}),
    }];
    edit.stream.write_finalmask_udp = true;
    let err = update_inbound_shell(&mut config, edit).expect_err("foreign finalmask edit");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    let inbound = &config.file_roots()["/etc/xray/config.json"]["inbounds"][0];
    assert_eq!(inbound["streamSettings"]["finalmask"], "legacy-string");
}

#[test]
fn add_confdir_file_creates_empty_file_alongside_existing() {
    use super::modify::{AddConfdirFileRequest, add_confdir_file};

    let mut config = single_file_editable(r#"{"policy":{"levels":{}}}"#);
    let outcome = add_confdir_file(
        &mut config,
        AddConfdirFileRequest {
            filename: "10-custom.json".to_owned(),
        },
    )
    .expect("add confdir file");
    assert_eq!(outcome.source_file, "/etc/xray/10-custom.json");
    assert!(config.file_roots().contains_key("/etc/xray/10-custom.json"));
    assert_eq!(
        config.file_roots()["/etc/xray/10-custom.json"],
        serde_json::json!({})
    );
    assert!(config.sections().is_file_empty("/etc/xray/10-custom.json"));
}

#[test]
fn add_confdir_file_rejects_duplicate_name() {
    use super::modify::{AddConfdirFileRequest, add_confdir_file};

    let mut config = single_file_editable(r#"{}"#);
    let err = add_confdir_file(
        &mut config,
        AddConfdirFileRequest {
            filename: "config.json".to_owned(),
        },
    )
    .expect_err("duplicate");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert_eq!(config.file_roots().len(), 1);
}

#[test]
fn add_confdir_file_rejects_invalid_filenames() {
    use super::modify::{AddConfdirFileRequest, add_confdir_file};

    for bad in ["", "sub/dir.json", "no-extension", "back\\slash.json"] {
        let mut config = single_file_editable(r#"{}"#);
        let err = add_confdir_file(
            &mut config,
            AddConfdirFileRequest {
                filename: bad.to_owned(),
            },
        )
        .expect_err(bad);
        assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
        assert_eq!(config.file_roots().len(), 1);
    }
}

#[test]
fn remove_confdir_file_succeeds_when_empty() {
    use super::modify::{
        AddConfdirFileRequest, RemoveConfdirFileRequest, add_confdir_file, remove_confdir_file,
    };

    let mut config = single_file_editable(r#"{}"#);
    add_confdir_file(
        &mut config,
        AddConfdirFileRequest {
            filename: "10-custom.json".to_owned(),
        },
    )
    .expect("add");
    remove_confdir_file(
        &mut config,
        RemoveConfdirFileRequest {
            path: "/etc/xray/10-custom.json".to_owned(),
        },
    )
    .expect("remove");
    assert!(!config.file_roots().contains_key("/etc/xray/10-custom.json"));
}

#[test]
fn remove_confdir_file_blocked_when_non_empty() {
    use super::modify::{RemoveConfdirFileRequest, remove_confdir_file};

    let mut config = single_file_editable(r#"{"policy":{"levels":{"0":{"handshake":4}}}}"#);
    let err = remove_confdir_file(
        &mut config,
        RemoveConfdirFileRequest {
            path: "/etc/xray/config.json".to_owned(),
        },
    )
    .expect_err("blocked");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert!(err.message().contains("policy"));
    assert!(config.file_roots().contains_key("/etc/xray/config.json"));
}

#[test]
fn remove_confdir_file_errors_when_missing() {
    use super::modify::{RemoveConfdirFileRequest, remove_confdir_file};

    let mut config = single_file_editable(r#"{}"#);
    let err = remove_confdir_file(
        &mut config,
        RemoveConfdirFileRequest {
            path: "/etc/xray/missing.json".to_owned(),
        },
    )
    .expect_err("missing");
    assert_eq!(err.kind(), ConfigModifyErrorKind::ValidationFailed);
}

/// Roadmap §4.2: Shell Save writes the outbound `streamSettings` only when the Stream / Security
/// draft changed, and then keeps the keys it does not own.
#[test]
fn update_vless_outbound_shell_writes_stream_only_when_changed() {
    use super::outbound_edit::{OutboundRef, parse_outbound_general};
    use super::outbound_protocol::parse_outbound_settings;
    use super::outbound_stream::{OutboundTransport, parse_outbound_stream};

    let raw = r#"{"outbounds":[{"tag":"up","protocol":"vless",
        "settings":{"address":"a.example","port":443,"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none"},
        "streamSettings":{"network":"raw","security":"none","sockopt":{"mark":2}}}]}"#;
    let save = |stream_edit: &dyn Fn(&mut super::outbound_stream::OutboundStreamDraft)| {
        let mut config = single_file_editable(raw);
        let original = config.sections().outbounds()[0].value().clone();
        let mut stream = parse_outbound_stream(&original);
        stream_edit(&mut stream);
        let expected_fingerprint = config.outbound_object_fingerprint(0).expect("fingerprint");
        update_outbound_shell(
            &mut config,
            UpdateOutboundShellRequest {
                outbound_ref: OutboundRef {
                    outbound_index: 0,
                    expected_fingerprint,
                },
                general: parse_outbound_general(&original),
                settings: parse_outbound_settings(&original).expect("vless"),
                stream,
                core_version: None,
            },
        )
        .expect("save");
        (original, config.sections().outbounds()[0].value().clone())
    };

    let (original, saved) = save(&|_| {});
    assert_eq!(saved["streamSettings"], original["streamSettings"]);

    let (_, saved) = save(&|stream| {
        stream.select_transport(OutboundTransport::WebSocket);
        stream.ws.path = "/ws".to_owned();
        stream.security.mode = super::inbound_security::InboundSecurityMode::Tls;
        stream.security.tls.server_name = "a.example".to_owned();
    });
    let stream = &saved["streamSettings"];
    assert_eq!(stream["network"], "websocket");
    assert_eq!(stream["wsSettings"]["path"], "/ws");
    assert_eq!(stream["security"], "tls");
    assert_eq!(stream["tlsSettings"]["serverName"], "a.example");
    assert_eq!(stream["sockopt"]["mark"], 2);
}

#[test]
fn api_observatory_service_needs_an_observatory_section_in_the_config() {
    use super::api_settings::ApiSettings;
    use super::modify::{UpdateApiSettingsRequest, update_api_settings};

    // Architecture §119: without observatory / burstObservatory Xray does not start
    // ("core: not all dependencies are resolved", `xray run -test` 26.9.30).
    let settings = ApiSettings {
        tag: Some("api".to_owned()),
        services: vec!["ObservatoryService".to_owned()],
        ..ApiSettings::defaults()
    };

    let mut without =
        single_file_editable(r#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#);
    let error = update_api_settings(
        &mut without,
        UpdateApiSettingsRequest {
            settings: settings.clone(),
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), ConfigModifyErrorKind::ValidationFailed);
    assert!(
        without.sections().api().is_none(),
        "nothing written on rejection"
    );

    for observatory in [
        r#""observatory":{"subjectSelector":["direct"]}"#,
        r#""burstObservatory":{"subjectSelector":["direct"],"pingConfig":{}}"#,
    ] {
        let mut with = single_file_editable(&format!(
            r#"{{{observatory},"outbounds":[{{"tag":"direct","protocol":"freedom"}}]}}"#
        ));
        update_api_settings(
            &mut with,
            UpdateApiSettingsRequest {
                settings: settings.clone(),
            },
        )
        .expect(observatory);
        assert_eq!(with.sections().api().unwrap().value()["tag"], "api");
    }
}
