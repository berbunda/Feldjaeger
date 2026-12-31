use super::*;
use feldjaeger_ssh::{ConnectionProfile, ExecResult, SshError, SshResult};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

const UNIT_PATH: &str = "/etc/systemd/system/xray.service";

enum Step {
    Exec(&'static str, &'static [&'static str], i32, &'static [u8]),
    ReadOriginal,
    CreateBackup,
    ReadBackup,
    AtomicWrite(String),
    AtomicWriteLostReply(String),
    SudoWrite(&'static str, String),
    SudoReload(&'static str),
}

struct ScriptedSession {
    steps: Mutex<VecDeque<Step>>,
    files: Mutex<HashMap<String, Vec<u8>>>,
    profile: ConnectionProfile,
}

impl ScriptedSession {
    fn new(steps: Vec<Step>) -> Self {
        Self {
            steps: Mutex::new(steps.into()),
            files: Mutex::new(HashMap::new()),
            profile: ConnectionProfile::new("localhost", 22, "tester"),
        }
    }

    fn next(&self) -> Step {
        self.steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected SSH operation")
    }
}

impl SshSession for ScriptedSession {
    async fn exec(&self, command: &RemoteCommand) -> SshResult<ExecResult> {
        let Step::Exec(program, args, code, stdout) = self.next() else {
            panic!("unexpected exec of {}", command.program());
        };
        assert_eq!(command.program(), program);
        assert_eq!(command.args(), args);
        Ok(ExecResult::new(stdout.to_vec(), Vec::new(), code))
    }

    async fn write_file_atomic(&self, path: &RemotePath, contents: &[u8]) -> SshResult<()> {
        let (body, result) = match self.next() {
            Step::AtomicWrite(body) => (body, Ok(())),
            Step::AtomicWriteLostReply(body) => (body, Err(SshError::new("write reply lost"))),
            _ => panic!("unexpected atomic write"),
        };
        assert_eq!(path.as_str(), UNIT_PATH);
        assert_eq!(contents, body.as_bytes());
        self.files
            .lock()
            .unwrap()
            .insert(path.as_str().to_owned(), contents.to_vec());
        result
    }

    async fn exec_with_stdin(
        &self,
        command: &RemoteCommand,
        stdin: &[u8],
    ) -> SshResult<ExecResult> {
        assert_eq!(command.program(), "sudo");
        let args = command.args();
        match self.next() {
            Step::SudoWrite(password, body) => {
                assert_eq!(args.len(), 9);
                assert_eq!(&args[..5], ["-S", "--", "python3", "-I", "-c"]);
                assert_eq!(args[5], include_str!("../../privileged_unit_write.py"));
                assert_eq!(args[6], UNIT_PATH);
                let marker = &args[7];
                assert!(!marker.is_empty());
                assert_eq!(args[8], body.len().to_string());
                assert_eq!(stdin, format!("{password}\n{marker}\n{body}").as_bytes());
            }
            Step::SudoReload(password) => {
                assert_eq!(args, ["-S", "--", "systemctl", "daemon-reload"]);
                assert_eq!(stdin, format!("{password}\n").as_bytes());
            }
            _ => panic!("unexpected sudo operation"),
        }
        Ok(ExecResult::new(Vec::new(), Vec::new(), 0))
    }

    fn profile(&self) -> &ConnectionProfile {
        &self.profile
    }
    async fn read_file(&self, path: &RemotePath) -> SshResult<Vec<u8>> {
        match self.next() {
            Step::ReadOriginal => assert_eq!(path.as_str(), UNIT_PATH),
            Step::ReadBackup => assert_ne!(path.as_str(), UNIT_PATH),
            _ => panic!("unexpected file read"),
        }
        Ok(self.files.lock().unwrap()[path.as_str()].clone())
    }
    async fn write_file(&self, path: &RemotePath, contents: &[u8]) -> SshResult<()> {
        assert!(matches!(self.next(), Step::CreateBackup));
        let mut files = self.files.lock().unwrap();
        assert_eq!(contents, files[UNIT_PATH]);
        assert!(
            files
                .insert(path.as_str().to_owned(), contents.to_vec())
                .is_none()
        );
        Ok(())
    }
    async fn rename_file(&self, _: &RemotePath, _: &RemotePath) -> SshResult<()> {
        panic!("unexpected rename")
    }
    async fn remove_file(&self, _: &RemotePath) -> SshResult<()> {
        panic!("unexpected removal")
    }
    async fn path_is_file(&self, _: &RemotePath) -> SshResult<bool> {
        panic!("unexpected file probe")
    }
    async fn disconnect(self) -> SshResult<()> {
        panic!("unexpected disconnect")
    }
}

fn spec() -> UnitSpec {
    sample_spec(UnitConfigLayout::SingleFile(
        RemotePath::new("/config.json").unwrap(),
    ))
}

fn permission_probes(writable: bool) -> Vec<Step> {
    vec![
        Step::Exec("id", &["-u"], 0, b"1000\n"),
        Step::Exec(
            "test",
            &["-w", SYSTEMD_SYSTEM_DIR],
            i32::from(!writable),
            b"",
        ),
    ]
}

fn new_unit_probes() -> [Step; 2] {
    [
        Step::Exec("stat", &["-c", "%a", "/config.json"], 0, b"644\n"),
        Step::Exec("test", &["-f", UNIT_PATH], 1, b""),
    ]
}

async fn install(spec: &UnitSpec, password: Option<&str>, steps: Vec<Step>) -> UnitFileResult<()> {
    let session = ScriptedSession::new(steps);
    let options = InstallUnitOptions {
        sudo_password: password.map(str::to_owned),
    };
    let result = install_or_replace_unit(&session, spec, options).await;
    assert!(
        session.steps.lock().unwrap().is_empty(),
        "expected further SSH operations"
    );
    result
}

#[tokio::test]
async fn writable_directory_uses_direct_write_and_reload_even_with_password() {
    let spec = spec();
    let mut steps = permission_probes(true);
    steps.extend(new_unit_probes());
    steps.push(Step::AtomicWrite(render_unit(&spec).unwrap()));
    steps.push(Step::Exec("systemctl", &["daemon-reload"], 0, b""));
    install(&spec, Some("unused"), steps).await.unwrap();
}

#[tokio::test]
async fn missing_required_password_stops_before_preflight_and_backup() {
    let err = install(&spec(), None, permission_probes(false))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), UnitFileErrorKind::PermissionDenied);
}

async fn check_sudo_install(password: &'static str) {
    let spec = spec();
    let mut steps = permission_probes(false);
    steps.extend(new_unit_probes());
    steps.push(Step::SudoWrite(password, render_unit(&spec).unwrap()));
    steps.push(Step::SudoReload(password));
    install(&spec, Some(password), steps).await.unwrap();
}

#[tokio::test]
async fn supplied_password_reaches_both_sudo_commands_on_stdin() {
    check_sudo_install("test sudo input").await;
}

#[tokio::test]
async fn explicitly_empty_password_reaches_both_sudo_commands_on_stdin() {
    check_sudo_install("").await;
}

#[tokio::test]
async fn replacing_existing_unit_backs_up_before_write_and_restores_on_reload_failure() {
    let spec = spec();
    let err = check_replacement_rollback(
        &spec,
        [
            Step::AtomicWrite(render_unit(&spec).unwrap()),
            Step::Exec("systemctl", &["daemon-reload"], 1, b""),
        ],
    )
    .await;
    assert_eq!(err.kind(), UnitFileErrorKind::DaemonReloadFailed);
}

#[tokio::test]
async fn replacing_existing_unit_restores_on_write_failure_without_reloading() {
    let spec = spec();
    let err = check_replacement_rollback(
        &spec,
        [Step::AtomicWriteLostReply(render_unit(&spec).unwrap())],
    )
    .await;
    assert_eq!(err.kind(), UnitFileErrorKind::WriteFailed);
}

async fn check_replacement_rollback(
    spec: &UnitSpec,
    attempt: impl IntoIterator<Item = Step>,
) -> UnitFileError {
    let original = "[Unit]\nDescription=Original unit\n# local customization\n";
    let mut steps = permission_probes(true);
    steps.extend([
        Step::Exec("stat", &["-c", "%a", "/config.json"], 0, b"644\n"),
        Step::Exec("test", &["-f", UNIT_PATH], 0, b""),
        Step::ReadOriginal,
        Step::CreateBackup,
    ]);
    steps.extend(attempt);
    steps.extend([Step::ReadBackup, Step::AtomicWrite(original.to_owned())]);
    let session = ScriptedSession::new(steps);
    session
        .files
        .lock()
        .unwrap()
        .insert(UNIT_PATH.to_owned(), original.as_bytes().to_vec());

    let err = install_or_replace_unit(&session, spec, InstallUnitOptions::default())
        .await
        .unwrap_err();

    assert!(session.steps.lock().unwrap().is_empty());
    assert_eq!(
        session.files.lock().unwrap()[UNIT_PATH],
        original.as_bytes()
    );
    err
}
