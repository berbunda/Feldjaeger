//! Debounced local key inspection for the connection draft.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use feldjaeger_ssh::{PrivateKeyInfo, SshResult, inspect_private_key};

#[derive(Default)]
pub(crate) struct KeyPreview {
    path: String,
    due: Option<Instant>,
    worker: Option<Receiver<SshResult<PrivateKeyInfo>>>,
    result: Option<SshResult<PrivateKeyInfo>>,
}

impl KeyPreview {
    pub(crate) fn poll(
        &mut self,
        path: &str,
        refresh: bool,
    ) -> Option<Result<&PrivateKeyInfo, &str>> {
        let path = path.trim();
        if refresh || path != self.path {
            // Dropping the previous receiver prevents late results from replacing a new selection.
            *self = Self {
                path: path.to_owned(),
                due: Some(Instant::now() + Duration::from_millis(300)),
                ..Default::default()
            };
        }
        if path.is_empty() {
            return None;
        }
        if self.due.is_some_and(|due| Instant::now() >= due) {
            self.due = None;
            let (tx, rx) = mpsc::channel();
            let file = std::path::PathBuf::from(path);
            if std::thread::Builder::new()
                .name("ssh-key-preview".into())
                .spawn(move || {
                    let _ = tx.send(inspect_private_key(&file));
                })
                .is_err()
            {
                self.result = Some(Err(feldjaeger_ssh::SshError::new(
                    "Cannot start key inspection",
                )));
            } else {
                self.worker = Some(rx);
            }
        }
        if let Some(rx) = &self.worker {
            self.result = Some(match rx.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => {
                    Err(feldjaeger_ssh::SshError::new("Key inspection stopped"))
                }
            });
            self.worker = None;
        }
        self.result
            .as_ref()
            .map(|result| result.as_ref().map_err(|error| error.message()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_result_cannot_replace_new_selection() {
        let (tx, rx) = mpsc::channel();
        let mut preview = KeyPreview {
            path: "old".into(),
            worker: Some(rx),
            ..Default::default()
        };
        assert!(preview.poll("new", false).is_none());
        assert!(tx.send(Err(feldjaeger_ssh::SshError::new("old"))).is_err());
    }

    #[test]
    fn changing_path_or_refreshing_clears_previous_result() {
        let mut preview = KeyPreview::default();
        for (path, refresh) in [("other", false), ("key", true), ("", false)] {
            preview.path = "key".into();
            preview.result = Some(Err(feldjaeger_ssh::SshError::new("old")));
            assert!(preview.poll(path, refresh).is_none());
            assert!(preview.result.is_none());
        }
    }
}
