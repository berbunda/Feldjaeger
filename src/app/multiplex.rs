//! Version-aware VLESS Multiplex presentation and explicit draft migrations.
use super::ApplicationService;
use crate::xray::config::{DECEMBER_RELEASE, MultiplexDraft};
use crate::xray::{OutboundSettingsDraft, OutboundTransport, XrayCoreVersion};

/// User choice when reviewing the old outbound mux.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MuxMigration {
    /// Apply the defaults from 26.11.9.
    FromNovember,
    /// Apply the earlier 8/128 defaults.
    FromEarlier,
    /// Keep the reviewed protocol settings and remove only the legacy key.
    RemoveLegacy,
}

/// Safe presentation of the effective pools and migration state.
pub struct MultiplexView {
    pub modern: bool,
    pub has_legacy: bool,
    pub removing: bool,
    pub has_new: bool,
    pub description: Result<String, String>,
}

impl ApplicationService {
    /// Select protocol-level Multiplex only when Discovery confirms support.
    pub fn protocol_multiplex_active(&self) -> bool {
        self.xray_core_version()
            .is_some_and(|v| v >= DECEMBER_RELEASE)
    }

    /// Show active limits for the current transport without writing inferred defaults.
    pub fn multiplex_view(&self) -> Option<MultiplexView> {
        let edit = self.outbound_editor_session()?;
        let OutboundSettingsDraft::Vless(v) = &edit.settings else {
            return None;
        };
        let stored = (!edit.is_add)
            .then(|| {
                self.loaded_config()
                    .editable()?
                    .sections()
                    .outbounds()
                    .get(edit.outbound_index)
            })
            .flatten();
        let has_legacy = stored.is_some_and(|row| row.value().get("mux").is_some())
            || edit.general.mux.as_ref().is_some_and(|m| !m.is_empty());
        Some(MultiplexView {
            modern: self.protocol_multiplex_active(),
            has_legacy,
            removing: v.remove_legacy_mux,
            has_new: v.multiplex != MultiplexDraft::default(),
            description: v.multiplex.description(
                edit.stream.transport == Some(OutboundTransport::Xdrive),
                v.reverse.is_some(),
            ),
        })
    }

    /// Work on a copy. Failed validation or preview must leave both drafts unchanged.
    pub fn stage_mux_migration(&mut self, choice: MuxMigration) -> Result<(), String> {
        let view = self.multiplex_view().ok_or("Select a VLESS outbound.")?;
        if !view.has_legacy || view.removing {
            return Err("No legacy mux to migrate.".into());
        }
        let before = self
            .outbound_editor_session()
            .ok_or("No outbound editor.")?
            .clone();
        let mux = before.general.mux.as_ref().ok_or("No mux draft.")?;
        let replacement = match choice {
            MuxMigration::RemoveLegacy => {
                if !view.modern {
                    return Err("Keep mux while the installed core still needs it.".into());
                }
                if mux.foreign.is_some() || !mux.extras.is_empty() {
                    return Err("Review unknown mux fields in Raw JSON before removal.".into());
                }
                None
            }
            source => {
                if view.has_new {
                    return Err(
                        "settings.multiplex already exists. Review it before removing legacy mux."
                            .into(),
                    );
                }
                let version = if source == MuxMigration::FromNovember {
                    XrayCoreVersion::new(26, 11, 9)
                } else {
                    XrayCoreVersion::new(26, 10, 31)
                };
                Some(MultiplexDraft::from_legacy(mux, version)?)
            }
        };
        let edit = self
            .outbound_editor_session_mut()
            .ok_or("No outbound editor.")?;
        let OutboundSettingsDraft::Vless(v) = &mut edit.settings else {
            return Err("Expected VLESS.".into());
        };
        if let Some(new) = replacement {
            if new == MultiplexDraft::default() && !view.modern {
                return Err("Disabled mux needs no new settings. Remove it after updating.".into());
            }
            v.multiplex = new;
        }
        v.remove_legacy_mux = view.modern;
        if let Err(e) = self.preview_outbound_shell_diff() {
            if let Some(edit) = self.outbound_editor_session_mut() {
                *edit = before;
            }
            return Err(e);
        }
        Ok(())
    }
}
