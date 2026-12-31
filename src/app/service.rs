//! Application service facade for upper layers.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use feldjaeger_ssh::{HostKeyPolicy, RusshClient, RusshClientOptions, SshBackend, SshSession};
use tracing::{error, info, warn};

use crate::init::{ServiceName, ServiceState, SystemdManager};
use crate::netinfo::{
    AsnLookupResult, ScanCandidateRow, build_probe_tls_client_config, enumerate_cidr_hosts,
    lookup_target_asn,
};
use crate::remote::{ConfigBackup, RemoteAdmin};
use crate::storage::{
    AppConfig, ConfigManager, ConnectionDraft, ConnectionValidationErrors, HelpLanguage,
    StoredConnectionProfile, ThemeMode, UiConfig, WindowPosition, WindowSize,
};
use crate::xray::{DefaultConfigValidator, XrayManager};

use super::api_console::{ApiConsolePageModel, build_api_console_page_model};
use super::api_ops::{
    ApiCallOutcome, ApiCallRequest, run_api_call, stats_query_all_request, stats_sys_request,
};
use super::api_settings::{ApiSettingsPageModel, build_api_settings_page_model};
use super::api_settings_ops::{ApiSettingsMutationOutcome, run_update_api_settings};
use super::backup_ops::{
    BackupContentOutcome, BackupListOutcome, BackupRestoreOutcome, run_fetch_backup_content,
    run_list_backups, run_restore_backup,
};
use super::backups::{BackupsPageModel, build_backups_page_model};
use super::burst_observatory::{BurstObservatoryPageModel, build_burst_observatory_page_model};
use super::burst_observatory_settings_ops::{
    BurstObservatorySettingsMutationOutcome, run_update_burst_observatory_settings,
};
use super::confdir_files::{ConfdirFilesPageModel, build_confdir_files_page_model};
use super::connection_secrets::ConnectionSecrets;
use super::connection_test::{
    ConnectionTestOutcome, ConnectionTestState, build_connect_request, classify_ssh_error,
    run_connection_test, validate_for_connection_test,
};
use super::discovery::{DiscoveryOutcome, run_discovery};
use super::dns::{DnsPageModel, build_dns_page_model};
use super::dns_settings_ops::{DnsSettingsMutationOutcome, run_update_dns_settings};
use super::env_settings::{EnvSettingsPageModel, build_env_settings_page_model};
use super::env_settings_ops::{EnvSettingsMutationOutcome, run_update_env_settings};
use super::fakedns::{FakeDnsPageModel, build_fakedns_page_model};
use super::fakedns_settings_ops::{FakeDnsSettingsMutationOutcome, run_update_fakedns_settings};
use super::geodata::{
    GeoDataOperation, GeoDataOutcome, GeoDataPageModel, GeoDataUiState, build_geodata_page_model,
    hints_from_discovery, run_geodata_operation, user_facing_geodata_error,
};
use super::geodata_settings::{GeodataSettingsPageModel, build_geodata_settings_page_model};
use super::geodata_settings_ops::{GeodataSettingsMutationOutcome, run_update_geodata_settings};
use super::inbound_import::{ImportPreview, build_import_preview};
use super::inbound_ops::{
    InboundEditorSession, InboundMutationKind, InboundMutationOutcome, InboundMutationSuccess,
    InboundShellDrafts, InboundShellMutationKind, InboundShellMutationOutcome, Mldsa65Result,
    VlessEncResult, X25519Result, run_add_inbound, run_delete_inbound, run_duplicate_inbound,
    run_fetch_cert_pin, run_generate_mldsa65, run_generate_vlessenc, run_generate_x25519,
    run_replace_inbound_raw_json, run_update_inbound_general, run_update_inbound_shell,
    run_update_inbound_sniffing,
};
use super::inbounds::{
    InboundsPageModel, InboundsSort, InboundsSortColumn, LoadedConfigSnapshot,
    build_inbounds_page_model,
};
use super::log_settings::{LogSettingsPageModel, build_log_settings_page_model};
use super::log_settings_ops::{LogSettingsMutationOutcome, run_update_log_settings};
use super::metrics_console::{
    MetricsPageModel, MetricsScrapeSnapshot, build_metrics_page_model, resolve_metrics_listen,
};
use super::metrics_ops::{MetricsScrapeOutcome, run_metrics_scrape_op};
use super::metrics_settings::{MetricsSettingsPageModel, build_metrics_settings_page_model};
use super::metrics_settings_ops::{MetricsSettingsMutationOutcome, run_update_metrics_settings};
use super::observatory::{ObservatoryPageModel, build_observatory_page_model};
use super::observatory_settings_ops::{
    ObservatorySettingsMutationOutcome, run_update_observatory_settings,
};
use super::outbounds::{
    OutboundsPageModel, OutboundsSort, OutboundsSortColumn, build_outbounds_page_model,
};
use super::policy::{PolicyPageModel, PolicySort, PolicySortColumn, build_policy_page_model};
use super::policy_settings_ops::{PolicySettingsMutationOutcome, run_update_policy_settings};
use super::routing::{RoutingPageModel, RoutingSort, RoutingSortColumn, build_routing_page_model};
use super::routing_settings_ops::{RoutingSettingsMutationOutcome, run_update_routing_settings};
use super::service_control::{
    ServiceControlState, ServiceOperation, ServiceOperationOutcome, ServicePageModel,
    UnitApplyOutcome, UnitApplyRequest, build_service_page_model, run_service_operation,
    run_unit_apply, user_facing_service_error, user_facing_unit_error,
};
use super::stats_console::{
    StatsPageModel, StatsQuerySnapshot, StatsSysSnapshot, build_stats_page_model,
    record_stats_sample,
};
use super::stats_settings::{StatsSettingsPageModel, build_stats_settings_page_model};
use super::stats_settings_ops::{StatsSettingsMutationOutcome, run_update_stats_settings};
use super::status::{CurrentOperation, OperationProgress, SshStatus, StatusSnapshot, XrayStatus};
use super::target_lookup::{
    TargetLookupPageModel, TargetLookupSnapshot, TargetScanPageModel, TargetScanSnapshot,
    build_target_lookup_page_model, build_target_scan_page_model, candidate_prefix,
};
use super::target_scan_ops::{ScanEvent, run_target_scan};
use super::user_ops::{
    UserMutationKind, UserMutationOutcome, run_add_user, run_delete_user, run_update_user,
};
use super::users::{UsersPageModel, UsersSort, UsersSortColumn, build_users_page_model};
use super::version_settings::{VersionSettingsPageModel, build_version_settings_page_model};
use super::version_settings_ops::{VersionSettingsMutationOutcome, run_update_version_settings};
use super::warp::{
    WarpOperation, WarpOutcome, WarpOutcomePayload, WarpPageModel, WarpPendingConfirm, WarpUiState,
    WarpWorkerContext, build_warp_page_model, default_preferred_tag, run_warp_operation,
    user_facing_warp_error,
};
use super::xray_logs::{
    XrayLogsPageModel, XrayLogsRuntime, XrayLogsUiState, apply_xray_log_event,
    build_xray_logs_page_model, spawn_xray_log_follow, spawn_xray_log_probe, spawn_xray_log_read,
    xray_log_event_channel, xray_log_probe_channel,
};
use super::xray_management::{
    VersionCheckOutcome, XrayLifecycleOperation, XrayLifecycleOutcome, XrayLifecycleState,
    XrayManagementPageModel, build_xray_management_page_model, lifecycle_snapshot_from_discovery,
    run_version_check, run_xray_lifecycle, user_facing_installer_error,
};
use crate::xray::{
    AddInboundRequest, AddOutboundShellRequest, AddUserRequest, ApiSettings, AvailableVersions,
    BurstObservatorySettings, BurstObservatorySummary, CompatibilityWarning, DebugVars,
    DeleteInboundRequest, DeleteUserRequest, DialerProxyProblem, DiscoveryState, DnsSettings,
    DnsSummary, DuplicateInboundRequest, EditableXrayConfig, EnvSettings, FakeDnsSettings,
    FakeDnsSummary, GeodataSettings, InboundClientProtocol, InboundGeneral, InboundProtocolDraft,
    InboundRef, InboundSecurityDraft, InboundSecurityMode, InboundStreamDraft, InboundSummary,
    InstallChannel, LegacyDomainStrategyMigration, LogSettings, LoopbackRouting, MetricsSettings,
    ObservatorySettings, ObservatorySummary, OutboundGeneral, OutboundRef, OutboundSettingsDraft,
    OutboundStreamDraft, OutboundSummary, PolicySettings, PolicySummary, ProxySettingsMigration,
    RemoteCliError, RemoteCliErrorKind, RemoteCliResult, RoutingSettings, RoutingSummary,
    SniffingSettings, StatCounter, StatsSettings, StreamMethod, SysStats, UpdateApiSettingsRequest,
    UpdateBurstObservatorySettingsRequest, UpdateDnsSettingsRequest, UpdateEnvSettingsRequest,
    UpdateFakeDnsSettingsRequest, UpdateGeodataSettingsRequest, UpdateInboundGeneralRequest,
    UpdateInboundShellRequest, UpdateInboundSniffingRequest, UpdateLogSettingsRequest,
    UpdateMetricsSettingsRequest, UpdateObservatorySettingsRequest, UpdateOutboundShellRequest,
    UpdatePolicySettingsRequest, UpdateRoutingSettingsRequest, UpdateStatsSettingsRequest,
    UpdateUserRequest, UpdateVersionSettingsRequest, UserSummary, VersionSettings,
    VlessClientSummary, XrayCoreVersion, XrayInstaller, XrayLogLineLimit, XrayLogService,
    XrayLogSourceKind, add_inbound, apply_outbound_general, apply_outbound_settings,
    apply_outbound_stream, build_add_inbound_value, compose_inbound_shell, dialer_proxy_problem,
    inbound_warnings, is_shell_editable_protocol, loopback_routing, outbound_shell_blocker,
    outbound_warnings, parse_debug_vars_stdout, parse_inbound_general, parse_inbound_protocol,
    parse_inbound_security, parse_inbound_stream, parse_outbound_general, parse_outbound_settings,
    parse_outbound_stream, parse_sniffing_settings, parse_stats_query_stdout,
    parse_stats_sys_stdout, port_is_shell_editable, raw_port_display, update_api_settings,
    update_burst_observatory_settings, update_dns_settings, update_env_settings,
    update_fakedns_settings, update_geodata_settings, update_inbound_shell,
    update_metrics_settings, update_observatory_settings, update_policy_settings,
    update_routing_settings, update_stats_settings, update_version_settings,
    validate_api_settings_for_config, validate_burst_observatory_settings, validate_dns_settings,
    validate_env_settings, validate_fakedns_settings, validate_geodata_settings,
    validate_log_settings, validate_metrics_settings, validate_observatory_settings,
    validate_policy_settings, validate_routing_settings, validate_stats_settings,
    validate_version_settings, with_warning_suffix,
};

/// How long [`CurrentOperation::Message`] stays active (drives idle repaint);
/// the text itself remains visible as a sticky notification until dismissed.
const STATUS_MESSAGE_DURATION: Duration = Duration::from_secs(3);

/// Internal request payload for the user-mutation worker (VLESS + Trojan + Hysteria).
enum UserMutationRequest {
    Add(AddUserRequest),
    Update(UpdateUserRequest),
    Delete(DeleteUserRequest),
    /// Add Trojan client (IB-L1).
    AddTrojan {
        inbound_index: usize,
        email: String,
        password: crate::xray::SecretString,
        level: u32,
    },
    /// Update Trojan client (email + password draft).
    UpdateTrojan {
        inbound_index: usize,
        client_index: usize,
        email: String,
        password: crate::xray::SecretFieldDraft,
        level: u32,
        expected_fingerprint: Option<String>,
    },
    /// Add Hysteria user (Wave A).
    AddHysteria {
        inbound_index: usize,
        email: String,
        auth: crate::xray::SecretString,
        level: u32,
    },
    /// Update Hysteria user (email + auth draft).
    UpdateHysteria {
        inbound_index: usize,
        client_index: usize,
        email: String,
        auth: crate::xray::SecretFieldDraft,
        level: u32,
        expected_fingerprint: Option<String>,
    },
}

/// Internal request payload for inbound shell mutation worker.
enum InboundShellMutationRequest {
    General(UpdateInboundGeneralRequest),
    Sniffing(UpdateInboundSniffingRequest),
}

/// Result of [`ApplicationService::inbound_editor_warnings`] keyed by what it was computed from:
/// the editor session and the on-disk inbound it edits (`None` for Add). Recomputed only when
/// either changes — composing the draft clones the inbound and reruns every `apply_*`.
struct InboundWarningsCache {
    session: InboundEditorSession,
    base: Option<serde_json::Value>,
    /// Installed core the warnings were computed for (re-discovery can change it).
    core: Option<XrayCoreVersion>,
    warnings: Vec<CompatibilityWarning>,
}

/// Wire protocol of an editor session (Add sessions have no `inbound_ref`).
fn session_client_protocol(session: &InboundEditorSession) -> InboundClientProtocol {
    if let Some(inbound_ref) = &session.inbound_ref {
        return inbound_ref.protocol;
    }
    match &session.protocol {
        InboundProtocolDraft::Vless { .. } => InboundClientProtocol::Vless,
        InboundProtocolDraft::Trojan { .. } => InboundClientProtocol::Trojan,
        InboundProtocolDraft::Hysteria { .. } => InboundClientProtocol::Hysteria,
        InboundProtocolDraft::Tunnel { .. } => InboundClientProtocol::Tunnel,
        InboundProtocolDraft::Tun { .. } => InboundClientProtocol::Tun,
    }
}

/// The Add request an Add session would submit.
fn add_request_from_session(session: &InboundEditorSession) -> AddInboundRequest {
    AddInboundRequest {
        protocol: session_client_protocol(session),
        general: session.general.clone(),
        protocol_draft: session.protocol.clone(),
        stream: session.stream.clone(),
        sniffing: session.sniffing.clone(),
        security: session.security.clone(),
        preferred_source_file: None,
    }
}

/// The inbound JSON a Save (`base` = on-disk inbound) or Add (`base` = `None`) of `session` would
/// write, without the Save gates. `None` while the draft doesn't compose.
fn compose_session_inbound(
    session: &InboundEditorSession,
    base: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    if session.is_add {
        return build_add_inbound_value(&add_request_from_session(session)).ok();
    }
    let mut inbound = base?.clone();
    compose_inbound_shell(
        &mut inbound,
        session_client_protocol(session),
        &session.general,
        &session.protocol,
        &session.stream,
        session.security.as_ref(),
        &session.sniffing,
    )
    .ok()?;
    Some(inbound)
}

/// The FinalMask a client of an inbound needs (Roadmap §2.6 stage 6.1), ready for the Share menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientShareFinalMask {
    /// The client's `streamSettings.finalmask` as indented JSON — what "Copy client finalmask
    /// JSON" copies. Holds mask passwords: never log it.
    pub json: String,
    /// Types of the mirrored layers, in chain order.
    pub layer_types: Vec<String>,
    /// What the client still has to add or check.
    pub notes: Vec<String>,
    /// Whether the share URI carries it as `fm` (VLESS / Trojan); hy2 links do not.
    pub in_share_uri: bool,
}

/// Top-level application service exposed to the GUI.
///
/// Hides SSH, init-system, Xray, and config-file wiring from presentation code.
/// Owns Status Bar state, local UI preferences, and the connection profile draft.
/// The GUI never touches `config.json` or SSH directly.
pub struct ApplicationService {
    remote: RemoteAdmin,
    xray: XrayManager,
    init: SystemdManager,
    validator: DefaultConfigValidator,
    config: ConfigManager,
    ssh_client: RusshClient,
    connection_draft: ConnectionDraft,
    connection_secrets: ConnectionSecrets,
    key_preview: super::key_preview::KeyPreview,
    connection_errors: ConnectionValidationErrors,
    connection_test: ConnectionTestState,
    connection_test_rx: Option<Receiver<ConnectionTestOutcome>>,
    discovery: DiscoveryState,
    discovery_rx: Option<Receiver<DiscoveryOutcome>>,
    loaded_config: LoadedConfigSnapshot,
    inbounds_sort: InboundsSort,
    outbounds_sort: OutboundsSort,
    outbounds_status_announced: bool,
    dns_status_announced: bool,
    fakedns_status_announced: bool,
    observatory_status_announced: bool,
    burst_observatory_status_announced: bool,
    routing_sort: RoutingSort,
    routing_status_announced: bool,
    policy_sort: PolicySort,
    policy_status_announced: bool,
    selected_users_inbound_index: Option<usize>,
    users_sort: UsersSort,
    user_mutation_rx: Option<Receiver<UserMutationOutcome>>,
    inbound_shell_drafts: Option<InboundShellDrafts>,
    inbound_shell_rx: Option<Receiver<InboundShellMutationOutcome>>,
    /// IB-L1 unified editor session (Shell Save / Add / Keygen).
    inbound_editor_session: Option<InboundEditorSession>,
    /// Non-blocking warnings for the editor draft (Roadmap §2.6 stage 0.3).
    inbound_warnings_cache: Option<InboundWarningsCache>,
    /// Reality PublicKey / vlessenc client encryption retained for Share URI.
    share_materials: super::share_material::ShareMaterialStore,
    /// In-flight unified inbound mutation (Shell / Add / GenerateX25519).
    inbound_mutation_rx: Option<Receiver<InboundMutationOutcome>>,
    /// In-flight outbound mutation (Add / Update / Delete).
    outbound_mutation_rx: Option<Receiver<super::outbound_ops::OutboundMutationOutcome>>,
    /// Outbound Shell editor session (Freedom only today; Roadmap §2.4:94).
    outbound_editor_session: Option<super::outbound_ops::OutboundEditorSession>,
    /// In-flight confdir-file mutation (Add / Remove; Roadmap §2.5:107).
    confdir_file_mutation_rx: Option<Receiver<super::confdir_ops::ConfdirFileMutationOutcome>>,
    // ─── Backups / Rollback (Roadmap §3:127) ─────────────────────────────────
    /// Read-only, best-effort background fetch — mirrors `unit_probe_rx`/`unit_file_diff_rx`
    /// (§3:126): no `CurrentOperation`, not counted in `is_any_remote_busy`.
    backup_list_rx: Option<Receiver<super::backup_ops::BackupListOutcome>>,
    /// Original file path the last `start_list_backups` was requested for.
    backup_list_target: Option<String>,
    /// Listing result for `backup_list_target`, once the fetch completes.
    backup_list_result: Option<Result<Vec<ConfigBackup>, String>>,
    /// Read-only, best-effort background fetch (pre-restore diff preview), same contract as
    /// `backup_list_rx`.
    backup_content_rx: Option<Receiver<super::backup_ops::BackupContentOutcome>>,
    /// Backup path the last `start_fetch_backup_content` was requested for.
    backup_content_target: Option<String>,
    /// Fetch result for `backup_content_target`, once it completes.
    backup_content_result: Option<Result<Vec<u8>, String>>,
    /// In-flight backup restore (a real mutation — has a `CurrentOperation` and counts toward
    /// `is_any_remote_busy`, unlike the two read-only fetches above).
    backup_restore_rx: Option<Receiver<super::backup_ops::BackupRestoreOutcome>>,
    // ─── API Console (Roadmap §3:128 — live `xray api` operations) ──────────
    /// Read-only, best-effort background call (list/info/count) — mirrors `backup_list_rx`: no
    /// `CurrentOperation`, not counted in `is_any_remote_busy`. Only one read is ever in flight.
    api_read_rx: Option<Receiver<ApiCallOutcome>>,
    /// Identity of the read in flight / last completed (subcommand + args, not the display
    /// label — two different calls, e.g. inbound users for two different tags, can share a
    /// label but must not share a cached result).
    api_read_key: Option<String>,
    /// Result of the last completed read, keyed by `api_read_key`.
    api_read_result: Option<(String, RemoteCliResult<String>)>,
    /// In-flight live mutation (Add/Remove inbound/outbound/user/rule, balancer override, source
    /// IP block, restart logger) — a real operation: has `CurrentOperation::ManagingLiveApi` and
    /// counts toward `is_any_remote_busy`, unlike the read-only channel above.
    api_mutation_rx: Option<Receiver<ApiCallOutcome>>,
    /// Label + result of the last completed mutation, shown until the next one starts.
    api_mutation_result: Option<(String, RemoteCliResult<String>)>,
    // ─── Stats (Roadmap §3:129 — `statsquery`/`statssys` live read + charts) ────
    // Two dedicated read channels, not the generic `api_read_*` slot above: the Stats page has
    // two independently-triggerable reads (counters, sys stats) that must both stay cached at
    // once, unlike the API Console's single-slot cache where only one subcommand's result is
    // ever shown on screen at a time.
    /// Read-only, best-effort background call for `statsquery` — same no-`CurrentOperation`
    /// contract as `api_read_rx`.
    stats_query_rx: Option<Receiver<ApiCallOutcome>>,
    /// Parsed result of the last completed `statsquery` call.
    stats_query_result: Option<RemoteCliResult<Vec<StatCounter>>>,
    /// Per-counter sample history (Instant, value), oldest first — accumulated across every
    /// successful `statsquery` response this session (Roadmap §3:129 — "charts").
    stats_history: HashMap<String, VecDeque<(Instant, i64)>>,
    /// Read-only, best-effort background call for `statssys`.
    stats_sys_rx: Option<Receiver<ApiCallOutcome>>,
    /// Parsed result of the last completed `statssys` call.
    stats_sys_result: Option<RemoteCliResult<SysStats>>,
    // ─── Metrics (Roadmap §3:130 — `metrics` HTTP endpoint scrape + dashboard) ────
    /// Read-only, best-effort background scrape of `/debug/vars` — same no-`CurrentOperation`
    /// contract as `stats_query_rx`, on its own channel (a different transport, a different
    /// section's precondition — `metrics.listen`, not `api.listen`).
    metrics_scrape_rx: Option<Receiver<MetricsScrapeOutcome>>,
    /// Parsed result of the last completed scrape.
    metrics_scrape_result: Option<RemoteCliResult<DebugVars>>,
    /// Per-counter sample history, separate from `stats_history` (different transport — kept
    /// apart so refreshing one page never perturbs the other's charts).
    metrics_history: HashMap<String, VecDeque<(Instant, i64)>>,
    // ─── Target Lookup (Roadmap §3:131 — SNI/Dest/host search by ASN) ────
    // No SSH precondition, no `CurrentOperation`: this never touches the managed host or the SSH
    // session, so it's not gated by `is_any_remote_busy` and can run at any connection state.
    /// `true` while a lookup is in flight.
    target_lookup_rx: Option<Receiver<Result<AsnLookupResult, String>>>,
    /// Host the in-flight or last-completed lookup was started for.
    target_lookup_host: Option<String>,
    /// Result of the last completed lookup, for `target_lookup_host`.
    target_lookup_result: Option<Result<AsnLookupResult, String>>,
    // ─── AS-range REALITY candidate scan (Roadmap §3:131 follow-up) ────
    // Also no SSH precondition/`CurrentOperation` — runs entirely locally (`netinfo`, `std::net`
    // + `rustls`), same rationale as Target Lookup above.
    /// `true` while a scan is in flight.
    target_scan_rx: Option<Receiver<ScanEvent>>,
    /// Set for an in-flight scan; `stop_target_scan` flips it to request early termination.
    target_scan_cancel: Option<Arc<AtomicBool>>,
    /// Valid candidates found so far in the current/last run.
    target_scan_rows: Vec<ScanCandidateRow>,
    /// How many addresses have been checked so far in the current/last run.
    target_scan_checked: usize,
    /// How many addresses this run actually checks (`min(prefix_total, address_limit)`, or
    /// `prefix_total` when no limit was given).
    target_scan_capped_total: usize,
    /// True host count in `target_scan_prefix`, before capping.
    target_scan_prefix_total: Option<usize>,
    /// The prefix the current/last run targeted.
    target_scan_prefix: Option<String>,
    log_settings_draft: Option<LogSettings>,
    log_settings_error: Option<String>,
    log_settings_saved_flash: bool,
    log_settings_rx: Option<Receiver<LogSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); stale until re-clicked, cleared
    /// on begin/cancel edit and after a successful save.
    log_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── API Settings (Roadmap §2.1:54 — the `api` top-level object editor; distinct
    // from the API Console's live `xray api` gRPC calls, §3:128) ─────────────
    api_settings_draft: Option<ApiSettings>,
    api_settings_error: Option<String>,
    api_settings_saved_flash: bool,
    api_settings_rx: Option<Receiver<ApiSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); cleared on begin/cancel edit and
    /// after a successful save — mirrors `log_settings_diff_preview`.
    api_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── DNS Settings (Roadmap §2.1:46 — the `dns` top-level object editor) ──
    dns_settings_draft: Option<DnsSettings>,
    dns_settings_error: Option<String>,
    dns_settings_saved_flash: bool,
    dns_settings_rx: Option<Receiver<DnsSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `api_settings_diff_preview`.
    dns_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── FakeDNS Settings (Roadmap §2.1:47 — the `fakedns` top-level value editor) ──
    fakedns_settings_draft: Option<FakeDnsSettings>,
    fakedns_settings_error: Option<String>,
    fakedns_settings_saved_flash: bool,
    fakedns_settings_rx: Option<Receiver<FakeDnsSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `dns_settings_diff_preview`.
    fakedns_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Routing Settings (Roadmap §2.1:48 — the `routing` top-level object editor) ──
    routing_settings_draft: Option<RoutingSettings>,
    routing_settings_error: Option<String>,
    routing_settings_saved_flash: bool,
    routing_settings_rx: Option<Receiver<RoutingSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `fakedns_settings_diff_preview`.
    routing_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Policy Settings (Roadmap §2.1:49 — the `policy` top-level object editor) ──
    policy_settings_draft: Option<PolicySettings>,
    policy_settings_error: Option<String>,
    policy_settings_saved_flash: bool,
    policy_settings_rx: Option<Receiver<PolicySettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `routing_settings_diff_preview`.
    policy_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Observatory Settings (Roadmap §2.1:50 — the `observatory` top-level object editor) ──
    observatory_settings_draft: Option<ObservatorySettings>,
    observatory_settings_error: Option<String>,
    observatory_settings_saved_flash: bool,
    observatory_settings_rx: Option<Receiver<ObservatorySettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `policy_settings_diff_preview`.
    observatory_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Burst Observatory Settings (Roadmap §2.1:51 — the `burstObservatory` top-level object editor) ──
    burst_observatory_settings_draft: Option<BurstObservatorySettings>,
    burst_observatory_settings_error: Option<String>,
    burst_observatory_settings_saved_flash: bool,
    burst_observatory_settings_rx: Option<Receiver<BurstObservatorySettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `observatory_settings_diff_preview`.
    burst_observatory_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Stats Settings (Roadmap §2.1:52 — the `stats` top-level object editor) ──
    stats_settings_draft: Option<StatsSettings>,
    stats_settings_error: Option<String>,
    stats_settings_saved_flash: bool,
    stats_settings_rx: Option<Receiver<StatsSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `burst_observatory_settings_diff_preview`.
    stats_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Metrics Settings (Roadmap §2.1:53 — the `metrics` top-level object editor) ──
    metrics_settings_draft: Option<MetricsSettings>,
    metrics_settings_error: Option<String>,
    metrics_settings_saved_flash: bool,
    metrics_settings_rx: Option<Receiver<MetricsSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `stats_settings_diff_preview`.
    metrics_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Env Settings (Roadmap §2.1:55 — the `env` top-level object editor) ──
    env_settings_draft: Option<EnvSettings>,
    env_settings_error: Option<String>,
    env_settings_saved_flash: bool,
    env_settings_rx: Option<Receiver<EnvSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `metrics_settings_diff_preview`.
    env_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── Version Settings (Roadmap §2.1:56 — the `version` top-level object editor) ──
    version_settings_draft: Option<VersionSettings>,
    version_settings_error: Option<String>,
    version_settings_saved_flash: bool,
    version_settings_rx: Option<Receiver<VersionSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `env_settings_diff_preview`.
    version_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    // ─── GeoData Settings (Roadmap §2.1:57 — the `geodata` top-level object editor) ──
    geodata_settings_draft: Option<GeodataSettings>,
    geodata_settings_error: Option<String>,
    geodata_settings_saved_flash: bool,
    geodata_settings_rx: Option<Receiver<GeodataSettingsMutationOutcome>>,
    /// Last redacted structural diff preview (Roadmap §3:126); mirrors `version_settings_diff_preview`.
    geodata_settings_diff_preview: Option<Vec<crate::xray::JsonDiffEntry>>,
    service_control: ServiceControlState,
    service_control_rx: Option<Receiver<ServiceOperationOutcome>>,
    service_state: Option<ServiceState>,
    unit_host_probe: Option<crate::init::UnitHostProbe>,
    unit_probe_rx: Option<Receiver<crate::init::UnitHostProbe>>,
    unit_apply_rx: Option<Receiver<UnitApplyOutcome>>,
    unit_apply_busy: bool,
    unit_apply_needs_restart_prompt: bool,
    /// Current remote unit file body fetched for the Edit-unit before/after diff (Roadmap
    /// §3:126); `Ok(None)` means no unit file exists yet (nothing to diff against).
    unit_file_diff_result: Option<Result<Option<String>, String>>,
    unit_file_diff_rx: Option<Receiver<Result<Option<String>, String>>>,
    xray_lifecycle: XrayLifecycleState,
    xray_lifecycle_rx: Option<Receiver<XrayLifecycleOutcome>>,
    install_channel: InstallChannel,
    available_versions: AvailableVersions,
    version_check_rx: Option<Receiver<VersionCheckOutcome>>,
    version_check_busy: bool,
    geodata_summary: Option<crate::xray::GeoDataSummary>,
    geodata_ui: GeoDataUiState,
    // Kept out of Debug, persisted settings and cloned page models.
    geodata_sudo: Option<(ConnectionDraft, String)>,
    geodata_rx: Option<Receiver<GeoDataOutcome>>,
    warp_summary: Option<crate::xray::WarpSummary>,
    warp_ui: WarpUiState,
    warp_rx: Option<Receiver<WarpOutcome>>,
    warp_generation: u64,
    warp_preferred_tag: String,
    warp_pending_confirm: Option<WarpPendingConfirm>,
    warp_proposed: Option<crate::xray::WarpProposedChange>,
    warp_routing_notice: Option<String>,
    warp_ownership: Option<crate::xray::WarpOwnershipRecord>,
    xray_logs: XrayLogsRuntime,
    operation: CurrentOperation,
    status_message_until: Option<Instant>,
    status_notification: Option<String>,
    ssh_status: SshStatus,
    xray_status: XrayStatus,
}

impl std::fmt::Debug for ApplicationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationService")
            .field("remote", &self.remote)
            .field("xray", &self.xray)
            .field("init", &self.init)
            .field("validator", &self.validator)
            .field("config", &self.config)
            .field("ssh_client", &self.ssh_client)
            .field("connection_draft", &self.connection_draft)
            .field("connection_secrets", &self.connection_secrets)
            .field("connection_errors", &self.connection_errors)
            .field("connection_test", &self.connection_test)
            .field(
                "connection_test_rx",
                &self.connection_test_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field("discovery", &self.discovery)
            .field(
                "discovery_rx",
                &self.discovery_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field("loaded_config", &self.loaded_config)
            .field("inbounds_sort", &self.inbounds_sort)
            .field("outbounds_sort", &self.outbounds_sort)
            .field(
                "outbounds_status_announced",
                &self.outbounds_status_announced,
            )
            .field("dns_status_announced", &self.dns_status_announced)
            .field("fakedns_status_announced", &self.fakedns_status_announced)
            .field(
                "observatory_status_announced",
                &self.observatory_status_announced,
            )
            .field(
                "burst_observatory_status_announced",
                &self.burst_observatory_status_announced,
            )
            .field("routing_sort", &self.routing_sort)
            .field("routing_status_announced", &self.routing_status_announced)
            .field("policy_sort", &self.policy_sort)
            .field("policy_status_announced", &self.policy_status_announced)
            .field(
                "selected_users_inbound_index",
                &self.selected_users_inbound_index,
            )
            .field("users_sort", &self.users_sort)
            .field(
                "user_mutation_rx",
                &self.user_mutation_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field(
                "inbound_shell_drafts",
                &self
                    .inbound_shell_drafts
                    .as_ref()
                    .map(|d| format!("Some(inbound={})", d.inbound_index)),
            )
            .field(
                "inbound_shell_rx",
                &self.inbound_shell_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field(
                "inbound_editor_session",
                &self.inbound_editor_session.as_ref().map(|s| {
                    if s.is_add {
                        "Some(Add)".to_owned()
                    } else {
                        format!("Some(Edit inbound={})", s.inbound_index)
                    }
                }),
            )
            .field(
                "inbound_mutation_rx",
                &self.inbound_mutation_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field(
                "outbound_mutation_rx",
                &self.outbound_mutation_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field(
                "confdir_file_mutation_rx",
                &self
                    .confdir_file_mutation_rx
                    .as_ref()
                    .map(|_| "Some(Receiver)"),
            )
            .field(
                "log_settings_draft",
                &self
                    .log_settings_draft
                    .as_ref()
                    .map(|_| "Some(LogSettings)"),
            )
            .field("log_settings_error", &self.log_settings_error)
            .field("log_settings_saved_flash", &self.log_settings_saved_flash)
            .field(
                "log_settings_rx",
                &self.log_settings_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field("service_control", &self.service_control)
            .field(
                "service_control_rx",
                &self.service_control_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field("service_state", &self.service_state)
            .field("xray_lifecycle", &self.xray_lifecycle)
            .field(
                "xray_lifecycle_rx",
                &self.xray_lifecycle_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field("install_channel", &self.install_channel)
            .field("available_versions", &self.available_versions)
            .field(
                "version_check_rx",
                &self.version_check_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field("version_check_busy", &self.version_check_busy)
            .field("geodata_summary", &self.geodata_summary)
            .field("geodata_ui", &self.geodata_ui)
            .field(
                "geodata_rx",
                &self.geodata_rx.as_ref().map(|_| "Some(Receiver)"),
            )
            .field("warp_summary", &self.warp_summary)
            .field("warp_ui", &self.warp_ui)
            .field("warp_rx", &self.warp_rx.as_ref().map(|_| "Some(Receiver)"))
            .field("warp_generation", &self.warp_generation)
            .field("warp_preferred_tag", &self.warp_preferred_tag)
            .field("warp_pending_confirm", &self.warp_pending_confirm)
            .field("warp_proposed", &self.warp_proposed)
            .field("warp_routing_notice", &self.warp_routing_notice)
            .field("warp_ownership", &self.warp_ownership)
            .field("xray_logs_selected", &self.xray_logs.selected)
            .field("xray_logs_ui", &self.xray_logs.ui_state)
            .field("operation", &self.operation)
            .field("status_message_until", &self.status_message_until)
            .field("status_notification", &self.status_notification)
            .field("ssh_status", &self.ssh_status)
            .field("xray_status", &self.xray_status)
            .finish()
    }
}

/// Review token for a single endpoint conversion. Never contains the raw outbound.
#[derive(Clone)]
pub struct EndpointMigrationPreview {
    index: usize,
    fingerprint: String,
    /// Nested setting removed on confirmation or the Blackhole protocol conversion.
    pub key: &'static str,
    /// Changes to the original source file, with secrets masked.
    pub entries: Vec<crate::xray::JsonDiffEntry>,
}

impl ApplicationService {
    /// Creates a new application service with default MVP components.
    ///
    /// Loads `config.json` through [`ConfigManager`]. On load failure the
    /// service continues with in-memory defaults and logs the problem.
    ///
    /// The SSH client uses [`HostKeyPolicy::KnownHostsFile`] (never `AcceptAny`)
    /// and a 10-second connect timeout.
    pub fn new() -> Self {
        let config = match ConfigManager::load() {
            Ok(manager) => manager,
            Err(error) => {
                warn!(
                    target: "config",
                    error = %crate::logging::redact::sanitize_detail(&error.to_string()),
                    "failed to load application config; using defaults"
                );
                let path = ConfigManager::default_config_path().unwrap_or_else(|_| {
                    std::env::temp_dir().join("feldjaeger-fallback-config.json")
                });
                ConfigManager::with_defaults(path)
            }
        };

        let connection_draft = ConnectionDraft::from_stored(&config.config().connection);
        let ssh_client = RusshClient::with_options(RusshClientOptions {
            host_key_policy: HostKeyPolicy::KnownHostsFile(
                HostKeyPolicy::default_known_hosts_path(),
            ),
            connect_timeout: Duration::from_secs(10),
        });

        Self {
            remote: RemoteAdmin::new(),
            xray: XrayManager::new("xray"),
            init: SystemdManager::new(),
            validator: DefaultConfigValidator::new(),
            config,
            ssh_client,
            connection_draft,
            connection_secrets: ConnectionSecrets::new(),
            key_preview: Default::default(),
            connection_errors: ConnectionValidationErrors::default(),
            connection_test: ConnectionTestState::Idle,
            connection_test_rx: None,
            discovery: DiscoveryState::Idle,
            discovery_rx: None,
            loaded_config: LoadedConfigSnapshot::None,
            backup_list_rx: None,
            backup_list_target: None,
            backup_list_result: None,
            backup_content_rx: None,
            backup_content_target: None,
            backup_content_result: None,
            backup_restore_rx: None,
            api_read_rx: None,
            api_read_key: None,
            api_read_result: None,
            api_mutation_rx: None,
            api_mutation_result: None,
            stats_query_rx: None,
            stats_query_result: None,
            stats_history: HashMap::new(),
            stats_sys_rx: None,
            stats_sys_result: None,
            metrics_scrape_rx: None,
            metrics_scrape_result: None,
            metrics_history: HashMap::new(),
            target_lookup_rx: None,
            target_lookup_host: None,
            target_lookup_result: None,
            target_scan_rx: None,
            target_scan_cancel: None,
            target_scan_rows: Vec::new(),
            target_scan_checked: 0,
            target_scan_capped_total: 0,
            target_scan_prefix_total: None,
            target_scan_prefix: None,
            inbounds_sort: InboundsSort::by_index(),
            outbounds_sort: OutboundsSort::by_index(),
            outbounds_status_announced: false,
            dns_status_announced: false,
            fakedns_status_announced: false,
            observatory_status_announced: false,
            burst_observatory_status_announced: false,
            routing_sort: RoutingSort::by_index(),
            routing_status_announced: false,
            policy_sort: PolicySort::by_level(),
            policy_status_announced: false,
            selected_users_inbound_index: None,
            users_sort: UsersSort::by_index(),
            user_mutation_rx: None,
            inbound_shell_drafts: None,
            inbound_shell_rx: None,
            inbound_editor_session: None,
            inbound_warnings_cache: None,
            share_materials: super::share_material::ShareMaterialStore::new(),
            inbound_mutation_rx: None,
            outbound_mutation_rx: None,
            outbound_editor_session: None,
            confdir_file_mutation_rx: None,
            log_settings_draft: None,
            log_settings_error: None,
            log_settings_saved_flash: false,
            log_settings_rx: None,
            log_settings_diff_preview: None,
            api_settings_draft: None,
            api_settings_error: None,
            api_settings_saved_flash: false,
            api_settings_rx: None,
            api_settings_diff_preview: None,
            dns_settings_draft: None,
            dns_settings_error: None,
            dns_settings_saved_flash: false,
            dns_settings_rx: None,
            dns_settings_diff_preview: None,
            fakedns_settings_draft: None,
            fakedns_settings_error: None,
            fakedns_settings_saved_flash: false,
            fakedns_settings_rx: None,
            fakedns_settings_diff_preview: None,
            routing_settings_draft: None,
            routing_settings_error: None,
            routing_settings_saved_flash: false,
            routing_settings_rx: None,
            routing_settings_diff_preview: None,
            policy_settings_draft: None,
            policy_settings_error: None,
            policy_settings_saved_flash: false,
            policy_settings_rx: None,
            policy_settings_diff_preview: None,
            observatory_settings_draft: None,
            observatory_settings_error: None,
            observatory_settings_saved_flash: false,
            observatory_settings_rx: None,
            observatory_settings_diff_preview: None,
            burst_observatory_settings_draft: None,
            burst_observatory_settings_error: None,
            burst_observatory_settings_saved_flash: false,
            burst_observatory_settings_rx: None,
            burst_observatory_settings_diff_preview: None,
            stats_settings_draft: None,
            stats_settings_error: None,
            stats_settings_saved_flash: false,
            stats_settings_rx: None,
            stats_settings_diff_preview: None,
            metrics_settings_draft: None,
            metrics_settings_error: None,
            metrics_settings_saved_flash: false,
            metrics_settings_rx: None,
            metrics_settings_diff_preview: None,
            env_settings_draft: None,
            env_settings_error: None,
            env_settings_saved_flash: false,
            env_settings_rx: None,
            env_settings_diff_preview: None,
            version_settings_draft: None,
            version_settings_error: None,
            version_settings_saved_flash: false,
            version_settings_rx: None,
            version_settings_diff_preview: None,
            geodata_settings_draft: None,
            geodata_settings_error: None,
            geodata_settings_saved_flash: false,
            geodata_settings_rx: None,
            geodata_settings_diff_preview: None,
            service_control: ServiceControlState::Idle,
            service_control_rx: None,
            service_state: None,
            unit_host_probe: None,
            unit_probe_rx: None,
            unit_apply_rx: None,
            unit_apply_busy: false,
            unit_apply_needs_restart_prompt: false,
            unit_file_diff_result: None,
            unit_file_diff_rx: None,
            xray_lifecycle: XrayLifecycleState::Idle,
            xray_lifecycle_rx: None,
            install_channel: InstallChannel::Stable,
            available_versions: AvailableVersions::default(),
            version_check_rx: None,
            version_check_busy: false,
            geodata_summary: None,
            geodata_ui: GeoDataUiState::Idle,
            geodata_sudo: None,
            geodata_rx: None,
            warp_summary: None,
            warp_ui: WarpUiState::Idle,
            warp_rx: None,
            warp_generation: 0,
            warp_preferred_tag: default_preferred_tag(),
            warp_pending_confirm: None,
            warp_proposed: None,
            warp_routing_notice: None,
            warp_ownership: None,
            xray_logs: XrayLogsRuntime::default(),
            operation: CurrentOperation::Ready,
            status_message_until: None,
            status_notification: None,
            ssh_status: SshStatus::Disconnected,
            xray_status: XrayStatus::unknown(),
        }
    }

    /// Returns the remote administration facade.
    pub fn remote(&self) -> &RemoteAdmin {
        &self.remote
    }

    /// Hint for post-write `xray run -test` from the last successful discovery.
    fn config_validate_hint(&self) -> super::config_write::RemoteConfigValidateHint {
        match &self.discovery {
            DiscoveryState::Succeeded(installation) => {
                let mut hint = super::config_write::RemoteConfigValidateHint::from_installation(
                    installation.binary_path.as_ref(),
                    &installation.config_source,
                );
                hint.core = self.xray_core_version();
                if matches!(
                    installation.config_source,
                    crate::xray::ConfigSource::ConfigDirectory(_)
                ) && installation
                    .exec_start
                    .as_deref()
                    .is_some_and(|s| s.contains("-format"))
                {
                    hint.config_source = crate::xray::ConfigSource::Unknown;
                }
                hint
            }
            _ => super::config_write::RemoteConfigValidateHint::skip(),
        }
    }

    /// Returns the Xray manager.
    pub fn xray(&self) -> &XrayManager {
        &self.xray
    }

    /// Returns the init-system manager.
    pub fn init(&self) -> &SystemdManager {
        &self.init
    }

    /// Returns the configuration validator.
    pub fn validator(&self) -> &DefaultConfigValidator {
        &self.validator
    }

    /// Returns the loaded application configuration.
    pub fn app_config(&self) -> &AppConfig {
        self.config.config()
    }

    /// Returns UI preferences from the application configuration.
    pub fn ui_config(&self) -> &UiConfig {
        &self.config.config().ui
    }

    /// Returns the last saved non-secret connection profile.
    pub fn saved_connection_profile(&self) -> &StoredConnectionProfile {
        &self.config.config().connection
    }

    /// Returns the editable connection draft (non-secret fields).
    pub fn connection_draft(&self) -> &ConnectionDraft {
        &self.connection_draft
    }

    /// Returns a mutable connection draft for UI binding.
    pub fn connection_draft_mut(&mut self) -> &mut ConnectionDraft {
        &mut self.connection_draft
    }

    /// Polls local key metadata. No result while the file is being inspected.
    pub fn private_key_preview(
        &mut self,
        refresh: bool,
    ) -> Option<Result<&feldjaeger_ssh::PrivateKeyInfo, &str>> {
        self.key_preview
            .poll(&self.connection_draft.private_key_path, refresh)
    }

    /// Returns in-memory connection secrets (never persisted).
    pub fn connection_secrets(&self) -> &ConnectionSecrets {
        &self.connection_secrets
    }

    /// Returns mutable connection secrets for UI binding.
    pub fn connection_secrets_mut(&mut self) -> &mut ConnectionSecrets {
        &mut self.connection_secrets
    }

    /// Returns the latest connection form validation errors.
    pub fn connection_errors(&self) -> &ConnectionValidationErrors {
        &self.connection_errors
    }

    /// Returns the connection test lifecycle state.
    pub fn connection_test_state(&self) -> &ConnectionTestState {
        &self.connection_test
    }

    /// Returns the Xray discovery lifecycle state.
    pub fn discovery_state(&self) -> &DiscoveryState {
        &self.discovery
    }

    /// Returns the last loaded remote configuration snapshot (read-only).
    pub fn loaded_config(&self) -> &LoadedConfigSnapshot {
        &self.loaded_config
    }

    /// Returns inbound summaries from the loaded configuration (may be empty).
    pub fn inbound_summaries(&self) -> &[InboundSummary] {
        self.loaded_config.inbounds()
    }

    /// Returns outbound summaries from the loaded configuration (may be empty).
    pub fn outbound_summaries(&self) -> &[OutboundSummary] {
        self.loaded_config.outbounds()
    }

    /// Returns the DNS summary from the loaded configuration, when present.
    pub fn dns_summary(&self) -> Option<&DnsSummary> {
        self.loaded_config.dns()
    }

    /// Returns the FakeDNS summary from the loaded configuration, when present.
    pub fn fakedns_summary(&self) -> Option<&FakeDnsSummary> {
        self.loaded_config.fakedns()
    }

    /// Returns the Observatory summary from the loaded configuration, when present.
    pub fn observatory_summary(&self) -> Option<&ObservatorySummary> {
        self.loaded_config.observatory()
    }

    /// Returns the Burst Observatory summary when present.
    pub fn burst_observatory_summary(&self) -> Option<&BurstObservatorySummary> {
        self.loaded_config.burst_observatory()
    }

    /// Returns the routing summary from the loaded configuration, when present.
    pub fn routing_summary(&self) -> Option<&RoutingSummary> {
        self.loaded_config.routing()
    }

    /// Returns the policy summary from the loaded configuration, when present.
    pub fn policy_summary(&self) -> Option<&PolicySummary> {
        self.loaded_config.policy()
    }

    /// Returns VLESS / user summaries from the loaded configuration.
    pub fn vless_client_summaries(&self) -> &[VlessClientSummary] {
        self.loaded_config.vless_clients()
    }

    /// Alias for [`Self::vless_client_summaries`].
    pub fn user_summaries(&self) -> &[UserSummary] {
        self.vless_client_summaries()
    }

    /// Builds the read-only Inbounds page model for the GUI.
    pub fn inbounds_page_model(&self) -> InboundsPageModel {
        build_inbounds_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.inbounds_sort,
        )
    }

    /// Builds the read-only Outbounds page model for the GUI.
    pub fn outbounds_page_model(&self) -> OutboundsPageModel {
        build_outbounds_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.outbounds_sort,
        )
    }

    // ─── DNS Settings (Roadmap §2.1:46) ──────────────────────────────────────

    /// Read-only / edit model for the DNS page.
    pub fn dns_page_model(&self) -> DnsPageModel {
        let mut model = build_dns_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.dns_settings_draft.as_ref(),
            self.is_dns_settings_mutation_busy(),
            self.dns_settings_error.clone(),
            self.dns_settings_saved_flash,
        );
        model.script_notes =
            crate::xray::dns_script_notes(&model.settings, self.xray_core_version());
        model
    }

    /// `true` while a dns-settings save is in flight.
    pub fn is_dns_settings_mutation_busy(&self) -> bool {
        self.dns_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_dns_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.dns_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading DNS settings...");
        self.dns_settings_draft = Some(settings);
        self.dns_settings_error = None;
        self.dns_settings_saved_flash = false;
        self.dns_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_dns_settings(&mut self) {
        self.dns_settings_draft = None;
        self.dns_settings_error = None;
        self.dns_settings_saved_flash = false;
        self.dns_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the dns-settings draft (edit mode only).
    pub fn dns_settings_draft_mut(&mut self) -> Option<&mut DnsSettings> {
        self.dns_settings_draft.as_mut()
    }

    /// Borrowed dns-settings draft.
    pub fn dns_settings_draft(&self) -> Option<&DnsSettings> {
        self.dns_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the dns settings draft (Roadmap
    /// §3:126), if `preview_dns_settings_diff` was clicked since the last edit/save.
    pub fn dns_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.dns_settings_diff_preview.as_deref()
    }

    /// Dry-runs the dns settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors
    /// `preview_api_settings_diff`).
    pub fn preview_dns_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .dns_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_dns_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateDnsSettingsRequest { settings: draft };
        let outcome = update_dns_settings(&mut editable, request).map_err(|e| e.message())?;
        self.dns_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_dns_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.dns_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating DNS settings...");
        if let Err(error) = validate_dns_settings(&draft) {
            self.dns_settings_error = Some(error.message());
            return Err(error.message());
        }
        if let Some(message) = crate::xray::dns_script_save_error(&draft, self.xray_core_version())
        {
            self.dns_settings_error = Some(message.clone());
            return Err(message);
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.dns_settings_rx = Some(rx);
        self.dns_settings_error = None;
        self.dns_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingDnsSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateDnsSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting dns settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(DnsSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_dns_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed dns-settings save.
    pub fn poll_dns_settings_mutation(&mut self) {
        let Some(rx) = &self.dns_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.dns_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.dns_settings_draft = None;
                        self.dns_settings_error = None;
                        self.dns_settings_saved_flash = true;
                        self.dns_settings_diff_preview = None;
                        self.show_status_message(
                            "DNS settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray dns settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.dns_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.dns_settings_rx = None;
                self.dns_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── FakeDNS Settings (Roadmap §2.1:47) ──────────────────────────────────

    /// Read-only / edit model for the FakeDNS page.
    pub fn fakedns_page_model(&self) -> FakeDnsPageModel {
        build_fakedns_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.fakedns_settings_draft.as_ref(),
            self.is_fakedns_settings_mutation_busy(),
            self.fakedns_settings_error.clone(),
            self.fakedns_settings_saved_flash,
        )
    }

    /// `true` while a fakedns-settings save is in flight.
    pub fn is_fakedns_settings_mutation_busy(&self) -> bool {
        self.fakedns_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_fakedns_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.fakedns_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading FakeDNS settings...");
        self.fakedns_settings_draft = Some(settings);
        self.fakedns_settings_error = None;
        self.fakedns_settings_saved_flash = false;
        self.fakedns_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_fakedns_settings(&mut self) {
        self.fakedns_settings_draft = None;
        self.fakedns_settings_error = None;
        self.fakedns_settings_saved_flash = false;
        self.fakedns_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the fakedns-settings draft (edit mode only).
    pub fn fakedns_settings_draft_mut(&mut self) -> Option<&mut FakeDnsSettings> {
        self.fakedns_settings_draft.as_mut()
    }

    /// Borrowed fakedns-settings draft.
    pub fn fakedns_settings_draft(&self) -> Option<&FakeDnsSettings> {
        self.fakedns_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the fakedns settings draft (Roadmap
    /// §3:126), if `preview_fakedns_settings_diff` was clicked since the last edit/save.
    pub fn fakedns_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.fakedns_settings_diff_preview.as_deref()
    }

    /// Dry-runs the fakedns settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_dns_settings_diff`).
    pub fn preview_fakedns_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .fakedns_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_fakedns_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateFakeDnsSettingsRequest { settings: draft };
        let outcome = update_fakedns_settings(&mut editable, request).map_err(|e| e.message())?;
        self.fakedns_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_fakedns_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.fakedns_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating FakeDNS settings...");
        if let Err(error) = validate_fakedns_settings(&draft) {
            self.fakedns_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.fakedns_settings_rx = Some(rx);
        self.fakedns_settings_error = None;
        self.fakedns_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingFakeDnsSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateFakeDnsSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting fakedns settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(FakeDnsSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_fakedns_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed fakedns-settings save.
    pub fn poll_fakedns_settings_mutation(&mut self) {
        let Some(rx) = &self.fakedns_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.fakedns_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.fakedns_settings_draft = None;
                        self.fakedns_settings_error = None;
                        self.fakedns_settings_saved_flash = true;
                        self.fakedns_settings_diff_preview = None;
                        self.show_status_message(
                            "FakeDNS settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray fakedns settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.fakedns_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.fakedns_settings_rx = None;
                self.fakedns_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Stats Settings (Roadmap §2.1:52) ────────────────────────────────────

    /// Read-only / edit model for the Stats Settings page.
    pub fn stats_settings_page_model(&self) -> StatsSettingsPageModel {
        build_stats_settings_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.stats_settings_draft.as_ref(),
            self.is_stats_settings_mutation_busy(),
            self.stats_settings_error.clone(),
            self.stats_settings_saved_flash,
        )
    }

    /// `true` while a stats-settings save is in flight.
    pub fn is_stats_settings_mutation_busy(&self) -> bool {
        self.stats_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_stats_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.stats_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading stats settings...");
        self.stats_settings_draft = Some(settings);
        self.stats_settings_error = None;
        self.stats_settings_saved_flash = false;
        self.stats_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_stats_settings(&mut self) {
        self.stats_settings_draft = None;
        self.stats_settings_error = None;
        self.stats_settings_saved_flash = false;
        self.stats_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the stats-settings draft (edit mode only).
    pub fn stats_settings_draft_mut(&mut self) -> Option<&mut StatsSettings> {
        self.stats_settings_draft.as_mut()
    }

    /// Borrowed stats-settings draft.
    pub fn stats_settings_draft(&self) -> Option<&StatsSettings> {
        self.stats_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the stats settings draft (Roadmap
    /// §3:126), if `preview_stats_settings_diff` was clicked since the last edit/save.
    pub fn stats_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.stats_settings_diff_preview.as_deref()
    }

    /// Dry-runs the stats settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_dns_settings_diff`).
    pub fn preview_stats_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .stats_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_stats_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateStatsSettingsRequest { settings: draft };
        let outcome = update_stats_settings(&mut editable, request).map_err(|e| e.message())?;
        self.stats_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_stats_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.stats_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating stats settings...");
        if let Err(error) = validate_stats_settings(&draft) {
            self.stats_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.stats_settings_rx = Some(rx);
        self.stats_settings_error = None;
        self.stats_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingStatsSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateStatsSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting stats settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(StatsSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_stats_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed stats-settings save.
    pub fn poll_stats_settings_mutation(&mut self) {
        let Some(rx) = &self.stats_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.stats_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.stats_settings_draft = None;
                        self.stats_settings_error = None;
                        self.stats_settings_saved_flash = true;
                        self.stats_settings_diff_preview = None;
                        self.show_status_message(
                            "Stats settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray stats settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.stats_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.stats_settings_rx = None;
                self.stats_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Metrics Settings (Roadmap §2.1:53) ──────────────────────────────────

    /// Read-only / edit model for the Metrics Settings page.
    pub fn metrics_settings_page_model(&self) -> MetricsSettingsPageModel {
        build_metrics_settings_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.metrics_settings_draft.as_ref(),
            self.is_metrics_settings_mutation_busy(),
            self.metrics_settings_error.clone(),
            self.metrics_settings_saved_flash,
        )
    }

    /// `true` while a metrics-settings save is in flight.
    pub fn is_metrics_settings_mutation_busy(&self) -> bool {
        self.metrics_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_metrics_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.metrics_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading metrics settings...");
        self.metrics_settings_draft = Some(settings);
        self.metrics_settings_error = None;
        self.metrics_settings_saved_flash = false;
        self.metrics_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_metrics_settings(&mut self) {
        self.metrics_settings_draft = None;
        self.metrics_settings_error = None;
        self.metrics_settings_saved_flash = false;
        self.metrics_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the metrics-settings draft (edit mode only).
    pub fn metrics_settings_draft_mut(&mut self) -> Option<&mut MetricsSettings> {
        self.metrics_settings_draft.as_mut()
    }

    /// Borrowed metrics-settings draft.
    pub fn metrics_settings_draft(&self) -> Option<&MetricsSettings> {
        self.metrics_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the metrics settings draft (Roadmap
    /// §3:126), if `preview_metrics_settings_diff` was clicked since the last edit/save.
    pub fn metrics_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.metrics_settings_diff_preview.as_deref()
    }

    /// Dry-runs the metrics settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_dns_settings_diff`).
    pub fn preview_metrics_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .metrics_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_metrics_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateMetricsSettingsRequest { settings: draft };
        let outcome = update_metrics_settings(&mut editable, request).map_err(|e| e.message())?;
        self.metrics_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_metrics_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.metrics_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating metrics settings...");
        if let Err(error) = validate_metrics_settings(&draft) {
            self.metrics_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.metrics_settings_rx = Some(rx);
        self.metrics_settings_error = None;
        self.metrics_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingMetricsSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateMetricsSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting metrics settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(MetricsSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_metrics_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed metrics-settings save.
    pub fn poll_metrics_settings_mutation(&mut self) {
        let Some(rx) = &self.metrics_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.metrics_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.metrics_settings_draft = None;
                        self.metrics_settings_error = None;
                        self.metrics_settings_saved_flash = true;
                        self.metrics_settings_diff_preview = None;
                        self.show_status_message(
                            "Metrics settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray metrics settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.metrics_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.metrics_settings_rx = None;
                self.metrics_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Env Settings (Roadmap §2.1:55) ──────────────────────────────────────

    /// Read-only / edit model for the Env Settings page.
    pub fn env_settings_page_model(&self) -> EnvSettingsPageModel {
        let mut model = build_env_settings_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.env_settings_draft.as_ref(),
            self.is_env_settings_mutation_busy(),
            self.env_settings_error.clone(),
            self.env_settings_saved_flash,
        );
        if self.december_core()
            && model
                .settings
                .variables
                .iter()
                .any(|e| e.name == "XRAY_CONE_DISABLED")
        {
            model.settings.warnings.push("Xray 26.12.22 no longer reads XRAY_CONE_DISABLED. The entry is preserved until you remove it.".into());
        }
        model
    }

    /// `true` while an env-settings save is in flight.
    pub fn is_env_settings_mutation_busy(&self) -> bool {
        self.env_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_env_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.env_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading env settings...");
        self.env_settings_draft = Some(settings);
        self.env_settings_error = None;
        self.env_settings_saved_flash = false;
        self.env_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_env_settings(&mut self) {
        self.env_settings_draft = None;
        self.env_settings_error = None;
        self.env_settings_saved_flash = false;
        self.env_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the env-settings draft (edit mode only).
    pub fn env_settings_draft_mut(&mut self) -> Option<&mut EnvSettings> {
        self.env_settings_draft.as_mut()
    }

    /// Borrowed env-settings draft.
    pub fn env_settings_draft(&self) -> Option<&EnvSettings> {
        self.env_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the env settings draft (Roadmap
    /// §3:126), if `preview_env_settings_diff` was clicked since the last edit/save.
    pub fn env_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.env_settings_diff_preview.as_deref()
    }

    /// Dry-runs the env settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_metrics_settings_diff`).
    pub fn preview_env_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .env_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_env_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateEnvSettingsRequest { settings: draft };
        let outcome = update_env_settings(&mut editable, request).map_err(|e| e.message())?;
        self.env_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_env_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.env_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating env settings...");
        if let Err(error) = validate_env_settings(&draft) {
            self.env_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.env_settings_rx = Some(rx);
        self.env_settings_error = None;
        self.env_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingEnvSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateEnvSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting env settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(EnvSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_env_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed env-settings save.
    pub fn poll_env_settings_mutation(&mut self) {
        let Some(rx) = &self.env_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.env_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.env_settings_draft = None;
                        self.env_settings_error = None;
                        self.env_settings_saved_flash = true;
                        self.env_settings_diff_preview = None;
                        self.show_status_message(
                            "Env settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray env settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.env_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.env_settings_rx = None;
                self.env_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Version Settings (Roadmap §2.1:56) ──────────────────────────────────

    /// Read-only / edit model for the Version Settings page.
    pub fn version_settings_page_model(&self) -> VersionSettingsPageModel {
        build_version_settings_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.version_settings_draft.as_ref(),
            self.is_version_settings_mutation_busy(),
            self.version_settings_error.clone(),
            self.version_settings_saved_flash,
        )
    }

    /// `true` while a version-settings save is in flight.
    pub fn is_version_settings_mutation_busy(&self) -> bool {
        self.version_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_version_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.version_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading version settings...");
        self.version_settings_draft = Some(settings);
        self.version_settings_error = None;
        self.version_settings_saved_flash = false;
        self.version_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_version_settings(&mut self) {
        self.version_settings_draft = None;
        self.version_settings_error = None;
        self.version_settings_saved_flash = false;
        self.version_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the version-settings draft (edit mode only).
    pub fn version_settings_draft_mut(&mut self) -> Option<&mut VersionSettings> {
        self.version_settings_draft.as_mut()
    }

    /// Borrowed version-settings draft.
    pub fn version_settings_draft(&self) -> Option<&VersionSettings> {
        self.version_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the version settings draft (Roadmap
    /// §3:126), if `preview_version_settings_diff` was clicked since the last edit/save.
    pub fn version_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.version_settings_diff_preview.as_deref()
    }

    /// Dry-runs the version settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_env_settings_diff`).
    pub fn preview_version_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .version_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_version_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateVersionSettingsRequest { settings: draft };
        let outcome = update_version_settings(&mut editable, request).map_err(|e| e.message())?;
        self.version_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_version_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.version_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating version settings...");
        if let Err(error) = validate_version_settings(&draft) {
            self.version_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.version_settings_rx = Some(rx);
        self.version_settings_error = None;
        self.version_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingVersionSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateVersionSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting version settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(VersionSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_version_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed version-settings save.
    pub fn poll_version_settings_mutation(&mut self) {
        let Some(rx) = &self.version_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.version_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.version_settings_draft = None;
                        self.version_settings_error = None;
                        self.version_settings_saved_flash = true;
                        self.version_settings_diff_preview = None;
                        self.show_status_message(
                            "Version settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray version settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.version_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.version_settings_rx = None;
                self.version_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── GeoData Settings (Roadmap §2.1:57) ──────────────────────────────────

    /// Read-only / edit model for the GeoData Settings page.
    pub fn geodata_settings_page_model(&self) -> GeodataSettingsPageModel {
        build_geodata_settings_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.geodata_settings_draft.as_ref(),
            self.is_geodata_settings_mutation_busy(),
            self.geodata_settings_error.clone(),
            self.geodata_settings_saved_flash,
        )
    }

    /// "Fix config" on the GeoData Settings page: sets `cron` to `@every 1m` when it is an `@every`
    /// interval under one minute, which Xray-core v26.10.29+ refuses (XTLS/Xray-core#7267). Opens
    /// edit mode first when needed; nothing is saved until the user clicks Save.
    pub fn fix_geodata_settings_cron(&mut self) -> Result<(), String> {
        if self.geodata_settings_draft.is_none() {
            self.begin_edit_geodata_settings()?;
        }
        let draft = self
            .geodata_settings_draft
            .as_mut()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        let fixed = crate::xray::geodata_cron_fix(draft)
            .ok_or_else(|| "Nothing to fix in cron.".to_owned())?;
        draft.cron = Some(fixed);
        self.geodata_settings_error = None;
        self.geodata_settings_diff_preview = None;
        Ok(())
    }

    /// `true` while a geodata-settings save is in flight.
    pub fn is_geodata_settings_mutation_busy(&self) -> bool {
        self.geodata_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_geodata_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.geodata_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading geodata settings...");
        self.geodata_settings_draft = Some(settings);
        self.geodata_settings_error = None;
        self.geodata_settings_saved_flash = false;
        self.geodata_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_geodata_settings(&mut self) {
        self.geodata_settings_draft = None;
        self.geodata_settings_error = None;
        self.geodata_settings_saved_flash = false;
        self.geodata_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the geodata-settings draft (edit mode only).
    pub fn geodata_settings_draft_mut(&mut self) -> Option<&mut GeodataSettings> {
        self.geodata_settings_draft.as_mut()
    }

    /// Borrowed geodata-settings draft.
    pub fn geodata_settings_draft(&self) -> Option<&GeodataSettings> {
        self.geodata_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the geodata settings draft (Roadmap
    /// §3:126), if `preview_geodata_settings_diff` was clicked since the last edit/save.
    pub fn geodata_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.geodata_settings_diff_preview.as_deref()
    }

    /// Dry-runs the geodata settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_version_settings_diff`).
    pub fn preview_geodata_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .geodata_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_geodata_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateGeodataSettingsRequest { settings: draft };
        let outcome = update_geodata_settings(&mut editable, request).map_err(|e| e.message())?;
        self.geodata_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_geodata_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.geodata_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating geodata settings...");
        if let Err(error) = validate_geodata_settings(&draft) {
            self.geodata_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.geodata_settings_rx = Some(rx);
        self.geodata_settings_error = None;
        self.geodata_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingGeodataSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateGeodataSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting geodata settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(GeodataSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_geodata_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed geodata-settings save.
    pub fn poll_geodata_settings_mutation(&mut self) {
        let Some(rx) = &self.geodata_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.geodata_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.geodata_settings_draft = None;
                        self.geodata_settings_error = None;
                        self.geodata_settings_saved_flash = true;
                        self.geodata_settings_diff_preview = None;
                        self.show_status_message(
                            "GeoData settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray geodata settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.geodata_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.geodata_settings_rx = None;
                self.geodata_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Routing Settings (Roadmap §2.1:48) ──────────────────────────────────

    /// `true` while a routing-settings save is in flight.
    pub fn is_routing_settings_mutation_busy(&self) -> bool {
        self.routing_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_routing_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.routing_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading routing settings...");
        self.routing_settings_draft = Some(settings);
        self.routing_settings_error = None;
        self.routing_settings_saved_flash = false;
        self.routing_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_routing_settings(&mut self) {
        self.routing_settings_draft = None;
        self.routing_settings_error = None;
        self.routing_settings_saved_flash = false;
        self.routing_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the routing-settings draft (edit mode only).
    pub fn routing_settings_draft_mut(&mut self) -> Option<&mut RoutingSettings> {
        self.routing_settings_draft.as_mut()
    }

    /// Borrowed routing-settings draft.
    pub fn routing_settings_draft(&self) -> Option<&RoutingSettings> {
        self.routing_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the routing settings draft (Roadmap
    /// §3:126), if `preview_routing_settings_diff` was clicked since the last edit/save.
    pub fn routing_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.routing_settings_diff_preview.as_deref()
    }

    /// Dry-runs the routing settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_dns_settings_diff`).
    pub fn preview_routing_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .routing_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_routing_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateRoutingSettingsRequest { settings: draft };
        let outcome = update_routing_settings(&mut editable, request).map_err(|e| e.message())?;
        self.routing_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_routing_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.routing_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating routing settings...");
        if let Err(error) = validate_routing_settings(&draft) {
            self.routing_settings_error = Some(error.message());
            return Err(error.message());
        }
        if let Some(message) =
            crate::xray::routing_script_save_error(&draft, self.xray_core_version())
        {
            self.routing_settings_error = Some(message.clone());
            return Err(message);
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.routing_settings_rx = Some(rx);
        self.routing_settings_error = None;
        self.routing_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingRoutingSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateRoutingSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting routing settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(RoutingSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_routing_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed routing-settings save.
    pub fn poll_routing_settings_mutation(&mut self) {
        let Some(rx) = &self.routing_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.routing_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.routing_settings_draft = None;
                        self.routing_settings_error = None;
                        self.routing_settings_saved_flash = true;
                        self.routing_settings_diff_preview = None;
                        self.show_status_message(
                            "Routing settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray routing settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.routing_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.routing_settings_rx = None;
                self.routing_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Policy Settings (Roadmap §2.1:49) ───────────────────────────────────

    /// `true` while a policy-settings save is in flight.
    pub fn is_policy_settings_mutation_busy(&self) -> bool {
        self.policy_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_policy_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.policy_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading policy settings...");
        self.policy_settings_draft = Some(settings);
        self.policy_settings_error = None;
        self.policy_settings_saved_flash = false;
        self.policy_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_policy_settings(&mut self) {
        self.policy_settings_draft = None;
        self.policy_settings_error = None;
        self.policy_settings_saved_flash = false;
        self.policy_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the policy-settings draft (edit mode only).
    pub fn policy_settings_draft_mut(&mut self) -> Option<&mut PolicySettings> {
        self.policy_settings_draft.as_mut()
    }

    /// Borrowed policy-settings draft.
    pub fn policy_settings_draft(&self) -> Option<&PolicySettings> {
        self.policy_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the policy settings draft (Roadmap
    /// §3:126), if `preview_policy_settings_diff` was clicked since the last edit/save.
    pub fn policy_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.policy_settings_diff_preview.as_deref()
    }

    /// Dry-runs the policy settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors `preview_dns_settings_diff`).
    pub fn preview_policy_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .policy_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_policy_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdatePolicySettingsRequest { settings: draft };
        let outcome = update_policy_settings(&mut editable, request).map_err(|e| e.message())?;
        self.policy_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_policy_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.policy_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating policy settings...");
        if let Err(error) = validate_policy_settings(&draft) {
            self.policy_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.policy_settings_rx = Some(rx);
        self.policy_settings_error = None;
        self.policy_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingPolicySettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdatePolicySettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting policy settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(PolicySettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_policy_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed policy-settings save.
    pub fn poll_policy_settings_mutation(&mut self) {
        let Some(rx) = &self.policy_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.policy_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.policy_settings_draft = None;
                        self.policy_settings_error = None;
                        self.policy_settings_saved_flash = true;
                        self.policy_settings_diff_preview = None;
                        self.show_status_message(
                            "Policy settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray policy settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.policy_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.policy_settings_rx = None;
                self.policy_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    /// Builds the Observatory page model for the GUI (browsing + edit, Roadmap §2.1:50).
    pub fn observatory_page_model(&self) -> ObservatoryPageModel {
        build_observatory_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.observatory_settings_draft.as_ref(),
            self.is_observatory_settings_mutation_busy(),
            self.observatory_settings_error.clone(),
            self.observatory_settings_saved_flash,
        )
    }

    // ─── Observatory Settings (Roadmap §2.1:50) ──────────────────────────────

    /// `true` while an observatory-settings save is in flight.
    pub fn is_observatory_settings_mutation_busy(&self) -> bool {
        self.observatory_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_observatory_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.observatory_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading Observatory settings...");
        self.observatory_settings_draft = Some(settings);
        self.observatory_settings_error = None;
        self.observatory_settings_saved_flash = false;
        self.observatory_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_observatory_settings(&mut self) {
        self.observatory_settings_draft = None;
        self.observatory_settings_error = None;
        self.observatory_settings_saved_flash = false;
        self.observatory_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the observatory-settings draft (edit mode only).
    pub fn observatory_settings_draft_mut(&mut self) -> Option<&mut ObservatorySettings> {
        self.observatory_settings_draft.as_mut()
    }

    /// Borrowed observatory-settings draft.
    pub fn observatory_settings_draft(&self) -> Option<&ObservatorySettings> {
        self.observatory_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the observatory settings draft
    /// (Roadmap §3:126), if `preview_observatory_settings_diff` was clicked since the last
    /// edit/save.
    pub fn observatory_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.observatory_settings_diff_preview.as_deref()
    }

    /// Dry-runs the observatory settings save and stores a redacted structural diff preview,
    /// without mutating the loaded config or touching the remote (mirrors
    /// `preview_dns_settings_diff`).
    pub fn preview_observatory_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .observatory_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_observatory_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateObservatorySettingsRequest { settings: draft };
        let outcome =
            update_observatory_settings(&mut editable, request).map_err(|e| e.message())?;
        self.observatory_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_observatory_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.observatory_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating Observatory settings...");
        if let Err(error) = validate_observatory_settings(&draft) {
            self.observatory_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.observatory_settings_rx = Some(rx);
        self.observatory_settings_error = None;
        self.observatory_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingObservatorySettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateObservatorySettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting observatory settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(ObservatorySettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_observatory_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed observatory-settings save.
    pub fn poll_observatory_settings_mutation(&mut self) {
        let Some(rx) = &self.observatory_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.observatory_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.observatory_settings_draft = None;
                        self.observatory_settings_error = None;
                        self.observatory_settings_saved_flash = true;
                        self.observatory_settings_diff_preview = None;
                        self.show_status_message(
                            "Observatory settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray observatory settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.observatory_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.observatory_settings_rx = None;
                self.observatory_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    /// Builds the Burst Observatory page model for the GUI (browsing + edit, Roadmap §2.1:51).
    pub fn burst_observatory_page_model(&self) -> BurstObservatoryPageModel {
        build_burst_observatory_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.burst_observatory_settings_draft.as_ref(),
            self.is_burst_observatory_settings_mutation_busy(),
            self.burst_observatory_settings_error.clone(),
            self.burst_observatory_settings_saved_flash,
        )
    }

    // ─── Burst Observatory Settings (Roadmap §2.1:51) ────────────────────────

    /// `true` while a burstObservatory-settings save is in flight.
    pub fn is_burst_observatory_settings_mutation_busy(&self) -> bool {
        self.burst_observatory_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_burst_observatory_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.burst_observatory_settings().into_edit_draft()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading BurstObservatory settings...");
        self.burst_observatory_settings_draft = Some(settings);
        self.burst_observatory_settings_error = None;
        self.burst_observatory_settings_saved_flash = false;
        self.burst_observatory_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_burst_observatory_settings(&mut self) {
        self.burst_observatory_settings_draft = None;
        self.burst_observatory_settings_error = None;
        self.burst_observatory_settings_saved_flash = false;
        self.burst_observatory_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the burstObservatory-settings draft (edit mode only).
    pub fn burst_observatory_settings_draft_mut(
        &mut self,
    ) -> Option<&mut BurstObservatorySettings> {
        self.burst_observatory_settings_draft.as_mut()
    }

    /// Borrowed burstObservatory-settings draft.
    pub fn burst_observatory_settings_draft(&self) -> Option<&BurstObservatorySettings> {
        self.burst_observatory_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the burstObservatory settings draft
    /// (Roadmap §3:126), if `preview_burst_observatory_settings_diff` was clicked since the last
    /// edit/save.
    pub fn burst_observatory_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.burst_observatory_settings_diff_preview.as_deref()
    }

    /// Dry-runs the burstObservatory settings save and stores a redacted structural diff preview,
    /// without mutating the loaded config or touching the remote (mirrors
    /// `preview_dns_settings_diff`).
    pub fn preview_burst_observatory_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .burst_observatory_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_burst_observatory_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateBurstObservatorySettingsRequest { settings: draft };
        let outcome =
            update_burst_observatory_settings(&mut editable, request).map_err(|e| e.message())?;
        self.burst_observatory_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_burst_observatory_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.burst_observatory_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating BurstObservatory settings...");
        if let Err(error) = validate_burst_observatory_settings(&draft) {
            self.burst_observatory_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.burst_observatory_settings_rx = Some(rx);
        self.burst_observatory_settings_error = None;
        self.burst_observatory_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingBurstObservatorySettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateBurstObservatorySettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting burstObservatory settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(BurstObservatorySettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_burst_observatory_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed burstObservatory-settings save.
    pub fn poll_burst_observatory_settings_mutation(&mut self) {
        let Some(rx) = &self.burst_observatory_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.burst_observatory_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.burst_observatory_settings_draft = None;
                        self.burst_observatory_settings_error = None;
                        self.burst_observatory_settings_saved_flash = true;
                        self.burst_observatory_settings_diff_preview = None;
                        self.show_status_message(
                            "BurstObservatory settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray burstObservatory settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.burst_observatory_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.burst_observatory_settings_rx = None;
                self.burst_observatory_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    /// Builds the Routing page model for the GUI (browsing + edit, Roadmap §2.1:48).
    pub fn routing_page_model(&self) -> RoutingPageModel {
        let mut model = build_routing_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.routing_sort,
            self.routing_settings_draft.as_ref(),
            self.is_routing_settings_mutation_busy(),
            self.routing_settings_error.clone(),
            self.routing_settings_saved_flash,
        );
        model.script_notes =
            crate::xray::routing_script_notes(&model.routing_settings, self.xray_core_version());
        model
    }

    /// Builds the Policy page model for the GUI (browsing + edit, Roadmap §2.1:49).
    pub fn policy_page_model(&self) -> PolicyPageModel {
        build_policy_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.policy_sort,
            self.policy_settings_draft.as_ref(),
            self.is_policy_settings_mutation_busy(),
            self.policy_settings_error.clone(),
            self.policy_settings_saved_flash,
        )
    }

    /// Builds the read-only Users page model for the GUI.
    pub fn users_page_model(&self) -> UsersPageModel {
        build_users_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.selected_users_inbound_index,
            self.users_sort,
        )
    }

    /// Selects which inbound the Inbounds detail / Users tab should display.
    pub fn set_selected_users_inbound(&mut self, inbound_index: usize) {
        if self.selected_users_inbound_index != Some(inbound_index) {
            self.clear_shell_drafts();
        }
        self.selected_users_inbound_index = Some(inbound_index);
    }

    /// Currently selected inbound index for the Inbounds Users tab, if any.
    pub fn selected_users_inbound(&self) -> Option<usize> {
        self.selected_users_inbound_index
    }

    /// Clears General/Sniffing shell drafts (selection change, mutate success, conflict).
    pub fn clear_shell_drafts(&mut self) {
        self.inbound_shell_drafts = None;
        self.inbound_editor_session = None;
    }

    /// Borrowed shell edit drafts, if any.
    pub fn inbound_shell_drafts(&self) -> Option<&InboundShellDrafts> {
        self.inbound_shell_drafts.as_ref()
    }

    /// Mutable shell edit drafts (General/Sniffing forms).
    pub fn inbound_shell_drafts_mut(&mut self) -> Option<&mut InboundShellDrafts> {
        self.inbound_shell_drafts.as_mut()
    }

    // ─── IB-L1 editor session accessors ──────────────────────────────────────

    /// Borrowed IB-L1 editor session, if any.
    pub fn inbound_editor_session(&self) -> Option<&InboundEditorSession> {
        self.inbound_editor_session.as_ref()
    }

    /// Mutable IB-L1 editor session for direct form binding.
    pub fn inbound_editor_session_mut(&mut self) -> Option<&mut InboundEditorSession> {
        self.inbound_editor_session.as_mut()
    }

    /// Returns `true` when the editor session has unsaved dirty state that blocks Users.
    pub fn users_blocked_by_dirty_shell(&self) -> Option<&'static str> {
        match &self.inbound_editor_session {
            Some(s) if !s.is_add && s.dirty => {
                Some("Save or cancel the inbound shell edits before managing users.")
            }
            _ => None,
        }
    }

    /// Opens an IB-L1 edit session for an existing inbound (Shell Save flow).
    pub fn begin_edit_inbound_shell(&mut self, inbound_index: usize) -> Result<(), String> {
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let inbound_ref = self.build_inbound_ref(inbound_index)?;
        let protocol = inbound_ref.protocol;
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?;
        let inbound_value = editable
            .sections()
            .inbounds()
            .get(inbound_index)
            .ok_or_else(|| "Inbound not found.".to_owned())?
            .value()
            .clone();
        let general = parse_inbound_general(&inbound_value);
        let proto_draft = parse_inbound_protocol(&inbound_value)
            .ok_or_else(|| "Protocol not supported for shell edit.".to_owned())?;
        let mut stream = parse_inbound_stream(&inbound_value);
        stream.quic_params.decimal_units = self.december_core();
        let sniffing = parse_sniffing_settings(&inbound_value);
        let security = match protocol {
            InboundClientProtocol::Vless
            | InboundClientProtocol::Trojan
            | InboundClientProtocol::Hysteria => Some(parse_inbound_security(&inbound_value)),
            InboundClientProtocol::Tunnel | InboundClientProtocol::Tun => None,
        };
        let vision_active = crate::xray::vision_active_from_inbound(&inbound_value);
        let material = self
            .share_materials
            .get(general.tag.as_deref(), inbound_index)
            .cloned();
        self.inbound_editor_session = Some(InboundEditorSession {
            xdrive_editor_id: uuid::Uuid::new_v4(),
            inbound_index,
            inbound_ref: Some(inbound_ref),
            general,
            protocol: proto_draft,
            stream,
            sniffing,
            security,
            is_add: false,
            ephemeral_public_key: material.as_ref().and_then(|m| m.public_key.clone()),
            ephemeral_mldsa65_verify: material.as_ref().and_then(|m| m.mldsa65_verify.clone()),
            ephemeral_client_encryption: material.and_then(|m| m.client_encryption),
            vlessenc_auth: crate::xray::VlessEncAuthKind::default(),
            dirty: false,
            diff_preview: None,
            vision_active,
        });
        Ok(())
    }

    /// Parses a pasted share URI (`vless://`/`trojan://`/`hy2://`) and builds a read-only import
    /// preview — summaries + every warning about what can't fully round-trip (Roadmap §3:133).
    /// Pure/synchronous — no SSH, no config mutation; applying the result to a new inbound's
    /// editor session or to an existing inbound's Add User dialog happens in the GUI layer
    /// (mirrors `apply_inbound_preset`, Roadmap §3:123).
    pub fn preview_inbound_import(&self, uri_text: &str) -> Result<ImportPreview, String> {
        let parsed =
            crate::xray::parse_share_uri(uri_text).map_err(|error| error.detail().to_owned())?;
        Ok(build_import_preview(parsed))
    }

    /// Opens an IB-L1 session for adding a new inbound.
    pub fn begin_add_inbound(&mut self, protocol: InboundClientProtocol) -> Result<(), String> {
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let proto_draft = match protocol {
            InboundClientProtocol::Vless => InboundProtocolDraft::vless_default(),
            InboundClientProtocol::Trojan => InboundProtocolDraft::trojan_default(),
            InboundClientProtocol::Hysteria => InboundProtocolDraft::hysteria_default(),
            InboundClientProtocol::Tunnel => InboundProtocolDraft::tunnel_default(),
            InboundClientProtocol::Tun => InboundProtocolDraft::tun_default(),
        };
        let security = match protocol {
            InboundClientProtocol::Vless => Some(InboundSecurityDraft {
                mode: InboundSecurityMode::None,
                ..Default::default()
            }),
            InboundClientProtocol::Trojan => Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Reality,
                ..Default::default()
            }),
            InboundClientProtocol::Hysteria => Some(InboundSecurityDraft {
                mode: InboundSecurityMode::Tls,
                ..Default::default()
            }),
            InboundClientProtocol::Tunnel | InboundClientProtocol::Tun => None,
        };
        let mut stream = match protocol {
            InboundClientProtocol::Hysteria => InboundStreamDraft {
                method: Some(StreamMethod::Hysteria),
                hysteria: crate::xray::config::HysteriaStreamSettings {
                    version: Some(2),
                    ..Default::default()
                },
                ..Default::default()
            },
            InboundClientProtocol::Tunnel => InboundStreamDraft {
                method: Some(StreamMethod::Tcp),
                ..Default::default()
            },
            _ => InboundStreamDraft::default(),
        };
        stream.quic_params.decimal_units = self.december_core();
        self.inbound_editor_session = Some(InboundEditorSession {
            xdrive_editor_id: uuid::Uuid::new_v4(),
            inbound_index: usize::MAX,
            inbound_ref: None,
            general: InboundGeneral {
                tag: None,
                listen: Some("0.0.0.0".to_owned()),
                port: None,
            },
            protocol: proto_draft,
            stream,
            sniffing: SniffingSettings::default(),
            security,
            is_add: true,
            ephemeral_public_key: None,
            ephemeral_mldsa65_verify: None,
            ephemeral_client_encryption: None,
            vlessenc_auth: crate::xray::VlessEncAuthKind::default(),
            dirty: false,
            diff_preview: None,
            vision_active: false,
        });
        Ok(())
    }

    /// Cancels the IB-L1 editor session.
    pub fn cancel_inbound_editor_session(&mut self) {
        self.retain_share_material_from_session();
        self.schedule_share_material_persist();
        self.inbound_editor_session = None;
    }

    /// Persists ephemeral PublicKey / client encryption before session clear.
    fn retain_share_material_from_session(&mut self) {
        let Some(session) = &self.inbound_editor_session else {
            return;
        };
        if session.is_add {
            return;
        }
        let tag = session.general.tag.as_deref();
        self.share_materials.retain_from_session(
            tag,
            session.inbound_index,
            session.ephemeral_public_key.as_deref(),
            session.ephemeral_client_encryption.as_deref(),
            session.ephemeral_mldsa65_verify.as_deref(),
        );
    }

    /// Fire-and-forget remote write of the share-material sidecar.
    fn schedule_share_material_persist(&mut self) {
        let Some(path) = (match &self.discovery {
            DiscoveryState::Succeeded(installation) => {
                super::share_material::share_sidecar_path(&installation.config_source)
            }
            _ => None,
        }) else {
            return;
        };
        let bytes = match self.share_materials.to_json_bytes() {
            Ok(bytes) => bytes,
            Err(error) => {
                warn!(
                    target: "app",
                    detail = %crate::logging::redact::sanitize_detail(&error),
                    "share material serialize failed"
                );
                return;
            }
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => profile,
                Err(_) => return,
            };
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let store_len = self.share_materials.len();
        let path_str = path.as_str().to_owned();
        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(_) => return,
            };
            runtime.block_on(async {
                let request = build_connect_request(&profile, &secrets);
                let session = match client.connect(&request).await {
                    Ok(session) => session,
                    Err(error) => {
                        warn!(
                            target: "app",
                            detail = %crate::logging::redact::sanitize_detail(error.message()),
                            "share material persist connect failed"
                        );
                        return;
                    }
                };
                let write_result = session.write_file_atomic(&path, &bytes).await;
                let _ = session.disconnect().await;
                match write_result {
                    Ok(()) => {
                        info!(
                            target: "app",
                            path = %path_str,
                            entries = store_len,
                            "share material sidecar written"
                        );
                    }
                    Err(error) => {
                        warn!(
                            target: "app",
                            path = %path_str,
                            detail = %crate::logging::redact::sanitize_detail(error.message()),
                            "share material sidecar write failed"
                        );
                    }
                }
            });
        });
    }

    /// Retained client-side crypto for an inbound (PublicKey, encryption, mldsa65Verify).
    pub fn inbound_share_material(
        &self,
        tag: Option<&str>,
        inbound_index: usize,
    ) -> Option<&super::share_material::InboundShareMaterial> {
        self.share_materials.get(tag, inbound_index)
    }

    /// Non-blocking compatibility warnings for the inbound being edited, computed on the exact
    /// JSON a Save / Add would write (Roadmap §2.6 stage 0.3). Empty without a session, or while
    /// the draft doesn't compose yet (Save reports that error itself). Cached per session +
    /// on-disk inbound snapshot, so calling it every frame is cheap.
    pub fn inbound_editor_warnings(&mut self) -> Vec<CompatibilityWarning> {
        let Some(session) = self.inbound_editor_session.as_ref() else {
            self.inbound_warnings_cache = None;
            return Vec::new();
        };
        let base = if session.is_add {
            None
        } else {
            self.loaded_config
                .editable()
                .and_then(|editable| editable.sections().inbounds().get(session.inbound_index))
                .map(|inbound| inbound.value())
        };
        let core = self.xray_core_version();
        if let Some(cache) = &self.inbound_warnings_cache
            && cache.session == *session
            && cache.base.as_ref() == base
            && cache.core == core
        {
            return cache.warnings.clone();
        }
        let warnings = compose_session_inbound(session, base)
            .map(|inbound| inbound_warnings(&inbound, core))
            .unwrap_or_default();
        self.inbound_warnings_cache = Some(InboundWarningsCache {
            session: session.clone(),
            base: base.cloned(),
            core,
            warnings: warnings.clone(),
        });
        warnings
    }

    /// Non-blocking compatibility warnings for the saved inbound at `inbound_index`
    /// (read-only Stream tab, post-save status). Empty when the index is unknown.
    pub fn inbound_warnings_at(&self, inbound_index: usize) -> Vec<CompatibilityWarning> {
        let core = self.xray_core_version();
        self.loaded_config
            .editable()
            .and_then(|editable| editable.sections().inbounds().get(inbound_index))
            .map(|inbound| inbound_warnings(inbound.value(), core))
            .unwrap_or_default()
    }

    /// Installed Xray-core version from the last successful Discovery (Roadmap §2.6 stage 0.7);
    /// `None` when unknown — warnings then assume the current core.
    pub(super) fn xray_core_version(&self) -> Option<XrayCoreVersion> {
        match &self.discovery {
            DiscoveryState::Succeeded(installation) => installation
                .version
                .as_deref()
                .and_then(XrayCoreVersion::parse),
            _ => None,
        }
    }

    /// Dry-runs Shell Save / Add and stores a redacted JSON diff preview (IB-L5).
    pub fn preview_inbound_shell_diff(&mut self) -> Result<(), String> {
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let session = self
            .inbound_editor_session
            .as_ref()
            .ok_or_else(|| "Not editing an inbound.".to_owned())?;

        let outcome = if session.is_add {
            let request = add_request_from_session(session);
            let mut editable = editable;
            add_inbound(&mut editable, request).map_err(|e| e.message())?
        } else {
            let inbound_ref = session
                .inbound_ref
                .clone()
                .ok_or_else(|| "Missing inbound ref.".to_owned())?;
            let request = UpdateInboundShellRequest {
                inbound_ref,
                general: session.general.clone(),
                protocol: session.protocol.clone(),
                stream: session.stream.clone(),
                sniffing: session.sniffing.clone(),
                security: session.security.clone(),
            };
            let mut editable = editable;
            let (outcome, _) =
                update_inbound_shell(&mut editable, request).map_err(|e| e.message())?;
            outcome
        };

        let entries = crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        );
        if let Some(session) = &mut self.inbound_editor_session {
            session.diff_preview = Some(entries);
        }
        Ok(())
    }

    /// Presentation of Mux limits based on Discovery, without changing the editor draft.
    pub fn outbound_mux_behavior(&self) -> crate::xray::MuxBehavior {
        let mux = self
            .outbound_editor_session
            .as_ref()
            .and_then(|session| session.general.mux.as_ref())
            .cloned()
            .unwrap_or_default();
        mux.behavior_for_core(self.xray_core_version())
    }

    /// Non-blocking compatibility warnings for the outbound being edited, computed on the JSON a
    /// Save / Add would write (Roadmap §2.4:105). Empty without a session or while the draft
    /// doesn't compose (Save reports that error itself). Outbounds are small, so no cache.
    pub fn outbound_editor_warnings(&self) -> Vec<CompatibilityWarning> {
        let Some(session) = self.outbound_editor_session.as_ref() else {
            return Vec::new();
        };
        let base = if session.is_add {
            None
        } else {
            self.loaded_config
                .editable()
                .and_then(|editable| editable.sections().outbounds().get(session.outbound_index))
                .map(|outbound| outbound.value().clone())
        };
        let mut outbound = base.unwrap_or_else(
            || serde_json::json!({ "protocol": session.settings.protocol_name(), "settings": {} }),
        );
        if apply_outbound_general(&mut outbound, &session.general).is_err()
            || apply_outbound_settings(&mut outbound, &session.settings).is_err()
            || apply_outbound_stream(&mut outbound, &session.stream).is_err()
        {
            return Vec::new();
        }
        outbound_warnings(&outbound, self.xray_core_version())
    }

    /// Non-blocking compatibility warnings for the saved outbound at `outbound_index`. Empty
    /// when the index is unknown.
    pub fn outbound_warnings_at(&self, outbound_index: usize) -> Vec<CompatibilityWarning> {
        self.loaded_config
            .editable()
            .and_then(|editable| editable.sections().outbounds().get(outbound_index))
            .map(|outbound| outbound_warnings(outbound.value(), self.xray_core_version()))
            .unwrap_or_default()
    }

    /// Explicit migration of the legacy Freedom `settings.domainStrategy` into
    /// `streamSettings.sockopt.domainStrategy` (Roadmap §2.4:105): changes only the editor draft
    /// and refreshes the diff preview, so the user reviews the change before Save writes it.
    /// Returns a status line describing what happened.
    pub fn migrate_outbound_legacy_domain_strategy(&mut self) -> Result<String, String> {
        let session = self
            .outbound_editor_session
            .as_mut()
            .ok_or_else(|| "Not editing an outbound.".to_owned())?;
        let OutboundSettingsDraft::Freedom(settings) = &mut session.settings else {
            return Err("Only Freedom outbounds have a legacy domainStrategy.".to_owned());
        };
        let message = match settings.migrate_legacy_domain_strategy(&mut session.stream.sockopt) {
            LegacyDomainStrategyMigration::Moved { value } => format!(
                "domainStrategy \"{value}\" moved to streamSettings.sockopt.domainStrategy — \
                 review the preview and Save."
            ),
            LegacyDomainStrategyMigration::SockoptWins { legacy, sockopt } => format!(
                "streamSettings.sockopt.domainStrategy \"{sockopt}\" is kept (it is the one \
                 Xray-core applies); the legacy value \"{legacy}\" will be removed — review the \
                 preview and Save."
            ),
            LegacyDomainStrategyMigration::NothingToMigrate => {
                return Err("No legacy domainStrategy to migrate.".to_owned());
            }
        };
        session.diff_preview = None;
        self.preview_outbound_shell_diff()?;
        Ok(message)
    }

    /// "Fix config" for the Freedom `fragment` / `noises` deprecated by Xray-core v26.10.29
    /// (XTLS/Xray-core#7242): moves them into `streamSettings.finalmask.tcp` / `.udp` in the
    /// editor drafts and refreshes the diff preview; Save writes it. All or nothing.
    pub fn migrate_outbound_freedom_obfuscation(&mut self) -> Result<String, String> {
        let session = self
            .outbound_editor_session
            .as_mut()
            .ok_or_else(|| "Not editing an outbound.".to_owned())?;
        let OutboundSettingsDraft::Freedom(settings) = &mut session.settings else {
            return Err("Only Freedom outbounds have fragment / noises.".to_owned());
        };
        let migration = settings.migrate_legacy_obfuscation(&mut session.stream)?;
        let mut moved = Vec::new();
        if migration.fragment {
            moved.push("fragment → streamSettings.finalmask.tcp".to_owned());
        }
        if migration.noises > 0 {
            moved.push(format!(
                "{} noise(s) → streamSettings.finalmask.udp",
                migration.noises
            ));
        }
        let message = if moved.is_empty() {
            "The empty noises list will be removed — review the preview and Save.".to_owned()
        } else {
            format!("{} — review the preview and Save.", moved.join(", "))
        };
        session.diff_preview = None;
        self.preview_outbound_shell_diff()?;
        Ok(message)
    }

    /// Explicitly migrates a Freedom rule's effective `blockDelay` into `delay` in the draft.
    pub fn migrate_outbound_freedom_final_rule_delay(
        &mut self,
        index: usize,
    ) -> Result<String, String> {
        self.edit_outbound_freedom_final_rule(index, |rule| rule.migrate_block_delay())?;
        Ok("blockDelay moved to delay and removed — review Preview changes and Save.".to_owned())
    }

    /// Explicitly removes all block-only fields from one Freedom rule in the draft.
    pub fn remove_outbound_freedom_final_rule_block_fields(
        &mut self,
        index: usize,
    ) -> Result<String, String> {
        self.edit_outbound_freedom_final_rule(index, |rule| {
            rule.remove_block_fields();
            Ok(())
        })?;
        Ok(
            "Block-only fields removed from the draft — review Preview changes and Save."
                .to_owned(),
        )
    }

    /// Rebuild the preview atomically so a failed migration leaves the editor unchanged.
    fn stage_freedom_change(
        &mut self,
        edit: impl FnOnce(
            &mut crate::xray::FreedomSettingsDraft,
            &mut OutboundStreamDraft,
        ) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.is_any_remote_busy() || !self.supports_firewall() {
            return Err("Requires an idle connection with Xray 26.12.22 or later.".into());
        }
        let mut candidate = self
            .outbound_editor_session
            .clone()
            .ok_or("Not editing an outbound.")?;
        let OutboundSettingsDraft::Freedom(draft) = &mut candidate.settings else {
            return Err("Expected Freedom.".into());
        };
        edit(draft, &mut candidate.stream)?;
        candidate.diff_preview = None;
        let original = self.outbound_editor_session.replace(candidate);
        if let Err(e) = self.preview_outbound_shell_diff() {
            self.outbound_editor_session = original;
            return Err(e);
        }
        Ok(())
    }

    pub fn stage_firewall_migration(&mut self) -> Result<(), String> {
        self.stage_freedom_change(|draft, _| draft.migrate_rules())
    }

    pub fn stage_proxy_mask(&mut self) -> Result<(), String> {
        self.stage_freedom_change(|draft, stream| draft.append_proxy_mask(stream))
    }

    fn edit_outbound_freedom_final_rule(
        &mut self,
        index: usize,
        edit: impl FnOnce(&mut crate::xray::FreedomFinalRuleDraft) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let session = self
            .outbound_editor_session
            .as_mut()
            .ok_or_else(|| "Not editing an outbound.".to_owned())?;
        let OutboundSettingsDraft::Freedom(settings) = &mut session.settings else {
            return Err("Only Freedom outbounds have finalRules.".to_owned());
        };
        let rule = settings
            .final_rules
            .get_mut(index)
            .ok_or_else(|| "Final rule no longer exists.".to_owned())?;
        edit(rule)?;
        session.diff_preview = None;
        // Other incomplete rules may still prevent preview; never show the old preview.
        let _ = self.preview_outbound_shell_diff();
        Ok(())
    }

    /// Explicit removal of Freedom `streamSettings.sockopt.addressPortStrategy`, which Xray-core
    /// v26.9.8+ refuses (gate G14 blocks Save while it is there; Roadmap §4.2): changes only the
    /// editor draft and refreshes the diff preview; Save writes it.
    pub fn remove_outbound_freedom_address_port_strategy(&mut self) -> Result<String, String> {
        let session = self
            .outbound_editor_session
            .as_mut()
            .ok_or_else(|| "Not editing an outbound.".to_owned())?;
        if !matches!(session.settings, OutboundSettingsDraft::Freedom(_)) {
            return Err("Only Freedom outbounds refuse addressPortStrategy.".to_owned());
        }
        let removed = session
            .stream
            .remove_address_port_strategy()
            .ok_or_else(|| "No addressPortStrategy to remove.".to_owned())?;
        session.diff_preview = None;
        self.preview_outbound_shell_diff()?;
        Ok(format!(
            "streamSettings.sockopt.addressPortStrategy \"{removed}\" will be removed — review the \
             preview and Save."
        ))
    }

    /// Outbounds other than the one being edited, as on disk (empty without a session).
    fn other_outbounds_of_session(&self) -> Vec<&serde_json::Value> {
        let Some(session) = self.outbound_editor_session.as_ref() else {
            return Vec::new();
        };
        let Some(editable) = self.loaded_config.editable() else {
            return Vec::new();
        };
        editable
            .sections()
            .outbounds()
            .iter()
            .enumerate()
            .filter(|(index, _)| session.is_add || *index != session.outbound_index)
            .map(|(_, outbound)| outbound.value())
            .collect()
    }

    /// Tags the edited outbound can chain through with `sockopt.dialerProxy` (Roadmap §4.2):
    /// every other outbound's tag, in config order.
    pub fn outbound_dialer_proxy_candidates(&self) -> Vec<String> {
        self.other_outbounds_of_session()
            .into_iter()
            .filter_map(|outbound| outbound.get("tag").and_then(serde_json::Value::as_str))
            .map(str::trim)
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// What is wrong with the edited outbound's `sockopt.dialerProxy` draft, if anything
    /// (self-reference, unknown tag, a loop through the other outbounds).
    pub fn outbound_dialer_proxy_problem(&self) -> Option<DialerProxyProblem> {
        let session = self.outbound_editor_session.as_ref()?;
        let own_tag = session.general.tag.as_deref().unwrap_or_default();
        dialer_proxy_problem(
            own_tag,
            &session.stream.sockopt.dialer_proxy,
            &self.other_outbounds_of_session(),
        )
    }

    /// Where routing sends the connections the edited Loopback outbound re-injects (Roadmap
    /// §4.2); `None` without a Loopback session.
    pub fn outbound_loopback_routing(&self) -> Option<LoopbackRouting> {
        let session = self.outbound_editor_session.as_ref()?;
        let OutboundSettingsDraft::Loopback(draft) = &session.settings else {
            return None;
        };
        let routing = self
            .loaded_config
            .editable()
            .and_then(|editable| editable.sections().routing());
        Some(loopback_routing(
            routing.map(|routing| routing.value()),
            session.general.tag.as_deref().unwrap_or_default(),
            &draft.inbound_tag,
        ))
    }

    /// Tags routing rules match in `inboundTag`, in first-seen order — the names a Loopback
    /// outbound can re-inject traffic as (Roadmap §4.2).
    pub fn routing_inbound_tag_candidates(&self) -> Vec<String> {
        let Some(routing) = self
            .loaded_config
            .editable()
            .and_then(|editable| editable.sections().routing())
        else {
            return Vec::new();
        };
        let mut tags: Vec<String> = Vec::new();
        let rules = routing
            .value()
            .get("rules")
            .and_then(serde_json::Value::as_array);
        for rule in rules.into_iter().flatten() {
            let names: Vec<&str> = match rule.get("inboundTag") {
                Some(serde_json::Value::Array(items)) => {
                    items.iter().filter_map(serde_json::Value::as_str).collect()
                }
                Some(serde_json::Value::String(text)) => text.split(',').collect(),
                _ => Vec::new(),
            };
            for name in names {
                if !name.is_empty() && !tags.iter().any(|tag| tag == name) {
                    tags.push(name.to_owned());
                }
            }
        }
        tags
    }

    /// Explicit migration of the removed outbound `proxySettings` into
    /// `streamSettings.sockopt.dialerProxy` (Roadmap §4.2, XTLS/Xray-core#6058): changes only the
    /// editor draft and refreshes the diff preview; Save writes it. Offered on every core — older
    /// ones read `dialerProxy` as well. Returns a status line describing what happened.
    pub fn migrate_outbound_proxy_settings(&mut self) -> Result<String, String> {
        let session = self
            .outbound_editor_session
            .as_mut()
            .ok_or_else(|| "Not editing an outbound.".to_owned())?;
        let message = match session.general.migrate_proxy_settings() {
            ProxySettingsMigration::Moved { tag } => format!(
                "proxySettings.tag \"{tag}\" moved to streamSettings.sockopt.dialerProxy — review \
                 the preview and Save."
            ),
            ProxySettingsMigration::DialerProxyWins {
                legacy,
                dialer_proxy,
            } => format!(
                "streamSettings.sockopt.dialerProxy \"{dialer_proxy}\" is kept; proxySettings \
                 (tag \"{legacy}\") will be removed — review the preview and Save."
            ),
            ProxySettingsMigration::Removed => {
                "proxySettings has no tag to move and will be removed — review the preview and \
                 Save."
                    .to_owned()
            }
            ProxySettingsMigration::NothingToMigrate => {
                return Err("No proxySettings to migrate.".to_owned());
            }
        };
        session.diff_preview = None;
        self.preview_outbound_shell_diff()?;
        Ok(message)
    }

    /// Converts the removed `quicParams.udpHop` of the outbound being edited into the equivalent
    /// `udphop` layer at `finalmask.udp[0]` (Roadmap §2.6 stages 3.2 / 7.1): changes only the
    /// draft and refreshes the diff preview; Save writes it. Refused when the installed core
    /// predates the `udphop` mask (v26.9.9) — there the old key still works.
    pub fn migrate_outbound_legacy_udp_hop(&mut self) -> Result<String, String> {
        if let Some(installed) = self.xray_core_version()
            && !crate::xray::CoreFeature::UdpHopUdpMask.available_in(Some(installed))
        {
            return Err(format!(
                "the installed Xray-core {installed} has no `udphop` mask (v26.9.9+, \
                 XTLS/Xray-core#6327) and still reads quicParams.udpHop — upgrade the core first"
            ));
        }
        let session = self
            .outbound_editor_session
            .as_mut()
            .ok_or_else(|| "Not editing an outbound.".to_owned())?;
        let message = match session.stream.migrate_legacy_udp_hop()? {
            crate::xray::LegacyUdpHopMigration::Migrated { dropped_keys }
                if dropped_keys.is_empty() =>
            {
                "Moved quicParams.udpHop into a udphop layer at finalmask.udp[0].".to_owned()
            }
            crate::xray::LegacyUdpHopMigration::Migrated { dropped_keys } => format!(
                "Moved quicParams.udpHop into a udphop layer at finalmask.udp[0]; dropped keys no \
                 Xray-core ever read: {}.",
                dropped_keys.join(", ")
            ),
            _ => "Removed quicParams.udpHop: without ports the old dialer did not hop.".to_owned(),
        };
        session.diff_preview = None;
        Ok(match self.preview_outbound_shell_diff() {
            Ok(()) => format!("{message} Review the diff, then Save."),
            Err(error) => format!("{message} Diff preview unavailable: {error}"),
        })
    }

    /// Dry-runs Outbound Shell Save / Add and stores a redacted JSON diff preview
    /// (Roadmap §3:126 — extends IB-L5 beyond inbounds).
    pub fn preview_outbound_shell_diff(&mut self) -> Result<(), String> {
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let session = self
            .outbound_editor_session
            .as_ref()
            .ok_or_else(|| "Not editing an outbound.".to_owned())?;

        let outcome = if session.is_add {
            let request = AddOutboundShellRequest {
                general: session.general.clone(),
                settings: session.settings.clone(),
                stream: session.stream.clone(),
                core_version: self.xray_core_version(),
                preferred_source_file: editable.primary_source_file().map(str::to_owned),
            };
            let mut editable = editable;
            crate::xray::add_outbound_shell(&mut editable, request).map_err(|e| e.message())?
        } else {
            let outbound_ref = session
                .outbound_ref
                .clone()
                .ok_or_else(|| "Missing outbound ref.".to_owned())?;
            let request = UpdateOutboundShellRequest {
                outbound_ref,
                general: session.general.clone(),
                settings: session.settings.clone(),
                stream: session.stream.clone(),
                core_version: self.xray_core_version(),
            };
            let mut editable = editable;
            crate::xray::update_outbound_shell(&mut editable, request).map_err(|e| e.message())?
        };

        let entries = crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        );
        if let Some(session) = &mut self.outbound_editor_session {
            session.diff_preview = Some(entries);
        }
        Ok(())
    }

    /// Builds a `vless://` / `trojan://` share URI for one client (clipboard-ready).
    ///
    /// Reality PublicKey is taken from Generate ephemerals / retained store, or
    /// derived locally from `realitySettings.privateKey`. VLESS client encryption
    /// still requires Generate when inbound `decryption` is not `none`.
    /// XDRIVE has no official Share URI schema; applies to the active draft and saved config.
    pub fn inbound_xdrive_share_blocked_reason(&self, index: usize) -> Option<&'static str> {
        let active = if let Some(session) = self
            .inbound_editor_session
            .as_ref()
            .filter(|s| !s.is_add && s.inbound_index == index)
        {
            session.stream.method == Some(crate::xray::StreamMethod::Xdrive)
        } else {
            self.loaded_config
                .editable()
                .and_then(|e| e.sections().inbounds().get(index))
                .is_some_and(|i| crate::xray::xdrive_is_active(i.value()))
        };
        active.then_some("XDRIVE Share URI/QR is unavailable: no official format has been defined.")
    }

    pub fn build_client_share_uri(
        &mut self,
        inbound_index: usize,
        client_index: usize,
    ) -> Result<String, String> {
        if let Some(reason) = self.inbound_xdrive_share_blocked_reason(inbound_index) {
            return Err(reason.to_owned());
        }
        use crate::xray::{
            ShareProtocol, ShareSecurity, ShareTransport, ShareUriRequest, StreamMethod,
            build_share_uri, parse_inbound_protocol, parse_inbound_security, parse_inbound_stream,
            public_key_from_private_key,
        };

        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?;
        let inbound = editable
            .sections()
            .inbounds()
            .get(inbound_index)
            .ok_or_else(|| "Inbound not found.".to_owned())?;
        let inbound_value = inbound.value();
        let protocol = inbound_value
            .get("protocol")
            .and_then(|v| v.as_str())
            .and_then(InboundClientProtocol::from_wire)
            .ok_or_else(|| "Unsupported inbound protocol for share URI.".to_owned())?;

        let client = editable
            .client_object(inbound_index, client_index)
            .map_err(|e| e.message())?;

        let (share_protocol, user_id, flow) = match protocol {
            InboundClientProtocol::Vless => {
                let id = client
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Client UUID is empty.".to_owned())?
                    .to_owned();
                let flow = client
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                (ShareProtocol::Vless, id, flow)
            }
            InboundClientProtocol::Trojan => {
                let password = client
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Client password is empty.".to_owned())?
                    .to_owned();
                (ShareProtocol::Trojan, password, None)
            }
            InboundClientProtocol::Hysteria => {
                let auth = client
                    .get("auth")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Hysteria auth is empty.".to_owned())?
                    .to_owned();
                (ShareProtocol::Hysteria, auth, None)
            }
            InboundClientProtocol::Tunnel => {
                return Err("Share URI is not available for Tunnel inbounds.".to_owned());
            }
            InboundClientProtocol::Tun => {
                return Err("Share URI is not available for TUN inbounds.".to_owned());
            }
        };

        let address = self.connection_draft.host.trim().to_owned();
        if address.is_empty() {
            return Err("Connection host is empty.".to_owned());
        }

        // Non-scalar `port` (range/array) has no summary-level scalar (Roadmap §3:118); Hysteria2
        // "port hopping" syntax lets the hy2 share link use it directly (Roadmap §3:121).
        let port_hop = crate::xray::port_hop_syntax(inbound_value);
        let port = self
            .loaded_config
            .inbounds()
            .get(inbound_index)
            .and_then(|row| row.port)
            .or_else(|| {
                self.inbound_editor_session
                    .as_ref()
                    .filter(|s| !s.is_add && s.inbound_index == inbound_index)
                    .and_then(|s| s.general.port)
            })
            .or_else(|| port_hop.as_deref().and_then(crate::xray::first_hop_port))
            .ok_or_else(|| "Inbound port is missing.".to_owned())?;

        let remark = client
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                inbound_value
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            });

        // Prefer live editor drafts when editing this inbound.
        let (security_draft, stream_draft, protocol_draft, session_pk, session_enc, session_pqv) =
            if let Some(session) = self
                .inbound_editor_session
                .as_ref()
                .filter(|s| !s.is_add && s.inbound_index == inbound_index)
            {
                (
                    session.security.clone(),
                    session.stream.clone(),
                    Some(session.protocol.clone()),
                    session.ephemeral_public_key.clone(),
                    session.ephemeral_client_encryption.clone(),
                    session.ephemeral_mldsa65_verify.clone(),
                )
            } else {
                (
                    Some(parse_inbound_security(inbound_value)),
                    parse_inbound_stream(inbound_value),
                    parse_inbound_protocol(inbound_value),
                    None,
                    None,
                    None,
                )
            };

        let tag = inbound_value
            .get("tag")
            .and_then(|v| v.as_str())
            .or_else(|| {
                self.inbound_editor_session
                    .as_ref()
                    .and_then(|s| s.general.tag.as_deref())
            });
        let stored = self.share_materials.get(tag, inbound_index);
        let mut public_key = session_pk
            .or_else(|| stored.and_then(|m| m.public_key.clone()))
            .filter(|s| !s.trim().is_empty());
        let client_encryption = session_enc
            .or_else(|| stored.and_then(|m| m.client_encryption.clone()))
            .filter(|s| !s.trim().is_empty());
        let mldsa65_verify = session_pqv
            .or_else(|| stored.and_then(|m| m.mldsa65_verify.clone()))
            .filter(|s| !s.trim().is_empty());
        let pin_sha256 = stored
            .and_then(|m| m.cert_pin_sha256.clone())
            .filter(|s| !s.trim().is_empty());

        if public_key.is_none()
            && let Some(private_key) = security_draft
                .as_ref()
                .map(|s| s.reality.private_key.trim())
                .filter(|s| !s.is_empty())
        {
            {
                let derived = public_key_from_private_key(private_key)?;
                self.share_materials
                    .merge(tag, inbound_index, Some(derived.clone()), None, None);
                public_key = Some(derived);
            }
        }

        let mode = security_draft
            .as_ref()
            .map(|s| s.mode)
            .unwrap_or(InboundSecurityMode::None);
        let security = match mode {
            InboundSecurityMode::Reality => {
                let reality = &security_draft
                    .as_ref()
                    .ok_or_else(|| "Reality settings missing.".to_owned())?
                    .reality;
                let pbk = public_key.ok_or_else(|| {
                    "Reality PublicKey is missing. Generate x25519 on the Security tab first."
                        .to_owned()
                })?;
                let short_id = if let Some(sid) = reality
                    .short_ids
                    .iter()
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())
                {
                    sid.to_owned()
                } else if !reality.short_ids.is_empty() {
                    String::new()
                } else {
                    return Err("Reality shortIds is empty.".to_owned());
                };
                let server_name = reality
                    .server_names
                    .iter()
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())
                    .ok_or_else(|| "Reality serverNames is empty.".to_owned())?
                    .to_owned();
                ShareSecurity::Reality {
                    public_key: pbk,
                    short_id,
                    server_name,
                    fingerprint: "chrome".to_owned(),
                    spider_x: "/".to_owned(),
                    mldsa65_verify,
                }
            }
            InboundSecurityMode::Tls => {
                let server_name = security_draft.as_ref().and_then(|s| {
                    let name = s.tls.server_name.trim();
                    if name.is_empty() {
                        None
                    } else {
                        Some(name.to_owned())
                    }
                });
                let alpn = security_draft
                    .as_ref()
                    .map(|s| s.tls.alpn.clone())
                    .unwrap_or_default();
                ShareSecurity::Tls {
                    server_name,
                    insecure: false,
                    alpn,
                }
            }
            InboundSecurityMode::None => {
                if matches!(
                    protocol,
                    InboundClientProtocol::Trojan | InboundClientProtocol::Hysteria
                ) {
                    return Err(
                        "Share URI requires TLS or Reality. Configure Security first.".to_owned(),
                    );
                }
                ShareSecurity::None
            }
        };

        if matches!(
            stream_draft.method,
            Some(StreamMethod::Ws) | Some(StreamMethod::Mkcp)
        ) && !matches!(mode, InboundSecurityMode::Tls)
        {
            return Err(match stream_draft.method {
                Some(StreamMethod::Mkcp) => {
                    "mKCP share requires TLS. Configure Security → tls first.".to_owned()
                }
                _ => "WebSocket share requires TLS. Configure Security → tls first.".to_owned(),
            });
        }

        let transport = match stream_draft.method {
            Some(StreamMethod::Xdrive) => {
                return Err(
                    "XDRIVE Share URI/QR is unavailable: no official format has been defined."
                        .to_owned(),
                );
            }
            Some(StreamMethod::Tcp) => ShareTransport::Tcp,
            Some(StreamMethod::Xhttp) => {
                use crate::xray::xhttp_extra_json;
                let path = {
                    let path = stream_draft.xhttp.path().trim();
                    if path.is_empty() {
                        "/".to_owned()
                    } else {
                        path.to_owned()
                    }
                };
                let host = {
                    let host = stream_draft.xhttp.host().trim();
                    if host.is_empty() {
                        None
                    } else {
                        Some(host.to_owned())
                    }
                };
                let mode = {
                    let mode = stream_draft.xhttp.mode().trim();
                    if mode.is_empty() {
                        None
                    } else {
                        Some(mode.to_owned())
                    }
                };
                ShareTransport::Xhttp {
                    path,
                    host,
                    mode,
                    extra: xhttp_extra_json(&stream_draft.xhttp),
                }
            }
            Some(StreamMethod::Grpc) => ShareTransport::Grpc {
                service_name: stream_draft.grpc.service_name.clone(),
            },
            Some(StreamMethod::Ws) => {
                use crate::xray::join_ws_path_and_ed;
                let path = join_ws_path_and_ed(&stream_draft.ws.path, stream_draft.ws.ed);
                let path = if path.is_empty() {
                    "/".to_owned()
                } else {
                    path
                };
                let host = {
                    let host = stream_draft.ws.host.trim();
                    if host.is_empty() {
                        None
                    } else {
                        Some(host.to_owned())
                    }
                };
                ShareTransport::Ws { path, host }
            }
            Some(StreamMethod::Mkcp) => ShareTransport::Kcp,
            Some(StreamMethod::Hysteria) => ShareTransport::Tcp, // unused for hy2 builder
            None if stream_draft.other_method.is_none() => ShareTransport::Tcp,
            None => {
                return Err(format!(
                    "Share URI does not support stream method '{}'.",
                    stream_draft.other_method.as_deref().unwrap_or("unknown")
                ));
            }
        };

        let encryption = match protocol {
            InboundClientProtocol::Vless => {
                let decryption = match &protocol_draft {
                    Some(InboundProtocolDraft::Vless { decryption, .. }) => decryption.trim(),
                    _ => "none",
                };
                if decryption.is_empty() || decryption == "none" {
                    "none".to_owned()
                } else {
                    client_encryption.ok_or_else(|| {
                        "VLESS client encryption is missing. Generate vlessenc on the Protocol tab first."
                            .to_owned()
                    })?
                }
            }
            _ => "none".to_owned(),
        };

        let obfs_salamander_password = if matches!(protocol, InboundClientProtocol::Hysteria) {
            Self::hysteria_share_obfs(Some(inbound_value), &stream_draft)?
        } else {
            None
        };
        // VLESS / Trojan links carry the client's FinalMask as `fm` (Roadmap §2.6 stage 6.1).
        let finalmask = match protocol {
            InboundClientProtocol::Vless | InboundClientProtocol::Trojan => {
                Self::client_finalmask_of(
                    Some(inbound_value),
                    &stream_draft,
                    security_draft.as_ref(),
                )?
                .map(|finalmask| finalmask.compact_json())
            }
            _ => None,
        };

        let request = ShareUriRequest {
            protocol: share_protocol,
            user_id,
            address,
            port,
            remark,
            flow,
            encryption,
            security,
            transport,
            port_hop,
            obfs_salamander_password,
            pin_sha256,
            finalmask,
        };
        build_share_uri(&request).map_err(|e| e.detail().to_owned())
    }

    /// The client's FinalMask for an inbound (Roadmap §2.6 stage 6.1): the chain its listener
    /// uses, as [`crate::xray::client_finalmask`] mirrors it. `stream` / `security` are the typed
    /// drafts (editor session or disk), `on_disk` the saved inbound when there is one.
    ///
    /// Only the chain the transport dials through goes to the client — `udp[]` for mKCP,
    /// Hysteria and XHTTP/3 (TLS with `alpn` exactly `["h3"]`), `tcp[]` otherwise; VLESS / Trojan
    /// / Hysteria have no separate UDP worker (`inbound_finalmask_chain_use`). A chain on disk the
    /// typed model can't read is an error, not "no masks": the client built from it would not
    /// connect.
    fn client_finalmask_of(
        on_disk: Option<&serde_json::Value>,
        stream: &crate::xray::InboundStreamDraft,
        security: Option<&InboundSecurityDraft>,
    ) -> Result<Option<crate::xray::ClientFinalMask>, String> {
        use crate::xray::{FinalMaskChain, StreamMethod};

        if stream.finalmask_foreign {
            return Err(
                "streamSettings.finalmask is not a JSON object — fix it on the Raw JSON tab before sharing."
                    .to_owned(),
            );
        }
        let http3 = security.is_some_and(|security| {
            security.mode == InboundSecurityMode::Tls
                && crate::xray::alpn_selects_http3(&security.tls.alpn)
        });
        let chain = match stream.method {
            Some(StreamMethod::Mkcp | StreamMethod::Hysteria) => FinalMaskChain::Udp,
            Some(StreamMethod::Xhttp) if http3 => FinalMaskChain::Udp,
            Some(_) => FinalMaskChain::Tcp,
            None if stream.other_method.is_none() => FinalMaskChain::Tcp,
            None => return Ok(None),
        };
        let (layers, typed) = match chain {
            FinalMaskChain::Tcp => (&stream.finalmask_tcp, stream.write_finalmask_tcp),
            FinalMaskChain::Udp => (&stream.finalmask_udp, stream.write_finalmask_udp),
        };
        let on_disk_chain = on_disk
            .and_then(|inbound| {
                inbound.pointer(&format!("/streamSettings/finalmask/{}", chain.key()))
            })
            .is_some_and(|value| !value.is_null());
        if on_disk_chain && !typed {
            return Err(format!(
                "streamSettings.finalmask.{} can't be read — fix it on the Stream tab before sharing.",
                chain.key()
            ));
        }
        Ok(crate::xray::client_finalmask(&[(chain, layers.as_slice())]))
    }

    /// The FinalMask a client of inbound `inbound_index` needs, for the Share menu's "Copy client
    /// finalmask JSON" (Roadmap §2.6 stage 6.1). `Ok(None)` when the client needs no masks or the
    /// protocol has no share link; `Err` when the chain can't be read (Share then says why).
    /// Like [`Self::build_client_share_uri`], prefers the open editor draft of that inbound.
    pub fn client_share_finalmask(
        &self,
        inbound_index: usize,
    ) -> Result<Option<ClientShareFinalMask>, String> {
        let Some(inbound) = self
            .loaded_config
            .editable()
            .and_then(|editable| editable.sections().inbounds().get(inbound_index))
            .map(|inbound| inbound.value())
        else {
            return Ok(None);
        };
        let in_share_uri = match inbound
            .get("protocol")
            .and_then(serde_json::Value::as_str)
            .and_then(InboundClientProtocol::from_wire)
        {
            Some(InboundClientProtocol::Vless | InboundClientProtocol::Trojan) => true,
            Some(InboundClientProtocol::Hysteria) => false,
            _ => return Ok(None),
        };
        let session = self
            .inbound_editor_session
            .as_ref()
            .filter(|s| !s.is_add && s.inbound_index == inbound_index);
        let finalmask = match session {
            Some(session) => Self::client_finalmask_of(
                Some(inbound),
                &session.stream,
                session.security.as_ref(),
            )?,
            None => Self::client_finalmask_of(
                Some(inbound),
                &crate::xray::parse_inbound_stream(inbound),
                Some(&crate::xray::parse_inbound_security(inbound)),
            )?,
        };
        Ok(finalmask.map(|finalmask| ClientShareFinalMask {
            json: finalmask.pretty_json(),
            layer_types: finalmask.layer_types,
            notes: finalmask.notes,
            in_share_uri,
        }))
    }

    /// hy2 `obfs` of a Hysteria inbound, from the typed `finalmask.udp` chain (Roadmap §2.6 stage
    /// 4.1). `stream` is the typed draft (editor session or disk); `on_disk` the saved inbound,
    /// when there is one. A chain on disk the typed model can't read must not silently become
    /// "no obfs": the client built from the link would not connect.
    fn hysteria_share_obfs(
        on_disk: Option<&serde_json::Value>,
        stream: &crate::xray::InboundStreamDraft,
    ) -> Result<Option<String>, String> {
        let udp_on_disk = on_disk
            .and_then(|inbound| inbound.pointer("/streamSettings/finalmask/udp"))
            .is_some_and(|udp| !udp.is_null());
        if udp_on_disk && !stream.write_finalmask_udp {
            return Err(
                "streamSettings.finalmask.udp can't be read — fix it on the Stream tab before sharing."
                    .to_owned(),
            );
        }
        crate::xray::hy2_share_obfs(&stream.finalmask_udp)
    }

    /// Why share links of the Hysteria inbound `inbound_index` are disabled by its
    /// `finalmask.udp` chain (Roadmap §2.6 stage 4.1); `None` when they are not, or the inbound is
    /// not Hysteria. Like [`Self::build_client_share_uri`], prefers the open editor draft of that
    /// inbound — the Users page shows it as a warning, so the missing Share is explained.
    pub fn hy2_share_blocked_reason(&self, inbound_index: usize) -> Option<String> {
        let inbound = self
            .loaded_config
            .editable()?
            .sections()
            .inbounds()
            .get(inbound_index)?
            .value();
        if inbound.get("protocol").and_then(serde_json::Value::as_str) != Some("hysteria") {
            return None;
        }
        let session_stream = self
            .inbound_editor_session
            .as_ref()
            .filter(|s| !s.is_add && s.inbound_index == inbound_index)
            .map(|s| &s.stream);
        let parsed;
        let stream = match session_stream {
            Some(stream) => stream,
            None => {
                parsed = crate::xray::parse_inbound_stream(inbound);
                &parsed
            }
        };
        Self::hysteria_share_obfs(Some(inbound), stream).err()
    }

    /// [`Self::hy2_share_blocked_reason`] for the open inbound editor session (Add sessions too):
    /// what Share will say about the chain being edited on the Stream tab once it is saved.
    pub fn editor_hy2_share_blocked_reason(&self) -> Option<String> {
        let session = self.inbound_editor_session.as_ref()?;
        if session.stream.method != Some(crate::xray::StreamMethod::Hysteria) {
            return None;
        }
        let on_disk = if session.is_add {
            None
        } else {
            self.loaded_config
                .editable()
                .and_then(|editable| editable.sections().inbounds().get(session.inbound_index))
                .map(|inbound| inbound.value())
        };
        Self::hysteria_share_obfs(on_disk, &session.stream).err()
    }

    /// Why "Migrate header/seed to FinalMask" (Roadmap §2.6 stage 5.2) can't run for the open
    /// editor session, if it can't: the installed core predates `mkcp-legacy` (before v26.1.31
    /// the legacy keys even still work), or `finalmask.udp` is on disk but the typed model could
    /// not read it, so writing the new chain would replace it. `None` also when there is nothing
    /// to migrate — the editor then shows no button. Draft-level refusals (a non-empty chain, a
    /// value without a faithful equivalent) come from the migration itself.
    pub fn editor_kcp_legacy_migration_blocked_reason(&self) -> Option<String> {
        let session = self.inbound_editor_session.as_ref()?;
        if session.stream.method != Some(crate::xray::StreamMethod::Mkcp)
            || !session.stream.kcp.has_legacy_obfuscation()
        {
            return None;
        }
        if let Some(installed) = self.xray_core_version()
            && !crate::xray::CoreFeature::MkcpLegacyMask.available_in(Some(installed))
        {
            return Some(format!(
                "the installed Xray-core {installed} has no `mkcp-legacy` mask (v26.6.1+, \
                 XTLS/Xray-core#6201) — upgrade the core first"
            ));
        }
        let udp_on_disk = !session.is_add
            && self
                .loaded_config
                .editable()
                .and_then(|editable| editable.sections().inbounds().get(session.inbound_index))
                .and_then(|inbound| inbound.value().pointer("/streamSettings/finalmask/udp"))
                .is_some_and(|udp| !udp.is_null());
        if udp_on_disk && !session.stream.write_finalmask_udp {
            return Some(
                "streamSettings.finalmask.udp on disk can't be read by the editor; fix it on the \
                 Raw JSON tab first"
                    .to_owned(),
            );
        }
        None
    }

    /// Runs the mKCP header/seed migration on the editor draft (Roadmap §2.6 stage 5.2) and
    /// fills the session's JSON diff preview, so the change is reviewed before Save writes it.
    /// Returns a status line; `Err` = the migration was refused and the draft is unchanged. A
    /// preview that fails for another reason in the draft does not undo the migration — the
    /// status line says so.
    pub fn migrate_editor_kcp_legacy_obfuscation(&mut self) -> Result<String, String> {
        if let Some(reason) = self.editor_kcp_legacy_migration_blocked_reason() {
            return Err(reason);
        }
        let session = self
            .inbound_editor_session
            .as_mut()
            .ok_or_else(|| "Not editing an inbound.".to_owned())?;
        let added = session.stream.migrate_kcp_legacy_obfuscation()?;
        session.dirty = true;
        let moved = format!(
            "Moved kcpSettings.header/seed into finalmask.udp ({added} mkcp-legacy layer(s))."
        );
        Ok(match self.preview_inbound_shell_diff() {
            Ok(()) => format!("{moved} Review the diff, then Save."),
            Err(error) => format!("{moved} Diff preview unavailable: {error}"),
        })
    }

    /// Refreshes the fingerprint in the editor session after a users mutation.
    ///
    /// Must NOT clear the session. Called after successful user Add/Update/Delete.
    pub fn refresh_editor_fingerprint(&mut self) {
        let Some(session) = &self.inbound_editor_session else {
            return;
        };
        if session.is_add {
            return;
        }
        let inbound_index = session.inbound_index;
        match self.build_inbound_ref(inbound_index) {
            Ok(new_ref) => {
                if let Some(s) = &mut self.inbound_editor_session {
                    s.inbound_ref = Some(new_ref);
                }
            }
            Err(_) => {
                // Inbound no longer findable — discard session to avoid stale fingerprint.
                self.inbound_editor_session = None;
            }
        }
    }

    /// Saves the IB-L1 editor session via unified Shell Save.
    pub fn start_save_inbound_shell(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let (inbound_ref, general, protocol, stream, sniffing, security) = {
            let session = self
                .inbound_editor_session
                .as_ref()
                .ok_or_else(|| "Not editing an inbound.".to_owned())?;
            if session.is_add {
                return Err("Use start_add_inbound for Add mode.".to_owned());
            }
            let inbound_ref = session
                .inbound_ref
                .clone()
                .ok_or_else(|| "Missing inbound ref.".to_owned())?;
            (
                inbound_ref,
                session.general.clone(),
                session.protocol.clone(),
                session.stream.clone(),
                session.sniffing.clone(),
                session.security.clone(),
            )
        };
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let request = UpdateInboundShellRequest {
            inbound_ref,
            general,
            protocol,
            stream,
            sniffing,
            security,
        };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::UpdatingInboundShell;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", "starting inbound shell save");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_update_inbound_shell(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Submits an Add Inbound request from the editor session.
    pub fn start_add_inbound(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let (protocol, general, protocol_draft, stream, sniffing, security) = {
            let session = self
                .inbound_editor_session
                .as_ref()
                .ok_or_else(|| "No Add session active.".to_owned())?;
            if !session.is_add {
                return Err("Use start_save_inbound_shell for Edit mode.".to_owned());
            }
            let protocol = match &session.protocol {
                InboundProtocolDraft::Vless { .. } => InboundClientProtocol::Vless,
                InboundProtocolDraft::Trojan { .. } => InboundClientProtocol::Trojan,
                InboundProtocolDraft::Hysteria { .. } => InboundClientProtocol::Hysteria,
                InboundProtocolDraft::Tunnel { .. } => InboundClientProtocol::Tunnel,
                InboundProtocolDraft::Tun { .. } => InboundClientProtocol::Tun,
            };
            (
                protocol,
                session.general.clone(),
                session.protocol.clone(),
                session.stream.clone(),
                session.sniffing.clone(),
                session.security.clone(),
            )
        };
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let preferred_source_file = editable.primary_source_file().map(str::to_owned);
        let request = AddInboundRequest {
            protocol,
            general,
            protocol_draft,
            stream,
            sniffing,
            security,
            preferred_source_file,
        };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::AddingInbound;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", "starting add inbound");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_add_inbound(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Returns human-readable routing references to an inbound's current tag, without mutating
    /// anything. Used to warn the user before they confirm Delete (Roadmap §3:117); the actual
    /// hard-block still lives server-side in [`crate::xray::config::modify::delete_inbound`].
    pub fn inbound_tag_reference_preview(&self, inbound_index: usize) -> Vec<String> {
        let Some(editable) = self.loaded_config.editable() else {
            return Vec::new();
        };
        let Some(tag) = editable
            .sections()
            .inbounds()
            .get(inbound_index)
            .and_then(|inbound| inbound.value().get("tag"))
            .and_then(|value| value.as_str())
        else {
            return Vec::new();
        };
        crate::xray::inbound_tag_references(editable.sections(), tag)
    }

    /// Deletes an inbound by merged index (any protocol; fingerprint + routing refs).
    pub fn start_delete_inbound(&mut self, inbound_index: usize) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let _ = editable
            .locate_inbound(inbound_index)
            .map_err(|error| error.message())?;
        let expected_fingerprint = editable
            .inbound_object_fingerprint(inbound_index)
            .map_err(|error| error.message())?;
        let request = DeleteInboundRequest {
            inbound_index,
            expected_fingerprint: Some(expected_fingerprint),
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::DeletingInbound;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", inbound_index, "starting delete inbound");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_delete_inbound(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Deletes an outbound by merged index (any protocol; fingerprint + routing refs).
    pub fn start_delete_outbound(&mut self, outbound_index: usize) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let _ = editable
            .locate_outbound(outbound_index)
            .map_err(|error| error.message())?;
        let expected_fingerprint = editable
            .outbound_object_fingerprint(outbound_index)
            .map_err(|error| error.message())?;
        let request = crate::xray::DeleteOutboundRequest {
            outbound_index,
            expected_fingerprint: Some(expected_fingerprint),
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.outbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::DeletingOutbound;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", outbound_index, "starting delete outbound");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::outbound_ops::run_delete_outbound(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Duplicates a shell-editable outbound (Freedom/Blackhole/DNS) by merged index (Roadmap §2.4:98).
    pub fn start_duplicate_outbound(&mut self, outbound_index: usize) -> Result<(), String> {
        if self.outbound_duplicate_requires_migration(outbound_index) {
            return Err(
                "Convert nested endpoint settings before duplicating on Xray 26.12.22 or later."
                    .into(),
            );
        }
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let _ = editable
            .locate_outbound(outbound_index)
            .map_err(|error| error.message())?;
        let request = crate::xray::DuplicateOutboundRequest { outbound_index };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.outbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::DuplicatingOutbound;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", outbound_index, "starting duplicate outbound");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::outbound_ops::run_duplicate_outbound(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Returns human-readable routing/balancer references to an outbound's current tag, without
    /// mutating anything. Used to preview rename impact before the user commits (Roadmap §2.4:99).
    pub fn outbound_tag_reference_preview(&self, outbound_index: usize) -> Vec<String> {
        let Some(editable) = self.loaded_config.editable() else {
            return Vec::new();
        };
        let Some(tag) = editable
            .sections()
            .outbounds()
            .get(outbound_index)
            .and_then(|outbound| outbound.value().get("tag"))
            .and_then(|value| value.as_str())
        else {
            return Vec::new();
        };
        let mut references = crate::xray::outbound_tag_references(editable.sections(), tag);
        references.extend(crate::xray::routing_script_reference(editable.sections()));
        references
    }

    /// Renames an outbound's tag by merged index (any protocol; Roadmap §2.4:99).
    ///
    /// Never blocked by stale routing/balancer references to the old tag — those are surfaced
    /// via the status message after the rename completes (see [`Self::poll_outbound_mutation`]).
    pub fn start_rename_outbound_tag(
        &mut self,
        outbound_index: usize,
        new_tag: String,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let _ = editable
            .locate_outbound(outbound_index)
            .map_err(|error| error.message())?;
        let expected_fingerprint = editable
            .outbound_object_fingerprint(outbound_index)
            .map_err(|error| error.message())?;
        let request = crate::xray::RenameOutboundTagRequest {
            outbound_index,
            expected_fingerprint: Some(expected_fingerprint),
            new_tag,
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.outbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::RenamingOutboundTag;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", outbound_index, "starting rename outbound tag");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::outbound_ops::run_rename_outbound_tag(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Pretty-printed current outbound JSON + fingerprint, for the raw JSON escape hatch tab
    /// (Roadmap §3:125). Works for **any** protocol, including ones with no structured editor.
    pub fn outbound_raw_json_view(&self, outbound_index: usize) -> Option<(String, String)> {
        let editable = self.loaded_config.editable()?;
        let outbound = editable.sections().outbounds().get(outbound_index)?;
        let pretty = serde_json::to_string_pretty(outbound.value()).ok()?;
        let fingerprint = editable.outbound_object_fingerprint(outbound_index).ok()?;
        Some((pretty, fingerprint))
    }

    /// Nested field present in an existing outbound, including null and malformed values.
    pub fn outbound_nested_key(&self, index: usize) -> Option<&'static str> {
        let row = self
            .loaded_config
            .editable()?
            .sections()
            .outbounds()
            .get(index)?;
        crate::xray::config::legacy_endpoint_key(row.value())
    }

    /// The old core can still duplicate legacy objects without changing their representation.
    pub fn outbound_duplicate_requires_migration(&self, index: usize) -> bool {
        self.xray_core_version()
            .is_some_and(|v| v >= crate::xray::config::DECEMBER_RELEASE)
            && self.outbound_nested_key(index).is_some()
    }

    pub fn december_core(&self) -> bool {
        self.xray_core_version()
            .is_some_and(|v| v >= crate::xray::config::DECEMBER_RELEASE)
    }
    pub fn supports_firewall(&self) -> bool {
        self.december_core()
    }

    fn endpoint_replacement(&self, index: usize) -> Result<(serde_json::Value, String), String> {
        self.outbound_conversion(index, false)
    }

    fn outbound_conversion(
        &self,
        index: usize,
        blackhole: bool,
    ) -> Result<(serde_json::Value, String), String> {
        let editable = self
            .loaded_config
            .editable()
            .ok_or("Configuration not loaded.")?;
        let original = editable
            .sections()
            .outbounds()
            .get(index)
            .ok_or("Outbound not found.")?
            .value();
        let flat = if blackhole {
            if !self.supports_firewall() {
                return Err("Freedom firewall requires Xray 26.12.22 or later.".into());
            }
            crate::xray::config::convert_blackhole(original)?
        } else {
            crate::xray::config::flatten_legacy_endpoint(original)?
                .ok_or("Already using flat settings.")?
        };
        let fingerprint = editable
            .outbound_object_fingerprint(index)
            .map_err(|e| e.message())?;
        Ok((flat, fingerprint))
    }

    /// Dry-run only. Only supported protocols with a lossless mapping reach the confirm step.
    pub fn preview_endpoint_migration(
        &self,
        index: usize,
    ) -> Result<EndpointMigrationPreview, String> {
        let key = self
            .outbound_nested_key(index)
            .ok_or("No nested endpoint.")?;
        self.preview_outbound_conversion(index, key)
    }

    pub fn preview_blackhole_conversion(
        &self,
        index: usize,
    ) -> Result<EndpointMigrationPreview, String> {
        self.preview_outbound_conversion(index, "blackhole")
    }

    fn preview_outbound_conversion(
        &self,
        index: usize,
        key: &'static str,
    ) -> Result<EndpointMigrationPreview, String> {
        let (flat, fingerprint) = if key == "blackhole" {
            self.outbound_conversion(index, true)?
        } else {
            self.endpoint_replacement(index)?
        };
        let mut copy = self
            .loaded_config
            .editable()
            .ok_or("Configuration not loaded.")?
            .clone();
        let outcome = crate::xray::replace_outbound_raw_json(
            &mut copy,
            crate::xray::ReplaceOutboundRawJsonRequest {
                outbound_index: index,
                expected_fingerprint: Some(fingerprint.clone()),
                new_value: flat,
            },
        )
        .map_err(|e| e.message())?;
        let entries = crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        );
        Ok(EndpointMigrationPreview {
            index,
            fingerprint,
            key,
            entries,
        })
    }

    /// Rebuild the proposed object from the reviewed snapshot before entering the shared write path.
    pub fn start_endpoint_migration(
        &mut self,
        preview: &EndpointMigrationPreview,
    ) -> Result<(), String> {
        let (flat, fingerprint) =
            self.outbound_conversion(preview.index, preview.key == "blackhole")?;
        if fingerprint != preview.fingerprint {
            return Err("Outbound changed. Preview the conversion again.".into());
        }
        if self.config_validate_hint().binary_path.is_none() {
            return Err("Run discovery to locate Xray before converting settings.".into());
        }
        self.start_outbound_replacement(preview.index, flat, fingerprint)
    }

    /// Dry-runs a raw JSON outbound replace and returns a redacted structural diff preview,
    /// without mutating the loaded config or touching the remote (Roadmap §3:126).
    pub fn preview_replace_outbound_raw_json_diff(
        &self,
        outbound_index: usize,
        raw_text: &str,
        expected_fingerprint: String,
    ) -> Result<Vec<crate::xray::JsonDiffEntry>, String> {
        let new_value: serde_json::Value =
            serde_json::from_str(raw_text).map_err(|error| format!("Invalid JSON: {error}"))?;
        if !new_value.is_object() {
            return Err("Outbound must be a JSON object.".to_owned());
        }
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::ReplaceOutboundRawJsonRequest {
            outbound_index,
            expected_fingerprint: Some(expected_fingerprint),
            new_value,
        };
        let outcome = crate::xray::replace_outbound_raw_json(&mut editable, request)
            .map_err(|e| e.message())?;
        Ok(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ))
    }

    /// Dry-runs an outbound tag rename and returns a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (Roadmap §3:126).
    pub fn preview_rename_outbound_tag_diff(
        &self,
        outbound_index: usize,
        new_tag: &str,
    ) -> Result<Vec<crate::xray::JsonDiffEntry>, String> {
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::RenameOutboundTagRequest {
            outbound_index,
            expected_fingerprint: None,
            new_tag: new_tag.to_owned(),
        };
        let outcome =
            crate::xray::rename_outbound_tag(&mut editable, request).map_err(|e| e.message())?;
        Ok(crate::xray::redacted_json_diff_bytes(
            &outcome.outcome.original_serialized,
            &outcome.outcome.serialized,
        ))
    }

    /// Dry-runs an outbound duplicate and returns a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (Roadmap §3:126).
    pub fn preview_duplicate_outbound_diff(
        &self,
        outbound_index: usize,
    ) -> Result<Vec<crate::xray::JsonDiffEntry>, String> {
        if self.outbound_duplicate_requires_migration(outbound_index) {
            return Err(
                "Convert nested endpoint settings before duplicating on Xray 26.12.22 or later."
                    .into(),
            );
        }
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::DuplicateOutboundRequest { outbound_index };
        let outcome =
            crate::xray::duplicate_outbound(&mut editable, request).map_err(|e| e.message())?;
        Ok(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ))
    }

    /// Parses `raw_text`, validates it's a JSON object, and starts a remote replace of the
    /// outbound's entire JSON object (Roadmap §3:125 escape hatch — any protocol).
    pub fn start_replace_outbound_raw_json(
        &mut self,
        outbound_index: usize,
        raw_text: &str,
        expected_fingerprint: String,
    ) -> Result<(), String> {
        let new_value: serde_json::Value =
            serde_json::from_str(raw_text).map_err(|error| format!("Invalid JSON: {error}"))?;
        if !new_value.is_object() {
            return Err("Outbound must be a JSON object.".to_owned());
        }
        self.start_outbound_replacement(outbound_index, new_value, expected_fingerprint)
    }

    fn start_outbound_replacement(
        &mut self,
        outbound_index: usize,
        new_value: serde_json::Value,
        expected_fingerprint: String,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::ReplaceOutboundRawJsonRequest {
            outbound_index,
            expected_fingerprint: Some(expected_fingerprint),
            new_value,
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.outbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::ReplacingOutboundRawJson;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", outbound_index, "starting outbound raw json replace");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::outbound_ops::run_replace_outbound_raw_json(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    // ─── Confdir files (Roadmap §2.5:107) ────────────────────────────────────

    /// Builds the read-only Config Files page model.
    pub fn confdir_files_page_model(&self) -> ConfdirFilesPageModel {
        build_confdir_files_page_model(self.ssh_status, &self.discovery, &self.loaded_config)
    }

    /// Returns `true` when a confdir-file Add/Remove is in flight.
    pub fn is_confdir_file_mutation_busy(&self) -> bool {
        self.confdir_file_mutation_rx.is_some()
            || matches!(
                self.operation,
                CurrentOperation::AddingConfdirFile | CurrentOperation::RemovingConfdirFile
            )
    }

    /// Adds a new, empty file to the confdir (Roadmap §2.5:107).
    pub fn start_add_confdir_file(&mut self, filename: String) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::AddConfdirFileRequest { filename };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.confdir_file_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::AddingConfdirFile;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", "starting add confdir file");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::confdir_ops::run_add_confdir_file(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Removes an empty file from the confdir (Roadmap §2.5:107).
    pub fn start_remove_confdir_file(&mut self, path: String) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::RemoveConfdirFileRequest { path };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.confdir_file_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::RemovingConfdirFile;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", "starting remove confdir file");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::confdir_ops::run_remove_confdir_file(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight confdir-file mutation, if any.
    pub fn poll_confdir_file_mutation(&mut self) {
        let Some(rx) = &self.confdir_file_mutation_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.confdir_file_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                match outcome.result {
                    Ok(super::confdir_ops::ConfdirFileMutationSuccess::Add { editable }) => {
                        self.replace_loaded_editable(editable);
                        self.show_status_message(
                            "Confdir file added. Configuration updated. Xray restart/reload required.",
                        );
                    }
                    Ok(super::confdir_ops::ConfdirFileMutationSuccess::Remove {
                        editable,
                        removed_path: _,
                    }) => {
                        self.replace_loaded_editable(editable);
                        self.show_status_message(
                            "Confdir file removed. Configuration updated. Xray restart/reload required.",
                        );
                    }
                    Err(error) => {
                        let user_message = if error.message().is_empty() {
                            crate::logging::redact::user_message_see_log(
                                "Unable to modify confdir files.",
                            )
                        } else {
                            error.message().to_owned()
                        };
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.confdir_file_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                self.show_status_message(
                    "Confdir file operation failed: worker ended unexpectedly",
                );
            }
        }
    }

    // ─── Backups / Rollback (Roadmap §3:127) ─────────────────────────────────

    /// Read-only model for the Backups page.
    pub fn backups_page_model(&self) -> BackupsPageModel {
        build_backups_page_model(self.ssh_status, &self.discovery, &self.loaded_config)
    }

    /// `true` while a backup listing is in flight for `original_path`.
    pub fn is_listing_backups(&self, original_path: &str) -> bool {
        self.backup_list_rx.is_some() && self.backup_list_target.as_deref() == Some(original_path)
    }

    /// Last listing result for `original_path`, if one was requested (`None` before the first
    /// `start_list_backups` call for this file, or while a *different* file's listing is
    /// in flight and this one hasn't been requested yet).
    pub fn backup_list_result(
        &self,
        original_path: &str,
    ) -> Option<&Result<Vec<ConfigBackup>, String>> {
        if self.backup_list_target.as_deref() == Some(original_path) {
            self.backup_list_result.as_ref()
        } else {
            None
        }
    }

    /// Starts a background listing of previously created backups for `original_path`
    /// (read-only; mirrors `start_unit_host_probe`/`start_fetch_unit_file` — no
    /// `CurrentOperation`, not gated by `is_any_remote_busy`). No-op while this exact file's
    /// listing is already in flight.
    pub fn start_list_backups(&mut self, original_path: String) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_listing_backups(&original_path) {
            return Ok(());
        }
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => profile,
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.backup_list_rx = Some(rx);
        self.backup_list_target = Some(original_path.clone());
        self.backup_list_result = None;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        info!(target: "app", path = %original_path, "starting backup listing");
        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            let outcome = runtime.block_on(run_list_backups(
                &client,
                &profile,
                &secrets,
                &remote,
                original_path,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight backup listing, if any.
    pub fn poll_backup_list(&mut self) {
        let Some(rx) = &self.backup_list_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(BackupListOutcome {
                original_path,
                result,
            }) => {
                self.backup_list_rx = None;
                if self.backup_list_target.as_deref() == Some(original_path.as_str()) {
                    self.backup_list_result = Some(result);
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.backup_list_rx = None;
                self.backup_list_result = Some(Err("worker ended unexpectedly".to_owned()));
            }
        }
    }

    /// `true` while a backup's content is being fetched for the pre-restore diff preview.
    pub fn is_fetching_backup_content(&self, backup_path: &str) -> bool {
        self.backup_content_rx.is_some()
            && self.backup_content_target.as_deref() == Some(backup_path)
    }

    /// Last content-fetch result for `backup_path`, if one was requested.
    pub fn backup_content_result(&self, backup_path: &str) -> Option<&Result<Vec<u8>, String>> {
        if self.backup_content_target.as_deref() == Some(backup_path) {
            self.backup_content_result.as_ref()
        } else {
            None
        }
    }

    /// Starts a background read of one backup's content, for the pre-restore diff preview
    /// (read-only; same no-`CurrentOperation` contract as `start_list_backups`).
    pub fn start_fetch_backup_content(&mut self, backup_path: String) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_fetching_backup_content(&backup_path) {
            return Ok(());
        }
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => profile,
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.backup_content_rx = Some(rx);
        self.backup_content_target = Some(backup_path.clone());
        self.backup_content_result = None;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", path = %backup_path, "starting backup content fetch");
        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            let outcome = runtime.block_on(run_fetch_backup_content(
                &client,
                &profile,
                &secrets,
                backup_path,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight backup content fetch, if any.
    pub fn poll_backup_content(&mut self) {
        let Some(rx) = &self.backup_content_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(BackupContentOutcome {
                backup_path,
                result,
            }) => {
                self.backup_content_rx = None;
                if self.backup_content_target.as_deref() == Some(backup_path.as_str()) {
                    self.backup_content_result = Some(result);
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.backup_content_rx = None;
                self.backup_content_result = Some(Err("worker ended unexpectedly".to_owned()));
            }
        }
    }

    /// Serializes what Feldjäger currently has loaded for `source_file` — the "current" side
    /// of the pre-restore diff, computed locally (no remote read).
    pub fn current_source_file_bytes(&self, source_file: &str) -> Option<Vec<u8>> {
        self.loaded_config
            .editable()?
            .serialize_source_file(source_file)
            .ok()
    }

    /// `true` while a backup restore is in flight.
    pub fn is_restoring_backup(&self) -> bool {
        self.backup_restore_rx.is_some()
    }

    /// Restores `backup_path`'s content over `original_path` (Roadmap §3:127). Goes through the
    /// full backup → write → `xray run -test` → restore-on-failure pipeline — restoring is
    /// itself reversible, same as every other config mutation.
    pub fn start_restore_backup(
        &mut self,
        original_path: String,
        backup_path: String,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let expected_current_bytes = self
            .current_source_file_bytes(&original_path)
            .ok_or_else(|| "Configuration not loaded.".to_owned())?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.backup_restore_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::RestoringBackup;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", original = %original_path, backup = %backup_path, "starting backup restore");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_restore_backup(
                &client,
                &profile,
                &secrets,
                &remote,
                original_path,
                backup_path,
                expected_current_bytes,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight backup restore, if any.
    pub fn poll_backup_restore(&mut self) {
        let Some(rx) = &self.backup_restore_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(BackupRestoreOutcome { result }) => {
                self.backup_restore_rx = None;
                self.operation = CurrentOperation::Ready;
                match result {
                    Ok(()) => {
                        // The restored file may have changed inbounds/outbounds/anything else
                        // in ways no local patch can safely reproduce — reload everything from
                        // remote, the same recovery path `start_unit_apply` uses after a
                        // successful unit Apply.
                        self.show_status_message("Backup restored. Reloading configuration...");
                        let _ = self.start_discovery();
                        // Listings/content for the restored file are now stale.
                        self.backup_list_result = None;
                        self.backup_content_result = None;
                    }
                    Err(error) => {
                        let user_message = if error.message().is_empty() {
                            crate::logging::redact::user_message_see_log(
                                "Unable to restore backup.",
                            )
                        } else {
                            error.message().to_owned()
                        };
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.backup_restore_rx = None;
                self.operation = CurrentOperation::Ready;
                self.show_status_message("Backup restore failed: worker ended unexpectedly");
            }
        }
    }

    // ─── API Console (Roadmap §3:128 — live `xray api` operations) ──────────

    /// Read-only model for the API Console page.
    pub fn api_console_page_model(&self) -> ApiConsolePageModel {
        build_api_console_page_model(self.ssh_status, &self.discovery, &self.loaded_config)
    }

    fn resolve_binary_path_for_live_api(&self) -> Result<String, String> {
        match &self.discovery {
            DiscoveryState::Succeeded(installation) => Ok(installation
                .binary_path
                .as_ref()
                .map(|p| p.as_str())
                .unwrap_or("/usr/local/bin/xray")
                .to_owned()),
            _ => Err("Xray not discovered; cannot run a live API call.".to_owned()),
        }
    }

    fn resolve_api_server_addr(&self) -> Result<String, String> {
        self.loaded_config
            .editable()
            .and_then(|editable| super::api_console::resolve_api_listen(editable.sections()))
            .ok_or_else(|| "No `api.listen` address in the loaded configuration.".to_owned())
    }

    /// Identity of a live API call for read caching — subcommand + args, not the display label
    /// (two different calls, e.g. inbound users for two different tags, can share a label but
    /// must not share a cached result).
    fn api_call_key(request: &ApiCallRequest) -> String {
        format!("{}\u{1}{}", request.subcommand, request.args.join("\u{1}"))
    }

    /// `true` while a read-only live API call identical to `request` is in flight.
    pub fn is_running_api_read(&self, request: &ApiCallRequest) -> bool {
        let key = Self::api_call_key(request);
        self.api_read_rx.is_some() && self.api_read_key.as_deref() == Some(key.as_str())
    }

    /// Last result for a read-only live API call identical to `request`, if one was started.
    pub fn api_read_result(&self, request: &ApiCallRequest) -> Option<&RemoteCliResult<String>> {
        let key = Self::api_call_key(request);
        match &self.api_read_result {
            Some((k, result)) if k == &key => Some(result),
            _ => None,
        }
    }

    /// Starts a read-only live API call (list/info/count) — mirrors `start_list_backups`: no
    /// `CurrentOperation`, not gated by `is_any_remote_busy`, so it can run alongside other
    /// pages' background reads. No-op while this exact call is already in flight.
    pub fn start_api_read(&mut self, request: ApiCallRequest) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        let key = Self::api_call_key(&request);
        if self.api_read_rx.is_some() && self.api_read_key.as_deref() == Some(key.as_str()) {
            return Ok(());
        }
        let binary_path = self.resolve_binary_path_for_live_api()?;
        let server_addr = self.resolve_api_server_addr()?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.api_read_rx = Some(rx);
        self.api_read_key = Some(key);
        self.api_read_result = None;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let subcommand = request.subcommand;
        info!(target: "app", subcommand, "starting live api read");
        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            let outcome = runtime.block_on(run_api_call(
                &client,
                &profile,
                &secrets,
                binary_path,
                server_addr,
                request,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight read-only live API call, if any.
    pub fn poll_api_read(&mut self) {
        let Some(rx) = &self.api_read_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(ApiCallOutcome { result, .. }) => {
                self.api_read_rx = None;
                if let Some(key) = self.api_read_key.clone() {
                    self.api_read_result = Some((key, result));
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.api_read_rx = None;
                if let Some(key) = self.api_read_key.clone() {
                    self.api_read_result = Some((
                        key,
                        Err(RemoteCliError::new(
                            RemoteCliErrorKind::CommandFailed,
                            "worker ended unexpectedly".to_owned(),
                        )),
                    ));
                }
            }
        }
    }

    /// `true` while a live API mutation (Add/Remove inbound/outbound/user/rule, balancer
    /// override, source IP block, restart logger) is in flight.
    pub fn is_running_api_mutation(&self) -> bool {
        self.api_mutation_rx.is_some()
    }

    /// Label + result of the last completed live API mutation, if any.
    pub fn api_mutation_result(&self) -> Option<&(String, RemoteCliResult<String>)> {
        self.api_mutation_result.as_ref()
    }

    /// Starts a live API mutation. Unlike every other configuration change in this crate, this
    /// **never** touches the config file — it runs `xray api <subcommand>` against the already
    /// running process, so nothing here is backed up, validated, or reversible from Feldjäger's
    /// side (Roadmap §3:128 — the user explicitly accepted this trade-off when choosing the full
    /// HandlerService/RoutingService console scope).
    pub fn start_api_mutation(&mut self, request: ApiCallRequest) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let binary_path = self.resolve_binary_path_for_live_api()?;
        let server_addr = self.resolve_api_server_addr()?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.api_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::ManagingLiveApi {
            text: request.label.clone(),
        };
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let subcommand = request.subcommand;
        info!(target: "app", subcommand, "starting live api mutation");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_api_call(
                &client,
                &profile,
                &secrets,
                binary_path,
                server_addr,
                request,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight live API mutation, if any.
    pub fn poll_api_mutation(&mut self) {
        let Some(rx) = &self.api_mutation_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(ApiCallOutcome { label, result }) => {
                self.api_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                match &result {
                    Ok(_) => self.show_status_message("Live API call completed."),
                    Err(error) => self.show_status_message(error.message()),
                }
                // Live-only mutations can change what a cached list/info read would show
                // (added/removed inbound, outbound, user, rule, balancer target, …) — drop it so
                // the next view reflects current runtime state instead of a stale one.
                self.api_read_result = None;
                self.api_mutation_result = Some((label, result));
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.api_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                self.show_status_message("Live API call failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Stats (Roadmap §3:129 — `statsquery`/`statssys` live read + charts) ────

    /// Read-only model for the Stats page.
    pub fn stats_page_model(&self) -> StatsPageModel {
        build_stats_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            StatsQuerySnapshot {
                is_running: self.stats_query_rx.is_some(),
                last_result: self.stats_query_result.as_ref(),
                history: &self.stats_history,
            },
            StatsSysSnapshot {
                is_running: self.stats_sys_rx.is_some(),
                last_result: self.stats_sys_result.as_ref(),
            },
        )
    }

    /// Starts a `statsquery` call (fetches every counter; never passes `-reset`). No-op while
    /// one is already in flight — mirrors `start_api_read`'s single-in-flight contract, but on
    /// its own channel so it doesn't collide with a concurrent `statssys` call.
    pub fn start_stats_query(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.stats_query_rx.is_some() {
            return Ok(());
        }
        let binary_path = self.resolve_binary_path_for_live_api()?;
        let server_addr = self.resolve_api_server_addr()?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.stats_query_rx = Some(rx);
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", "starting live statsquery read");
        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            let outcome = runtime.block_on(run_api_call(
                &client,
                &profile,
                &secrets,
                binary_path,
                server_addr,
                stats_query_all_request(),
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight `statsquery` call, if any. On success, parses the response and both
    /// records a new sample per counter into `stats_history` and refreshes `stats_query_result`.
    pub fn poll_stats_query(&mut self) {
        let Some(rx) = &self.stats_query_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(ApiCallOutcome { result, .. }) => {
                self.stats_query_rx = None;
                match result {
                    Ok(stdout) => match parse_stats_query_stdout(&stdout) {
                        Ok(counters) => {
                            record_stats_sample(&mut self.stats_history, &counters, Instant::now());
                            self.stats_query_result = Some(Ok(counters));
                        }
                        Err(error) => self.stats_query_result = Some(Err(error)),
                    },
                    Err(error) => self.stats_query_result = Some(Err(error)),
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.stats_query_rx = None;
                self.stats_query_result = Some(Err(RemoteCliError::new(
                    RemoteCliErrorKind::CommandFailed,
                    "worker ended unexpectedly".to_owned(),
                )));
            }
        }
    }

    /// Starts a `statssys` call. Same single-in-flight, no-`CurrentOperation` contract as
    /// `start_stats_query`, on its own channel.
    pub fn start_stats_sys_query(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.stats_sys_rx.is_some() {
            return Ok(());
        }
        let binary_path = self.resolve_binary_path_for_live_api()?;
        let server_addr = self.resolve_api_server_addr()?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.stats_sys_rx = Some(rx);
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", "starting live statssys read");
        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            let outcome = runtime.block_on(run_api_call(
                &client,
                &profile,
                &secrets,
                binary_path,
                server_addr,
                stats_sys_request(),
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight `statssys` call, if any.
    pub fn poll_stats_sys_query(&mut self) {
        let Some(rx) = &self.stats_sys_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(ApiCallOutcome { result, .. }) => {
                self.stats_sys_rx = None;
                self.stats_sys_result =
                    Some(result.and_then(|stdout| parse_stats_sys_stdout(&stdout)));
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.stats_sys_rx = None;
                self.stats_sys_result = Some(Err(RemoteCliError::new(
                    RemoteCliErrorKind::CommandFailed,
                    "worker ended unexpectedly".to_owned(),
                )));
            }
        }
    }

    // ─── Metrics (Roadmap §3:130 — `metrics` HTTP endpoint scrape + dashboard) ────

    fn resolve_metrics_listen_addr(&self) -> Result<String, String> {
        self.loaded_config
            .editable()
            .and_then(|editable| resolve_metrics_listen(editable.sections()))
            .ok_or_else(|| "No `metrics.listen` address in the loaded configuration.".to_owned())
    }

    /// Read-only model for the Metrics page.
    pub fn metrics_page_model(&self) -> MetricsPageModel {
        build_metrics_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            MetricsScrapeSnapshot {
                is_running: self.metrics_scrape_rx.is_some(),
                last_result: self.metrics_scrape_result.as_ref(),
                history: &self.metrics_history,
            },
        )
    }

    /// Starts a `/debug/vars` scrape. No-op while one is already in flight — same single-in-flight
    /// contract as `start_stats_query`, on its own channel.
    pub fn start_metrics_scrape(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.metrics_scrape_rx.is_some() {
            return Ok(());
        }
        let listen_addr = self.resolve_metrics_listen_addr()?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.metrics_scrape_rx = Some(rx);
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", "starting metrics scrape");
        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            let outcome = runtime.block_on(run_metrics_scrape_op(
                &client,
                &profile,
                &secrets,
                listen_addr,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls the in-flight scrape, if any. On success, parses the response and both records a
    /// new sample per traffic counter into `metrics_history` and refreshes `metrics_scrape_result`.
    pub fn poll_metrics_scrape(&mut self) {
        let Some(rx) = &self.metrics_scrape_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(MetricsScrapeOutcome { result }) => {
                self.metrics_scrape_rx = None;
                match result {
                    Ok(body) => match parse_debug_vars_stdout(&body) {
                        Ok(vars) => {
                            record_stats_sample(
                                &mut self.metrics_history,
                                &vars.stats,
                                Instant::now(),
                            );
                            self.metrics_scrape_result = Some(Ok(vars));
                        }
                        Err(error) => self.metrics_scrape_result = Some(Err(error)),
                    },
                    Err(error) => self.metrics_scrape_result = Some(Err(error)),
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.metrics_scrape_rx = None;
                self.metrics_scrape_result = Some(Err(RemoteCliError::new(
                    RemoteCliErrorKind::CommandFailed,
                    "worker ended unexpectedly".to_owned(),
                )));
            }
        }
    }

    // ─── Target Lookup (Roadmap §3:131 — SNI/Dest/host search by ASN) ────

    /// Read-only model for the Target Lookup page.
    pub fn target_lookup_page_model(&self) -> TargetLookupPageModel {
        build_target_lookup_page_model(TargetLookupSnapshot {
            is_running: self.target_lookup_rx.is_some(),
            host: self.target_lookup_host.as_deref(),
            last_result: self.target_lookup_result.as_ref(),
        })
    }

    /// Starts a target lookup for `host` (a domain or IP the caller is considering for a
    /// REALITY `dest`, TLS `serverName`, or routing `domain` value). Unlike every other
    /// `start_*` in this crate, this reaches the public internet (Team Cymru whois), never the
    /// managed SSH host — no SSH-connected precondition, no `CurrentOperation`, not counted in
    /// `is_any_remote_busy` (`netinfo` module doc explains the rationale). No-op while a lookup
    /// is already in flight.
    pub fn start_target_lookup(&mut self, host: String) -> Result<(), String> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return Err("Enter a domain or IP address.".to_owned());
        }
        if self.target_lookup_rx.is_some() {
            return Ok(());
        }
        let host = trimmed.to_owned();
        self.target_lookup_host = Some(host.clone());
        self.target_lookup_result = None;
        let (tx, rx) = mpsc::channel();
        self.target_lookup_rx = Some(rx);
        info!(target: "app", "starting target lookup");
        thread::spawn(move || {
            let result = lookup_target_asn(&host).map_err(|error| error.message());
            let _ = tx.send(result);
        });
        Ok(())
    }

    /// Polls the in-flight target lookup, if any.
    pub fn poll_target_lookup(&mut self) {
        let Some(rx) = &self.target_lookup_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.target_lookup_rx = None;
                self.target_lookup_result = Some(result);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.target_lookup_rx = None;
                self.target_lookup_result = Some(Err("worker ended unexpectedly".to_owned()));
            }
        }
    }

    // ─── AS-range REALITY candidate scan (Roadmap §3:131 follow-up) ────

    /// Read-only model for the AS-range scan section (below the ASN lookup result on the same
    /// page).
    pub fn target_scan_page_model(&self) -> TargetScanPageModel {
        let asn_result = self
            .target_lookup_result
            .as_ref()
            .and_then(|r| r.as_ref().ok());
        build_target_scan_page_model(
            asn_result,
            TargetScanSnapshot {
                scanned_prefix: self.target_scan_prefix.as_deref(),
                prefix_total: self.target_scan_prefix_total,
                capped_total: self.target_scan_capped_total,
                is_running: self.target_scan_rx.is_some(),
                checked: self.target_scan_checked,
                rows: &self.target_scan_rows,
            },
        )
    }

    /// Starts a scan of `cidr_override` when given (any network the user typed in, not
    /// necessarily the current lookup's BGP prefix), falling back to the BGP prefix from the
    /// current ASN lookup result otherwise. `thread_count` workers probe concurrently, each
    /// pacing itself with `pause` between its own successive probes. `address_limit` caps how many
    /// addresses this run checks; `None` scans every host in the network (no cap — the user is
    /// trusted to judge how long a wide prefix will take). Unlike every other `start_*` in this
    /// crate (aside from `start_target_lookup`), this reaches the public internet directly, never
    /// the managed SSH host — no SSH-connected precondition, no `CurrentOperation`, not counted in
    /// `is_any_remote_busy`. No-op while a scan is already in flight.
    pub fn start_target_scan(
        &mut self,
        cidr_override: Option<&str>,
        thread_count: usize,
        pause: Duration,
        address_limit: Option<usize>,
    ) -> Result<(), String> {
        if self.target_scan_rx.is_some() {
            return Ok(());
        }
        let prefix = match cidr_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(manual) => manual.to_owned(),
            None => {
                let asn_result = self
                    .target_lookup_result
                    .as_ref()
                    .and_then(|r| r.as_ref().ok())
                    .ok_or_else(|| "Enter a network (CIDR) or look up a host first.".to_owned())?;
                candidate_prefix(asn_result)
                    .ok_or_else(|| "No BGP prefix available for the current lookup.".to_owned())?
            }
        };
        let cidr_hosts = enumerate_cidr_hosts(&prefix, address_limit.unwrap_or(usize::MAX))
            .map_err(|error| error.message())?;

        let tls_config = build_probe_tls_client_config();
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();

        self.target_scan_rx = Some(rx);
        self.target_scan_cancel = Some(Arc::clone(&cancel));
        self.target_scan_rows = Vec::new();
        self.target_scan_checked = 0;
        self.target_scan_capped_total = cidr_hosts.hosts.len();
        self.target_scan_prefix_total = Some(cidr_hosts.total);
        self.target_scan_prefix = Some(prefix);

        info!(target: "app", "starting target scan");
        thread::spawn(move || {
            run_target_scan(
                cidr_hosts.hosts,
                tls_config,
                cancel,
                tx,
                pause,
                thread_count,
            );
        });
        Ok(())
    }

    /// Requests early termination of an in-flight scan; the background thread notices within
    /// ~250ms and still sends a final [`ScanEvent::Done`].
    pub fn stop_target_scan(&mut self) {
        if let Some(cancel) = &self.target_scan_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Drains every currently-available scan event (not just one — this channel is a genuine
    /// stream of many events per run, unlike the single-shot channels elsewhere in this crate).
    pub fn poll_target_scan(&mut self) {
        let Some(rx) = &self.target_scan_rx else {
            return;
        };
        loop {
            match rx.try_recv() {
                Ok(ScanEvent::Row(row)) => self.target_scan_rows.push(row),
                // Multiple workers report progress concurrently, so arrival order isn't
                // guaranteed to be monotonic — never let the displayed count regress.
                Ok(ScanEvent::Progress(checked)) => {
                    self.target_scan_checked = self.target_scan_checked.max(checked)
                }
                Ok(ScanEvent::Done) => {
                    self.target_scan_rx = None;
                    self.target_scan_cancel = None;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.target_scan_rx = None;
                    self.target_scan_cancel = None;
                    break;
                }
            }
        }
    }

    // ─── API Settings (Roadmap §2.1:54) ──────────────────────────────────────

    /// Read-only / edit model for the API Settings page.
    pub fn api_settings_page_model(&self) -> ApiSettingsPageModel {
        build_api_settings_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.api_settings_draft.as_ref(),
            self.is_api_settings_mutation_busy(),
            self.api_settings_error.clone(),
            self.api_settings_saved_flash,
        )
    }

    /// `true` while an api-settings save is in flight.
    pub fn is_api_settings_mutation_busy(&self) -> bool {
        self.api_settings_rx.is_some()
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_api_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.api_settings().into_edit_draft()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading API settings...");
        self.api_settings_draft = Some(settings);
        self.api_settings_error = None;
        self.api_settings_saved_flash = false;
        self.api_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_api_settings(&mut self) {
        self.api_settings_draft = None;
        self.api_settings_error = None;
        self.api_settings_saved_flash = false;
        self.api_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the api-settings draft (edit mode only).
    pub fn api_settings_draft_mut(&mut self) -> Option<&mut ApiSettings> {
        self.api_settings_draft.as_mut()
    }

    /// Borrowed api-settings draft.
    pub fn api_settings_draft(&self) -> Option<&ApiSettings> {
        self.api_settings_draft.as_ref()
    }

    /// Last computed redacted structural diff preview for the api settings draft (Roadmap
    /// §3:126), if `preview_api_settings_diff` was clicked since the last edit/save.
    pub fn api_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.api_settings_diff_preview.as_deref()
    }

    /// Dry-runs the api settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (mirrors
    /// `preview_log_settings_diff`).
    pub fn preview_api_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .api_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        validate_api_settings_for_config(&editable, &draft).map_err(|e| e.message())?;
        let request = UpdateApiSettingsRequest { settings: draft };
        let outcome = update_api_settings(&mut editable, request).map_err(|e| e.message())?;
        self.api_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_api_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.api_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating API settings...");
        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };
        if let Err(error) = validate_api_settings_for_config(&editable, &draft) {
            self.api_settings_error = Some(error.message());
            return Err(error.message());
        }

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.api_settings_rx = Some(rx);
        self.api_settings_error = None;
        self.api_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingApiSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateApiSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting api settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(ApiSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_api_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed api-settings save.
    pub fn poll_api_settings_mutation(&mut self) {
        let Some(rx) = &self.api_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.api_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.api_settings_draft = None;
                        self.api_settings_error = None;
                        self.api_settings_saved_flash = true;
                        self.api_settings_diff_preview = None;
                        self.show_status_message(
                            "API settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray api settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.api_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.api_settings_rx = None;
                self.api_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    // ─── Outbound Shell (Freedom, Blackhole; Roadmap §2.4:94, §2.4:95) ───────

    /// Returns the current outbound editor session, if any.
    pub fn outbound_editor_session(&self) -> Option<&super::outbound_ops::OutboundEditorSession> {
        self.outbound_editor_session.as_ref()
    }

    /// Returns the current outbound editor session, mutably.
    pub fn outbound_editor_session_mut(
        &mut self,
    ) -> Option<&mut super::outbound_ops::OutboundEditorSession> {
        self.outbound_editor_session.as_mut()
    }

    /// Cancels the outbound editor session.
    pub fn cancel_outbound_editor_session(&mut self) {
        self.outbound_editor_session = None;
    }

    /// Opens an Add session for a new Freedom outbound.
    pub fn begin_add_outbound_freedom(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::freedom_default())
    }

    /// Opens an Add session for a new Blackhole outbound.
    pub fn begin_add_outbound_blackhole(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::blackhole_default())
    }

    /// Opens an Add session for a new DNS outbound.
    pub fn begin_add_outbound_dns(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::dns_default())
    }

    /// Opens an Add session for a new VLESS outbound (Roadmap §2.1:58 — bridge side of
    /// VLESS-native reverse proxy, or a plain forward outbound).
    pub fn begin_add_outbound_vless(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::vless_default())
    }

    /// Opens an Add session for a new Loopback outbound (Roadmap §4.2).
    pub fn begin_add_outbound_loopback(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::loopback_default())
    }

    /// Opens an Add session for a new Trojan outbound (Roadmap §4.2).
    pub fn begin_add_outbound_trojan(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::trojan_default())
    }

    /// Opens an Add session for a new Hysteria outbound (Roadmap §4.2); the stream draft starts on
    /// the hysteria transport with TLS.
    pub fn begin_add_outbound_hysteria(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::hysteria_default())
    }

    /// Opens an Add session for a new SOCKS outbound (Roadmap §4.2).
    pub fn begin_add_outbound_socks(&mut self) -> Result<(), String> {
        self.begin_add_outbound(OutboundSettingsDraft::socks_default())
    }

    fn begin_add_outbound(&mut self, mut settings: OutboundSettingsDraft) -> Result<(), String> {
        if let OutboundSettingsDraft::Freedom(draft) = &mut settings {
            draft.use_firewall = self.supports_firewall();
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.outbound_editor_session = Some(super::outbound_ops::OutboundEditorSession {
            xdrive_editor_id: uuid::Uuid::new_v4(),
            outbound_index: usize::MAX,
            outbound_ref: None,
            general: OutboundGeneral {
                tag: None,
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: Some(crate::xray::OutboundMux::default()),
            },
            stream: {
                let mut stream =
                    OutboundStreamDraft::default_for_protocol(settings.protocol_name());
                stream.quic_params.decimal_units = self.december_core();
                stream
            },
            settings,
            is_add: true,
            diff_preview: None,
        });
        Ok(())
    }

    /// Opens a Shell Save session for an existing shell-editable outbound (Freedom, Blackhole).
    pub fn begin_edit_outbound_shell(&mut self, outbound_index: usize) -> Result<(), String> {
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let outbound_ref = self.build_outbound_ref(outbound_index)?;
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?;
        let outbound_value = editable
            .sections()
            .outbounds()
            .get(outbound_index)
            .ok_or_else(|| "Outbound not found.".to_owned())?
            .value()
            .clone();
        let mut settings =
            parse_outbound_settings(&outbound_value).ok_or_else(
                || match outbound_shell_blocker(&outbound_value) {
                    Some(reason) => format!("{reason}. Use Raw JSON."),
                    None => "Protocol not supported for shell edit.".to_owned(),
                },
            )?;
        if let OutboundSettingsDraft::Freedom(draft) = &mut settings {
            draft.select_core(
                self.xray_core_version()
                    .map(|v| v >= crate::xray::config::DECEMBER_RELEASE),
                &outbound_value,
            );
        }
        let general = parse_outbound_general(&outbound_value);
        let mut stream = parse_outbound_stream(&outbound_value);
        stream.quic_params.decimal_units = self.december_core();
        self.outbound_editor_session = Some(super::outbound_ops::OutboundEditorSession {
            xdrive_editor_id: uuid::Uuid::new_v4(),
            outbound_index,
            outbound_ref: Some(outbound_ref),
            general,
            settings,
            stream,
            is_add: false,
            diff_preview: None,
        });
        Ok(())
    }

    fn build_outbound_ref(&self, outbound_index: usize) -> Result<OutboundRef, String> {
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?;
        let _ = editable
            .locate_outbound(outbound_index)
            .map_err(|error| error.message())?;
        let protocol = editable
            .sections()
            .outbounds()
            .get(outbound_index)
            .and_then(|outbound| outbound.value().get("protocol"))
            .and_then(|value| value.as_str())
            .map(str::to_ascii_lowercase);
        if !protocol.as_deref().is_some_and(is_shell_editable_protocol) {
            return Err("Shell editing is not supported for this outbound protocol.".to_owned());
        }
        let expected_fingerprint = editable
            .outbound_object_fingerprint(outbound_index)
            .map_err(|error| error.message())?;
        Ok(OutboundRef {
            outbound_index,
            expected_fingerprint,
        })
    }

    /// Submits an Add Outbound request from the editor session.
    pub fn start_add_outbound_shell(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let (general, settings, stream) = {
            let session = self
                .outbound_editor_session
                .as_ref()
                .ok_or_else(|| "No Add session active.".to_owned())?;
            if !session.is_add {
                return Err("Use start_save_outbound_shell for Edit mode.".to_owned());
            }
            (
                session.general.clone(),
                session.settings.clone(),
                session.stream.clone(),
            )
        };
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let preferred_source_file = editable.primary_source_file().map(str::to_owned);
        let request = AddOutboundShellRequest {
            general,
            settings,
            stream,
            core_version: self.xray_core_version(),
            preferred_source_file,
        };
        let (tx, rx) = mpsc::channel();
        self.outbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::AddingOutbound;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", "starting add outbound");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::outbound_ops::run_add_outbound_shell(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Submits a Shell Save request from the editor session.
    pub fn start_save_outbound_shell(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let (outbound_ref, general, settings, stream) = {
            let session = self
                .outbound_editor_session
                .as_ref()
                .ok_or_else(|| "Not editing an outbound.".to_owned())?;
            if session.is_add {
                return Err("Use start_add_outbound_shell for Add mode.".to_owned());
            }
            if self.outbound_nested_key(session.outbound_index).is_some()
                && session.diff_preview.is_none()
            {
                return Err("Preview the conversion to flat settings before saving.".into());
            }
            let outbound_ref = session
                .outbound_ref
                .clone()
                .ok_or_else(|| "Missing outbound ref.".to_owned())?;
            (
                outbound_ref,
                session.general.clone(),
                session.settings.clone(),
                session.stream.clone(),
            )
        };
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let request = UpdateOutboundShellRequest {
            outbound_ref,
            general,
            settings,
            stream,
            core_version: self.xray_core_version(),
        };
        let (tx, rx) = mpsc::channel();
        self.outbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::UpdatingOutboundShell;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", "starting outbound shell save");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(super::outbound_ops::run_update_outbound_shell(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Dry-runs an inbound duplicate and returns a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (Roadmap §3:126).
    pub fn preview_duplicate_inbound_diff(
        &self,
        inbound_index: usize,
    ) -> Result<Vec<crate::xray::JsonDiffEntry>, String> {
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::DuplicateInboundRequest { inbound_index };
        let outcome =
            crate::xray::duplicate_inbound(&mut editable, request).map_err(|e| e.message())?;
        Ok(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ))
    }

    /// Duplicates a shell-editable inbound (unique tag, same source file).
    pub fn start_duplicate_inbound(&mut self, inbound_index: usize) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        if !self.inbound_shell_edit_enabled(inbound_index) {
            return Err(
                "Duplicate is available for VLESS, Trojan, Hysteria, and Tunnel only.".to_owned(),
            );
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = DuplicateInboundRequest { inbound_index };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::DuplicatingInbound;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", inbound_index, "starting duplicate inbound");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_duplicate_inbound(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Starts remote x25519 keygen for the active Reality editor session.
    pub fn start_generate_x25519(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let binary_path = match &self.discovery {
            DiscoveryState::Succeeded(installation) => installation
                .binary_path
                .as_ref()
                .map(|p| p.as_str())
                .unwrap_or("/usr/local/bin/xray")
                .to_owned(),
            _ => return Err("Xray not discovered; cannot run keygen.".to_owned()),
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::GeneratingX25519;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", "starting x25519 keygen");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_generate_x25519(
                &client,
                &profile,
                &secrets,
                binary_path,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Starts remote mldsa65 keygen for the active Reality editor session.
    pub fn start_generate_mldsa65(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let binary_path = match &self.discovery {
            DiscoveryState::Succeeded(installation) => installation
                .binary_path
                .as_ref()
                .map(|p| p.as_str())
                .unwrap_or("/usr/local/bin/xray")
                .to_owned(),
            _ => return Err("Xray not discovered; cannot run keygen.".to_owned()),
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::GeneratingMldsa65;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", "starting mldsa65 keygen");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_generate_mldsa65(
                &client,
                &profile,
                &secrets,
                binary_path,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Starts remote `xray vlessenc` for the active VLESS Protocol draft.
    pub fn start_generate_vlessenc(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let session = self
            .inbound_editor_session
            .as_ref()
            .ok_or_else(|| "No inbound editor session.".to_owned())?;
        if !matches!(session.protocol, InboundProtocolDraft::Vless { .. }) {
            return Err("vlessenc is only available for VLESS.".to_owned());
        }
        let auth = session.vlessenc_auth;
        let binary_path = match &self.discovery {
            DiscoveryState::Succeeded(installation) => installation
                .binary_path
                .as_ref()
                .map(|p| p.as_str())
                .unwrap_or("/usr/local/bin/xray")
                .to_owned(),
            _ => return Err("Xray not discovered; cannot run vlessenc.".to_owned()),
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::GeneratingVlessEnc;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", "starting vlessenc");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_generate_vlessenc(
                &client,
                &profile,
                &secrets,
                binary_path,
                auth,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Fetches the active editor session's first TLS `certificateFile` over SFTP and hashes it
    /// into a Hysteria2 `pinSHA256` fingerprint (Roadmap §3:121). Result is cached in
    /// `share_materials`, same as x25519/mldsa65/vlessenc Generate.
    pub fn start_fetch_cert_pin(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let session = self
            .inbound_editor_session
            .as_ref()
            .ok_or_else(|| "Not editing an inbound.".to_owned())?;
        let certificate_path = session
            .security
            .as_ref()
            .and_then(|s| s.tls.certificates.first())
            .map(|cert| cert.certificate_file.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "No TLS certificate file configured.".to_owned())?;

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::FetchingCertPin;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        info!(target: "app", "starting cert pin fetch");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_fetch_cert_pin(
                &client,
                &profile,
                &secrets,
                certificate_path,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Polls for a completed IB-L1 mutation (Shell / Add / GenerateX25519 / Mldsa65 / VlessEnc).
    pub fn poll_inbound_mutation(&mut self) {
        let Some(rx) = &self.inbound_mutation_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.inbound_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                match outcome.result {
                    Ok(InboundMutationSuccess::Shell {
                        editable,
                        wrote_remote,
                        stale_references,
                    }) => {
                        let saved_index = self
                            .inbound_editor_session
                            .as_ref()
                            .map(|s| s.inbound_index);
                        self.retain_share_material_from_session();
                        self.schedule_share_material_persist();
                        self.replace_loaded_editable(editable);
                        self.inbound_editor_session = None;
                        let message = if !wrote_remote {
                            "Inbound saved (no remote change required).".to_owned()
                        } else if stale_references.is_empty() {
                            "Inbound saved. Configuration updated. Xray restart required."
                                .to_owned()
                        } else {
                            format!(
                                "Inbound saved. Configuration updated. Xray restart required. Tag renamed — still referenced in routing (update manually): {}",
                                stale_references.join("; ")
                            )
                        };
                        let warnings = saved_index
                            .map(|index| self.inbound_warnings_at(index))
                            .unwrap_or_default();
                        self.show_status_message(with_warning_suffix(message, &warnings));
                    }
                    Ok(InboundMutationSuccess::Add { editable }) => {
                        let captured = self.inbound_editor_session.as_ref().map(|s| {
                            (
                                s.general.tag.clone(),
                                s.ephemeral_public_key.clone(),
                                s.ephemeral_client_encryption.clone(),
                                s.ephemeral_mldsa65_verify.clone(),
                            )
                        });
                        self.replace_loaded_editable(editable);
                        let mut added_index = None;
                        if let Some((tag, pk, enc, verify)) = captured {
                            let inbounds = self.loaded_config.inbounds();
                            let index = inbounds
                                .iter()
                                .rposition(|row| row.tag == tag)
                                .unwrap_or_else(|| inbounds.len().saturating_sub(1));
                            added_index = Some(index);
                            self.share_materials
                                .merge(tag.as_deref(), index, pk, enc, verify);
                            self.schedule_share_material_persist();
                        }
                        self.inbound_editor_session = None;
                        let warnings = added_index
                            .map(|index| self.inbound_warnings_at(index))
                            .unwrap_or_default();
                        self.show_status_message(with_warning_suffix(
                            "Inbound added. Configuration updated. Xray restart required.",
                            &warnings,
                        ));
                    }
                    Ok(InboundMutationSuccess::Delete {
                        editable,
                        deleted_index,
                    }) => {
                        self.retain_share_material_from_session();
                        if self
                            .inbound_editor_session
                            .as_ref()
                            .is_some_and(|s| !s.is_add && s.inbound_index == deleted_index)
                        {
                            self.inbound_editor_session = None;
                        }
                        if self
                            .inbound_shell_drafts
                            .as_ref()
                            .is_some_and(|d| d.inbound_index == deleted_index)
                        {
                            self.inbound_shell_drafts = None;
                        }
                        match self.selected_users_inbound_index {
                            Some(selected) if selected == deleted_index => {
                                self.selected_users_inbound_index = None;
                            }
                            Some(selected) if selected > deleted_index => {
                                self.selected_users_inbound_index = Some(selected - 1);
                            }
                            _ => {}
                        }
                        self.replace_loaded_editable(editable);
                        self.show_status_message(
                            "Inbound deleted. Configuration updated. Xray restart required.",
                        );
                    }
                    Ok(InboundMutationSuccess::Duplicate {
                        editable,
                        new_index,
                    }) => {
                        self.retain_share_material_from_session();
                        self.replace_loaded_editable(editable);
                        self.set_selected_users_inbound(new_index);
                        self.show_status_message(
                            "Inbound duplicated. Configuration updated. Xray restart required.",
                        );
                    }
                    Ok(InboundMutationSuccess::X25519(X25519Result {
                        private_key,
                        public_key,
                    })) => {
                        let mut retain: Option<(Option<String>, usize)> = None;
                        if let Some(session) = &mut self.inbound_editor_session {
                            if let Some(security) = &mut session.security {
                                security.reality.private_key = private_key;
                            }
                            session.ephemeral_public_key = Some(public_key.clone());
                            session.dirty = true;
                            if !session.is_add {
                                retain = Some((session.general.tag.clone(), session.inbound_index));
                            }
                        }
                        let merged_to_store = retain.is_some();
                        if let Some((tag, index)) = retain {
                            self.share_materials.merge(
                                tag.as_deref(),
                                index,
                                Some(public_key),
                                None,
                                None,
                            );
                        }
                        self.show_status_message("x25519 key pair generated.");
                        if merged_to_store {
                            self.schedule_share_material_persist();
                        }
                    }
                    Ok(InboundMutationSuccess::Mldsa65(Mldsa65Result { seed, verify })) => {
                        let mut retain: Option<(Option<String>, usize)> = None;
                        if let Some(session) = &mut self.inbound_editor_session {
                            if let Some(security) = &mut session.security {
                                security.reality.mldsa65_seed = Some(seed);
                            }
                            session.ephemeral_mldsa65_verify = Some(verify.clone());
                            session.dirty = true;
                            if !session.is_add {
                                retain = Some((session.general.tag.clone(), session.inbound_index));
                            }
                        }
                        let merged_to_store = retain.is_some();
                        if let Some((tag, index)) = retain {
                            self.share_materials.merge(
                                tag.as_deref(),
                                index,
                                None,
                                None,
                                Some(verify),
                            );
                        }
                        self.show_status_message("mldsa65 key pair generated.");
                        if merged_to_store {
                            self.schedule_share_material_persist();
                        }
                    }
                    Ok(InboundMutationSuccess::VlessEnc(VlessEncResult {
                        decryption,
                        encryption,
                        auth,
                    })) => {
                        let mut retain: Option<(Option<String>, usize)> = None;
                        if let Some(session) = &mut self.inbound_editor_session {
                            if let InboundProtocolDraft::Vless {
                                decryption: draft_dec,
                                ..
                            } = &mut session.protocol
                            {
                                *draft_dec = decryption;
                            }
                            session.ephemeral_client_encryption = Some(encryption.clone());
                            session.vlessenc_auth = auth;
                            session.dirty = true;
                            if !session.is_add {
                                retain = Some((session.general.tag.clone(), session.inbound_index));
                            }
                        }
                        let merged_to_store = retain.is_some();
                        if let Some((tag, index)) = retain {
                            self.share_materials.merge(
                                tag.as_deref(),
                                index,
                                None,
                                Some(encryption),
                                None,
                            );
                        }
                        self.show_status_message(format!(
                            "VLESS encryption generated ({})",
                            auth.label()
                        ));
                        if merged_to_store {
                            self.schedule_share_material_persist();
                        }
                    }
                    Ok(InboundMutationSuccess::CertPin(pin)) => {
                        let mut retain: Option<(Option<String>, usize)> = None;
                        if let Some(session) = &mut self.inbound_editor_session
                            && !session.is_add
                        {
                            retain = Some((session.general.tag.clone(), session.inbound_index));
                        }
                        let merged_to_store = retain.is_some();
                        if let Some((tag, index)) = retain {
                            self.share_materials
                                .merge_cert_pin(tag.as_deref(), index, Some(pin));
                        }
                        self.show_status_message("Certificate pin fetched.");
                        if merged_to_store {
                            self.schedule_share_material_persist();
                        }
                    }
                    Ok(InboundMutationSuccess::RawJson {
                        editable,
                        inbound_index,
                    }) => {
                        self.retain_share_material_from_session();
                        self.schedule_share_material_persist();
                        self.replace_loaded_editable(editable);
                        self.inbound_editor_session = None;
                        let warnings = self.inbound_warnings_at(inbound_index);
                        self.show_status_message(with_warning_suffix(
                            "Inbound saved (raw JSON). Configuration updated. Xray restart required.",
                            &warnings,
                        ));
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        tracing::error!(
                            target: "app",
                            kind = ?outcome.kind,
                            detail = %technical,
                            "inbound mutation failed"
                        );
                        let user_message = if error.kind()
                            == crate::xray::ConfigModifyErrorKind::FingerprintMismatch
                        {
                            format!("{} — session reset.", error.kind().label())
                        } else {
                            crate::logging::redact::user_message_see_log(
                                "Unable to complete inbound operation.",
                            )
                        };
                        if matches!(
                            outcome.kind,
                            InboundMutationKind::Shell
                                | InboundMutationKind::Add
                                | InboundMutationKind::Delete
                                | InboundMutationKind::Duplicate
                        ) {
                            self.inbound_editor_session = None;
                        }
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.inbound_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                self.show_status_message("Inbound operation failed: worker ended unexpectedly");
            }
        }
    }

    /// Polls for a completed outbound mutation (Delete).
    pub fn poll_outbound_mutation(&mut self) {
        let Some(rx) = &self.outbound_mutation_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.outbound_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                match outcome.result {
                    Ok(super::outbound_ops::OutboundMutationSuccess::Delete {
                        editable,
                        deleted_index: _,
                    }) => {
                        self.replace_loaded_editable(editable);
                        self.show_status_message(
                            "Outbound deleted. Configuration updated. Xray restart required.",
                        );
                    }
                    Ok(super::outbound_ops::OutboundMutationSuccess::Add { editable }) => {
                        let new_index = editable.sections().outbounds().len().saturating_sub(1);
                        self.replace_loaded_editable(editable);
                        self.outbound_editor_session = None;
                        let warnings = self.outbound_warnings_at(new_index);
                        self.show_status_message(with_warning_suffix(
                            "Outbound added. Configuration updated. Xray restart required.",
                            &warnings,
                        ));
                    }
                    Ok(super::outbound_ops::OutboundMutationSuccess::Update { editable }) => {
                        let index = self
                            .outbound_editor_session
                            .as_ref()
                            .map(|s| s.outbound_index);
                        self.replace_loaded_editable(editable);
                        self.outbound_editor_session = None;
                        let warnings = index
                            .map(|index| self.outbound_warnings_at(index))
                            .unwrap_or_default();
                        self.show_status_message(with_warning_suffix(
                            "Outbound saved. Configuration updated. Xray restart required.",
                            &warnings,
                        ));
                    }
                    Ok(super::outbound_ops::OutboundMutationSuccess::Duplicate {
                        editable,
                        new_index: _,
                    }) => {
                        self.replace_loaded_editable(editable);
                        self.show_status_message(
                            "Outbound duplicated. Configuration updated. Xray restart required.",
                        );
                    }
                    Ok(super::outbound_ops::OutboundMutationSuccess::Rename {
                        editable,
                        old_tag,
                        new_tag,
                        stale_references,
                    }) => {
                        self.replace_loaded_editable(editable);
                        if stale_references.is_empty() {
                            self.show_status_message(format!(
                                "Outbound renamed to «{new_tag}». Configuration updated. Xray restart required."
                            ));
                        } else {
                            self.show_status_message(format!(
                                "Outbound renamed «{old_tag}» → «{new_tag}». Still referenced in routing (update manually): {}",
                                stale_references.join("; ")
                            ));
                        }
                    }
                    Ok(super::outbound_ops::OutboundMutationSuccess::RawJson { editable }) => {
                        self.replace_loaded_editable(editable);
                        self.outbound_editor_session = None;
                        self.show_status_message(
                            "Outbound saved (raw JSON). Configuration updated. Xray restart required.",
                        );
                    }
                    Err(error) => {
                        let user_message = if error.message().is_empty() {
                            crate::logging::redact::user_message_see_log(
                                "Unable to modify outbound.",
                            )
                        } else {
                            error.message().to_owned()
                        };
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.outbound_mutation_rx = None;
                self.operation = CurrentOperation::Ready;
                self.show_status_message("Outbound operation failed: worker ended unexpectedly");
            }
        }
    }

    /// Returns true when an outbound Add / Shell Save / Delete is in flight.
    pub fn is_outbound_mutation_busy(&self) -> bool {
        self.outbound_mutation_rx.is_some()
            || matches!(
                self.operation,
                CurrentOperation::AddingOutbound
                    | CurrentOperation::UpdatingOutboundShell
                    | CurrentOperation::DeletingOutbound
                    | CurrentOperation::DuplicatingOutbound
                    | CurrentOperation::RenamingOutboundTag
            )
    }

    /// Returns true when inbound shell Save is in flight.
    pub fn is_inbound_shell_mutation_busy(&self) -> bool {
        self.inbound_shell_rx.is_some()
            || self.inbound_mutation_rx.is_some()
            || matches!(
                self.operation,
                CurrentOperation::UpdatingInboundGeneral
                    | CurrentOperation::UpdatingInboundSniffing
                    | CurrentOperation::UpdatingInboundShell
                    | CurrentOperation::AddingInbound
                    | CurrentOperation::DeletingInbound
                    | CurrentOperation::DuplicatingInbound
                    | CurrentOperation::GeneratingX25519
                    | CurrentOperation::GeneratingMldsa65
                    | CurrentOperation::GeneratingVlessEnc
                    | CurrentOperation::FetchingCertPin
            )
    }

    /// Returns `true` when a keygen is in flight.
    pub fn is_keygen_busy(&self) -> bool {
        matches!(
            self.operation,
            CurrentOperation::GeneratingX25519
                | CurrentOperation::GeneratingMldsa65
                | CurrentOperation::GeneratingVlessEnc
                | CurrentOperation::FetchingCertPin
        ) || self.inbound_mutation_rx.as_ref().is_some_and(|_| {
            matches!(
                self.operation,
                CurrentOperation::GeneratingX25519
                    | CurrentOperation::GeneratingMldsa65
                    | CurrentOperation::GeneratingVlessEnc
                    | CurrentOperation::FetchingCertPin
            )
        })
    }

    /// Whether shell edit (General/Sniffing) is allowed for the selected inbound.
    pub fn inbound_shell_edit_enabled(&self, inbound_index: usize) -> bool {
        let Some(editable) = self.loaded_config.editable() else {
            return false;
        };
        editable
            .require_shell_editable_inbound(inbound_index)
            .is_ok()
    }

    /// Whether the port field is editable for the selected inbound (scalar only).
    pub fn inbound_port_shell_editable(&self, inbound_index: usize) -> bool {
        let Some(editable) = self.loaded_config.editable() else {
            return false;
        };
        let Some(inbound) = editable.sections().inbounds().get(inbound_index) else {
            return false;
        };
        port_is_shell_editable(inbound.value())
    }

    /// Display text for a non-scalar `port` (range string / array / mixed list); `None` when the
    /// port is absent or scalar. Used by the General tab so a range/list port doesn't read as
    /// "not set" — the value is preserved as-is on Save, never coerced (Roadmap §3:118).
    pub fn inbound_port_raw_display(&self, inbound_index: usize) -> Option<String> {
        let editable = self.loaded_config.editable()?;
        let inbound = editable.sections().inbounds().get(inbound_index)?;
        raw_port_display(inbound.value())
    }

    /// Parsed General view values from the loaded config (not drafts).
    pub fn inbound_general_view(&self, inbound_index: usize) -> Option<InboundGeneral> {
        let editable = self.loaded_config.editable()?;
        let inbound = editable.sections().inbounds().get(inbound_index)?;
        Some(parse_inbound_general(inbound.value()))
    }

    /// Parsed Sniffing view values from the loaded config (not drafts).
    pub fn inbound_sniffing_view(&self, inbound_index: usize) -> Option<SniffingSettings> {
        let editable = self.loaded_config.editable()?;
        let inbound = editable.sections().inbounds().get(inbound_index)?;
        Some(parse_sniffing_settings(inbound.value()))
    }

    /// Pretty-printed current inbound JSON + fingerprint, for the raw JSON escape hatch tab
    /// (Roadmap §3:125). Works for **any** protocol, including ones with no structured editor.
    pub fn inbound_raw_json_view(&self, inbound_index: usize) -> Option<(String, String)> {
        let editable = self.loaded_config.editable()?;
        let inbound = editable.sections().inbounds().get(inbound_index)?;
        let pretty = serde_json::to_string_pretty(inbound.value()).ok()?;
        let fingerprint = editable.inbound_object_fingerprint(inbound_index).ok()?;
        Some((pretty, fingerprint))
    }

    /// Dry-runs a raw JSON inbound replace and returns a redacted structural diff preview,
    /// without mutating the loaded config or touching the remote (Roadmap §3:126).
    pub fn preview_replace_inbound_raw_json_diff(
        &self,
        inbound_index: usize,
        raw_text: &str,
        expected_fingerprint: String,
    ) -> Result<Vec<crate::xray::JsonDiffEntry>, String> {
        let new_value: serde_json::Value =
            serde_json::from_str(raw_text).map_err(|error| format!("Invalid JSON: {error}"))?;
        if !new_value.is_object() {
            return Err("Inbound must be a JSON object.".to_owned());
        }
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::ReplaceInboundRawJsonRequest {
            inbound_index,
            expected_fingerprint: Some(expected_fingerprint),
            new_value,
        };
        let outcome = crate::xray::replace_inbound_raw_json(&mut editable, request)
            .map_err(|e| e.message())?;
        Ok(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ))
    }

    /// Parses `raw_text`, validates it's a JSON object, and starts a remote replace of the
    /// inbound's entire JSON object (Roadmap §3:125 escape hatch — any protocol).
    pub fn start_replace_inbound_raw_json(
        &mut self,
        inbound_index: usize,
        raw_text: &str,
        expected_fingerprint: String,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let new_value: serde_json::Value =
            serde_json::from_str(raw_text).map_err(|error| format!("Invalid JSON: {error}"))?;
        if !new_value.is_object() {
            return Err("Inbound must be a JSON object.".to_owned());
        }
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = crate::xray::ReplaceInboundRawJsonRequest {
            inbound_index,
            expected_fingerprint: Some(expected_fingerprint),
            new_value,
        };
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(p) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    p
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };
        let (tx, rx) = mpsc::channel();
        self.inbound_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = CurrentOperation::ReplacingInboundRawJson;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();
        info!(target: "app", inbound_index, "starting inbound raw json replace");
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let outcome = runtime.block_on(run_replace_inbound_raw_json(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    fn ensure_shell_session(&mut self, inbound_index: usize) -> Result<(), String> {
        if let Some(drafts) = &self.inbound_shell_drafts
            && drafts.inbound_index == inbound_index
        {
            return Ok(());
        }
        let inbound_ref = self.build_inbound_ref(inbound_index)?;
        self.inbound_shell_drafts = Some(InboundShellDrafts {
            inbound_index,
            inbound_ref,
            general: None,
            sniffing: None,
        });
        Ok(())
    }

    fn build_inbound_ref(&self, inbound_index: usize) -> Result<InboundRef, String> {
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?;
        let location = editable
            .locate_inbound(inbound_index)
            .map_err(|error| error.message())?;
        let protocol = editable
            .sections()
            .inbounds()
            .get(inbound_index)
            .and_then(|inbound| inbound.value().get("protocol"))
            .and_then(|value| value.as_str())
            .and_then(InboundClientProtocol::from_wire)
            .ok_or_else(|| {
                "Shell editing is not supported for this inbound protocol.".to_owned()
            })?;
        protocol
            .require_shell_edit_enabled()
            .map_err(|error| error.message())?;
        let expected_fingerprint = editable
            .inbound_object_fingerprint(inbound_index)
            .map_err(|error| error.message())?;
        Ok(InboundRef {
            location,
            protocol,
            expected_fingerprint,
        })
    }

    /// Enters General edit mode for the selected inbound (captures fingerprint).
    pub fn begin_edit_inbound_general(&mut self, inbound_index: usize) -> Result<(), String> {
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.ensure_shell_session(inbound_index)?;
        let general = self
            .inbound_general_view(inbound_index)
            .ok_or_else(|| "Inbound not found.".to_owned())?;
        if let Some(drafts) = &mut self.inbound_shell_drafts {
            drafts.general = Some(general);
        }
        Ok(())
    }

    /// Enters Sniffing edit mode for the selected inbound (captures fingerprint).
    pub fn begin_edit_inbound_sniffing(&mut self, inbound_index: usize) -> Result<(), String> {
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.ensure_shell_session(inbound_index)?;
        let sniffing = self
            .inbound_sniffing_view(inbound_index)
            .ok_or_else(|| "Inbound not found.".to_owned())?;
        if let Some(drafts) = &mut self.inbound_shell_drafts {
            drafts.sniffing = Some(sniffing);
        }
        Ok(())
    }

    /// Cancels General edit draft; clears session when both drafts empty.
    pub fn cancel_edit_inbound_general(&mut self) {
        if let Some(drafts) = &mut self.inbound_shell_drafts {
            drafts.general = None;
            if !drafts.is_editing() {
                self.inbound_shell_drafts = None;
            }
        }
    }

    /// Cancels Sniffing edit draft; clears session when both drafts empty.
    pub fn cancel_edit_inbound_sniffing(&mut self) {
        if let Some(drafts) = &mut self.inbound_shell_drafts {
            drafts.sniffing = None;
            if !drafts.is_editing() {
                self.inbound_shell_drafts = None;
            }
        }
    }

    /// Focuses General edit for context-menu Edit (creates draft if needed).
    pub fn focus_inbound_general_edit(&mut self, inbound_index: usize) -> Result<(), String> {
        self.set_selected_users_inbound(inbound_index);
        self.begin_edit_inbound_general(inbound_index)
    }

    /// Saves General draft for the active shell session.
    pub fn start_save_inbound_general(&mut self) -> Result<(), String> {
        let (inbound_ref, general) = {
            let drafts = self
                .inbound_shell_drafts
                .as_ref()
                .ok_or_else(|| "Not editing inbound General.".to_owned())?;
            let general = drafts
                .general
                .clone()
                .ok_or_else(|| "Not editing inbound General.".to_owned())?;
            (drafts.inbound_ref.clone(), general)
        };
        self.start_inbound_shell_mutation(InboundShellMutationRequest::General(
            UpdateInboundGeneralRequest {
                inbound_ref,
                general,
            },
        ))
    }

    /// Saves Sniffing draft for the active shell session.
    pub fn start_save_inbound_sniffing(&mut self) -> Result<(), String> {
        let (inbound_ref, sniffing) = {
            let drafts = self
                .inbound_shell_drafts
                .as_ref()
                .ok_or_else(|| "Not editing inbound Sniffing.".to_owned())?;
            let sniffing = drafts
                .sniffing
                .clone()
                .ok_or_else(|| "Not editing inbound Sniffing.".to_owned())?;
            (drafts.inbound_ref.clone(), sniffing)
        };
        self.start_inbound_shell_mutation(InboundShellMutationRequest::Sniffing(
            UpdateInboundSniffingRequest {
                inbound_ref,
                sniffing,
            },
        ))
    }

    fn start_inbound_shell_mutation(
        &mut self,
        request: InboundShellMutationRequest,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded for editing.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let kind = match &request {
            InboundShellMutationRequest::General(_) => InboundShellMutationKind::General,
            InboundShellMutationRequest::Sniffing(_) => InboundShellMutationKind::Sniffing,
        };

        let (tx, rx) = mpsc::channel();
        self.inbound_shell_rx = Some(rx);
        self.status_message_until = None;
        self.operation = match kind {
            InboundShellMutationKind::General => CurrentOperation::UpdatingInboundGeneral,
            InboundShellMutationKind::Sniffing => CurrentOperation::UpdatingInboundSniffing,
        };

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();

        info!(target: "app", kind = ?kind, "starting inbound shell mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(InboundShellMutationOutcome {
                        kind,
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(async {
                match request {
                    InboundShellMutationRequest::General(request) => {
                        run_update_inbound_general(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            request,
                            validate_hint.clone(),
                        )
                        .await
                    }
                    InboundShellMutationRequest::Sniffing(request) => {
                        run_update_inbound_sniffing(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            request,
                            validate_hint,
                        )
                        .await
                    }
                }
            });
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed inbound General/Sniffing Save.
    pub fn poll_inbound_shell_mutation(&mut self) {
        let Some(rx) = &self.inbound_shell_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.inbound_shell_rx = None;
                match outcome.result {
                    Ok(success) => {
                        self.replace_loaded_editable(success.editable);
                        self.clear_shell_drafts();
                        if success.wrote_remote {
                            self.show_status_message(
                                "Inbound updated. Configuration updated. Xray restart required.",
                            );
                        } else {
                            self.show_status_message(
                                "No sniffing changes to write. Inbound drafts reset.",
                            );
                        }
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            kind = ?outcome.kind,
                            detail = %technical,
                            "inbound shell mutation failed"
                        );
                        self.clear_shell_drafts();
                        let user_message = if error.kind()
                            == crate::xray::ConfigModifyErrorKind::FingerprintMismatch
                        {
                            format!("{} — drafts reset.", error.kind().label())
                        } else {
                            crate::logging::redact::user_message_see_log(
                                "Unable to update inbound configuration.",
                            )
                        };
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.inbound_shell_rx = None;
                if matches!(
                    self.operation,
                    CurrentOperation::UpdatingInboundGeneral
                        | CurrentOperation::UpdatingInboundSniffing
                ) {
                    self.show_status_message("Upload failed: worker ended unexpectedly");
                }
            }
        }
    }

    /// SHA-256 fingerprint of a client for edit/delete intent, when editable config is loaded.
    pub fn client_fingerprint(
        &self,
        inbound_index: usize,
        client_index: usize,
    ) -> Result<String, String> {
        let editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?;
        editable
            .client_fingerprint(inbound_index, client_index)
            .map_err(|error| error.message())
    }

    /// Returns the current Users table sort settings.
    pub fn users_sort(&self) -> UsersSort {
        self.users_sort
    }

    /// Toggles or switches Users table sorting for a column.
    pub fn set_users_sort_column(&mut self, column: UsersSortColumn) {
        if self.users_sort.column == column {
            self.users_sort.ascending = !self.users_sort.ascending;
        } else {
            self.users_sort = UsersSort {
                column,
                ascending: true,
            };
        }
    }

    /// Returns the current Inbounds table sort settings.
    pub fn inbounds_sort(&self) -> InboundsSort {
        self.inbounds_sort
    }

    /// Toggles or switches Inbounds table sorting for a column.
    pub fn set_inbounds_sort_column(&mut self, column: InboundsSortColumn) {
        if self.inbounds_sort.column == column {
            self.inbounds_sort.ascending = !self.inbounds_sort.ascending;
        } else {
            self.inbounds_sort = InboundsSort {
                column,
                ascending: true,
            };
        }
    }

    /// Returns the current Outbounds table sort settings.
    pub fn outbounds_sort(&self) -> OutboundsSort {
        self.outbounds_sort
    }

    /// Toggles or switches Outbounds table sorting for a column.
    pub fn set_outbounds_sort_column(&mut self, column: OutboundsSortColumn) {
        if self.outbounds_sort.column == column {
            self.outbounds_sort.ascending = !self.outbounds_sort.ascending;
        } else {
            self.outbounds_sort = OutboundsSort {
                column,
                ascending: true,
            };
        }
    }

    /// Updates Status Bar while the Outbounds page is visible.
    ///
    /// During discovery shows a loading message. After a successful load,
    /// announces the outbound count once, then returns to Ready.
    pub fn tick_outbounds_page_status(&mut self) {
        if matches!(self.discovery, DiscoveryState::Discovering) {
            self.operation = CurrentOperation::Message {
                text: "Loading outbounds...".to_owned(),
            };
            self.status_message_until = None;
            return;
        }

        if self.outbounds_status_announced || !self.loaded_config.is_loaded() {
            return;
        }

        let count = self.loaded_config.outbounds().len();
        self.outbounds_status_announced = true;
        self.show_status_message(format!("Loaded {count} outbound(s)"));
    }

    /// Updates Status Bar while the DNS page is visible.
    pub fn tick_dns_page_status(&mut self) {
        if matches!(self.discovery, DiscoveryState::Discovering) {
            self.operation = CurrentOperation::Message {
                text: "Loading DNS...".to_owned(),
            };
            self.status_message_until = None;
            return;
        }

        if self.dns_status_announced || !self.loaded_config.is_loaded() {
            return;
        }

        self.dns_status_announced = true;
        self.show_status_message("DNS configuration loaded.");
    }

    /// Updates Status Bar while the FakeDNS page is visible.
    pub fn tick_fakedns_page_status(&mut self) {
        if matches!(self.discovery, DiscoveryState::Discovering) {
            self.operation = CurrentOperation::Message {
                text: "Loading FakeDNS...".to_owned(),
            };
            self.status_message_until = None;
            return;
        }

        if self.fakedns_status_announced || !self.loaded_config.is_loaded() {
            return;
        }

        self.fakedns_status_announced = true;
        if self.loaded_config.fakedns().is_some() {
            self.show_status_message("FakeDNS configuration loaded.");
        } else {
            self.show_status_message("FakeDNS is not configured.");
        }
    }

    /// Updates Status Bar while the Observatory page is visible.
    pub fn tick_observatory_page_status(&mut self) {
        if matches!(self.discovery, DiscoveryState::Discovering) {
            self.operation = CurrentOperation::Message {
                text: "Loading Observatory...".to_owned(),
            };
            self.status_message_until = None;
            return;
        }

        if self.observatory_status_announced || !self.loaded_config.is_loaded() {
            return;
        }

        self.observatory_status_announced = true;
        self.show_status_message("Observatory configuration loaded.");
    }

    /// Updates Status Bar while the Burst Observatory page is visible.
    pub fn tick_burst_observatory_page_status(&mut self) {
        if matches!(self.discovery, DiscoveryState::Discovering) {
            self.operation = CurrentOperation::Message {
                text: "Loading BurstObservatory...".to_owned(),
            };
            self.status_message_until = None;
            return;
        }

        if self.burst_observatory_status_announced || !self.loaded_config.is_loaded() {
            return;
        }

        self.burst_observatory_status_announced = true;
        self.show_status_message("BurstObservatory configuration loaded.");
    }

    /// Returns the current Routing table sort settings.
    pub fn routing_sort(&self) -> RoutingSort {
        self.routing_sort
    }

    /// Toggles or switches Routing table sorting for a column.
    pub fn set_routing_sort_column(&mut self, column: RoutingSortColumn) {
        if self.routing_sort.column == column {
            self.routing_sort.ascending = !self.routing_sort.ascending;
        } else {
            self.routing_sort = RoutingSort {
                column,
                ascending: true,
            };
        }
    }

    /// Updates Status Bar while the Routing page is visible.
    ///
    /// During discovery shows a loading message. After a successful load,
    /// announces the rule count once, then returns to Ready.
    pub fn tick_routing_page_status(&mut self) {
        if matches!(self.discovery, DiscoveryState::Discovering) {
            self.operation = CurrentOperation::Message {
                text: "Loading routing...".to_owned(),
            };
            self.status_message_until = None;
            return;
        }

        if self.routing_status_announced || !self.loaded_config.is_loaded() {
            return;
        }

        let count = self
            .loaded_config
            .routing()
            .map(|routing| routing.rule_count)
            .unwrap_or(0);
        self.routing_status_announced = true;
        self.show_status_message(format!("Loaded {count} routing rule(s)."));
    }

    /// Returns the current Policy table sort settings.
    pub fn policy_sort(&self) -> PolicySort {
        self.policy_sort
    }

    /// Toggles or switches Policy table sorting for a column.
    pub fn set_policy_sort_column(&mut self, column: PolicySortColumn) {
        if self.policy_sort.column == column {
            self.policy_sort.ascending = !self.policy_sort.ascending;
        } else {
            self.policy_sort = PolicySort {
                column,
                ascending: true,
            };
        }
    }

    /// Updates Status Bar while the Policy page is visible.
    ///
    /// During discovery shows a loading message. After a successful load,
    /// announces the user-level count once, then returns to Ready.
    pub fn tick_policy_page_status(&mut self) {
        if matches!(self.discovery, DiscoveryState::Discovering) {
            self.operation = CurrentOperation::Message {
                text: "Loading policy...".to_owned(),
            };
            self.status_message_until = None;
            return;
        }

        if self.policy_status_announced || !self.loaded_config.is_loaded() {
            return;
        }

        let count = self
            .loaded_config
            .policy()
            .map(|policy| policy.user_levels.len())
            .unwrap_or(0);
        self.policy_status_announced = true;
        self.show_status_message(format!("Loaded {count} policy level(s)."));
    }

    /// Returns `true` when discovery may be started (active SSH + not already discovering
    /// + no other exclusive remote operation in flight).
    pub fn can_start_discovery(&self) -> bool {
        self.ssh_status == SshStatus::Connected
            && !self.discovery.is_discovering()
            && !self.is_service_control_busy()
            && !self.is_xray_lifecycle_busy()
            && !self.is_user_mutation_busy()
            && !self.version_check_busy
            && !self.warp_ui.is_busy()
            && !self.geodata_ui.is_busy()
            && !self.is_log_settings_mutation_busy()
    }

    /// Returns `true` when the draft differs from the last saved profile.
    pub fn connection_has_unsaved_changes(&self) -> bool {
        self.connection_draft
            .differs_from(self.saved_connection_profile())
    }

    /// Validates and persists the non-secret connection profile.
    ///
    /// On success, shows a short Status Bar message and clears field errors.
    /// Secrets remain in memory only and are never written to disk.
    pub fn save_connection_profile(&mut self) -> bool {
        match self.connection_draft.validate() {
            Ok(profile) => {
                self.connection_errors = ConnectionValidationErrors::default();
                self.config.config_mut().connection = profile;
                self.connection_draft =
                    ConnectionDraft::from_stored(&self.config.config().connection);
                self.save_config();
                self.show_status_message("Connection profile saved");
                true
            }
            Err(errors) => {
                self.connection_errors = errors;
                false
            }
        }
    }

    /// Restores the draft from the last saved non-secret profile.
    ///
    /// In-memory secrets are cleared so the form matches a freshly loaded session.
    pub fn reset_connection_profile(&mut self) {
        self.connection_draft = ConnectionDraft::from_stored(self.saved_connection_profile());
        self.connection_secrets.clear();
        self.connection_errors = ConnectionValidationErrors::default();
    }

    /// Starts an asynchronous SSH connection test.
    ///
    /// Returns `false` when validation fails or a test is already running.
    /// Does not block the UI thread.
    pub fn start_connection_test(&mut self) -> bool {
        if self.connection_test.is_connecting() {
            return false;
        }

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return false;
                }
            };

        let request = build_connect_request(&profile, &self.connection_secrets);
        let endpoint = format!("{}:{}", profile.host, profile.port);

        let (tx, rx) = mpsc::channel();
        self.connection_test_rx = Some(rx);
        self.connection_test = ConnectionTestState::Connecting;
        self.status_message_until = None;
        self.operation = CurrentOperation::Connecting {
            endpoint: endpoint.clone(),
        };
        self.ssh_status = SshStatus::Connecting;

        let client = self.ssh_client.clone();
        info!(
            target: "app",
            endpoint = %endpoint,
            "starting SSH connection test"
        );

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let failure = classify_ssh_error(&feldjaeger_ssh::SshError::new(format!(
                        "failed to start async runtime: {error}"
                    )));
                    let _ = tx.send(ConnectionTestOutcome {
                        result: Err(failure),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(async {
                match run_connection_test(&client, &request).await {
                    Ok(()) => ConnectionTestOutcome { result: Ok(()) },
                    Err(error) => {
                        let technical = classify_ssh_error(&error);
                        error!(
                            target: "ssh",
                            error_kind = ?technical.summary,
                            detail = %technical.detail,
                            "SSH connection failed"
                        );
                        ConnectionTestOutcome {
                            result: Err(
                                crate::app::connection_test::user_facing_connection_failure(
                                    &technical,
                                ),
                            ),
                        }
                    }
                }
            });

            let _ = tx.send(outcome);
        });

        true
    }

    /// Polls for a completed connection test and updates Status Bar state.
    pub fn poll_connection_test(&mut self) {
        let Some(rx) = &self.connection_test_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.connection_test_rx = None;
                match outcome.result {
                    Ok(()) => {
                        info!(target: "app", "SSH connection test succeeded");
                        self.connection_test = ConnectionTestState::Succeeded;
                        self.ssh_status = SshStatus::Connected;
                        self.show_status_message("SSH connection test succeeded");
                    }
                    Err(failure) => {
                        let ssh_status = failure.summary;
                        self.connection_test = ConnectionTestState::Failed {
                            summary: ssh_status.label().to_owned(),
                            detail: failure.detail,
                        };
                        self.ssh_status = ssh_status;
                        self.operation = CurrentOperation::Ready;
                        self.status_message_until = None;
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.connection_test_rx = None;
                if self.connection_test.is_connecting() {
                    self.connection_test = ConnectionTestState::Failed {
                        summary: SshStatus::UnknownError.label().to_owned(),
                        detail: "Connection test worker ended unexpectedly.".to_owned(),
                    };
                    self.ssh_status = SshStatus::UnknownError;
                    self.operation = CurrentOperation::Ready;
                    self.status_message_until = None;
                }
            }
        }
    }

    /// Starts asynchronous read-only Xray discovery on the remote host.
    ///
    /// Requires a successful prior SSH connection (`SshStatus::Connected`).
    /// Returns `false` when discovery cannot start (not connected, already running,
    /// or invalid credentials for reconnect).
    pub fn start_discovery(&mut self) -> bool {
        if !self.can_start_discovery() {
            return false;
        }

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return false;
                }
            };

        let (tx, rx) = mpsc::channel();
        self.discovery_rx = Some(rx);
        self.discovery = DiscoveryState::Discovering;
        self.loaded_config = LoadedConfigSnapshot::None;
        self.selected_users_inbound_index = None;
        self.clear_shell_drafts();
        self.log_settings_draft = None;
        self.log_settings_error = None;
        self.log_settings_saved_flash = false;
        self.outbounds_status_announced = false;
        self.dns_status_announced = false;
        self.fakedns_status_announced = false;
        self.observatory_status_announced = false;
        self.burst_observatory_status_announced = false;
        self.routing_status_announced = false;
        self.policy_status_announced = false;
        self.service_control = ServiceControlState::Idle;
        self.service_control_rx = None;
        self.service_state = None;
        self.xray_lifecycle = XrayLifecycleState::Idle;
        self.xray_lifecycle_rx = None;
        self.install_channel = InstallChannel::Stable;
        self.available_versions = AvailableVersions::default();
        self.version_check_rx = None;
        self.version_check_busy = false;
        self.geodata_summary = None;
        self.geodata_ui = GeoDataUiState::Idle;
        self.geodata_rx = None;
        self.geodata_sudo = None;
        self.clear_warp_state();
        self.xray_logs.reset();
        self.status_message_until = None;
        self.operation = CurrentOperation::DiscoveringXray;
        self.ssh_status = SshStatus::Connected;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let init = self.init.clone();

        info!(
            target: "app",
            host = %profile.host,
            port = profile.port,
            "starting Xray discovery"
        );

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(DiscoveryOutcome {
                        state: DiscoveryState::Failed {
                            kind: crate::xray::DiscoveryErrorKind::Unexpected,
                            detail: format!("failed to start async runtime: {error}"),
                        },
                        config: LoadedConfigSnapshot::None,
                        share_materials: super::share_material::ShareMaterialStore::new(),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_discovery(&client, &profile, &secrets, &init));
            let _ = tx.send(outcome);
        });

        true
    }

    /// Polls for a completed discovery and updates Status Bar / discovery state.
    pub fn poll_discovery(&mut self) {
        let Some(rx) = &self.discovery_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.discovery_rx = None;
                self.discovery = outcome.state;
                self.loaded_config = outcome.config;
                self.share_materials = outcome.share_materials;
                match &self.discovery {
                    DiscoveryState::Succeeded(installation) => {
                        self.service_state = installation.service_state;
                        if let Some(state) = installation.service_state {
                            self.xray_status = XrayStatus::from_service_state(state);
                        } else if let Some(version) = &installation.version {
                            self.xray_status = XrayStatus::new(
                                format!("Xray: {version}"),
                                crate::app::StatusSeverity::Healthy,
                            );
                        } else {
                            self.xray_status = XrayStatus::unknown();
                        }
                        self.ssh_status = SshStatus::Connected;
                        self.seed_xray_log_sources();
                        if self.loaded_config.is_loaded() {
                            let count = self.loaded_config.vless_clients().len();
                            self.show_status_message(format!("Loaded {count} user(s)"));
                        } else {
                            self.show_status_message("Xray discovery completed");
                        }
                    }
                    DiscoveryState::NotFound { .. } => {
                        self.service_state = None;
                        self.xray_status =
                            XrayStatus::new("Xray: Not found", crate::app::StatusSeverity::Warning);
                        self.ssh_status = SshStatus::Connected;
                        self.show_status_message("Xray installation not found");
                    }
                    DiscoveryState::Failed { kind, detail } => {
                        if *kind == crate::xray::DiscoveryErrorKind::SshConnectionLost {
                            self.ssh_status = SshStatus::ConnectionClosed;
                        }
                        self.operation = CurrentOperation::Ready;
                        self.status_message_until = None;
                        warn!(
                            target: "app",
                            detail = %detail,
                            "Xray discovery failed"
                        );
                    }
                    DiscoveryState::Idle | DiscoveryState::Discovering => {}
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.discovery_rx = None;
                if self.discovery.is_discovering() {
                    self.discovery = DiscoveryState::Failed {
                        kind: crate::xray::DiscoveryErrorKind::Unexpected,
                        detail: "Discovery worker ended unexpectedly.".to_owned(),
                    };
                    self.operation = CurrentOperation::Ready;
                    self.status_message_until = None;
                }
            }
        }
    }

    /// Persists the current application configuration to disk.
    pub fn save_config(&self) {
        if let Err(error) = self.config.save() {
            warn!(
                target: "config",
                error = %crate::logging::redact::sanitize_detail(&error.to_string()),
                "failed to save application config"
            );
        }
    }

    /// Updates sidebar width and saves when the value changed.
    pub fn set_sidebar_width(&mut self, width: f32) {
        let width = width.clamp(120.0, 480.0);
        if (self.config.config().ui.sidebar_width - width).abs() < 0.5 {
            return;
        }
        self.config.config_mut().ui.sidebar_width = width;
        self.save_config();
    }

    /// Updates the last selected page and saves when the value changed.
    pub fn set_last_page(&mut self, page: impl Into<String>) {
        let page = page.into();
        if self.config.config().ui.last_page == page {
            return;
        }
        self.config.config_mut().ui.last_page = page;
        self.save_config();
    }

    /// Updates window size and saves when the value changed.
    pub fn set_window_size(&mut self, size: WindowSize) {
        let size = WindowSize {
            width: size.width.max(400.0),
            height: size.height.max(300.0),
        };
        let current = self.config.config().ui.window_size;
        if (current.width - size.width).abs() < 0.5 && (current.height - size.height).abs() < 0.5 {
            return;
        }
        self.config.config_mut().ui.window_size = size;
        self.save_config();
    }

    /// Updates window position and saves when the value changed.
    pub fn set_window_position(&mut self, position: WindowPosition) {
        if let Some(current) = self.config.config().ui.window_position
            && (current.x - position.x).abs() < 0.5
            && (current.y - position.y).abs() < 0.5
        {
            return;
        }
        self.config.config_mut().ui.window_position = Some(position);
        self.save_config();
    }

    /// Updates theme preference and saves when the value changed.
    ///
    /// MVP always renders with the system theme; this stores the preference only.
    pub fn set_theme_mode(&mut self, theme: ThemeMode) {
        if self.config.config().ui.theme == theme {
            return;
        }
        self.config.config_mut().ui.theme = theme;
        self.save_config();
    }

    /// Updates the field help language and saves when the value changed.
    pub fn set_help_language(&mut self, language: HelpLanguage) {
        if self.config.config().ui.help_language == language {
            return;
        }
        self.config.config_mut().ui.help_language = language;
        self.save_config();
    }

    /// Returns an immutable Status Bar snapshot for the GUI.
    pub fn status_snapshot(&self) -> StatusSnapshot {
        StatusSnapshot {
            operation: self.operation.clone(),
            notification: self.status_notification.clone(),
            ssh: self.ssh_status,
            xray: self.xray_status.clone(),
        }
    }

    /// Returns `true` when a user mutation (add/update/delete) is in progress.
    pub fn is_user_mutation_busy(&self) -> bool {
        self.user_mutation_rx.is_some()
            || matches!(
                self.operation,
                CurrentOperation::AddingUser
                    | CurrentOperation::UpdatingUser
                    | CurrentOperation::DeletingUser
            )
    }

    /// Returns `true` when a remote service lifecycle operation is in progress.
    pub fn is_service_control_busy(&self) -> bool {
        self.service_control.is_busy()
            || matches!(self.operation, CurrentOperation::ManagingXrayService { .. })
    }

    /// Returns `true` when install/update/remove is in progress.
    pub fn is_xray_lifecycle_busy(&self) -> bool {
        self.xray_lifecycle.is_busy()
            || matches!(
                self.operation,
                CurrentOperation::ManagingXrayLifecycle { .. }
            )
    }

    /// Returns `true` when any exclusive remote operation is running.
    fn is_any_remote_busy(&self) -> bool {
        self.is_service_control_busy()
            || self.is_xray_lifecycle_busy()
            || self.is_user_mutation_busy()
            || self.is_inbound_shell_mutation_busy()
            || self.is_log_settings_mutation_busy()
            || self.discovery.is_discovering()
            || self.version_check_busy
            || self.geodata_ui.is_busy()
            || self.warp_ui.is_busy()
            || self.xray_logs.ui_state.is_busy()
            || self.unit_apply_busy
            || self.unit_probe_rx.is_some()
            || self.inbound_mutation_rx.is_some()
            || self.outbound_mutation_rx.is_some()
            || self.confdir_file_mutation_rx.is_some()
            || self.backup_restore_rx.is_some()
            || self.api_mutation_rx.is_some()
            || self.api_settings_rx.is_some()
            || self.dns_settings_rx.is_some()
            || self.fakedns_settings_rx.is_some()
            || self.routing_settings_rx.is_some()
            || self.policy_settings_rx.is_some()
            || self.observatory_settings_rx.is_some()
            || self.burst_observatory_settings_rx.is_some()
            || self.stats_settings_rx.is_some()
            || self.metrics_settings_rx.is_some()
            || self.env_settings_rx.is_some()
            || self.version_settings_rx.is_some()
            || self.geodata_settings_rx.is_some()
    }

    /// Returns `true` while a log-settings save is in flight.
    pub fn is_log_settings_mutation_busy(&self) -> bool {
        self.log_settings_rx.is_some()
    }

    /// Read-only model for the Service page.
    pub fn service_page_model(&self) -> ServicePageModel {
        build_service_page_model(
            &self.discovery,
            &self.service_control,
            self.service_state,
            self.unit_host_probe,
        )
    }

    /// Whether a unit Apply is in flight.
    pub fn unit_apply_busy(&self) -> bool {
        self.unit_apply_busy
    }

    /// After Apply, GUI should offer Restart when this is true.
    pub fn take_unit_apply_restart_prompt(&mut self) -> bool {
        let v = self.unit_apply_needs_restart_prompt;
        self.unit_apply_needs_restart_prompt = false;
        v
    }

    /// Prefill a UnitSpec from discovery for Create or Edit.
    pub fn unit_spec_from_discovery(&self, create: bool) -> Result<crate::init::UnitSpec, String> {
        use crate::init::UnitSpec;
        use crate::xray::ConfigSource;

        match &self.discovery {
            DiscoveryState::Succeeded(installation) => UnitSpec::from_discovery(
                installation.service_name.as_deref(),
                installation.binary_path.as_ref(),
                &installation.config_source,
                create,
            )
            .map_err(|e| e.message()),
            DiscoveryState::NotFound { .. } => {
                UnitSpec::from_discovery(None, None, &ConfigSource::NotFound, true)
                    .map_err(|e| e.message())
            }
            _ => Err("Run discovery on the Connection page first.".to_owned()),
        }
    }

    /// Starts a background probe of `/etc/systemd/system` for Create/Edit gating.
    pub fn start_unit_host_probe(&mut self, unit_name: &str) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.unit_probe_rx.is_some() {
            return Ok(());
        }
        let name = ServiceName::new(unit_name).map_err(|e| e.message().to_owned())?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => profile,
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (ptx, prx) = mpsc::channel();
        self.unit_probe_rx = Some(prx);
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            rt.block_on(async move {
                let connect = build_connect_request(&profile, &secrets);
                let Ok(session) = client.connect(&connect).await else {
                    return;
                };
                if let Ok(probe) = crate::init::probe_unit_host(&session, &name).await {
                    let _ = ptx.send(probe);
                }
                let _ = session.disconnect().await;
            });
        });
        Ok(())
    }

    /// Last fetched current unit file body for the Edit-unit before/after diff (Roadmap
    /// §3:126); `None` while the fetch is still in flight (or none was started).
    pub fn unit_file_diff_result(&self) -> Option<&Result<Option<String>, String>> {
        self.unit_file_diff_result.as_ref()
    }

    /// Starts a background read of the current remote unit file body, for the Edit-unit
    /// before/after diff (Roadmap §3:126). Read-only — never called from the Apply path.
    /// No-op (keeps any prior result) when a fetch is already in flight.
    pub fn start_fetch_unit_file(&mut self, unit_name: &str) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.unit_file_diff_rx.is_some() {
            return Ok(());
        }
        let name = ServiceName::new(unit_name).map_err(|e| e.message().to_owned())?;
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => profile,
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (ftx, frx) = mpsc::channel();
        self.unit_file_diff_rx = Some(frx);
        self.unit_file_diff_result = None;
        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => return,
            };
            rt.block_on(async move {
                let connect = build_connect_request(&profile, &secrets);
                let session = match client.connect(&connect).await {
                    Ok(session) => session,
                    Err(error) => {
                        let _ = ftx.send(Err(error.message().to_owned()));
                        return;
                    }
                };
                let result = crate::init::read_unit_file(&session, &name)
                    .await
                    .map_err(|e| e.message().to_owned());
                let _ = session.disconnect().await;
                let _ = ftx.send(result);
            });
        });
        Ok(())
    }

    /// Applies a unit Create/Edit on a background worker.
    pub fn start_unit_apply(&mut self, mut request: UnitApplyRequest) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() || self.unit_apply_busy {
            return Err("Another operation is already running.".to_owned());
        }
        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let was_running = matches!(self.service_state, Some(ServiceState::Running));
        let (tx, rx) = mpsc::channel();
        self.unit_apply_rx = Some(rx);
        self.unit_apply_busy = true;
        self.status_message_until = None;
        self.operation = CurrentOperation::ManagingXrayService {
            text: "Applying unit file...".to_owned(),
        };

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        // Move password out — never log
        let password = request.sudo_password.take();
        request.sudo_password = password;

        thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = tx.send(UnitApplyOutcome {
                        service_name: request.spec.unit_name.as_str().to_owned(),
                        result: Err(crate::init::UnitFileError::new(
                            crate::init::UnitFileErrorKind::CommandFailed,
                            format!("runtime: {err}"),
                        )),
                        enable_and_start: request.enable_and_start,
                        was_running,
                    });
                    return;
                }
            };
            let outcome = rt.block_on(run_unit_apply(
                &client,
                &profile,
                &secrets,
                request,
                was_running,
            ));
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    /// Read-only model for the Xray Management page.
    pub fn xray_management_page_model(&self) -> XrayManagementPageModel {
        let mut model = build_xray_management_page_model(
            &self.discovery,
            &self.xray_lifecycle,
            self.install_channel,
            &self.available_versions,
            self.version_check_busy,
        );
        if model.can_update && self.release_report(true).0 {
            model.can_update = false;
            model.blocked_reason =
                Some("Update blocked. Resolve the configuration errors below first.");
        }
        model
    }

    /// Read-only diagnostics against the selected release or the discovered editor version.
    pub fn core_compatibility_messages(&self, candidate: bool) -> Vec<String> {
        self.release_report(candidate).1
    }

    fn release_report(&self, candidate: bool) -> (bool, Vec<String>) {
        let core = if candidate {
            self.available_versions
                .tag_for(self.install_channel)
                .and_then(XrayCoreVersion::parse)
        } else {
            self.xray_core_version()
        };
        let Some(config) = self
            .loaded_config
            .editable()
            .filter(|c| !c.file_roots().is_empty())
        else {
            return (
                false,
                vec!["Configuration not loaded. No local compatibility check performed.".into()],
            );
        };
        let Some(version) = core else {
            return (
                false,
                vec![
                    if candidate {
                        "Target version unknown. Check versions first."
                    } else {
                        "Installed version unknown. Compatibility is uncertain."
                    }
                    .into(),
                ],
            );
        };
        let (blocked, mut lines) = crate::xray::config::preflight(config.file_roots(), version);
        if let DiscoveryState::Succeeded(installation) = &self.discovery
            && installation
                .config_files
                .iter()
                .any(|f| !config.file_roots().contains_key(f.as_str()))
        {
            lines.insert(
                0,
                "Incomplete local configuration. Reload all files before relying on this report."
                    .into(),
            );
        }
        if candidate && lines.is_empty() {
            lines.push(format!("{version} · No known release conflicts in loaded files. The candidate must still validate the remote configuration."));
        }
        (blocked, lines)
    }

    /// Session-only Stable/Beta preference for Xray Management.
    pub fn set_install_channel(&mut self, channel: InstallChannel) {
        self.install_channel = channel;
    }

    /// Current session install channel.
    pub fn install_channel(&self) -> InstallChannel {
        self.install_channel
    }

    /// Starts a remote Xray service lifecycle operation (start/stop/…).
    ///
    /// The service name always comes from the discovery result; it is never
    /// taken from user input. Only systemd is supported.
    pub fn start_service_operation(&mut self, operation: ServiceOperation) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let DiscoveryState::Succeeded(installation) = &self.discovery else {
            return Err("Run discovery on the Connection page first.".to_owned());
        };

        if !installation.service_control_supported() {
            return Err("Unsupported init system.".to_owned());
        }

        let service_name = match &installation.service_name {
            Some(name) => name.clone(),
            None => return Err("Service not found.".to_owned()),
        };

        if let Err(error) = ServiceName::new(&service_name) {
            return Err(error.message().to_owned());
        }

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.service_control_rx = Some(rx);
        self.service_control = ServiceControlState::Busy(operation);
        self.status_message_until = None;
        self.operation = CurrentOperation::ManagingXrayService {
            text: operation.status_message().to_owned(),
        };

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let init = self.init.clone();

        info!(
            target: "app",
            "{} Xray service {}",
            operation.log_gerund(),
            service_name
        );

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(ServiceOperationOutcome {
                        operation,
                        service_name,
                        result: Err(crate::init::ServiceControlError::new(
                            crate::init::ServiceOperationErrorKind::CommandFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                        refreshed_state: None,
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_service_operation(
                &client,
                &profile,
                &secrets,
                &init,
                &service_name,
                operation,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed service lifecycle operation.
    pub fn poll_service_operation(&mut self) {
        let Some(rx) = &self.service_control_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.service_control_rx = None;
                if let Some(state) = outcome.refreshed_state {
                    self.apply_refreshed_service_state(state);
                }

                match outcome.result {
                    Ok(()) => {
                        self.service_control = ServiceControlState::Idle;
                        self.show_status_message("Xray service updated.");
                    }
                    Err(error) => {
                        let technical = crate::logging::redact::sanitize_detail(error.detail());
                        error!(
                            target: "app",
                            kind = ?error.kind(),
                            detail = %technical,
                            "Failed to {} Xray service",
                            outcome.operation.log_past()
                        );
                        let detail = user_facing_service_error(&error);
                        self.service_control = ServiceControlState::Failed {
                            kind: error.kind(),
                            detail: detail.clone(),
                        };
                        self.show_status_message(detail);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.service_control_rx = None;
                if self.service_control.is_busy() {
                    self.service_control = ServiceControlState::Failed {
                        kind: crate::init::ServiceOperationErrorKind::CommandFailed,
                        detail: "Service operation worker ended unexpectedly.".to_owned(),
                    };
                    self.show_status_message("Service operation failed unexpectedly.");
                }
            }
        }
    }

    /// Polls unit host probe and Apply workers.
    pub fn poll_unit_operations(&mut self) {
        if let Some(rx) = &self.unit_probe_rx {
            match rx.try_recv() {
                Ok(probe) => {
                    self.unit_probe_rx = None;
                    self.unit_host_probe = Some(probe);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.unit_probe_rx = None;
                }
            }
        }

        if let Some(rx) = &self.unit_file_diff_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.unit_file_diff_rx = None;
                    self.unit_file_diff_result = Some(result);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.unit_file_diff_rx = None;
                }
            }
        }

        let Some(rx) = &self.unit_apply_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.unit_apply_rx = None;
                self.unit_apply_busy = false;
                self.unit_apply_needs_restart_prompt = outcome.needs_restart_prompt();
                match outcome.result {
                    Ok(()) => {
                        self.show_status_message("Unit file applied.");
                        self.unit_host_probe = Some(crate::init::UnitHostProbe {
                            etc_unit_exists: true,
                            can_write_unit_dir: self
                                .unit_host_probe
                                .map(|p| p.can_write_unit_dir)
                                .unwrap_or(true),
                        });
                        // Refresh discovery so lifecycle sees the unit.
                        let _ = self.start_discovery();
                    }
                    Err(error) => {
                        let technical = crate::logging::redact::sanitize_detail(error.detail());
                        error!(
                            target: "app",
                            kind = ?error.kind(),
                            detail = %technical,
                            "Failed to apply unit file"
                        );
                        self.show_status_message(user_facing_unit_error(&error));
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.unit_apply_rx = None;
                if self.unit_apply_busy {
                    self.unit_apply_busy = false;
                    self.show_status_message("Unit apply failed unexpectedly.");
                }
            }
        }
    }

    fn apply_refreshed_service_state(&mut self, state: ServiceState) {
        self.service_state = Some(state);
        self.xray_status = XrayStatus::from_service_state(state);
        if let DiscoveryState::Succeeded(installation) = &mut self.discovery {
            installation.service_state = Some(state);
        }
    }

    fn year_end_update(&self) -> bool {
        self.available_versions
            .tag_for(self.install_channel)
            .and_then(XrayCoreVersion::parse)
            .is_some_and(|v| v >= XrayCoreVersion::YEAR_END)
    }

    /// Requests are scoped to this dialog and never copied to application logs.
    pub fn migration_inputs(&self) -> Vec<super::MigrationInput> {
        if !self.year_end_update() {
            return Vec::new();
        }
        self.loaded_config
            .editable()
            .map(|c| crate::xray::config::year_end::inputs(c.file_roots()))
            .unwrap_or_default()
    }

    pub fn migration_preview(
        &self,
        fields: &[super::MigrationInput],
    ) -> Result<Vec<String>, String> {
        if !self.year_end_update() {
            return Ok(vec![]);
        }
        let config = self
            .loaded_config
            .editable()
            .ok_or("Load the configuration before updating.")?;
        crate::xray::config::year_end::Migration::prepare(config.file_roots(), fields)
            .map(|(_, lines)| lines)
    }

    /// Starts remote Xray install / update / remove.
    pub fn start_xray_lifecycle(
        &mut self,
        operation: XrayLifecycleOperation,
    ) -> Result<(), String> {
        self.start_reviewed_lifecycle(operation, &[])
    }

    pub fn start_reviewed_lifecycle(
        &mut self,
        operation: XrayLifecycleOperation,
        fields: &[super::MigrationInput],
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let mut snapshot = match lifecycle_snapshot_from_discovery(&self.discovery) {
            Some(snapshot) => snapshot,
            None => return Err("Run discovery on the Connection page first.".to_owned()),
        };

        if operation == XrayLifecycleOperation::Update {
            let model = self.xray_management_page_model();
            if !model.can_update {
                return Err(model
                    .blocked_reason
                    .unwrap_or("Check the selected update version first.")
                    .into());
            }
            snapshot.target_version = model.available_version;
            if self.year_end_update() {
                let config = self
                    .loaded_config
                    .editable()
                    .ok_or("Load the configuration before updating.")?;
                let (migration, _) =
                    crate::xray::config::year_end::Migration::prepare(config.file_roots(), fields)?;
                snapshot.migration = Some(migration);
            }
        }
        if !snapshot.init_system.supports_service_control() {
            return Err("Unsupported system.".to_owned());
        }

        match operation {
            XrayLifecycleOperation::Install if snapshot.installed => {
                return Err("Xray is already installed.".to_owned());
            }
            XrayLifecycleOperation::Update | XrayLifecycleOperation::Remove
                if !snapshot.installed =>
            {
                return Err("Xray is not installed.".to_owned());
            }
            _ => {}
        }

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.xray_lifecycle_rx = Some(rx);
        self.xray_lifecycle = XrayLifecycleState::Busy(operation);
        self.status_message_until = None;
        self.operation = CurrentOperation::ManagingXrayLifecycle {
            text: operation.status_message().to_owned(),
        };

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let installer = XrayInstaller::new();
        let channel = self.install_channel;

        info!(
            target: "app",
            operation = ?operation,
            channel = ?channel,
            "starting Xray lifecycle operation"
        );

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(XrayLifecycleOutcome {
                        operation,
                        result: Err(crate::xray::InstallerError::new(
                            crate::xray::InstallerErrorKind::CommandFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_xray_lifecycle(
                &client, &profile, &secrets, &installer, &snapshot, operation, channel,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed install/update/remove and triggers rediscovery on success.
    pub fn poll_xray_lifecycle(&mut self) {
        let Some(rx) = &self.xray_lifecycle_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.xray_lifecycle_rx = None;
                match outcome.result {
                    Ok(()) => {
                        self.xray_lifecycle = XrayLifecycleState::Idle;
                        self.show_status_message("Xray operation completed.");
                        let _ = self.start_discovery();
                    }
                    Err(error) => {
                        let technical = crate::logging::redact::sanitize_detail(error.detail());
                        error!(
                            target: "app",
                            kind = ?error.kind(),
                            detail = %technical,
                            "Xray installation failed"
                        );
                        let detail = user_facing_installer_error(&error);
                        self.xray_lifecycle = XrayLifecycleState::Failed {
                            kind: error.kind(),
                            detail: detail.clone(),
                        };
                        self.show_status_message(detail);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.xray_lifecycle_rx = None;
                if self.xray_lifecycle.is_busy() {
                    self.xray_lifecycle = XrayLifecycleState::Failed {
                        kind: crate::xray::InstallerErrorKind::CommandFailed,
                        detail: "Xray lifecycle worker ended unexpectedly.".to_owned(),
                    };
                    self.show_status_message("Xray operation failed unexpectedly.");
                }
            }
        }
    }

    /// Starts a background check for the latest Xray-core release version.
    pub fn start_version_check(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        if lifecycle_snapshot_from_discovery(&self.discovery).is_none() {
            return Err("Run discovery on the Connection page first.".to_owned());
        }

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.version_check_rx = Some(rx);
        self.version_check_busy = true;
        self.show_status_message("Checking available Xray version...");

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let installer = XrayInstaller::new();

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(VersionCheckOutcome {
                        result: Err(crate::xray::InstallerError::new(
                            crate::xray::InstallerErrorKind::CommandFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome =
                runtime.block_on(run_version_check(&client, &profile, &secrets, &installer));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed available-version check.
    pub fn poll_version_check(&mut self) {
        let Some(rx) = &self.version_check_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.version_check_rx = None;
                self.version_check_busy = false;
                match outcome.result {
                    Ok(versions) => {
                        if let Some(tag) = versions.stable {
                            self.available_versions.stable = Some(tag);
                            self.available_versions.stable_error = None;
                        } else if let Some(err) = versions.stable_error {
                            self.available_versions.stable_error = Some(err);
                        }

                        if let Some(tag) = versions.beta {
                            self.available_versions.beta = Some(tag);
                            self.available_versions.beta_error = None;
                        } else if let Some(err) = versions.beta_error {
                            self.available_versions.beta_error = Some(err);
                        } else {
                            // Successful probe with no candidate — clear stale beta tag.
                            self.available_versions.beta = None;
                            self.available_versions.beta_error = None;
                        }

                        let msg = match (
                            self.available_versions.stable_error.as_ref(),
                            self.available_versions.beta_error.as_ref(),
                        ) {
                            (None, None) => "Available versions updated.".to_owned(),
                            (Some(_), None) => {
                                "Stable version check failed; beta updated.".to_owned()
                            }
                            (None, Some(_)) => {
                                "Beta version check failed; stable may be updated.".to_owned()
                            }
                            (Some(_), Some(_)) => {
                                "Version check reported errors — see Management page.".to_owned()
                            }
                        };
                        self.show_status_message(msg);
                    }
                    Err(error) => {
                        let technical = crate::logging::redact::sanitize_detail(error.detail());
                        warn!(
                            target: "app",
                            kind = ?error.kind(),
                            detail = %technical,
                            "available version check failed"
                        );
                        self.show_status_message(user_facing_installer_error(&error));
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.version_check_rx = None;
                self.version_check_busy = false;
                self.show_status_message("Version check failed unexpectedly.");
            }
        }
    }

    /// Read-only model for the GeoData page.
    pub fn geodata_page_model(&self) -> GeoDataPageModel {
        build_geodata_page_model(
            self.ssh_status,
            &self.discovery,
            self.geodata_summary.as_ref(),
            &self.geodata_ui,
            self.is_any_remote_busy(),
        )
    }

    /// Starts a background GeoData status refresh (read-only).
    pub fn start_geodata_refresh(&mut self) -> Result<(), String> {
        self.start_geodata_operation(GeoDataOperation::Refresh, None)
    }

    /// Starts a background GeoData download / update.
    pub fn start_geodata_update(&mut self) -> Result<(), String> {
        self.start_geodata_operation(GeoDataOperation::Update, None)
    }

    /// First attempt without a password, including cached sudo credentials.
    pub fn start_geodata_update_with_sudo(&mut self) -> Result<(), String> {
        self.start_geodata_operation(GeoDataOperation::UpdateWithSudo, None)
    }

    /// Binds the masked field only to the connection which received the prompt.
    pub fn geodata_sudo_password_mut(&mut self) -> Option<&mut String> {
        if !matches!(self.geodata_ui, GeoDataUiState::AwaitingSudo { .. }) {
            return None;
        }
        let (draft, password) = self.geodata_sudo.as_mut()?;
        (draft == &self.connection_draft).then_some(password)
    }

    /// Discards an unanswered sudo request.
    pub fn cancel_geodata_sudo(&mut self) {
        if matches!(self.geodata_ui, GeoDataUiState::AwaitingSudo { .. }) {
            self.geodata_sudo = None;
            self.geodata_ui = GeoDataUiState::Idle;
        }
    }

    /// Sends one password attempt to the worker, never reusing the SSH password.
    pub fn submit_geodata_sudo(&mut self) -> Result<(), String> {
        let password = self
            .geodata_sudo_password_mut()
            .ok_or("Connection changed. Restart the update.")?;
        if password.is_empty() || password.len() >= 4096 || password.contains(['\n', '\r', '\0']) {
            return Err("Enter a single-line sudo password.".into());
        }
        let password = std::mem::take(password);
        self.start_geodata_operation(GeoDataOperation::UpdateWithSudo, Some(password))
    }

    fn start_geodata_operation(
        &mut self,
        operation: GeoDataOperation,
        sudo_password: Option<String>,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let hints = match hints_from_discovery(&self.discovery) {
            Some(hints) => hints,
            None => return Err("Run discovery on the Connection page first.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.geodata_rx = Some(rx);
        self.geodata_sudo = (operation == GeoDataOperation::UpdateWithSudo)
            .then(|| (self.connection_draft.clone(), String::new()));
        self.geodata_ui = GeoDataUiState::Busy(operation);
        self.status_message_until = None;
        self.operation = CurrentOperation::ManagingGeoData {
            text: operation.status_message().to_owned(),
        };

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();

        info!(
            target: "app",
            operation = ?operation,
            "starting GeoData operation"
        );

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(GeoDataOutcome {
                        operation,
                        result: Err(crate::xray::GeoDataError::new(
                            crate::xray::GeoDataErrorKind::CommandFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_geodata_operation(
                &client,
                &profile,
                &secrets,
                hints,
                operation,
                sudo_password.as_deref(),
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed GeoData refresh / update.
    pub fn poll_geodata(&mut self) {
        let Some(rx) = &self.geodata_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.geodata_rx = None;
                if let Err(error) = &outcome.result
                    && matches!(
                        error.kind(),
                        crate::xray::GeoDataErrorKind::SudoPasswordRequired
                            | crate::xray::GeoDataErrorKind::SudoPasswordRejected
                    )
                    && self.geodata_sudo.is_some()
                {
                    self.geodata_ui = GeoDataUiState::AwaitingSudo {
                        rejected: error.kind()
                            == crate::xray::GeoDataErrorKind::SudoPasswordRejected,
                    };
                    self.show_status_message(error.kind().label());
                    return;
                }
                self.geodata_sudo = None;
                match outcome.result {
                    Ok(summary) => {
                        self.geodata_summary = Some(summary);
                        self.geodata_ui = GeoDataUiState::Idle;
                        let message = match outcome.operation {
                            GeoDataOperation::Update | GeoDataOperation::UpdateWithSudo => {
                                "GeoData updated successfully."
                            }
                            GeoDataOperation::Refresh => "GeoData refreshed.",
                        };
                        self.show_status_message(message);
                    }
                    Err(error) => {
                        let technical = crate::logging::redact::sanitize_detail(error.detail());
                        error!(
                            target: "app",
                            kind = ?error.kind(),
                            detail = %technical,
                            "GeoData operation failed"
                        );
                        let detail = user_facing_geodata_error(&error);
                        self.geodata_ui = GeoDataUiState::Failed {
                            kind: error.kind(),
                            detail: detail.clone(),
                        };
                        self.show_status_message(detail);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.geodata_rx = None;
                self.geodata_sudo = None;
                if self.geodata_ui.is_busy() {
                    self.geodata_ui = GeoDataUiState::Failed {
                        kind: crate::xray::GeoDataErrorKind::CommandFailed,
                        detail: "GeoData worker ended unexpectedly.".to_owned(),
                    };
                    self.show_status_message("GeoData operation failed unexpectedly.");
                }
            }
        }
    }

    /// Read-only model for the Cloudflare WARP page.
    pub fn warp_page_model(&self) -> WarpPageModel {
        build_warp_page_model(
            self.ssh_status,
            &self.discovery,
            self.loaded_config.editable().is_some(),
            self.warp_summary.as_ref(),
            &self.warp_ui,
            self.warp_pending_confirm.as_ref(),
            &self.warp_preferred_tag,
            self.warp_proposed.as_ref(),
            self.is_any_remote_busy(),
            self.warp_routing_notice.as_deref(),
        )
    }

    /// Updates the draft preferred outbound tag used for managed setup.
    pub fn set_warp_preferred_tag(&mut self, tag: String) {
        self.warp_preferred_tag = tag;
    }

    /// Starts a background WARP discovery refresh (read-only remote probe).
    pub fn request_warp_discover(&mut self) -> Result<(), String> {
        self.start_warp_operation(WarpOperation::Discover, None, None)
    }

    /// Queues confirmation for installing / updating the approved WARP helper.
    pub fn request_warp_install_helper(&mut self) -> Result<(), String> {
        self.require_warp_can_queue()?;
        self.warp_pending_confirm = Some(WarpPendingConfirm::InstallHelper);
        Ok(())
    }

    /// Confirms the pending WARP dialog and starts the matching operation.
    pub fn confirm_warp_pending(&mut self) -> Result<(), String> {
        let Some(pending) = self.warp_pending_confirm.take() else {
            return Err("No pending WARP confirmation.".to_owned());
        };

        match pending {
            WarpPendingConfirm::InstallHelper => {
                self.start_warp_operation(WarpOperation::InstallHelper, None, None)
            }
            WarpPendingConfirm::Setup { preferred_tag } => {
                let tag = if preferred_tag.trim().is_empty() {
                    self.warp_preferred_tag.clone()
                } else {
                    preferred_tag
                };
                self.start_warp_operation(WarpOperation::Setup, Some(tag), None)
            }
            WarpPendingConfirm::Adopt { outbound_tag, .. } => {
                self.start_warp_operation(WarpOperation::Adopt, None, Some(outbound_tag))
            }
            WarpPendingConfirm::Regenerate => {
                self.start_warp_operation(WarpOperation::Regenerate, None, None)
            }
            WarpPendingConfirm::RemoveIntegration { .. } => {
                self.start_warp_operation(WarpOperation::RemoveIntegration, None, None)
            }
            WarpPendingConfirm::RemoveHelper => {
                self.start_warp_operation(WarpOperation::RemoveHelper, None, None)
            }
            WarpPendingConfirm::RestartXray => {
                self.start_service_operation(ServiceOperation::Restart)
            }
        }
    }

    /// Cancels a pending WARP confirmation dialog without starting work.
    pub fn cancel_warp_pending(&mut self) {
        self.warp_pending_confirm = None;
    }

    /// Queues confirmation for full managed WARP setup.
    pub fn request_warp_setup(&mut self) -> Result<(), String> {
        self.require_warp_can_queue()?;
        self.warp_pending_confirm = Some(WarpPendingConfirm::Setup {
            preferred_tag: self.warp_preferred_tag.clone(),
        });
        Ok(())
    }

    /// Queues confirmation for adopting a Possible WARP outbound.
    pub fn request_warp_adopt(&mut self) -> Result<(), String> {
        self.require_warp_can_queue()?;
        let tag = self
            .warp_summary
            .as_ref()
            .and_then(|summary| summary.outbound_tag.clone())
            .ok_or_else(|| "No WARP outbound available to adopt.".to_owned())?;
        let summary_line = format!("Adopt outbound `{tag}` as managed WARP.");
        self.warp_pending_confirm = Some(WarpPendingConfirm::Adopt {
            outbound_tag: tag,
            summary_line,
        });
        Ok(())
    }

    /// Starts a background WARP connectivity probe.
    pub fn request_warp_test(&mut self) -> Result<(), String> {
        self.start_warp_operation(WarpOperation::TestConnectivity, None, None)
    }

    /// Queues confirmation for regenerating managed WARP credentials.
    pub fn request_warp_regenerate(&mut self) -> Result<(), String> {
        self.require_warp_can_queue()?;
        self.warp_pending_confirm = Some(WarpPendingConfirm::Regenerate);
        Ok(())
    }

    /// Queues confirmation for removing the managed WARP outbound.
    pub fn request_warp_remove_integration(&mut self) -> Result<(), String> {
        self.require_warp_can_queue()?;
        let summary = self
            .warp_summary
            .as_ref()
            .ok_or_else(|| "Refresh WARP status first.".to_owned())?;
        let outbound_tag = summary
            .outbound_tag
            .clone()
            .ok_or_else(|| "No managed WARP outbound to remove.".to_owned())?;
        let blocking_references = summary.routing_references.clone();
        self.warp_pending_confirm = Some(WarpPendingConfirm::RemoveIntegration {
            outbound_tag,
            blocking_references,
        });
        Ok(())
    }

    /// Queues confirmation for removing only the managed WARP helper.
    pub fn request_warp_remove_helper(&mut self) -> Result<(), String> {
        self.require_warp_can_queue()?;
        self.warp_pending_confirm = Some(WarpPendingConfirm::RemoveHelper);
        Ok(())
    }

    /// Polls for a completed WARP worker outcome.
    pub fn poll_warp(&mut self) {
        let Some(rx) = &self.warp_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.warp_rx = None;
                if outcome.generation != self.warp_generation {
                    // Stale after disconnect or a superseded generation — release
                    // exclusivity without applying the payload.
                    if self.warp_ui.is_busy() {
                        self.warp_ui = WarpUiState::Idle;
                    } else {
                        self.show_status_message("Stale WARP result discarded.");
                    }
                    return;
                }

                match outcome.result {
                    Ok(payload) => self.apply_warp_success(outcome.operation, payload),
                    Err(error) => {
                        let technical = crate::logging::redact::sanitize_detail(error.detail());
                        error!(
                            target: "app",
                            kind = ?error.kind(),
                            detail = %technical,
                            "WARP operation failed"
                        );
                        let detail = user_facing_warp_error(&error);
                        self.warp_ui = WarpUiState::Failed {
                            kind: error.kind(),
                            detail: detail.clone(),
                        };
                        self.show_status_message(detail);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.warp_rx = None;
                if self.warp_ui.is_busy() {
                    self.warp_ui = WarpUiState::Failed {
                        kind: crate::xray::WarpErrorKind::CommandFailed,
                        detail: "WARP worker ended unexpectedly.".to_owned(),
                    };
                    self.show_status_message("WARP operation failed unexpectedly.");
                }
            }
        }
    }

    fn require_warp_can_queue(&self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Run discovery on the Connection page first.".to_owned());
        }
        if self.loaded_config.editable().is_none() {
            return Err(
                "Configuration not loaded. Discover Xray again after the config becomes readable."
                    .to_owned(),
            );
        }
        if self.warp_ui.is_busy() {
            return Err("Another WARP operation is already running.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        Ok(())
    }

    fn start_warp_operation(
        &mut self,
        operation: WarpOperation,
        preferred_tag: Option<String>,
        adopt_tag: Option<String>,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        let DiscoveryState::Succeeded(installation) = &self.discovery else {
            return Err("Run discovery on the Connection page first.".to_owned());
        };
        if self.loaded_config.editable().is_none() {
            return Err(
                "Configuration not loaded. Discover Xray again after the config becomes readable."
                    .to_owned(),
            );
        }
        if self.warp_ui.is_busy() {
            return Err("Another WARP operation is already running.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let preferred_tag = preferred_tag.unwrap_or_else(|| self.warp_preferred_tag.clone());
        let adopt_tag = adopt_tag.or_else(|| {
            self.warp_summary
                .as_ref()
                .and_then(|summary| summary.outbound_tag.clone())
        });
        let existing_tags = self
            .loaded_config
            .outbounds()
            .iter()
            .filter_map(|outbound| outbound.tag.clone())
            .collect::<Vec<_>>();
        let context = WarpWorkerContext {
            preferred_tag,
            adopt_tag,
            editable: self.loaded_config.editable().cloned(),
            xray_version: installation.version.clone(),
            existing_tags,
            validate_hint: self.config_validate_hint(),
        };

        self.warp_generation = self.warp_generation.saturating_add(1);
        let generation = self.warp_generation;

        let (tx, rx) = mpsc::channel();
        self.warp_rx = Some(rx);
        self.warp_ui = WarpUiState::Busy(operation);
        self.status_message_until = None;
        self.operation = CurrentOperation::ManagingWarp {
            text: operation.status_message().to_owned(),
        };

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();

        info!(
            target: "app",
            operation = ?operation,
            generation,
            "starting WARP operation"
        );

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(WarpOutcome {
                        operation,
                        generation,
                        result: Err(crate::xray::WarpError::new(
                            crate::xray::WarpErrorKind::CommandFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_warp_operation(
                &client, &profile, &secrets, &remote, operation, generation, context,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    fn apply_warp_success(&mut self, operation: WarpOperation, payload: WarpOutcomePayload) {
        self.warp_ui = WarpUiState::Idle;
        match payload {
            WarpOutcomePayload::Summary(summary) => {
                self.warp_summary = Some(summary);
                let message = match operation {
                    WarpOperation::Discover => "WARP status refreshed.",
                    WarpOperation::InstallHelper => "WARP helper installed.",
                    _ => "WARP operation completed.",
                };
                self.show_status_message(message);
            }
            WarpOutcomePayload::Setup {
                summary,
                editable,
                ownership,
                proposed,
            } => {
                self.replace_loaded_editable(editable);
                self.warp_summary = Some(summary);
                self.warp_ownership = Some(ownership);
                self.warp_proposed = Some(proposed);
                self.warp_routing_notice = Some(
                    "WARP outbound was added successfully.\nNo routing rules were changed."
                        .to_owned(),
                );
                self.warp_pending_confirm = Some(WarpPendingConfirm::RestartXray);
                self.show_status_message(
                    "Xray configuration was updated.\nRestart Xray to apply the change.",
                );
            }
            WarpOutcomePayload::Adopted { summary, ownership } => {
                self.warp_summary = Some(summary);
                self.warp_ownership = Some(ownership);
                self.show_status_message("WARP outbound adopted.");
            }
            WarpOutcomePayload::Connectivity { summary, result } => {
                self.warp_summary = Some(summary);
                let message = if result.available && result.warp_active == Some(true) {
                    "WARP connectivity test succeeded."
                } else if !result.available {
                    "WARP connectivity test unavailable."
                } else {
                    "WARP connectivity test completed."
                };
                self.show_status_message(message);
            }
            WarpOutcomePayload::Regenerated {
                summary,
                editable,
                proposed,
            } => {
                self.replace_loaded_editable(editable);
                self.warp_summary = Some(summary);
                self.warp_proposed = Some(proposed);
                self.warp_pending_confirm = Some(WarpPendingConfirm::RestartXray);
                self.show_status_message(
                    "Xray configuration was updated.\nRestart Xray to apply the change.",
                );
            }
            WarpOutcomePayload::Removed { summary, editable } => {
                self.replace_loaded_editable(editable);
                self.warp_summary = Some(summary);
                self.warp_ownership = None;
                self.warp_proposed = None;
                self.warp_routing_notice = None;
                self.warp_pending_confirm = Some(WarpPendingConfirm::RestartXray);
                self.show_status_message(
                    "Xray configuration was updated.\nRestart Xray to apply the change.",
                );
            }
            WarpOutcomePayload::HelperRemoved { summary } => {
                self.warp_summary = Some(summary);
                self.show_status_message("WARP helper removed.");
            }
        }
    }

    fn replace_loaded_editable(&mut self, editable: EditableXrayConfig) {
        let inbounds = editable.inbound_summaries();
        let outbounds = editable.outbound_summaries();
        let dns = editable.dns_summary();
        let fakedns = editable.fakedns_summary();
        let observatory = editable.observatory_summary();
        let burst_observatory = editable.burst_observatory_summary();
        let routing = editable.routing_summary();
        let policy = editable.policy_summary();
        let vless_clients = editable.vless_clients();
        let warnings = self.loaded_config.warnings().to_vec();
        self.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds,
            outbounds,
            dns,
            fakedns,
            observatory,
            burst_observatory,
            routing,
            policy,
            vless_clients,
            warnings,
            editable: Some(editable),
        };
    }

    fn clear_warp_state(&mut self) {
        self.warp_summary = None;
        self.warp_ui = WarpUiState::Idle;
        self.warp_rx = None;
        self.warp_generation = 0;
        self.warp_preferred_tag = default_preferred_tag();
        self.warp_pending_confirm = None;
        self.warp_proposed = None;
        self.warp_routing_notice = None;
        self.warp_ownership = None;
    }

    /// Invalidates in-flight WARP UI state on disconnect without releasing
    /// remote exclusivity until the worker channel drains.
    fn invalidate_warp_on_disconnect(&mut self) {
        self.warp_summary = None;
        self.warp_preferred_tag = default_preferred_tag();
        self.warp_pending_confirm = None;
        self.warp_proposed = None;
        self.warp_routing_notice = None;
        self.warp_ownership = None;
        if self.warp_rx.is_some() || self.warp_ui.is_busy() {
            // Keep Busy + rx so is_any_remote_busy stays true while the worker
            // may still mutate the remote host. Bump generation so the result
            // is discarded when it arrives.
            self.warp_generation = self.warp_generation.saturating_add(1);
            if !self.warp_ui.is_busy() {
                self.warp_ui = WarpUiState::Busy(WarpOperation::Discover);
            }
        } else {
            self.warp_ui = WarpUiState::Idle;
            self.warp_generation = 0;
        }
    }

    /// Dry-runs an Add-client mutation (VLESS / Trojan / Hysteria) and returns a redacted JSON
    /// diff preview, without mutating the loaded config or touching the remote (Users tab
    /// follow-up to IB-L5; Roadmap §3:120).
    pub fn preview_add_user_diff(
        &self,
        request: crate::xray::AddInboundClientRequest,
    ) -> Result<Vec<crate::xray::JsonDiffEntry>, String> {
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let outcome =
            crate::xray::add_inbound_client(&mut editable, request).map_err(|e| e.message())?;
        Ok(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ))
    }

    /// Dry-runs an Update-client mutation (VLESS / Trojan / Hysteria) and returns a redacted
    /// JSON diff preview, without mutating the loaded config or touching the remote (Users tab
    /// follow-up to IB-L5; Roadmap §3:120).
    pub fn preview_update_user_diff(
        &self,
        request: crate::xray::UpdateInboundClientRequest,
    ) -> Result<Vec<crate::xray::JsonDiffEntry>, String> {
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let outcome =
            crate::xray::update_inbound_client(&mut editable, request).map_err(|e| e.message())?;
        Ok(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ))
    }

    /// Application action: AddUser.
    pub fn start_add_user(&mut self, request: AddUserRequest) -> Result<(), String> {
        self.start_user_mutation(UserMutationKind::Add, UserMutationRequest::Add(request))
    }

    /// Application action: UpdateUser.
    pub fn start_update_user(&mut self, request: UpdateUserRequest) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Update,
            UserMutationRequest::Update(request),
        )
    }

    /// Application action: DeleteUser.
    pub fn start_delete_user(&mut self, request: DeleteUserRequest) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Delete,
            UserMutationRequest::Delete(request),
        )
    }

    /// Application action: Add Trojan client (IB-L1).
    pub fn start_add_trojan_client(
        &mut self,
        inbound_index: usize,
        email: String,
        password: crate::xray::SecretString,
        level: u32,
    ) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Add,
            UserMutationRequest::AddTrojan {
                inbound_index,
                email,
                password,
                level,
            },
        )
    }

    /// Application action: Update Trojan client (IB-L1).
    pub fn start_update_trojan_client(
        &mut self,
        inbound_index: usize,
        client_index: usize,
        email: String,
        password: crate::xray::SecretFieldDraft,
        level: u32,
        expected_fingerprint: Option<String>,
    ) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Update,
            UserMutationRequest::UpdateTrojan {
                inbound_index,
                client_index,
                email,
                password,
                level,
                expected_fingerprint,
            },
        )
    }

    /// Application action: Delete Trojan client (same request as VLESS).
    pub fn start_delete_trojan_client(&mut self, request: DeleteUserRequest) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Delete,
            UserMutationRequest::Delete(request),
        )
    }

    /// Application action: Add Hysteria user (Wave A).
    pub fn start_add_hysteria_client(
        &mut self,
        inbound_index: usize,
        email: String,
        auth: crate::xray::SecretString,
        level: u32,
    ) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Add,
            UserMutationRequest::AddHysteria {
                inbound_index,
                email,
                auth,
                level,
            },
        )
    }

    /// Application action: Update Hysteria user (Wave A).
    pub fn start_update_hysteria_client(
        &mut self,
        inbound_index: usize,
        client_index: usize,
        email: String,
        auth: crate::xray::SecretFieldDraft,
        level: u32,
        expected_fingerprint: Option<String>,
    ) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Update,
            UserMutationRequest::UpdateHysteria {
                inbound_index,
                client_index,
                email,
                auth,
                level,
                expected_fingerprint,
            },
        )
    }

    /// Application action: Delete Hysteria user (same request as VLESS/Trojan).
    pub fn start_delete_hysteria_client(
        &mut self,
        request: DeleteUserRequest,
    ) -> Result<(), String> {
        self.start_user_mutation(
            UserMutationKind::Delete,
            UserMutationRequest::Delete(request),
        )
    }

    fn start_user_mutation(
        &mut self,
        kind: UserMutationKind,
        request: UserMutationRequest,
    ) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded for editing.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.user_mutation_rx = Some(rx);
        self.status_message_until = None;
        self.operation = match kind {
            UserMutationKind::Add => CurrentOperation::AddingUser,
            UserMutationKind::Update => CurrentOperation::UpdatingUser,
            UserMutationKind::Delete => CurrentOperation::DeletingUser,
        };

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let validate_hint = self.config_validate_hint();

        info!(target: "app", kind = ?kind, "starting user mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(UserMutationOutcome {
                        kind,
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(async {
                match request {
                    UserMutationRequest::Add(request) => {
                        run_add_user(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            request,
                            validate_hint.clone(),
                        )
                        .await
                    }
                    UserMutationRequest::Update(request) => {
                        run_update_user(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            request,
                            validate_hint.clone(),
                        )
                        .await
                    }
                    UserMutationRequest::Delete(request) => {
                        run_delete_user(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            request,
                            validate_hint.clone(),
                        )
                        .await
                    }
                    UserMutationRequest::AddTrojan {
                        inbound_index,
                        email,
                        password,
                        level,
                    } => {
                        let req = crate::xray::AddInboundClientRequest::Trojan {
                            inbound_index,
                            email,
                            password,
                            level,
                        };
                        super::user_ops::run_add_inbound_client(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            req,
                            validate_hint.clone(),
                        )
                        .await
                    }
                    UserMutationRequest::UpdateTrojan {
                        inbound_index,
                        client_index,
                        email,
                        password,
                        level,
                        expected_fingerprint,
                    } => {
                        let req = crate::xray::UpdateInboundClientRequest::Trojan {
                            inbound_index,
                            client_index,
                            email,
                            password,
                            level,
                            expected_fingerprint,
                        };
                        super::user_ops::run_update_inbound_client(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            req,
                            validate_hint,
                        )
                        .await
                    }
                    UserMutationRequest::AddHysteria {
                        inbound_index,
                        email,
                        auth,
                        level,
                    } => {
                        let req = crate::xray::AddInboundClientRequest::Hysteria {
                            inbound_index,
                            email,
                            auth,
                            level,
                        };
                        super::user_ops::run_add_inbound_client(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            req,
                            validate_hint,
                        )
                        .await
                    }
                    UserMutationRequest::UpdateHysteria {
                        inbound_index,
                        client_index,
                        email,
                        auth,
                        level,
                        expected_fingerprint,
                    } => {
                        let req = crate::xray::UpdateInboundClientRequest::Hysteria {
                            inbound_index,
                            client_index,
                            email,
                            auth,
                            level,
                            expected_fingerprint,
                        };
                        super::user_ops::run_update_inbound_client(
                            &client,
                            &profile,
                            &secrets,
                            &remote,
                            editable,
                            req,
                            validate_hint,
                        )
                        .await
                    }
                }
            });
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed Add/Update/Delete user operation.
    pub fn poll_user_mutation(&mut self) {
        let Some(rx) = &self.user_mutation_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.user_mutation_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbound_index = self
                            .inbound_editor_session
                            .as_ref()
                            .map(|s| s.inbound_index);
                        let vision_active = inbound_index.and_then(|idx| {
                            success
                                .editable
                                .sections()
                                .inbounds()
                                .get(idx)
                                .map(|inbound| {
                                    crate::xray::vision_active_from_inbound(inbound.value())
                                })
                        });
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        if let (Some(vision), Some(session)) =
                            (vision_active, self.inbound_editor_session.as_mut())
                        {
                            session.vision_active = vision;
                        }
                        self.refresh_editor_fingerprint();
                        self.show_status_message(
                            "User updated. Configuration updated. Xray restart required.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            kind = ?outcome.kind,
                            detail = %technical,
                            "user mutation failed"
                        );
                        self.show_status_message(crate::logging::redact::user_message_see_log(
                            "Unable to update user configuration.",
                        ));
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.user_mutation_rx = None;
                if matches!(
                    self.operation,
                    CurrentOperation::AddingUser
                        | CurrentOperation::UpdatingUser
                        | CurrentOperation::DeletingUser
                ) {
                    self.show_status_message("Upload failed: worker ended unexpectedly");
                }
            }
        }
    }

    /// Read-only / edit model for the Log Settings page.
    pub fn log_settings_page_model(&self) -> LogSettingsPageModel {
        build_log_settings_page_model(
            self.ssh_status,
            &self.discovery,
            &self.loaded_config,
            self.log_settings_draft.as_ref(),
            self.is_log_settings_mutation_busy(),
            self.log_settings_error.clone(),
            self.log_settings_saved_flash,
        )
    }

    /// Enters edit mode with an in-memory draft cloned from the loaded config.
    pub fn begin_edit_log_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        let settings = {
            let Some(editable) = self.loaded_config.editable() else {
                return Err("Configuration not loaded.".to_owned());
            };
            editable.log_settings()
        };
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        self.show_status_message("Loading log settings...");
        self.log_settings_draft = Some(settings);
        self.log_settings_error = None;
        self.log_settings_saved_flash = false;
        self.log_settings_diff_preview = None;
        self.clear_current_operation();
        Ok(())
    }

    /// Discards the in-memory draft and returns to view mode.
    pub fn cancel_edit_log_settings(&mut self) {
        self.log_settings_draft = None;
        self.log_settings_error = None;
        self.log_settings_saved_flash = false;
        self.log_settings_diff_preview = None;
        self.clear_current_operation();
    }

    /// Mutable access to the log-settings draft (edit mode only).
    pub fn log_settings_draft_mut(&mut self) -> Option<&mut LogSettings> {
        self.log_settings_draft.as_mut()
    }

    /// Last computed redacted structural diff preview for the log settings draft
    /// (Roadmap §3:126), if `preview_log_settings_diff` was clicked since the last edit/save.
    pub fn log_settings_diff_preview(&self) -> Option<&[crate::xray::JsonDiffEntry]> {
        self.log_settings_diff_preview.as_deref()
    }

    /// Dry-runs the log settings save and stores a redacted structural diff preview, without
    /// mutating the loaded config or touching the remote (Roadmap §3:126 — extends IB-L5
    /// beyond inbounds; complements the existing typed `log_settings_change_summary`).
    pub fn preview_log_settings_diff(&mut self) -> Result<(), String> {
        let draft = self
            .log_settings_draft
            .clone()
            .ok_or_else(|| "Not in edit mode.".to_owned())?;
        validate_log_settings(&draft).map_err(|e| e.message())?;
        let mut editable = self
            .loaded_config
            .editable()
            .ok_or_else(|| "Configuration not loaded.".to_owned())?
            .clone();
        let request = UpdateLogSettingsRequest { settings: draft };
        let outcome =
            crate::xray::update_log_settings(&mut editable, request).map_err(|e| e.message())?;
        self.log_settings_diff_preview = Some(crate::xray::redacted_json_diff_bytes(
            &outcome.original_serialized,
            &outcome.serialized,
        ));
        Ok(())
    }

    /// Borrowed log-settings draft.
    pub fn log_settings_draft(&self) -> Option<&LogSettings> {
        self.log_settings_draft.as_ref()
    }

    /// Validates the draft and starts the remote save workflow.
    pub fn start_save_log_settings(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return Err("Xray not discovered.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }

        let draft = match &self.log_settings_draft {
            Some(draft) => draft.clone(),
            None => return Err("Not in edit mode.".to_owned()),
        };

        self.show_status_message("Validating log settings...");
        if let Err(error) = validate_log_settings(&draft) {
            self.log_settings_error = Some(error.message());
            return Err(error.message());
        }

        let editable = match self.loaded_config.editable() {
            Some(editable) => editable.clone(),
            None => return Err("Configuration not loaded.".to_owned()),
        };

        let profile =
            match validate_for_connection_test(&self.connection_draft, &self.connection_secrets) {
                Ok(profile) => {
                    self.connection_errors = ConnectionValidationErrors::default();
                    profile
                }
                Err(errors) => {
                    self.connection_errors = errors;
                    return Err("Connection profile is incomplete.".to_owned());
                }
            };

        let (tx, rx) = mpsc::channel();
        self.log_settings_rx = Some(rx);
        self.log_settings_error = None;
        self.log_settings_saved_flash = false;
        self.status_message_until = None;
        self.operation = CurrentOperation::SavingLogSettings;

        let client = self.ssh_client.clone();
        let secrets = self.connection_secrets.clone();
        let remote = self.remote.clone();
        let request = UpdateLogSettingsRequest { settings: draft };
        let validate_hint = self.config_validate_hint();

        info!(target: "app", "starting log settings mutation");

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(LogSettingsMutationOutcome {
                        result: Err(crate::xray::ConfigModifyError::new(
                            crate::xray::ConfigModifyErrorKind::UploadFailed,
                            format!("failed to start async runtime: {error}"),
                        )),
                    });
                    return;
                }
            };

            let outcome = runtime.block_on(run_update_log_settings(
                &client,
                &profile,
                &secrets,
                &remote,
                editable,
                request,
                validate_hint,
            ));
            let _ = tx.send(outcome);
        });

        Ok(())
    }

    /// Polls for a completed log-settings save.
    pub fn poll_log_settings_mutation(&mut self) {
        let Some(rx) = &self.log_settings_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(outcome) => {
                self.log_settings_rx = None;
                match outcome.result {
                    Ok(success) => {
                        let inbounds = success.editable.inbound_summaries();
                        let outbounds = success.editable.outbound_summaries();
                        let dns = success.editable.dns_summary();
                        let fakedns = success.editable.fakedns_summary();
                        let observatory = success.editable.observatory_summary();
                        let burst_observatory = success.editable.burst_observatory_summary();
                        let routing = success.editable.routing_summary();
                        let policy = success.editable.policy_summary();
                        let vless_clients = success.editable.vless_clients();
                        let warnings = self.loaded_config.warnings().to_vec();
                        self.loaded_config = LoadedConfigSnapshot::Loaded {
                            inbounds,
                            outbounds,
                            dns,
                            fakedns,
                            observatory,
                            burst_observatory,
                            routing,
                            policy,
                            vless_clients,
                            warnings,
                            editable: Some(success.editable),
                        };
                        self.log_settings_draft = None;
                        self.log_settings_error = None;
                        self.log_settings_saved_flash = true;
                        self.log_settings_diff_preview = None;
                        self.stop_xray_log_follow();
                        self.xray_logs.entries.clear();
                        self.xray_logs.generation = self.xray_logs.generation.saturating_add(1);
                        self.seed_xray_log_sources();
                        self.show_status_message(
                            "Log settings were updated. Restart or reload Xray to apply the changes.",
                        );
                    }
                    Err(error) => {
                        let technical =
                            crate::logging::redact::sanitize_detail(error.message().as_str());
                        error!(
                            target: "app",
                            detail = %technical,
                            "Xray log settings validation failed"
                        );
                        let user_message = user_facing_config_modify_error(&error);
                        self.log_settings_error = Some(user_message.clone());
                        self.show_status_message(user_message);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.log_settings_rx = None;
                self.log_settings_error =
                    Some("Remote write failed: worker ended unexpectedly".to_owned());
                self.show_status_message("Remote write failed: worker ended unexpectedly");
            }
        }
    }

    /// Read-only model for the Xray Logs page.
    pub fn xray_logs_page_model(&self) -> XrayLogsPageModel {
        build_xray_logs_page_model(
            self.ssh_status,
            &self.discovery,
            &self.xray_logs,
            self.is_any_remote_busy() && !self.xray_logs.ui_state.is_busy(),
        )
    }

    /// Returns `true` while Xray log follow is active (for GUI repaint).
    pub fn is_xray_log_following(&self) -> bool {
        self.xray_logs.ui_state.is_following()
    }

    /// Stops follow when leaving the Xray Logs page.
    pub fn leave_xray_logs_page(&mut self) {
        if self.xray_logs.ui_state.is_following() {
            self.stop_xray_log_follow();
        }
    }

    fn seed_xray_log_sources(&mut self) {
        let editable = self.loaded_config.editable().cloned();
        let installation = match &self.discovery {
            DiscoveryState::Succeeded(installation) => Some(installation),
            _ => None,
        };
        self.xray_logs.sources =
            XrayLogService::new().resolve_sources(installation, editable.as_ref());
        self.xray_logs.sources_probed = false;
        // Prefer Error Log when available, else first readable source.
        if let Some(preferred) = self
            .xray_logs
            .sources
            .iter()
            .find(|s| s.kind == XrayLogSourceKind::ErrorFile && s.availability.is_readable())
            .or_else(|| {
                self.xray_logs
                    .sources
                    .iter()
                    .find(|s| s.availability.is_readable())
            })
        {
            self.xray_logs.selected = preferred.kind;
        }
    }

    /// Starts a source probe once after discovery (or when opening Xray Logs).
    pub fn ensure_xray_log_sources_probed(&mut self) {
        if self.xray_logs.sources_probed || self.xray_logs.ui_state.is_busy() {
            return;
        }
        if self.ssh_status != SshStatus::Connected {
            return;
        }
        if !matches!(self.discovery, DiscoveryState::Succeeded(_)) {
            return;
        }
        let _ = self.start_xray_log_source_probe();
    }

    /// Selects a log source; stops any active follow session.
    pub fn select_xray_log_source(&mut self, kind: XrayLogSourceKind) {
        if self.xray_logs.selected == kind {
            return;
        }
        self.stop_xray_log_follow();
        self.xray_logs.selected = kind;
        self.xray_logs.entries.clear();
        self.xray_logs.search = Default::default();
        self.xray_logs.generation = self.xray_logs.generation.saturating_add(1);
        self.xray_logs.last_error = None;
        self.xray_logs.ui_state = XrayLogsUiState::Idle;
        self.xray_logs.event_rx = None;
    }

    /// Sets the line limit for subsequent reads.
    pub fn set_xray_log_line_limit(&mut self, limit: XrayLogLineLimit) {
        self.xray_logs.line_limit = limit;
    }

    /// Updates local search over currently loaded entries (no remote calls).
    pub fn set_xray_log_search_query(&mut self, query: &str) {
        self.xray_logs
            .search
            .recompute(&self.xray_logs.entries, query);
    }

    /// Moves to the next local search match.
    pub fn xray_log_search_next(&mut self) -> Option<usize> {
        self.xray_logs.search.next()
    }

    /// Moves to the previous local search match.
    pub fn xray_log_search_previous(&mut self) -> Option<usize> {
        self.xray_logs.search.previous()
    }

    /// Probes remote availability of log sources.
    pub fn start_xray_log_source_probe(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let DiscoveryState::Succeeded(installation) = &self.discovery else {
            return Err("Xray not discovered.".to_owned());
        };
        let installation = installation.clone();
        let profile =
            validate_for_connection_test(&self.connection_draft, &self.connection_secrets)
                .map_err(|_| "Invalid connection profile.".to_owned())?;

        self.stop_xray_log_follow();
        self.xray_logs.generation = self.xray_logs.generation.saturating_add(1);
        let generation = self.xray_logs.generation;
        let (tx, rx) = xray_log_probe_channel();
        self.xray_logs.probe_rx = Some(rx);
        self.xray_logs.ui_state = XrayLogsUiState::Loading;
        self.operation = CurrentOperation::ManagingXrayLogs {
            text: "Loading Xray logs...".to_owned(),
        };

        spawn_xray_log_probe(
            self.ssh_client.clone(),
            profile,
            self.connection_secrets.clone(),
            installation,
            self.loaded_config.editable().cloned(),
            generation,
            tx,
        );
        Ok(())
    }

    /// Refreshes the selected source (last N lines).
    pub fn start_xray_log_refresh(&mut self) -> Result<(), String> {
        self.start_xray_log_read("Loading Xray logs...")
    }

    fn start_xray_log_read(&mut self, status: &str) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() && !self.xray_logs.ui_state.is_following() {
            return Err("Another operation is already running.".to_owned());
        }
        if self.xray_logs.ui_state.is_following() {
            return Err("Stop follow before refreshing.".to_owned());
        }
        let DiscoveryState::Succeeded(installation) = &self.discovery else {
            return Err("Xray not discovered.".to_owned());
        };
        let installation = installation.clone();
        let profile =
            validate_for_connection_test(&self.connection_draft, &self.connection_secrets)
                .map_err(|_| "Invalid connection profile.".to_owned())?;

        self.xray_logs.generation = self.xray_logs.generation.saturating_add(1);
        let generation = self.xray_logs.generation;
        let kind = self.xray_logs.selected;
        let limit = self.xray_logs.line_limit;
        let (tx, rx) = xray_log_event_channel();
        self.xray_logs.event_rx = Some(rx);
        self.xray_logs.ui_state = XrayLogsUiState::Loading;
        self.xray_logs.last_error = None;
        self.operation = CurrentOperation::ManagingXrayLogs {
            text: status.to_owned(),
        };

        spawn_xray_log_read(
            self.ssh_client.clone(),
            profile,
            self.connection_secrets.clone(),
            installation,
            self.loaded_config.editable().cloned(),
            kind,
            limit,
            generation,
            tx,
        );
        Ok(())
    }

    /// Starts follow mode for the selected source.
    pub fn start_xray_log_follow(&mut self) -> Result<(), String> {
        if self.ssh_status != SshStatus::Connected {
            return Err("No SSH connection.".to_owned());
        }
        if self.is_any_remote_busy() {
            return Err("Another operation is already running.".to_owned());
        }
        let DiscoveryState::Succeeded(installation) = &self.discovery else {
            return Err("Xray not discovered.".to_owned());
        };
        let installation = installation.clone();
        let profile =
            validate_for_connection_test(&self.connection_draft, &self.connection_secrets)
                .map_err(|_| "Invalid connection profile.".to_owned())?;

        self.stop_xray_log_follow();
        self.xray_logs.generation = self.xray_logs.generation.saturating_add(1);
        let generation = self.xray_logs.generation;
        let kind = self.xray_logs.selected;
        let limit = self.xray_logs.line_limit;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.xray_logs.follow_stop = Some(std::sync::Arc::clone(&stop));
        let (tx, rx) = xray_log_event_channel();
        self.xray_logs.event_rx = Some(rx);
        self.xray_logs.ui_state = XrayLogsUiState::Following;
        self.xray_logs.last_error = None;
        self.operation = CurrentOperation::ManagingXrayLogs {
            text: format!(
                "Following Xray {}...",
                kind.display_name().to_ascii_lowercase()
            ),
        };

        spawn_xray_log_follow(
            self.ssh_client.clone(),
            profile,
            self.connection_secrets.clone(),
            installation,
            self.loaded_config.editable().cloned(),
            kind,
            limit,
            generation,
            stop,
            tx,
        );
        Ok(())
    }

    /// Stops the active follow session.
    pub fn stop_xray_log_follow(&mut self) {
        let was_following = self.xray_logs.ui_state.is_following();
        self.xray_logs.stop_follow();
        if was_following {
            self.show_status_message("Xray log follow stopped.");
        }
    }

    /// Polls probe and stream workers for the Xray Logs page.
    pub fn poll_xray_logs(&mut self) {
        if self.xray_logs.probe_rx.is_some() {
            let next = self.xray_logs.probe_rx.as_ref().map(|rx| rx.try_recv());
            match next {
                Some(Ok(outcome)) => {
                    self.xray_logs.probe_rx = None;
                    if outcome.generation == self.xray_logs.generation {
                        match outcome.result {
                            Ok(sources) => {
                                self.xray_logs.sources = sources;
                                self.xray_logs.sources_probed = true;
                                if matches!(self.xray_logs.ui_state, XrayLogsUiState::Loading)
                                    && self.xray_logs.event_rx.is_none()
                                {
                                    self.xray_logs.ui_state = XrayLogsUiState::Idle;
                                    self.show_status_message("Xray logs loaded.");
                                    // First successful probe: load selected source content.
                                    if self.xray_logs.entries.is_empty() {
                                        let _ = self.start_xray_log_refresh();
                                    }
                                }
                            }
                            Err(error) => {
                                self.xray_logs.sources_probed = true;
                                self.xray_logs.last_error = Some(error.clone());
                                self.xray_logs.ui_state = XrayLogsUiState::Failed {
                                    kind: error.kind,
                                    detail: error.detail.clone(),
                                };
                                self.show_status_message(error.kind.label().to_owned());
                            }
                        }
                    }
                }
                Some(Err(TryRecvError::Empty)) => {}
                Some(Err(TryRecvError::Disconnected)) | None => {
                    self.xray_logs.probe_rx = None;
                }
            }
        }

        loop {
            let next = self.xray_logs.event_rx.as_ref().map(|rx| rx.try_recv());
            let event = match next {
                None => break,
                Some(Ok(event)) => event,
                Some(Err(TryRecvError::Empty)) => break,
                Some(Err(TryRecvError::Disconnected)) => {
                    self.xray_logs.event_rx = None;
                    if self.xray_logs.ui_state.is_following() {
                        self.xray_logs.ui_state = XrayLogsUiState::Failed {
                            kind: crate::xray::XrayLogErrorKind::FollowSessionInterrupted,
                            detail: "Follow worker ended unexpectedly.".to_owned(),
                        };
                        self.xray_logs.follow_stop = None;
                        self.show_status_message("Xray log follow stopped.");
                    } else if matches!(self.xray_logs.ui_state, XrayLogsUiState::Loading) {
                        self.xray_logs.ui_state = XrayLogsUiState::Failed {
                            kind: crate::xray::XrayLogErrorKind::RemoteReadFailed,
                            detail: "Log worker ended unexpectedly.".to_owned(),
                        };
                        self.show_status_message("Remote read failed");
                    }
                    break;
                }
            };

            let was_follow_stop =
                matches!(event, crate::xray::XrayLogStreamEvent::FollowStopped { .. });
            let was_failed = matches!(event, crate::xray::XrayLogStreamEvent::Failed { .. });
            let was_replace = matches!(event, crate::xray::XrayLogStreamEvent::Replace { .. });
            apply_xray_log_event(&mut self.xray_logs, event);

            if was_failed || was_follow_stop {
                self.xray_logs.event_rx = None;
                if was_follow_stop && matches!(self.xray_logs.ui_state, XrayLogsUiState::Idle) {
                    self.show_status_message("Xray log follow stopped.");
                } else if let XrayLogsUiState::Failed { kind, .. } = &self.xray_logs.ui_state {
                    self.show_status_message(kind.label().to_owned());
                }
            } else if was_replace && !self.xray_logs.ui_state.is_following() {
                self.xray_logs.event_rx = None;
                self.show_status_message("Xray logs loaded.");
            } else if self.xray_logs.ui_state.is_following() {
                self.operation = CurrentOperation::ManagingXrayLogs {
                    text: format!(
                        "Following Xray {}...",
                        self.xray_logs.selected.display_name().to_ascii_lowercase()
                    ),
                };
            }
        }
    }

    /// Clears expired transient Status Bar messages and polls async work.
    pub fn tick_status(&mut self) {
        self.poll_connection_test();
        self.poll_discovery();
        self.poll_user_mutation();
        self.poll_inbound_shell_mutation();
        self.poll_inbound_mutation();
        self.poll_outbound_mutation();
        self.poll_confdir_file_mutation();
        self.poll_backup_list();
        self.poll_backup_content();
        self.poll_backup_restore();
        self.poll_api_read();
        self.poll_api_mutation();
        self.poll_stats_query();
        self.poll_stats_sys_query();
        self.poll_metrics_scrape();
        self.poll_target_lookup();
        self.poll_target_scan();
        self.poll_api_settings_mutation();
        self.poll_dns_settings_mutation();
        self.poll_fakedns_settings_mutation();
        self.poll_routing_settings_mutation();
        self.poll_policy_settings_mutation();
        self.poll_observatory_settings_mutation();
        self.poll_burst_observatory_settings_mutation();
        self.poll_stats_settings_mutation();
        self.poll_metrics_settings_mutation();
        self.poll_env_settings_mutation();
        self.poll_version_settings_mutation();
        self.poll_geodata_settings_mutation();
        self.poll_log_settings_mutation();
        self.poll_service_operation();
        self.poll_unit_operations();
        self.poll_xray_lifecycle();
        self.poll_version_check();
        self.poll_geodata();
        self.poll_warp();
        self.poll_xray_logs();

        if let Some(until) = self.status_message_until
            && Instant::now() >= until
        {
            self.status_message_until = None;
            if matches!(self.operation, CurrentOperation::Message { .. }) {
                self.operation = CurrentOperation::Ready;
            }
        }

        // A newly started background operation supersedes the sticky notification,
        // so an old result never reappears after that operation finishes.
        if self.operation.is_busy() {
            self.status_notification = None;
        }
    }

    /// Shows a Status Bar message.
    ///
    /// The transient [`CurrentOperation::Message`] returns to [`CurrentOperation::Ready`]
    /// after a short delay (so idle repaint stops), while the same text stays visible as a
    /// sticky notification until the user dismisses it or a new operation starts.
    pub fn show_status_message(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.status_notification = Some(text.clone());
        self.operation = CurrentOperation::Message { text };
        self.status_message_until = Some(Instant::now() + STATUS_MESSAGE_DURATION);
    }

    /// Dismisses the current Status Bar message (the `×` button in the Status Bar).
    ///
    /// Busy operations are not affected; only informational messages are cleared.
    pub fn dismiss_status_message(&mut self) {
        self.status_notification = None;
        if matches!(self.operation, CurrentOperation::Message { .. }) {
            self.status_message_until = None;
            self.operation = CurrentOperation::Ready;
        }
    }

    /// Sets the transient current operation shown in the Status Bar.
    pub fn set_current_operation(&mut self, operation: CurrentOperation) {
        self.status_message_until = None;
        self.status_notification = None;
        self.operation = operation;
    }

    /// Marks the application as idle (`Ready`).
    pub fn clear_current_operation(&mut self) {
        self.status_message_until = None;
        self.status_notification = None;
        self.operation = CurrentOperation::Ready;
    }

    /// Updates progress for the current operation when it supports progress.
    pub fn set_operation_progress(&mut self, progress: OperationProgress) {
        match &mut self.operation {
            CurrentOperation::UploadingConfig { progress: current }
            | CurrentOperation::RestartingXray { progress: current }
            | CurrentOperation::CreatingBackup { progress: current } => {
                *current = progress;
            }
            CurrentOperation::Ready
            | CurrentOperation::Message { .. }
            | CurrentOperation::Connecting { .. }
            | CurrentOperation::DiscoveringXray
            | CurrentOperation::AddingUser
            | CurrentOperation::UpdatingUser
            | CurrentOperation::DeletingUser
            | CurrentOperation::UpdatingInboundGeneral
            | CurrentOperation::UpdatingInboundSniffing
            | CurrentOperation::ManagingXrayService { .. }
            | CurrentOperation::ManagingXrayLifecycle { .. }
            | CurrentOperation::ManagingGeoData { .. }
            | CurrentOperation::ManagingWarp { .. }
            | CurrentOperation::ManagingXrayLogs { .. }
            | CurrentOperation::SavingLogSettings
            | CurrentOperation::ValidatingLogSettings
            | CurrentOperation::UpdatingInboundShell
            | CurrentOperation::AddingInbound
            | CurrentOperation::DeletingInbound
            | CurrentOperation::DuplicatingInbound
            | CurrentOperation::AddingOutbound
            | CurrentOperation::UpdatingOutboundShell
            | CurrentOperation::DeletingOutbound
            | CurrentOperation::DuplicatingOutbound
            | CurrentOperation::RenamingOutboundTag
            | CurrentOperation::AddingConfdirFile
            | CurrentOperation::RemovingConfdirFile
            | CurrentOperation::GeneratingX25519
            | CurrentOperation::GeneratingMldsa65
            | CurrentOperation::GeneratingVlessEnc
            | CurrentOperation::FetchingCertPin
            | CurrentOperation::ReplacingInboundRawJson
            | CurrentOperation::ReplacingOutboundRawJson
            | CurrentOperation::RestoringBackup
            | CurrentOperation::ManagingLiveApi { .. }
            | CurrentOperation::SavingApiSettings
            | CurrentOperation::SavingDnsSettings
            | CurrentOperation::SavingFakeDnsSettings
            | CurrentOperation::SavingRoutingSettings
            | CurrentOperation::SavingPolicySettings
            | CurrentOperation::SavingObservatorySettings
            | CurrentOperation::SavingBurstObservatorySettings
            | CurrentOperation::SavingStatsSettings
            | CurrentOperation::SavingMetricsSettings
            | CurrentOperation::SavingEnvSettings
            | CurrentOperation::SavingVersionSettings
            | CurrentOperation::SavingGeodataSettings => {}
        }
    }

    /// Sets the persistent SSH connection status.
    pub fn set_ssh_status(&mut self, status: SshStatus) {
        if status != SshStatus::Connected {
            self.xray_logs.stop_follow();
            self.invalidate_warp_on_disconnect();
        }
        self.ssh_status = status;
    }

    /// Sets the persistent Xray service status.
    pub fn set_xray_status(&mut self, status: XrayStatus) {
        self.xray_status = status;
    }
}

impl Default for ApplicationService {
    fn default() -> Self {
        Self::new()
    }
}

fn user_facing_config_modify_error(error: &crate::xray::ConfigModifyError) -> String {
    use crate::xray::ConfigModifyErrorKind;
    match error.kind() {
        ConfigModifyErrorKind::BackupFailed => {
            if error.detail().is_empty() {
                "Backup failed".to_owned()
            } else {
                format!("Backup failed: {}", error.detail())
            }
        }
        ConfigModifyErrorKind::PermissionDenied => {
            if error.detail().is_empty() {
                "Permission denied".to_owned()
            } else {
                format!("Permission denied: {}", error.detail())
            }
        }
        ConfigModifyErrorKind::ConnectionLost => "No SSH connection".to_owned(),
        ConfigModifyErrorKind::ConfigurationChangedRemotely => {
            "Configuration changed remotely".to_owned()
        }
        ConfigModifyErrorKind::XrayValidationFailed => {
            "Xray configuration validation failed".to_owned()
        }
        ConfigModifyErrorKind::MalformedLogObject => "Malformed log object".to_owned(),
        ConfigModifyErrorKind::UnsupportedLogValue => {
            if error.detail().is_empty() {
                "Unsupported log value".to_owned()
            } else {
                format!("Unsupported log value: {}", error.detail())
            }
        }
        ConfigModifyErrorKind::InvalidFilePath => {
            if error.detail().is_empty() {
                "Invalid file path".to_owned()
            } else {
                format!("Invalid file path: {}", error.detail())
            }
        }
        ConfigModifyErrorKind::InvalidMaskFormat => {
            if error.detail().is_empty() {
                "Invalid mask format".to_owned()
            } else {
                format!("Invalid mask format: {}", error.detail())
            }
        }
        ConfigModifyErrorKind::UploadFailed => {
            if error.detail().is_empty() {
                "Remote write failed".to_owned()
            } else {
                format!("Remote write failed: {}", error.detail())
            }
        }
        ConfigModifyErrorKind::ValidationFailed | ConfigModifyErrorKind::SerializationFailed => {
            error.message()
        }
        _ => error.message(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{CONFIG_FILE_NAME, ConfigManager};
    use crate::xray::DiscoveryState;
    use feldjaeger_ssh::AuthMethod;
    use std::fs;

    fn service_with_temp_config(name: &str) -> ApplicationService {
        let dir = std::env::temp_dir().join(format!(
            "feldjaeger-conn-service-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(CONFIG_FILE_NAME);
        let config = ConfigManager::load_from(path).expect("config");
        let mut service = ApplicationService::new();
        service.config = config;
        service.connection_draft = ConnectionDraft::from_stored(service.saved_connection_profile());
        service
    }

    fn fill_valid_password_profile(service: &mut ApplicationService) {
        {
            let draft = service.connection_draft_mut();
            draft.profile_name = "vm".to_owned();
            draft.host = "192.0.2.10".to_owned();
            draft.port = "22".to_owned();
            draft.username = "root".to_owned();
            draft.auth_method = AuthMethod::Password;
        }
        service.connection_secrets_mut().set_password("secret");
    }

    #[test]
    fn help_language_is_saved_and_defaults_to_english() {
        let mut service = service_with_temp_config("help-language");
        assert_eq!(service.ui_config().help_language, HelpLanguage::English);

        service.set_help_language(HelpLanguage::Russian);

        let path = service.config.path().to_path_buf();
        let json = fs::read_to_string(&path).expect("read config");
        assert!(json.contains("\"help_language\": \"Russian\""), "{json}");
        let reloaded = ConfigManager::load_from(path).expect("reload");
        assert_eq!(reloaded.config().ui.help_language, HelpLanguage::Russian);
    }

    #[test]
    fn save_and_reload_non_secret_fields() {
        let mut service = service_with_temp_config("save-reload");
        {
            let draft = service.connection_draft_mut();
            draft.profile_name = "edge".to_owned();
            draft.host = "203.0.113.5".to_owned();
            draft.port = "2222".to_owned();
            draft.username = "ops".to_owned();
            draft.auth_method = AuthMethod::PrivateKey;
            draft.private_key_path = "C:\\keys\\id_ed25519".to_owned();
        }
        service
            .connection_secrets_mut()
            .set_password("must-not-persist");
        service
            .connection_secrets_mut()
            .set_passphrase("must-not-persist-either");

        assert!(service.save_connection_profile());

        let path = service.config.path().to_path_buf();
        let json = fs::read_to_string(&path).expect("read config");
        assert!(!json.contains("must-not-persist"));
        assert!(!json.contains("password"));
        assert!(!json.contains("passphrase"));

        let reloaded = ConfigManager::load_from(path.clone()).expect("reload");
        let connection = &reloaded.config().connection;
        assert_eq!(connection.profile_name, "edge");
        assert_eq!(connection.host, "203.0.113.5");
        assert_eq!(connection.port, 2222);
        assert_eq!(connection.username, "ops");
        assert_eq!(connection.auth_method, AuthMethod::PrivateKey);
        assert_eq!(connection.private_key_path, "C:\\keys\\id_ed25519");

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reset_restores_saved_profile() {
        let mut service = service_with_temp_config("reset");
        {
            let draft = service.connection_draft_mut();
            draft.profile_name = "saved".to_owned();
            draft.host = "10.0.0.1".to_owned();
            draft.port = "22".to_owned();
            draft.username = "root".to_owned();
        }
        assert!(service.save_connection_profile());

        service.connection_draft_mut().host = "changed".to_owned();
        service.connection_secrets_mut().set_password("temp");
        assert!(service.connection_has_unsaved_changes());

        service.reset_connection_profile();
        assert_eq!(service.connection_draft().host, "10.0.0.1");
        assert!(service.connection_secrets().password().is_empty());
        assert!(!service.connection_has_unsaved_changes());

        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn connection_test_rejects_invalid_profile() {
        let mut service = service_with_temp_config("test-invalid");
        service.connection_draft_mut().host.clear();
        assert!(!service.start_connection_test());
        assert!(matches!(
            service.connection_test_state(),
            ConnectionTestState::Idle
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn connection_test_rejects_empty_password() {
        let mut service = service_with_temp_config("test-empty-pw");
        fill_valid_password_profile(&mut service);
        service.connection_secrets_mut().set_password("");
        assert!(!service.start_connection_test());
        assert!(service.connection_errors().password.is_some());
        assert!(matches!(
            service.connection_test_state(),
            ConnectionTestState::Idle
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn connection_test_cannot_restart_while_connecting() {
        let mut service = service_with_temp_config("test-busy");
        fill_valid_password_profile(&mut service);
        // Force connecting state without spawning a real network call.
        service.connection_test = ConnectionTestState::Connecting;
        assert!(!service.start_connection_test());
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn status_notification_sticks_until_dismissed() {
        let mut service = service_with_temp_config("status-notification");
        service.show_status_message("Saved.");

        // The transient message expires, the notification text stays visible.
        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        let snapshot = service.status_snapshot();
        assert_eq!(snapshot.operation, CurrentOperation::Ready);
        assert_eq!(snapshot.notification.as_deref(), Some("Saved."));

        service.dismiss_status_message();
        assert_eq!(service.status_snapshot().notification, None);

        // A new busy operation supersedes an earlier notification.
        service.show_status_message("Old result");
        service.operation = CurrentOperation::DiscoveringXray;
        service.tick_status();
        assert_eq!(service.status_snapshot().notification, None);
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn settings_save_worker_crash_is_reported_even_after_other_message() {
        let mut service = service_with_temp_config("save-worker-crash");
        let (tx, rx) = std::sync::mpsc::channel();
        drop(tx);
        service.dns_settings_rx = Some(rx);
        // Any message shown mid-save replaces the busy `SavingDnsSettings` operation;
        // the crash must still surface.
        service.show_status_message("Unrelated message");

        service.poll_dns_settings_mutation();
        assert!(service.dns_settings_rx.is_none());
        assert_eq!(
            service.dns_settings_error.as_deref(),
            Some("Remote write failed: worker ended unexpectedly")
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn connection_test_success_updates_status_bar() {
        let mut service = service_with_temp_config("test-success-status");
        service.connection_test = ConnectionTestState::Connecting;
        service.operation = CurrentOperation::Connecting {
            endpoint: "192.0.2.10:22".to_owned(),
        };
        service.ssh_status = SshStatus::Connecting;

        let (tx, rx) = mpsc::channel();
        service.connection_test_rx = Some(rx);
        tx.send(ConnectionTestOutcome { result: Ok(()) })
            .expect("send");
        service.poll_connection_test();

        assert!(matches!(
            service.connection_test_state(),
            ConnectionTestState::Succeeded
        ));
        assert_eq!(service.status_snapshot().ssh, SshStatus::Connected);
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "SSH connection test succeeded"
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn connection_test_failure_updates_status_bar() {
        let mut service = service_with_temp_config("test-fail-status");
        service.connection_test = ConnectionTestState::Connecting;
        service.ssh_status = SshStatus::Connecting;

        let (tx, rx) = mpsc::channel();
        service.connection_test_rx = Some(rx);
        tx.send(ConnectionTestOutcome {
            result: Err(crate::app::connection_test::ConnectionTestFailure {
                summary: SshStatus::AuthenticationFailed,
                detail: "SSH authentication failed".to_owned(),
            }),
        })
        .expect("send");
        service.poll_connection_test();

        assert!(matches!(
            service.connection_test_state(),
            ConnectionTestState::Failed { .. }
        ));
        assert_eq!(
            service.status_snapshot().ssh,
            SshStatus::AuthenticationFailed
        );
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn discovery_requires_connected_ssh() {
        let mut service = service_with_temp_config("discover-need-ssh");
        fill_valid_password_profile(&mut service);
        assert!(!service.can_start_discovery());
        assert!(!service.start_discovery());
        assert!(matches!(service.discovery_state(), DiscoveryState::Idle));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn discovery_cannot_restart_while_discovering() {
        let mut service = service_with_temp_config("discover-busy");
        fill_valid_password_profile(&mut service);
        service.set_ssh_status(SshStatus::Connected);
        service.discovery = DiscoveryState::Discovering;
        assert!(!service.start_discovery());
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn discovery_blocked_while_service_control_busy() {
        let mut service = service_with_temp_config("discover-svc-busy");
        fill_valid_password_profile(&mut service);
        service.set_ssh_status(SshStatus::Connected);
        service.service_control = ServiceControlState::Busy(ServiceOperation::Start);
        assert!(!service.can_start_discovery());
        assert!(!service.start_discovery());
        assert!(matches!(service.discovery_state(), DiscoveryState::Idle));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn geodata_sudo_prompt_is_private_and_bound_to_the_connection() {
        let mut service = service_with_temp_config("geodata-sudo");
        fill_valid_password_profile(&mut service);
        let (tx, rx) = mpsc::channel();
        service.geodata_rx = Some(rx);
        service.geodata_sudo = Some((service.connection_draft.clone(), String::new()));
        tx.send(GeoDataOutcome {
            operation: GeoDataOperation::UpdateWithSudo,
            result: Err(crate::xray::GeoDataError::new(
                crate::xray::GeoDataErrorKind::SudoPasswordRequired,
                "password required",
            )),
        })
        .unwrap();
        service.poll_geodata();
        assert!(service.submit_geodata_sudo().is_err());
        *service.geodata_sudo_password_mut().unwrap() = "private-test-value".into();
        assert!(!format!("{service:?}").contains("private-test-value"));
        service.connection_draft.host = "other.example".into();
        assert!(service.submit_geodata_sudo().is_err());
        service.cancel_geodata_sudo();
        assert!(service.geodata_sudo.is_none());
        assert!(matches!(service.geodata_ui, GeoDataUiState::Idle));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn geodata_requires_connected_ssh() {
        let mut service = service_with_temp_config("geodata-need-ssh");
        fill_valid_password_profile(&mut service);
        assert!(service.start_geodata_refresh().is_err());
        assert!(service.start_geodata_update().is_err());
        assert!(matches!(service.geodata_ui, GeoDataUiState::Idle));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn geodata_requires_discovery() {
        let mut service = service_with_temp_config("geodata-need-discovery");
        fill_valid_password_profile(&mut service);
        service.set_ssh_status(SshStatus::Connected);
        assert!(matches!(service.discovery_state(), DiscoveryState::Idle));
        assert!(service.start_geodata_refresh().is_err());
        assert!(matches!(service.geodata_ui, GeoDataUiState::Idle));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn geodata_blocked_while_busy() {
        let mut service = service_with_temp_config("geodata-busy");
        fill_valid_password_profile(&mut service);
        service.set_ssh_status(SshStatus::Connected);
        service.discovery = DiscoveryState::Succeeded(crate::xray::XrayInstallation {
            operating_system: "Debian".to_owned(),
            architecture: "x86_64".to_owned(),
            init_system: crate::xray::InitSystemKind::Systemd,
            binary_path: Some(
                feldjaeger_ssh::RemotePath::new("/usr/local/bin/xray").expect("path"),
            ),
            version: Some("25.7.1".to_owned()),
            service_name: Some("xray.service".to_owned()),
            service_state: Some(crate::init::ServiceState::Running),
            exec_start: None,
            config_source: crate::xray::ConfigSource::NotFound,
            config_readable: false,
            config_files: Vec::new(),
            discovery_warnings: Vec::new(),
        });
        service.service_control = ServiceControlState::Busy(ServiceOperation::Start);
        assert!(service.start_geodata_refresh().is_err());
        assert!(matches!(service.geodata_ui, GeoDataUiState::Idle));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn discovery_success_updates_status_bar() {
        let mut service = service_with_temp_config("discover-success-status");
        service.discovery = DiscoveryState::Discovering;
        service.operation = CurrentOperation::DiscoveringXray;
        service.ssh_status = SshStatus::Connected;

        let installation = crate::xray::XrayInstallation {
            operating_system: "Debian".to_owned(),
            architecture: "x86_64".to_owned(),
            init_system: crate::xray::InitSystemKind::Systemd,
            binary_path: Some(
                feldjaeger_ssh::RemotePath::new("/usr/local/bin/xray").expect("path"),
            ),
            version: Some("25.7.1".to_owned()),
            service_name: Some("xray.service".to_owned()),
            service_state: Some(crate::init::ServiceState::Running),
            exec_start: None,
            config_source: crate::xray::ConfigSource::NotFound,
            config_readable: false,
            config_files: Vec::new(),
            discovery_warnings: Vec::new(),
        };

        let (tx, rx) = mpsc::channel();
        service.discovery_rx = Some(rx);
        tx.send(crate::app::discovery::DiscoveryOutcome {
            state: DiscoveryState::Succeeded(installation),
            config: crate::app::LoadedConfigSnapshot::NotLoaded,
            share_materials: crate::app::share_material::ShareMaterialStore::new(),
        })
        .expect("send");
        service.poll_discovery();

        assert!(matches!(
            service.discovery_state(),
            DiscoveryState::Succeeded(_)
        ));
        assert_eq!(service.status_snapshot().ssh, SshStatus::Connected);
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Xray discovery completed"
        ));
        assert!(matches!(
            service.loaded_config(),
            crate::app::LoadedConfigSnapshot::NotLoaded
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn dns_page_status_reports_loading() {
        let mut service = service_with_temp_config("dns-loading-status");
        service.discovery = DiscoveryState::Discovering;
        service.tick_dns_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loading DNS..."
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn fakedns_page_status_reports_loading() {
        let mut service = service_with_temp_config("fakedns-loading-status");
        service.discovery = DiscoveryState::Discovering;
        service.tick_fakedns_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loading FakeDNS..."
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn fakedns_page_status_announces_loaded_then_ready() {
        let mut service = service_with_temp_config("fakedns-loaded-status");
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            dns: None,
            fakedns: Some(crate::xray::FakeDnsSummary {
                pools: vec![crate::xray::FakeDnsPoolSummary {
                    ip_pool: Some("198.18.0.0/15".to_owned()),
                    pool_size: Some(65535),
                    address_family: crate::xray::FakeDnsAddressFamily::Ipv4,
                }],
                source_file: "/etc/xray/config.json".to_owned(),
                warnings: Vec::new(),
            }),
            observatory: None,
            burst_observatory: None,
            routing: None,
            policy: None,
            vless_clients: Vec::new(),
            warnings: Vec::new(),
            editable: None,
        };

        service.tick_fakedns_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "FakeDNS configuration loaded."
        ));

        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn fakedns_page_status_announces_missing_then_ready() {
        let mut service = service_with_temp_config("fakedns-missing-status");
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: None,
            burst_observatory: None,
            routing: None,
            policy: None,
            vless_clients: Vec::new(),
            warnings: Vec::new(),
            editable: None,
        };

        service.tick_fakedns_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "FakeDNS is not configured."
        ));

        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn dns_page_status_announces_loaded_then_ready() {
        let mut service = service_with_temp_config("dns-loaded-status");
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: None,
            burst_observatory: None,
            routing: None,
            policy: None,
            vless_clients: Vec::new(),
            warnings: Vec::new(),
            editable: None,
        };

        service.tick_dns_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "DNS configuration loaded."
        ));

        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn routing_page_status_reports_loading() {
        let mut service = service_with_temp_config("routing-loading-status");
        service.discovery = DiscoveryState::Discovering;
        service.tick_routing_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loading routing..."
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn routing_page_status_announces_loaded_then_ready() {
        let mut service = service_with_temp_config("routing-loaded-status");
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: None,
            burst_observatory: None,
            routing: Some(crate::xray::RoutingSummary {
                domain_strategy: None,
                domain_matcher: None,
                rule_count: 2,
                rules: Vec::new(),
                source_file: "/etc/xray/config.json".to_owned(),
            }),
            policy: None,
            vless_clients: Vec::new(),
            warnings: Vec::new(),
            editable: None,
        };

        service.tick_routing_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loaded 2 routing rule(s)."
        ));

        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn policy_page_status_reports_loading() {
        let mut service = service_with_temp_config("policy-loading-status");
        service.discovery = DiscoveryState::Discovering;
        service.tick_policy_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loading policy..."
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn policy_page_status_announces_loaded_then_ready() {
        let mut service = service_with_temp_config("policy-loaded-status");
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: None,
            burst_observatory: None,
            routing: None,
            policy: Some(crate::xray::PolicySummary {
                user_policy_count: Some(2),
                user_levels: vec![
                    crate::xray::UserPolicySummary {
                        level: "0".to_owned(),
                        handshake: None,
                        conn_idle: None,
                        uplink_only: None,
                        downlink_only: None,
                        buffer_size: None,
                        stats_user_uplink: None,
                        stats_user_downlink: None,
                        stats_user_online: None,
                        source_file: "/etc/xray/config.json".to_owned(),
                    },
                    crate::xray::UserPolicySummary {
                        level: "1".to_owned(),
                        handshake: None,
                        conn_idle: None,
                        uplink_only: None,
                        downlink_only: None,
                        buffer_size: None,
                        stats_user_uplink: None,
                        stats_user_downlink: None,
                        stats_user_online: None,
                        source_file: "/etc/xray/config.json".to_owned(),
                    },
                ],
                system_policy: None,
                source_file: "/etc/xray/config.json".to_owned(),
            }),
            vless_clients: Vec::new(),
            warnings: Vec::new(),
            editable: None,
        };

        service.tick_policy_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loaded 2 policy level(s)."
        ));

        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn observatory_page_status_reports_loading() {
        let mut service = service_with_temp_config("observatory-loading-status");
        service.discovery = DiscoveryState::Discovering;
        service.tick_observatory_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loading Observatory..."
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn observatory_page_status_announces_loaded_then_ready() {
        let mut service = service_with_temp_config("observatory-loaded-status");
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: Some(crate::xray::ObservatorySummary {
                probe_url: Some("https://www.google.com/generate_204".to_owned()),
                probe_interval: Some("10s".to_owned()),
                subject_selectors: vec!["proxy".to_owned()],
                source_file: "/etc/xray/config.json".to_owned(),
                warnings: Vec::new(),
            }),
            burst_observatory: None,
            routing: None,
            policy: None,
            vless_clients: Vec::new(),
            warnings: Vec::new(),
            editable: None,
        };

        service.tick_observatory_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Observatory configuration loaded."
        ));

        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn burst_observatory_page_status_reports_loading() {
        let mut service = service_with_temp_config("burst-observatory-loading-status");
        service.discovery = DiscoveryState::Discovering;
        service.tick_burst_observatory_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text } if text == "Loading BurstObservatory..."
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn burst_observatory_page_status_announces_loaded_then_ready() {
        let mut service = service_with_temp_config("burst-observatory-loaded-status");
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: None,
            burst_observatory: Some(crate::xray::BurstObservatorySummary {
                subject_selectors: vec!["proxy".to_owned()],
                ping_config: Some(crate::xray::BurstPingConfigSummary {
                    destination: Some("https://example.com/generate_204".to_owned()),
                    connectivity: None,
                    interval: Some("30s".to_owned()),
                    sampling: Some(10),
                    timeout: Some("5s".to_owned()),
                    http_method: Some("HEAD".to_owned()),
                    summary: "Example probe".to_owned(),
                }),
                source_file: "/etc/xray/config.json".to_owned(),
                warnings: Vec::new(),
            }),
            routing: None,
            policy: None,
            vless_clients: Vec::new(),
            warnings: Vec::new(),
            editable: None,
        };

        service.tick_burst_observatory_page_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Message { ref text }
                if text == "BurstObservatory configuration loaded."
        ));
        service.status_message_until = Some(Instant::now() - Duration::from_millis(1));
        service.tick_status();
        assert!(matches!(
            service.status_snapshot().operation,
            CurrentOperation::Ready
        ));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn production_client_does_not_use_accept_any() {
        let service = service_with_temp_config("no-accept-any");
        assert!(matches!(
            service.ssh_client.options().host_key_policy,
            HostKeyPolicy::KnownHostsFile(_)
        ));
        assert_ne!(
            service.ssh_client.options().host_key_policy,
            HostKeyPolicy::AcceptAny
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn vless_share_uri_derives_pbk_from_private_key_without_ephemeral() {
        use crate::xray::{InboundSummary, XrayConfigParser};

        let mut service = service_with_temp_config("share-uri-derive-pbk");
        service.connection_draft_mut().host = "203.0.113.10".to_owned();

        let json = r#"{
            "inbounds":[{
                "tag":"vless-in",
                "protocol":"vless",
                "port":443,
                "listen":"0.0.0.0",
                "settings":{
                    "clients":[{
                        "id":"11111111-1111-1111-1111-111111111111",
                        "email":"user@example.com",
                        "flow":"xtls-rprx-vision"
                    }],
                    "decryption":"none"
                },
                "streamSettings":{
                    "network":"tcp",
                    "security":"reality",
                    "realitySettings":{
                        "show":false,
                        "target":"www.example.com:443",
                        "serverNames":["www.example.com"],
                        "privateKey":"0EiEonMUwJyuyI4Q8tdGIRvjV_aaOfeFC7TSsohh5mk",
                        "shortIds":["abcd"]
                    }
                }
            }]
        }"#;
        let parser = XrayConfigParser::new();
        let outcome = parser.parse_single_file("/etc/xray/config.json", json);
        assert!(outcome.is_success(), "{:?}", outcome.errors());
        let root: serde_json::Value = serde_json::from_str(json).expect("json");
        let editable = EditableXrayConfig::from_single_file(
            "/etc/xray/config.json",
            root,
            outcome.into_sections(),
        );
        let inbounds = editable.inbound_summaries();
        assert_eq!(inbounds.len(), 1);
        let InboundSummary { port, .. } = &inbounds[0];
        assert_eq!(*port, Some(443));

        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds,
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: None,
            burst_observatory: None,
            routing: None,
            policy: None,
            vless_clients: editable.vless_clients(),
            warnings: Vec::new(),
            editable: Some(editable),
        };

        let uri = service
            .build_client_share_uri(0, 0)
            .expect("share uri without ephemeral Generate");
        assert!(uri.starts_with("vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?"));
        assert!(uri.contains("security=reality"));
        assert!(uri.contains("pbk=RGhjWSrEM-rYV-nrfeDNswssqctjn8GFalDEuEcII1c"));
        assert!(uri.contains("sid=abcd"));
        assert!(uri.contains("sni=www.example.com"));
        assert!(uri.contains("fp=chrome"));
        assert!(uri.contains("type=tcp"));
        assert!(uri.contains("encryption=none"));
        assert!(uri.contains("flow=xtls-rprx-vision"));
        assert!(uri.contains("#user%40example.com") || uri.ends_with("#user@example.com"));

        // Derived key is cached for subsequent calls.
        assert_eq!(
            service
                .share_materials
                .get(Some("vless-in"), 0)
                .and_then(|m| m.public_key.as_deref()),
            Some("RGhjWSrEM-rYV-nrfeDNswssqctjn8GFalDEuEcII1c")
        );

        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    /// Roadmap §2.6 stage 4.1: hy2 `obfs` comes from the typed `finalmask.udp` chain; a chain the
    /// link cannot carry disables Share instead of producing a client that cannot connect.
    #[test]
    fn hy2_share_uri_obfs_follows_typed_finalmask_udp() {
        fn hysteria_json(udp: &str) -> String {
            format!(
                r#"{{"inbounds":[{{
                    "tag":"hy-in","protocol":"hysteria","port":443,"listen":"0.0.0.0",
                    "settings":{{"version":2,"clients":[{{"auth":"secret","email":"u@example.com"}}]}},
                    "streamSettings":{{
                        "network":"hysteria","security":"tls",
                        "tlsSettings":{{"serverName":"www.example.com","certificates":[{{
                            "certificateFile":"/etc/xray/cert.pem","keyFile":"/etc/xray/key.pem"}}]}},
                        "hysteriaSettings":{{"version":2}},
                        "finalmask":{{"udp":{udp}}}
                    }}
                }}]}}"#
            )
        }
        let share = |name: &str, udp: &str| {
            let mut service = loaded_service_from_json(name, &hysteria_json(udp));
            service.connection_draft_mut().host = "203.0.113.10".to_owned();
            let result = service.build_client_share_uri(0, 0);
            let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
            result
        };

        let uri = share(
            "hy2-obfs-plain",
            r#"[{"type":"noise","settings":{}},{"type":"salamander","settings":{"password":"cat"}}]"#,
        )
        .expect("plain salamander is shareable");
        assert!(uri.starts_with("hy2://secret@203.0.113.10:443"), "{uri}");
        assert!(
            uri.contains("obfs=salamander") && uri.contains("obfs-password=cat"),
            "{uri}"
        );

        let uri = share("hy2-obfs-none", "[]").expect("no udp layers");
        assert!(!uri.contains("obfs="), "{uri}");

        let gecko = share(
            "hy2-obfs-gecko",
            r#"[{"type":"salamander","settings":{"password":"cat","packetSize":"512-1200"}}]"#,
        );
        assert!(gecko.unwrap_err().contains("Gecko"));

        let unreadable = share(
            "hy2-obfs-unreadable",
            r#"[{"settings":{"password":"cat"}}]"#,
        );
        assert!(unreadable.unwrap_err().contains("can't be read"));

        // The same reason is offered as a warning (Users page, Stream tab); the open editor draft
        // wins over disk, as in Share itself.
        let gecko_udp =
            r#"[{"type":"salamander","settings":{"password":"cat","packetSize":"512-1200"}}]"#;
        let mut service = loaded_service_from_json("hy2-obfs-reason", &hysteria_json(gecko_udp));
        assert!(
            service
                .hy2_share_blocked_reason(0)
                .expect("blocked")
                .contains("Gecko")
        );
        assert_eq!(
            service.editor_hy2_share_blocked_reason(),
            None,
            "no editor session"
        );
        service.begin_edit_inbound_shell(0).expect("edit session");
        assert!(
            service
                .editor_hy2_share_blocked_reason()
                .expect("blocked")
                .contains("Gecko")
        );
        let session = service.inbound_editor_session_mut().expect("session");
        session.stream.finalmask_udp[0].settings = serde_json::json!({"password": "cat"});
        assert_eq!(service.editor_hy2_share_blocked_reason(), None);
        assert_eq!(service.hy2_share_blocked_reason(0), None);
        assert_eq!(service.hy2_share_blocked_reason(7), None, "no such inbound");
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    /// Roadmap §2.6 stage 6.1: VLESS / Trojan links carry the client's FinalMask as `fm` — only
    /// the chain the transport uses, without one-sided layers; hy2 offers the JSON instead.
    #[test]
    fn share_uri_fm_carries_the_client_finalmask() {
        fn fm_of(uri: &str) -> Option<serde_json::Value> {
            let query = uri.split(['?', '#']).nth(1)?;
            let value = query.split('&').find_map(|pair| pair.strip_prefix("fm="))?;
            Some(serde_json::from_str(&crate::xray::pct_decode(value)).expect("fm is JSON"))
        }
        fn vless_json(stream: &str) -> String {
            format!(
                r#"{{"inbounds":[{{
                    "tag":"vl-in","protocol":"vless","port":443,"listen":"0.0.0.0",
                    "settings":{{"clients":[{{"id":"11111111-1111-1111-1111-111111111111"}}],"decryption":"none"}},
                    "streamSettings":{stream}
                }}]}}"#
            )
        }
        let tcp = r#"[{"type":"fragment","settings":{"packets":"tlshello"}},{"type":"sudoku","settings":{"password":"p"}}]"#;
        let udp = r#"[{"type":"noise","settings":{}},{"type":"salamander","settings":{"password":"cat"}}]"#;
        let share = |name: &str, stream: String| {
            let mut service = loaded_service_from_json(name, &vless_json(&stream));
            service.connection_draft_mut().host = "203.0.113.10".to_owned();
            let result = (
                service.build_client_share_uri(0, 0),
                service.client_share_finalmask(0),
            );
            let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
            result
        };

        // RAW dials through `tcp[]`: `fragment` is dropped, `udp[]` is not the client's business.
        let (uri, copied) = share(
            "share-fm-raw",
            format!(
                r#"{{"network":"raw","security":"none","finalmask":{{"tcp":{tcp},"udp":{udp}}}}}"#
            ),
        );
        let uri = uri.expect("raw share");
        let expected =
            serde_json::json!({"tcp": [{"type": "sudoku", "settings": {"password": "p"}}]});
        assert_eq!(fm_of(&uri), Some(expected.clone()), "{uri}");
        let copied = copied.expect("readable").expect("client masks");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&copied.json).expect("json"),
            expected
        );
        assert_eq!(copied.layer_types, ["sudoku"]);
        assert!(copied.in_share_uri && copied.notes.is_empty());

        // XHTTP/3 (TLS, `alpn` exactly h3) dials QUIC through `udp[]`.
        let (uri, _) = share(
            "share-fm-h3",
            format!(
                r#"{{"network":"xhttp","security":"tls","xhttpSettings":{{"path":"/x"}},
                    "tlsSettings":{{"alpn":["h3"],"certificates":[{{"certificateFile":"/c","keyFile":"/k"}}]}},
                    "finalmask":{{"tcp":{tcp},"udp":{udp}}}}}"#
            ),
        );
        let uri = uri.expect("h3 share");
        assert_eq!(
            fm_of(&uri),
            Some(
                serde_json::json!({"udp": [{"type": "salamander", "settings": {"password": "cat"}}]})
            ),
            "{uri}"
        );

        // Only one-sided layers: no `fm`, nothing to copy.
        let (uri, copied) = share(
            "share-fm-none",
            r#"{"network":"raw","finalmask":{"tcp":[{"type":"fragment","settings":{}}]}}"#
                .to_owned(),
        );
        assert_eq!(fm_of(&uri.expect("share")), None);
        assert_eq!(copied, Ok(None));

        // A chain the typed model can't read disables Share rather than dropping the masks.
        let (uri, copied) = share(
            "share-fm-unreadable",
            r#"{"network":"raw","finalmask":{"tcp":[{"settings":{"password":"p"}}]}}"#.to_owned(),
        );
        assert!(uri.unwrap_err().contains("finalmask.tcp can't be read"));
        assert!(copied.unwrap_err().contains("can't be read"));

        // hy2: Share is disabled for a sudoku chain, but the client JSON is still offered.
        let mut service = loaded_service_from_json(
            "share-fm-hy2",
            r#"{"inbounds":[{
                "tag":"hy-in","protocol":"hysteria","port":443,
                "settings":{"version":2,"clients":[{"auth":"secret"}]},
                "streamSettings":{"network":"hysteria","security":"tls",
                    "tlsSettings":{"certificates":[{"certificateFile":"/c","keyFile":"/k"}]},
                    "hysteriaSettings":{"version":2},
                    "finalmask":{"udp":[{"type":"sudoku","settings":{"password":"p"}}]}}
            }]}"#,
        );
        service.connection_draft_mut().host = "203.0.113.10".to_owned();
        assert!(service.build_client_share_uri(0, 0).is_err());
        let copied = service
            .client_share_finalmask(0)
            .expect("readable")
            .expect("client masks");
        assert!(!copied.in_share_uri);
        assert_eq!(copied.layer_types, ["sudoku"]);
        assert_eq!(
            service.client_share_finalmask(7),
            Ok(None),
            "no such inbound"
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    fn loaded_service_from_json(name: &str, json: &str) -> ApplicationService {
        use crate::xray::XrayConfigParser;

        let mut service = service_with_temp_config(name);
        let parser = XrayConfigParser::new();
        let outcome = parser.parse_single_file("/etc/xray/config.json", json);
        assert!(outcome.is_success(), "{:?}", outcome.errors());
        let root: serde_json::Value = serde_json::from_str(json).expect("json");
        let editable = EditableXrayConfig::from_single_file(
            "/etc/xray/config.json",
            root,
            outcome.into_sections(),
        );
        let inbounds = editable.inbound_summaries();
        service.loaded_config = LoadedConfigSnapshot::Loaded {
            inbounds,
            outbounds: Vec::new(),
            dns: None,
            fakedns: None,
            observatory: None,
            burst_observatory: None,
            routing: None,
            policy: None,
            vless_clients: editable.vless_clients(),
            warnings: Vec::new(),
            editable: Some(editable),
        };
        service
    }

    #[test]
    fn preview_add_user_diff_redacts_and_does_not_mutate() {
        // Roadmap §3:120: Users tab "Preview changes" must be a pure dry-run — it redacts
        // secrets and never touches the loaded config (only Save does).
        let service = loaded_service_from_json(
            "preview-add-user",
            r#"{
                "inbounds":[{
                    "tag":"vless-in",
                    "protocol":"vless",
                    "port":443,
                    "settings":{"clients":[],"decryption":"none"}
                }]
            }"#,
        );

        let entries = service
            .preview_add_user_diff(crate::xray::AddInboundClientRequest::Vless(
                AddUserRequest {
                    inbound_index: 0,
                    email: "new@example.com".to_owned(),
                    id: Some("11111111-1111-1111-1111-111111111111".to_owned()),
                    flow: None,
                    level: 0,
                    reverse: None,
                },
            ))
            .expect("preview add");

        let joined = format!("{entries:?}");
        assert!(joined.contains("new@example.com"));
        assert!(!joined.contains("11111111-1111-1111-1111-111111111111"));
        assert!(joined.contains("[REDACTED]"));

        // Dry-run: the loaded config still has zero clients.
        let inbounds = service.loaded_config.inbounds();
        assert_eq!(inbounds[0].clients_count, Some(0));
    }

    #[test]
    fn preview_update_user_diff_shows_email_change_without_mutating() {
        let service = loaded_service_from_json(
            "preview-update-user",
            r#"{
                "inbounds":[{
                    "tag":"vless-in",
                    "protocol":"vless",
                    "port":443,
                    "settings":{
                        "clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"old@example.com"}],
                        "decryption":"none"
                    }
                }]
            }"#,
        );

        let entries = service
            .preview_update_user_diff(crate::xray::UpdateInboundClientRequest::Vless(
                UpdateUserRequest {
                    inbound_index: 0,
                    client_index: 0,
                    email: "new@example.com".to_owned(),
                    flow: None,
                    level: 0,
                    reverse: None,
                    expected_fingerprint: None,
                },
            ))
            .expect("preview update");

        let email_entry = entries
            .iter()
            .find(|e| e.path.ends_with("email"))
            .expect("email change entry");
        assert_eq!(email_entry.before.as_deref(), Some("\"old@example.com\""));
        assert_eq!(email_entry.after.as_deref(), Some("\"new@example.com\""));

        // Dry-run: the loaded config's client email is untouched.
        let clients = service.loaded_config.vless_clients();
        assert_eq!(clients[0].email.as_deref(), Some("old@example.com"));
    }

    #[test]
    fn preview_replace_inbound_raw_json_diff_shows_change_without_mutating() {
        let service = loaded_service_from_json(
            "preview-inbound-raw-json",
            r#"{
                "inbounds":[{
                    "tag":"vless-in",
                    "protocol":"vless",
                    "port":443,
                    "settings":{"clients":[],"decryption":"none"}
                }]
            }"#,
        );
        let (_, fingerprint) = service.inbound_raw_json_view(0).expect("raw json view");
        let entries = service
            .preview_replace_inbound_raw_json_diff(
                0,
                r#"{"tag":"vless-in-renamed","protocol":"vless","port":443,"settings":{"clients":[],"decryption":"none"}}"#,
                fingerprint,
            )
            .expect("preview raw json replace");
        let joined = format!("{entries:?}");
        assert!(joined.contains("vless-in-renamed"));

        let inbound = &service
            .loaded_config
            .editable()
            .unwrap()
            .sections()
            .inbounds()[0];
        assert_eq!(
            inbound.value().get("tag").and_then(|v| v.as_str()),
            Some("vless-in")
        );
    }

    #[test]
    fn current_source_file_bytes_serializes_the_loaded_file() {
        // Roadmap §3:127: this is the local ("current") side of the pre-restore diff — must
        // match what's actually loaded, with no remote round trip.
        let service = loaded_service_from_json(
            "current-source-file-bytes",
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[],"decryption":"none"}}]}"#,
        );
        let bytes = service
            .current_source_file_bytes("/etc/xray/config.json")
            .expect("source file bytes");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(value["inbounds"][0]["tag"].as_str(), Some("vless-in"));
    }

    #[test]
    fn current_source_file_bytes_none_when_config_not_loaded() {
        let service = service_with_temp_config("current-source-file-bytes-unloaded");
        assert!(
            service
                .current_source_file_bytes("/etc/xray/config.json")
                .is_none()
        );
    }

    #[test]
    fn backup_list_result_ignores_a_different_files_cached_result() {
        // Roadmap §3:127: switching which file's listing is being viewed must not show a
        // stale result from a previously listed file.
        let mut service = service_with_outbound("backup-list-result-scoping");
        service.backup_list_target = Some("/etc/xray/config.json".to_owned());
        service.backup_list_result = Some(Ok(Vec::new()));
        assert!(
            service
                .backup_list_result("/etc/xray/config.json")
                .is_some()
        );
        assert!(service.backup_list_result("/etc/xray/other.json").is_none());
    }

    fn service_with_outbound(name: &str) -> ApplicationService {
        loaded_service_from_json(
            name,
            r#"{
                "inbounds":[],
                "outbounds":[{"tag":"direct","protocol":"freedom","settings":{}}]
            }"#,
        )
    }

    #[test]
    fn preview_outbound_shell_diff_add_does_not_mutate_loaded_config() {
        // Roadmap §3:126: same dry-run contract as the inbound Shell Preview (IB-L5).
        let mut service = service_with_outbound("preview-outbound-shell-add");
        service.outbound_editor_session = Some(crate::app::outbound_ops::OutboundEditorSession {
            xdrive_editor_id: uuid::Uuid::new_v4(),
            outbound_index: usize::MAX,
            outbound_ref: None,
            general: crate::xray::OutboundGeneral {
                tag: Some("new-freedom".to_owned()),
                send_through: None,
                legacy_proxy_settings: None,
                migrate_proxy_settings: false,
                mux: None,
            },
            settings: crate::xray::OutboundSettingsDraft::freedom_default(),
            stream: Default::default(),
            is_add: true,
            diff_preview: None,
        });

        service
            .preview_outbound_shell_diff()
            .expect("preview add outbound shell");

        let entries = service
            .outbound_editor_session()
            .and_then(|s| s.diff_preview.clone())
            .expect("diff stored on session");
        let joined = format!("{entries:?}");
        assert!(joined.contains("new-freedom"));

        // Dry-run: still only the one outbound from the loaded config.
        assert_eq!(
            service
                .loaded_config
                .editable()
                .unwrap()
                .sections()
                .outbounds()
                .len(),
            1
        );
    }

    #[test]
    fn preview_rename_outbound_tag_diff_shows_tag_change_without_mutating() {
        let service = service_with_outbound("preview-rename-outbound");
        let entries = service
            .preview_rename_outbound_tag_diff(0, "renamed")
            .expect("preview rename");
        let tag_entry = entries
            .iter()
            .find(|e| e.path.ends_with("tag"))
            .expect("tag change entry");
        assert_eq!(tag_entry.after.as_deref(), Some("\"renamed\""));

        let outbound = &service
            .loaded_config
            .editable()
            .unwrap()
            .sections()
            .outbounds()[0];
        assert_eq!(
            outbound.value().get("tag").and_then(|v| v.as_str()),
            Some("direct")
        );
    }

    #[test]
    fn preview_duplicate_outbound_diff_adds_a_copy_without_mutating() {
        let service = service_with_outbound("preview-duplicate-outbound");
        let entries = service
            .preview_duplicate_outbound_diff(0)
            .expect("preview duplicate");
        assert!(
            entries
                .iter()
                .any(|e| e.kind == crate::xray::JsonDiffKind::Added)
        );

        assert_eq!(
            service
                .loaded_config
                .editable()
                .unwrap()
                .sections()
                .outbounds()
                .len(),
            1
        );
    }

    #[test]
    fn preview_replace_outbound_raw_json_diff_shows_change_without_mutating() {
        let service = service_with_outbound("preview-outbound-raw-json");
        let (_, fingerprint) = service.outbound_raw_json_view(0).expect("raw json view");
        let entries = service
            .preview_replace_outbound_raw_json_diff(
                0,
                r#"{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP"}}"#,
                fingerprint,
            )
            .expect("preview raw json replace");
        let joined = format!("{entries:?}");
        assert!(joined.contains("UseIP"));

        let outbound = &service
            .loaded_config
            .editable()
            .unwrap()
            .sections()
            .outbounds()[0];
        assert!(outbound.value()["settings"].get("domainStrategy").is_none());
    }

    #[test]
    fn preview_duplicate_inbound_diff_adds_a_copy_without_mutating() {
        let service = loaded_service_from_json(
            "preview-duplicate-inbound",
            r#"{
                "inbounds":[{
                    "tag":"vless-in",
                    "protocol":"vless",
                    "port":443,
                    "settings":{"clients":[],"decryption":"none"}
                }]
            }"#,
        );
        let entries = service
            .preview_duplicate_inbound_diff(0)
            .expect("preview duplicate inbound");
        assert!(
            entries
                .iter()
                .any(|e| e.kind == crate::xray::JsonDiffKind::Added)
        );

        assert_eq!(
            service
                .loaded_config
                .editable()
                .unwrap()
                .sections()
                .inbounds()
                .len(),
            1
        );
    }

    /// VLESS inbound with a client-only `udphop` layer that still carries the removed `sockopt`
    /// (Roadmap §2.6 stages 0.3 / 1.1): one `UdpHopClientOnly` warning on the layer type. mKCP,
    /// so the `udp[]` chain is in use (stage 4.3 flags it on a TCP transport).
    const UDPHOP_SOCKOPT_INBOUND: &str = r#"{
        "inbounds":[{
            "tag":"vless-in",
            "protocol":"vless",
            "port":443,
            "settings":{"clients":[],"decryption":"none"},
            "streamSettings":{
                "network":"mkcp",
                "finalmask":{"udp":[
                    {"type":"udphop","settings":{"mode":"intervalRemote","sockopt":{"mark":1}}}
                ]}
            }
        }]
    }"#;

    #[test]
    fn inbound_warnings_at_reports_the_saved_inbound() {
        let service = loaded_service_from_json("warnings-saved", UDPHOP_SOCKOPT_INBOUND);
        let warnings = service.inbound_warnings_at(0);
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            warnings[0].id,
            crate::xray::CompatibilityWarningId::UdpHopClientOnly
        );
        assert!(service.inbound_warnings_at(7).is_empty());
    }

    #[test]
    fn inbound_warnings_follow_the_discovered_core_version() {
        // Roadmap §2.6 stage 0.7: the `udphop` mask needs v26.9.9; from there on it is reported
        // as client-only (stage 1.1) — its `sockopt` is moot on an inbound.
        let mut service = loaded_service_from_json("warnings-core-version", UDPHOP_SOCKOPT_INBOUND);
        let mut discover = |version: &str| {
            service.discovery = DiscoveryState::Succeeded(crate::xray::XrayInstallation {
                operating_system: "Debian".to_owned(),
                architecture: "x86_64".to_owned(),
                init_system: crate::xray::InitSystemKind::Systemd,
                binary_path: None,
                version: Some(version.to_owned()),
                service_name: None,
                service_state: None,
                exec_start: None,
                config_source: crate::xray::ConfigSource::NotFound,
                config_readable: false,
                config_files: Vec::new(),
                discovery_warnings: Vec::new(),
            });
            service.inbound_warnings_at(0)
        };
        for version in ["26.9.30", "26.9.20"] {
            let warnings = discover(version);
            assert_eq!(warnings.len(), 1, "{version}");
            assert_eq!(
                warnings[0].id,
                crate::xray::CompatibilityWarningId::UdpHopClientOnly
            );
        }
        let old = discover("26.9.8");
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].location, "streamSettings.finalmask.udp[0].type");
        assert!(matches!(
            old[0].id,
            crate::xray::CompatibilityWarningId::RequiresNewerCore { .. }
        ));
    }

    /// VLESS mKCP inbound with `kcpSettings.congestion`, which Xray-core ignores — a warning that
    /// does not stop the draft from composing (unlike the client-only `udphop`, stage 1.1).
    const KCP_IGNORED_FIELD_INBOUND: &str = r#"{
        "inbounds":[{
            "tag":"vless-kcp",
            "protocol":"vless",
            "port":443,
            "settings":{"clients":[],"decryption":"none"},
            "streamSettings":{"network":"mkcp","kcpSettings":{"mtu":1350,"congestion":true}}
        }]
    }"#;

    #[test]
    fn editor_warnings_follow_the_unsaved_draft() {
        let mut service = loaded_service_from_json("warnings-draft", KCP_IGNORED_FIELD_INBOUND);
        assert!(
            service.inbound_editor_warnings().is_empty(),
            "no session yet"
        );

        service.begin_edit_inbound_shell(0).expect("begin edit");
        assert_eq!(service.inbound_editor_warnings().len(), 1);
        // Second call is served from the cache built for this exact session.
        assert_eq!(service.inbound_editor_warnings().len(), 1);
        assert!(service.inbound_warnings_cache.is_some());

        // Removing the ignored key in the draft clears the warning before any Save.
        service
            .inbound_editor_session_mut()
            .expect("session")
            .stream
            .kcp
            .extras
            .remove("congestion");
        assert!(service.inbound_editor_warnings().is_empty());
        // The saved inbound still has it.
        assert_eq!(service.inbound_warnings_at(0).len(), 1);

        service.cancel_inbound_editor_session();
        assert!(service.inbound_editor_warnings().is_empty());
        assert!(service.inbound_warnings_cache.is_none());
    }

    /// Roadmap §2.6 stage 5.2: the migration is refused on a core without `mkcp-legacy`, and
    /// otherwise moves header/seed on the draft and fills the diff preview — nothing is saved.
    #[test]
    fn kcp_legacy_migration_follows_the_core_and_fills_the_diff_preview() {
        const KCP_LEGACY_INBOUND: &str = r#"{
            "inbounds":[{
                "tag":"kcp-in",
                "protocol":"vless",
                "port":443,
                "settings":{"clients":[],"decryption":"none"},
                "streamSettings":{
                    "network":"mkcp",
                    "kcpSettings":{"header":{"type":"utp"},"seed":"s3cret"}
                }
            }]
        }"#;
        let mut service = loaded_service_from_json("kcp-legacy-migration", KCP_LEGACY_INBOUND);
        service.begin_edit_inbound_shell(0).expect("begin edit");
        let discover = |service: &mut ApplicationService, version: &str| {
            service.discovery = DiscoveryState::Succeeded(crate::xray::XrayInstallation {
                operating_system: "Debian".to_owned(),
                architecture: "x86_64".to_owned(),
                init_system: crate::xray::InitSystemKind::Systemd,
                binary_path: None,
                version: Some(version.to_owned()),
                service_name: None,
                service_state: None,
                exec_start: None,
                config_source: crate::xray::ConfigSource::NotFound,
                config_readable: false,
                config_files: Vec::new(),
                discovery_warnings: Vec::new(),
            });
        };

        discover(&mut service, "26.5.9");
        let reason = service
            .editor_kcp_legacy_migration_blocked_reason()
            .expect("blocked");
        assert!(reason.contains("v26.6.1"), "{reason}");
        let before = service.inbound_editor_session().expect("session").clone();
        assert_eq!(service.migrate_editor_kcp_legacy_obfuscation(), Err(reason));
        assert_eq!(service.inbound_editor_session(), Some(&before));

        discover(&mut service, "26.9.30");
        assert_eq!(service.editor_kcp_legacy_migration_blocked_reason(), None);
        let message = service
            .migrate_editor_kcp_legacy_obfuscation()
            .expect("migrated");
        assert!(
            message.contains("2 mkcp-legacy layer(s)") && message.contains("Review the diff"),
            "{message}"
        );
        let session = service.inbound_editor_session().expect("session");
        assert!(session.dirty);
        assert!(!session.stream.kcp.has_legacy_obfuscation());
        assert!(
            session
                .diff_preview
                .as_ref()
                .is_some_and(|entries| !entries.is_empty())
        );
        // Nothing to migrate any more: no button, no reason.
        assert_eq!(service.editor_kcp_legacy_migration_blocked_reason(), None);
        // Only the draft changed; the loaded config still has the legacy keys.
        assert_eq!(service.inbound_warnings_at(0).len(), 2);
    }

    #[test]
    fn editor_warnings_are_empty_while_the_draft_does_not_compose() {
        // Stage 1.1: an on-disk client-only `udphop` already stops the draft from composing (Save
        // refuses it), so the editor shows the layer notice instead of warnings.
        let mut service = loaded_service_from_json("warnings-udphop", UDPHOP_SOCKOPT_INBOUND);
        service.begin_edit_inbound_shell(0).expect("begin edit");
        assert!(service.inbound_editor_warnings().is_empty());
        service.cancel_inbound_editor_session();

        let mut service = loaded_service_from_json("warnings-invalid", KCP_IGNORED_FIELD_INBOUND);
        service.begin_edit_inbound_shell(0).expect("begin edit");
        assert_eq!(service.inbound_editor_warnings().len(), 1);
        // A layer without a type fails `apply_inbound_stream`; Save reports that error itself.
        let stream = &mut service
            .inbound_editor_session_mut()
            .expect("session")
            .stream;
        stream
            .finalmask_udp
            .push(crate::xray::FinalMaskLayerDraft::default());
        stream.write_finalmask_udp = true;
        assert!(service.inbound_editor_warnings().is_empty());
    }

    #[test]
    fn freedom_final_rule_actions_change_only_drafts_and_refresh_preview() {
        let json = r#"{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"finalRules":[
            {"action":"block","delay":0,"blockDelay":"1-3","future":true}
        ]}}]}"#;
        let mut service = loaded_service_from_json("freedom-final-rule-actions", json);
        let original = service.loaded_config.editable().unwrap().clone();
        service.begin_edit_outbound_shell(0).unwrap();
        service
            .migrate_outbound_freedom_final_rule_delay(0)
            .unwrap();
        let session = service.outbound_editor_session().unwrap();
        let preview = format!("{:?}", session.diff_preview.as_ref().unwrap());
        assert!(preview.contains("blockDelay") && preview.contains("delay"));
        assert_eq!(service.loaded_config.editable().unwrap(), &original);
        service.cancel_outbound_editor_session();
        service.begin_edit_outbound_shell(0).unwrap();
        let OutboundSettingsDraft::Freedom(draft) =
            &mut service.outbound_editor_session_mut().unwrap().settings
        else {
            panic!("Freedom expected");
        };
        draft.final_rules[0].action = "allow".to_owned();
        service
            .remove_outbound_freedom_final_rule_block_fields(0)
            .unwrap();
        assert!(
            service
                .outbound_editor_session()
                .unwrap()
                .diff_preview
                .is_some()
        );
        assert_eq!(service.loaded_config.editable().unwrap(), &original);
        service.cancel_outbound_editor_session();
        assert_eq!(service.loaded_config.editable().unwrap(), &original);
        assert!(
            service
                .migrate_outbound_freedom_final_rule_delay(0)
                .is_err()
        );
    }

    #[test]
    fn freedom_migrations_are_version_gated_and_preview_only() {
        let mut service = loaded_service_from_json(
            "freedom-upgrade",
            r#"{"outbounds":[
            {"protocol":"direct","tag":"direct","settings":{"finalRules":[{"action":"block"}],"proxyProtocol":1}},
            {"protocol":"block","tag":"deny","settings":{"response":{"type":"custom","customResponseData":"QUJD"}}}],
            "routing":{"rules":[{"network":"tcp","outboundTag":"deny"}]}}"#,
        );
        let before = service.loaded_config.editable().unwrap().clone();
        assert!(service.preview_blackhole_conversion(1).is_err());
        service.begin_edit_outbound_shell(0).unwrap();
        assert!(service.stage_firewall_migration().is_err());
        assert!(service.stage_proxy_mask().is_err());
        service.discovery = DiscoveryState::Succeeded(crate::xray::XrayInstallation {
            operating_system: "Debian".into(),
            architecture: "x86_64".into(),
            init_system: crate::xray::InitSystemKind::Systemd,
            binary_path: None,
            version: Some("26.12.22".into()),
            service_name: None,
            service_state: None,
            exec_start: None,
            config_source: crate::xray::ConfigSource::NotFound,
            config_readable: false,
            config_files: vec![],
            discovery_warnings: vec![],
        });
        service.stage_firewall_migration().unwrap();
        service.stage_proxy_mask().unwrap();
        let text = format!(
            "{:?}",
            service.outbound_editor_session().unwrap().diff_preview
        );
        assert!(text.contains("firewall") && text.contains("finalmask"));
        service.cancel_outbound_editor_session();
        let preview = service.preview_blackhole_conversion(1).unwrap();
        let text = format!("{:?}", preview.entries);
        assert!(text.contains("REDACTED") && !text.contains("QUJD") && !text.contains("routing"));
        assert_eq!(service.loaded_config.editable(), Some(&before));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn endpoint_preview_is_redacted_and_rejects_stale_confirmation() {
        let mut service = loaded_service_from_json(
            "endpoint-preview",
            r#"{
          "outbounds":[{"protocol":"socks","tag":"proxy","settings":{"future":null,
          "servers":[{"address":"127.0.0.1","port":1080,"users":[{"user":"test","pass":"private-password"}]}]}}],
          "routing":{"rules":[{"type":"field","outboundTag":"proxy","network":"tcp"}]}}"#,
        );
        let before = service.loaded_config.editable().unwrap().clone();
        let mut preview = service.preview_endpoint_migration(0).unwrap();
        assert_eq!(preview.key, "servers");
        let text = format!("{:?}", preview.entries);
        assert!(text.contains("REDACTED") && !text.contains("private-password"));
        assert!(!text.contains("routing") && !text.contains("future"));
        assert_eq!(service.loaded_config.editable(), Some(&before));
        let (flat, fingerprint) = service.endpoint_replacement(0).unwrap();
        let mut copy = before.clone();
        let outcome = crate::xray::replace_outbound_raw_json(
            &mut copy,
            crate::xray::ReplaceOutboundRawJsonRequest {
                outbound_index: 0,
                expected_fingerprint: Some(fingerprint),
                new_value: flat,
            },
        )
        .unwrap();
        let after: serde_json::Value = serde_json::from_slice(&outcome.serialized).unwrap();
        assert_eq!(after["routing"]["rules"][0]["outboundTag"], "proxy");
        assert_eq!(after["outbounds"][0]["tag"], "proxy");
        assert_eq!(
            after["outbounds"][0]["settings"]["pass"],
            "private-password"
        );
        assert!(after["outbounds"][0]["settings"].get("servers").is_none());
        assert_eq!(
            after["outbounds"][0]["settings"].get("future"),
            Some(&serde_json::Value::Null)
        );
        preview.fingerprint.push('x');
        assert!(
            service
                .start_endpoint_migration(&preview)
                .unwrap_err()
                .contains("changed")
        );
        assert_eq!(service.loaded_config.editable(), Some(&before));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn preflight_uses_selected_version_without_changing_editor() {
        let mut service = loaded_service_from_json(
            "release-report",
            r#"{"reverse":{},"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":443,"password":"test"}]}}]}"#,
        );
        let before = service.loaded_config.editable().unwrap().clone();
        assert!(service.core_compatibility_messages(false)[0].contains("unknown"));
        let path = feldjaeger_ssh::RemotePath::new("/etc/xray/config.json").unwrap();
        service.discovery = DiscoveryState::Succeeded(crate::xray::XrayInstallation {
            operating_system: "Debian".into(),
            architecture: "x86_64".into(),
            init_system: crate::xray::InitSystemKind::Systemd,
            binary_path: Some(feldjaeger_ssh::RemotePath::new("/usr/local/bin/xray").unwrap()),
            version: Some("26.10.31".into()),
            service_name: Some("xray.service".into()),
            service_state: None,
            exec_start: None,
            config_source: crate::xray::ConfigSource::SingleFile(path.clone()),
            config_readable: true,
            config_files: vec![path],
            discovery_warnings: Vec::new(),
        });
        service.available_versions.stable = Some("26.11.9".into());
        service.available_versions.beta = Some("26.12.22".into());
        service.set_install_channel(crate::xray::InstallChannel::Stable);
        assert!(!service.release_report(true).0);
        assert!(service.xray_management_page_model().can_update);
        service.set_install_channel(crate::xray::InstallChannel::Beta);
        assert!(service.release_report(true).0);
        assert!(!service.xray_management_page_model().can_update);
        assert!(service.core_compatibility_messages(false).is_empty());
        assert!(service.preview_duplicate_outbound_diff(0).is_ok());
        if let DiscoveryState::Succeeded(installation) = &mut service.discovery {
            installation.version = Some("26.12.22".into());
        }
        assert!(service.preview_duplicate_outbound_diff(0).is_err());
        assert!(service.outbound_duplicate_requires_migration(0));

        assert_eq!(service.loaded_config.editable(), Some(&before));
        service.loaded_config = LoadedConfigSnapshot::NotLoaded;
        assert!(service.core_compatibility_messages(true)[0].contains("not loaded"));
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn multiplex_migration_stages_only_the_requested_change() {
        use crate::app::MuxMigration;
        let mut service = loaded_service_from_json(
            "multiplex-stage",
            r#"{
          "outbounds":[{"protocol":"vless","tag":"proxy","settings":{
            "address":"127.0.0.1","port":443,"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none","future":1},
            "mux":{"enabled":true,"concurrency":8,"xudpConcurrency":14}}]}"#,
        );
        let before = service.loaded_config.editable().unwrap().clone();
        service.begin_edit_outbound_shell(0).unwrap();
        service
            .stage_mux_migration(MuxMigration::FromNovember)
            .unwrap();
        let prepared = service.outbound_editor_session().unwrap().clone();
        let crate::xray::OutboundSettingsDraft::Vless(v) = &prepared.settings else {
            panic!("VLESS")
        };
        assert_eq!(v.multiplex.values().unwrap(), [128, 14, 1024, 1024]);
        assert!(!v.remove_legacy_mux);
        assert!(
            prepared
                .diff_preview
                .as_ref()
                .unwrap()
                .iter()
                .all(|d| d.path.contains("multiplex"))
        );
        assert!(
            service
                .stage_mux_migration(MuxMigration::FromEarlier)
                .is_err()
        );
        assert_eq!(service.outbound_editor_session(), Some(&prepared));
        service.discovery = DiscoveryState::Succeeded(crate::xray::XrayInstallation {
            operating_system: "Debian".into(),
            architecture: "x86_64".into(),
            init_system: crate::xray::InitSystemKind::Systemd,
            binary_path: None,
            version: Some("26.12.22".into()),
            service_name: None,
            service_state: None,
            exec_start: None,
            config_source: crate::xray::ConfigSource::NotFound,
            config_readable: false,
            config_files: vec![],
            discovery_warnings: vec![],
        });
        service
            .stage_mux_migration(MuxMigration::RemoveLegacy)
            .unwrap();
        let edit = service.outbound_editor_session().unwrap();
        assert!(
            edit.diff_preview
                .as_ref()
                .unwrap()
                .iter()
                .any(|d| d.path.ends_with(".mux"))
        );
        assert!(service.multiplex_view().unwrap().removing);
        assert!(
            service
                .stage_mux_migration(MuxMigration::RemoveLegacy)
                .is_err()
        );
        service.cancel_outbound_editor_session();
        assert_eq!(service.loaded_config.editable(), Some(&before));
        service.begin_edit_outbound_shell(0).unwrap();
        service
            .stage_mux_migration(MuxMigration::FromEarlier)
            .unwrap();
        let crate::xray::OutboundSettingsDraft::Vless(v) =
            &service.outbound_editor_session().unwrap().settings
        else {
            panic!("VLESS")
        };
        assert_eq!(v.multiplex.values().unwrap(), [8, 14, 128, 128]);
        assert!(v.remove_legacy_mux);
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn mux_presentation_uses_discovery_without_changing_editor_or_loaded_config() {
        let mut service = loaded_service_from_json(
            "mux-core-behavior",
            r#"{
            "outbounds": [{"protocol":"socks", "tag":"local", "settings":{
                "address":"127.0.0.1", "port":1080},
                "mux":{"enabled":true,"concurrency":8,"future":true}}]
        }"#,
        );
        service.begin_edit_outbound_shell(0).expect("edit");
        let before = service.outbound_editor_session().unwrap().clone();
        let loaded = service.loaded_config.editable().unwrap().clone();
        assert!(!service.outbound_mux_behavior().version_known);
        for (version, effective, reuse) in [("26.10.31", 8, 128), ("26.11.9", 128, 1024)] {
            service.discovery = DiscoveryState::Succeeded(crate::xray::XrayInstallation {
                operating_system: "Debian".to_owned(),
                architecture: "x86_64".to_owned(),
                init_system: crate::xray::InitSystemKind::Systemd,
                binary_path: None,
                version: Some(version.to_owned()),
                service_name: None,
                service_state: None,
                exec_start: None,
                config_source: crate::xray::ConfigSource::NotFound,
                config_readable: false,
                config_files: Vec::new(),
                discovery_warnings: Vec::new(),
            });
            let behavior = service.outbound_mux_behavior();
            assert!(behavior.version_known);
            assert_eq!(behavior.effective_concurrency, Some(effective));
            assert_eq!(behavior.connection_reuse_limit, reuse);
            assert_eq!(service.outbound_editor_session(), Some(&before));
            assert_eq!(service.loaded_config.editable(), Some(&loaded));
        }
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    fn xdrive_editor_root() -> serde_json::Value {
        let pair = crate::xray::parse_vlessenc_stdout(include_str!(
            "../xray/remote_cli/fixtures/vlessenc.stdout.txt"
        ));
        // Fixture lives under src/xray, alongside the official generation parser.
        let pair = pair.unwrap().x25519;
        let storage = serde_json::json!({"service":"google-drive","remoteFolder":"folder-id",
            "secrets":["client-canary","secret-canary","refresh-canary"],"eagerWindowMs":0,"future":{"keep":true}});
        serde_json::json!({"inbounds":[{"tag":"drive-in","protocol":"vless","port":443,
            "settings":{"decryption":pair.decryption,"clients":[{"id":"b5cef9a0-8321-47f4-9909-d72ba3d37d94"}]},
            "streamSettings":{"network":"xdrive","security":"tls","tlsSettings":{"alpn":["h3"],"futureTLS":true},"xdriveSettings":storage}}],
            "outbounds":[{"tag":"drive-out","protocol":"vless","settings":{"address":"127.0.0.1","port":443,
                "id":"b5cef9a0-8321-47f4-9909-d72ba3d37d94","encryption":pair.encryption},"mux":{"enabled":true},
                "streamSettings":{"network":"xdrive","security":"tls","tlsSettings":{"alpn":["h3"],"futureTLS":true},"xdriveSettings":storage}}]})
    }

    #[test]
    fn xdrive_forms_open_without_changes_and_cancel_preserves_all_config() {
        use super::super::XdriveEditorSide::{Inbound, Outbound};
        let root = xdrive_editor_root();
        let mut service = loaded_service_from_json("xdrive-open", &root.to_string());
        let original = service.loaded_config.editable().unwrap().clone();
        service.begin_edit_inbound_shell(0).unwrap();
        service.begin_edit_outbound_shell(0).unwrap();
        let inbound = service.inbound_editor_session().unwrap().clone();
        let outbound = service.outbound_editor_session().unwrap().clone();
        for side in [Inbound, Outbound] {
            let view = service.xdrive_editor_view(side).unwrap();
            assert!(view.editable);
            assert!(view.problem.is_none());
        }
        let context = egui::Context::default();
        for side in [Inbound, Outbound] {
            for _ in 0..2 {
                let output = context.run_ui(egui::RawInput::default(), |ui| {
                    crate::gui::render_xdrive_for_test(ui, &mut service, side)
                });
                let drawn = format!("{:?}", output.shapes);
                for secret in ["client-canary", "secret-canary", "refresh-canary"] {
                    assert!(!drawn.contains(secret));
                }
                output.drop_without_applying_deltas();
            }
        }
        assert_eq!(service.inbound_editor_session(), Some(&inbound));
        assert_eq!(service.outbound_editor_session(), Some(&outbound));
        service.preview_inbound_shell_diff().unwrap();
        service.preview_outbound_shell_diff().unwrap();
        assert!(
            service
                .inbound_editor_session()
                .unwrap()
                .diff_preview
                .as_ref()
                .unwrap()
                .is_empty()
        );
        assert!(
            service
                .outbound_editor_session()
                .unwrap()
                .diff_preview
                .as_ref()
                .unwrap()
                .is_empty()
        );
        service
            .set_xdrive_field(Inbound, "secret1", "new-secret-canary".to_owned())
            .unwrap();
        assert!(service.inbound_editor_session().unwrap().dirty);
        assert_eq!(
            service
                .inbound_editor_session()
                .unwrap()
                .stream
                .xdrive
                .secrets
                .as_ref()
                .unwrap()[2],
            "refresh-canary"
        );
        service.cancel_inbound_editor_session();
        service.cancel_outbound_editor_session();
        assert_eq!(service.loaded_config.editable(), Some(&original));
        service.begin_edit_inbound_shell(0).unwrap();
        assert_ne!(
            service.inbound_editor_session().unwrap().xdrive_editor_id,
            inbound.xdrive_editor_id,
            "new session resets reveal state"
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn xdrive_template_and_numeric_text_keep_invalid_input_but_block_preview() {
        use super::super::XdriveEditorSide::Outbound;
        let root = xdrive_editor_root();
        let mut service = loaded_service_from_json("xdrive-template", &root.to_string());
        service.begin_edit_outbound_shell(0).unwrap();
        service
            .set_xdrive_field(Outbound, "segmentBytes", "4294967296".to_owned())
            .unwrap();
        assert!(service.preview_outbound_shell_diff().is_err());
        assert_eq!(
            service
                .xdrive_editor_view(Outbound)
                .unwrap()
                .fields
                .iter()
                .find(|f| f.id == "segmentBytes")
                .unwrap()
                .text,
            "4294967296"
        );
        service
            .set_xdrive_field(Outbound, "segmentBytes", "0".to_owned())
            .unwrap();
        service
            .set_xdrive_field(Outbound, "service", "template".to_owned())
            .unwrap();
        service
            .set_xdrive_field(Outbound, "template", "{invalid-secret-canary".to_owned())
            .unwrap();
        assert!(service.preview_outbound_shell_diff().is_err());
        assert_eq!(
            service
                .xdrive_editor_view(Outbound)
                .unwrap()
                .template
                .as_deref(),
            Some("{invalid-secret-canary")
        );
        assert!(
            !service
                .xdrive_editor_view(Outbound)
                .unwrap()
                .problem
                .unwrap()
                .contains("invalid-secret-canary")
        );
        service
            .set_xdrive_field(
                Outbound,
                "template",
                r#"{"get":{"headers":{"X-Custom-Key":"template-secret-canary"}}}"#.to_owned(),
            )
            .unwrap();
        service.preview_outbound_shell_diff().unwrap();
        let diff = format!(
            "{:?}",
            service.outbound_editor_session().unwrap().diff_preview
        );
        assert!(!diff.contains("template-secret-canary"));
        assert!(diff.contains("REDACTED"));
        let context = egui::Context::default();
        let output = context.run_ui(egui::RawInput::default(), |ui| {
            crate::gui::render_xdrive_for_test(ui, &mut service, Outbound)
        });
        assert!(!format!("{:?}", output.shapes).contains("template-secret-canary"));
        output.drop_without_applying_deltas();
        assert!(
            service
                .outbound_editor_session()
                .unwrap()
                .stream
                .xdrive
                .extras
                .contains_key("future")
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn xdrive_preset_is_explicit_and_never_replaces_existing_storage() {
        use super::super::XdriveEditorSide::{Inbound, Outbound};
        let mut root = xdrive_editor_root();
        for key in ["inbounds", "outbounds"] {
            let s = root[key][0]["streamSettings"].as_object_mut().unwrap();
            s.remove("xdriveSettings");
            s.remove("tlsSettings");
            s.insert("network".to_owned(), serde_json::json!("tcp"));
            s.insert("security".to_owned(), serde_json::json!("none"));
        }
        let mut service = loaded_service_from_json("xdrive-preset", &root.to_string());
        service.begin_edit_inbound_shell(0).unwrap();
        service.begin_edit_outbound_shell(0).unwrap();
        service.inbound_editor_session_mut().unwrap().stream.method =
            Some(crate::xray::StreamMethod::Xdrive);
        service
            .outbound_editor_session_mut()
            .unwrap()
            .stream
            .select_transport(crate::xray::OutboundTransport::Xdrive);
        for side in [Inbound, Outbound] {
            service.apply_xdrive_google_preset(side).unwrap();
            let fields = service.xdrive_editor_view(side).unwrap().fields;
            assert_eq!(
                fields
                    .iter()
                    .find(|f| f.id == "eagerWindowMs")
                    .unwrap()
                    .text,
                "10000"
            );
            for (id, text) in [
                ("remoteFolder", "new-folder"),
                ("secret0", "a"),
                ("secret1", "b"),
                ("secret2", "c"),
            ] {
                service.set_xdrive_field(side, id, text.to_owned()).unwrap();
            }
            assert!(service.apply_xdrive_google_preset(side).is_err());
        }
        service.preview_inbound_shell_diff().unwrap();
        service.preview_outbound_shell_diff().unwrap();
        assert_eq!(
            service
                .inbound_editor_session()
                .unwrap()
                .stream
                .xdrive_security
                .tls
                .alpn,
            ["h2"]
        );
        assert!(
            service
                .outbound_editor_session()
                .unwrap()
                .general
                .mux
                .as_ref()
                .unwrap()
                .enabled
        );
        assert_eq!(
            service
                .loaded_config
                .editable()
                .unwrap()
                .sections()
                .inbounds()[0]
                .value()["streamSettings"]["network"],
            "tcp"
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn xdrive_share_is_disabled_before_resolving_certificates_or_generation_material() {
        let root = xdrive_editor_root();
        let mut service = loaded_service_from_json("xdrive-share", &root.to_string());
        assert!(service.inbound_xdrive_share_blocked_reason(0).is_some());
        assert!(
            service
                .build_client_share_uri(0, 0)
                .unwrap_err()
                .contains("no official format")
        );
        service.begin_edit_inbound_shell(0).unwrap();
        assert!(
            service
                .build_client_share_uri(0, 0)
                .unwrap_err()
                .contains("no official format")
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    #[test]
    fn xdrive_s3_and_xmux_fields_preserve_credentials_and_validate_conflicts() {
        use super::super::XdriveEditorSide::Outbound;
        let root = xdrive_editor_root();
        let mut service = loaded_service_from_json("xdrive-s3-fields", &root.to_string());
        service.begin_edit_outbound_shell(0).unwrap();
        for (field, text) in [
            ("service", "s3"),
            ("s3.endpoint", "https://s3.example.com/base"),
            ("s3.region", "us-east-1"),
            ("s3.bucket", "bucket"),
            ("s3.pathStyle", "false"),
            ("secret0", "access-id"),
            ("xmux.maxConnections", "1"),
            ("xmux.maxConcurrency", "1"),
        ] {
            service
                .set_xdrive_field(Outbound, field, text.to_owned())
                .unwrap();
        }
        assert!(service.preview_outbound_shell_diff().is_err());
        service
            .set_xdrive_field(Outbound, "xmux.maxConcurrency", String::new())
            .unwrap();
        service.preview_outbound_shell_diff().unwrap();
        let settings = &service.outbound_editor_session().unwrap().stream.xdrive;
        assert_eq!(
            settings.secrets.as_ref().unwrap(),
            &["access-id", "secret-canary", "refresh-canary"]
        );
        assert_eq!(settings.s3.as_ref().unwrap().path_style, Some(false));
        service
            .set_xdrive_field(Outbound, "service", "local".to_owned())
            .unwrap();
        assert!(
            service
                .outbound_editor_session()
                .unwrap()
                .stream
                .xdrive
                .s3
                .is_some()
        );
        assert!(
            service
                .outbound_editor_session()
                .unwrap()
                .stream
                .xdrive
                .extras
                .contains_key("future")
        );
        let _ = fs::remove_dir_all(service.config.path().parent().unwrap());
    }

    const LEGACY_FREEDOM_OUTBOUND: &str = r#"{
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"domainStrategy": "UseIPv4"}
        }]
    }"#;

    #[test]
    fn freedom_legacy_domain_strategy_warning_and_migration() {
        // Roadmap §2.4:105: flagged on the saved outbound and on the draft; the migration only
        // changes the draft and refreshes the diff preview — the loaded config is untouched.
        let mut service = loaded_service_from_json("freedom-legacy", LEGACY_FREEDOM_OUTBOUND);
        let warnings = service.outbound_warnings_at(0);
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            warnings[0].id,
            crate::xray::CompatibilityWarningId::FreedomSettingsDomainStrategyIgnored
        );
        assert!(service.outbound_warnings_at(5).is_empty());
        assert!(
            service.outbound_editor_warnings().is_empty(),
            "no session yet"
        );
        assert!(service.migrate_outbound_legacy_domain_strategy().is_err());

        service.begin_edit_outbound_shell(0).expect("edit session");
        assert_eq!(service.outbound_editor_warnings().len(), 1);

        let message = service
            .migrate_outbound_legacy_domain_strategy()
            .expect("migrate");
        assert!(message.contains("UseIPv4"));
        assert!(service.outbound_editor_warnings().is_empty());
        let session = service.outbound_editor_session().expect("session");
        let crate::xray::OutboundSettingsDraft::Freedom(draft) = &session.settings else {
            panic!("freedom draft expected");
        };
        assert!(draft.remove_legacy_domain_strategy);
        assert_eq!(
            session.stream.sockopt.domain_strategy, "UseIPv4",
            "lands in the socket options draft"
        );
        let preview = format!("{:?}", session.diff_preview.as_ref().expect("preview"));
        assert!(preview.contains("sockopt"), "{preview}");
        assert_eq!(
            service.outbound_warnings_at(0).len(),
            1,
            "nothing saved yet"
        );
        assert!(
            service.migrate_outbound_legacy_domain_strategy().is_err(),
            "second migration is a no-op"
        );
    }
}
