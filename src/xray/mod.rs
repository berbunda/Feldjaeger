//! Xray configuration and lifecycle management.
//!
//! Uses [`crate::init::InitSystemManager`] for service control and
//! [`crate::remote::RemoteAdmin`] for configuration I/O.
//! Does not depend on SSH library APIs directly.

mod cert_pin;
pub mod config;
mod discovery;
mod geodata;
mod installation;
mod installer;
#[cfg(test)]
pub(crate) use installer::backup_binary;
pub(crate) use installer::recover_pending;
#[cfg(test)]
pub(crate) mod local_xray;
pub mod logs;
mod manager;
pub mod remote_cli;
pub mod secret;
pub mod share_uri;
mod validator;
pub mod warp;
mod x25519_local;

pub use cert_pin::cert_pin_sha256;
pub use config::{
    ADDRESS_PORT_STRATEGIES, ALPN_PRESETS, AddConfdirFileRequest, AddInboundClientRequest,
    AddInboundRequest, AddOutboundRequest, AddOutboundShellRequest, AddUserRequest, ApiSettings,
    BASELINE_XRAY_CORE, BLACKHOLE_RESPONSE_TYPES, BalancerEntry, BalancerStrategyType,
    BurstObservatorySettings, BurstObservatorySummary, BurstPingConfigEntry,
    BurstPingConfigSummary, CERT_USAGE_PRESETS, CLIENT_ONLY_UDP_FINALMASK_TYPES, CORE_FEATURES,
    CURVE_PRESETS, CertificateDraft, ClientFinalMask, CompatibilityGateId, CompatibilityWarning,
    CompatibilityWarningId, ConfigError, ConfigErrorKind, ConfigModifyError, ConfigModifyErrorKind,
    ConfigModifyResult, ConfigParseOutcome, CoreFeature, CostEntry,
    DIAL_HANDLING_UDP_FINALMASK_TYPES, DNS_REWRITE_NETWORKS, DNS_RULE_ACTIONS, DOMAIN_STRATEGIES,
    DeleteInboundClientRequest, DeleteInboundRequest, DeleteOutboundRequest, DeleteUserRequest,
    DialerProxyProblem, DnsHostEntry, DnsHostSummary, DnsRuleDraft, DnsServerEntry,
    DnsServerSummary, DnsSettings, DnsSummary, DomainStrategy, DuplicateInboundRequest,
    DuplicateOutboundRequest, EditableXrayConfig, EnvSettings, EnvVarEntry, FINGERPRINT_PRESETS,
    FRAGMENT_PACKETS_TLSHELLO, FREEDOM_DEFAULT_BLOCK_DELAY, FREEDOM_FINAL_RULE_ACTIONS,
    FREEDOM_FINAL_RULE_LOG_LEVELS, FREEDOM_FINAL_RULE_NETWORKS, FREEDOM_PROXY_PROTOCOL_VERSIONS,
    FakeDnsAddressFamily, FakeDnsPoolEntry, FakeDnsPoolSummary, FakeDnsSettings, FakeDnsSummary,
    FallbackDest, FallbackDestKind, FallbackObject, FilterSettings, FinalMaskChain,
    FinalMaskLayerDraft, FragmentMaskSettings, FragmentPackets, FreedomFinalRuleDraft,
    FreedomSettingsDraft, GEODATA_MAX_ASSETS, GeodataAssetEntry, GeodataSettings,
    GrpcClientSettings, HEADER_CUSTOM_UDP_DEFAULT_MODE, HEADER_CUSTOM_UDP_MODES,
    HYSTERIA_OUTBOUND_VERSION, HYSTERIA_TRANSPORT_VERSION, HappyEyeballsDraft, HeaderCustomItem,
    HeaderCustomItemKind, HeaderCustomItems, HeaderCustomSequences, HeaderCustomTcpGroup,
    HeaderCustomTcpSettings, HeaderCustomUdpGroup, HeaderCustomUdpSettings,
    HttpUpgradeClientSettings, HysteriaClientSettings, HysteriaClientSummary,
    INBOUND_ONLY_QUIC_PARAMS_FIELDS, INBOUND_ONLY_SOCKOPT_FIELDS, InboundClientProtocol,
    InboundClientSummary, InboundGeneral, InboundLocation, InboundProtocolDraft, InboundRef,
    InboundSecurityDraft, InboundSecurityMode, InboundStreamDraft, InboundSummary, JsonDiffEntry,
    JsonDiffKind, KCP_CWND_MULTIPLIER_MIN, KCP_DEFAULT_CWND_MULTIPLIER, KCP_DEFAULT_DOWNLINK,
    KCP_DEFAULT_MAX_SENDING_WINDOW, KCP_DEFAULT_MTU, KCP_DEFAULT_TTI, KCP_DEFAULT_UPLINK,
    KCP_IGNORED_FIELDS, KCP_LEGACY_OBFUSCATION_FIELDS, KCP_MTU_MIN, KCP_TTI_MAX, KCP_TTI_MIN,
    KNOWN_API_SERVICES, KNOWN_DEST_OVERRIDE, KNOWN_ENV_VARS, KNOWN_SECTION_NAMES,
    KcpStreamSettings, LEGACY_UDP_HOP_MODE, LegacyDomainStrategyMigration,
    LegacyObfuscationMigration, LegacyUdpHopMigration, LogLevel, LogOutput, LogSettings,
    LoopbackRouting, LoopbackSettingsDraft, MKCP_LEGACY_DEFAULT_DNS_DOMAIN, MKCP_LEGACY_HEADERS,
    MUX_CONCURRENCY_EFFECTIVE_MAX, MUX_XUDP_CONCURRENCY_DOCUMENTED_MAX,
    MUX_XUDP_PROXY_UDP443_VALUES, MaskAddress, MetricsSettings, MkcpLegacyMode, MkcpLegacySettings,
    ModifyConfigOutcome, ModifyUserOutcome, MuxBehavior, NOISE_EXP_KIND, NetworkKind,
    NoiseItemPayload, NoiseMaskItem, NoiseMaskSettings, OUTBOUND_ONLY_QUIC_PARAMS_FIELDS,
    OUTBOUND_ONLY_SOCKOPT_FIELDS, ObservatorySettings, ObservatorySummary, OutboundGeneral,
    OutboundKind, OutboundLocation, OutboundMux, OutboundRef, OutboundSecurityDraft,
    OutboundSettingsDraft, OutboundStreamDraft, OutboundSummary, OutboundTransport, PacketValue,
    PolicyLevelEntry, PolicySettings, PolicySummary, PortListValue, ProxySettingsMigration,
    QUIC_BBR_PROFILES, QUIC_CONGESTION_MODES, QUIC_KEEP_ALIVE_PERIOD_RANGE,
    QUIC_MAX_IDLE_TIMEOUT_RANGE, QUIC_MIN_BRUTAL_BYTES_PER_SEC, QUIC_MIN_INCOMING_STREAMS,
    QUIC_MIN_RECEIVE_WINDOW, QUIC_PARAMS_LEGACY_UDP_HOP_KEY, QueryStrategy, QuicParamsDraft,
    QuicTransport, REALITY_REFUSED_FINGERPRINTS, REALM_DEFAULT_PORT_MAP_LIFETIME_SECS,
    REALM_DEFAULT_PORT_MAP_TIMEOUT_SECS, REALM_IP_MODES, RangeValue, RawClientSettings,
    RealityClientDraft, RealityDestinationKey, RealityLimitFallbackDraft, RealityPublicKeyField,
    RealitySettingsDraft, RealmPortMapping, RealmScheme, RealmSettings, RealmUrl,
    RemoveConfdirFileRequest, RemoveOutboundRequest, RenameOutboundOutcome,
    RenameOutboundTagRequest, ReplaceInboundRawJsonRequest, ReplaceOutboundRawJsonRequest,
    ReplaceOutboundRequest, ReverseSniffingDraft, ReverseTagDraft, RoutingRuleEntry,
    RoutingRuleSummary, RoutingSettings, RoutingSummary, SALAMANDER_MIN_PASSWORD_BYTES,
    SHELL_EDITABLE_PROTOCOLS, SUDOKU_ASCII_MODES, SUDOKU_MAX_PADDING, SUPPORTED_USER_PROTOCOL,
    SalamanderSettings, SecretFieldDraft, ServerFinalMaskImport, SniffingSettings,
    SniffingWriteOutcome, SockoptDraft, SourcedSection, StatsSettings, StrategyEntry,
    StrategySettingsEntry, StreamDirection, StreamMethod, StreamMethodKey, SudokuSettings,
    SupportedUserInbound, SystemPolicyEntry, SystemPolicySummary, TCP_CONGESTION_PRESETS,
    TCP_FINALMASK_TYPES, TLS_KNOWN_FINGERPRINTS, TLS_VERSION_PRESETS, TPROXY_MODES,
    TUN_WFP_BLOCK_LEAK_VALUES, TUNNEL_NETWORKS, TcpFastOpenDraft, TlsClientDraft, TlsSettingsDraft,
    TrojanClientSummary, TsudokuSettings, UDP_FINALMASK_TYPES, UDPHOP_DEFAULT_INTERVAL_SECS,
    UDPHOP_LEGACY_SOCKOPT_KEY, UDPHOP_MIN_INTERVAL_SECS, UdpHopModes, UdpHopSettings,
    UpdateApiSettingsRequest, UpdateBurstObservatorySettingsRequest, UpdateDnsSettingsRequest,
    UpdateEnvSettingsRequest, UpdateFakeDnsSettingsRequest, UpdateGeodataSettingsRequest,
    UpdateInboundClientRequest, UpdateInboundGeneralRequest, UpdateInboundShellRequest,
    UpdateInboundSniffingRequest, UpdateLogSettingsRequest, UpdateMetricsSettingsRequest,
    UpdateObservatorySettingsRequest, UpdateOutboundShellRequest, UpdatePolicySettingsRequest,
    UpdateRoutingSettingsRequest, UpdateStatsSettingsRequest, UpdateUserRequest,
    UpdateVersionSettingsRequest, UserPolicySummary, UserSummary, VersionSettings,
    VlessClientSummary, WarningSeverity, WebhookEntry, WsClientSettings, XDNS_DEFAULT_LABEL_LIMIT,
    XDNS_DEFAULT_LEN_LIMIT, XDNS_DEFAULT_RESOLVER_PORT, XDNS_DEFAULT_RESOLVER_WORKER,
    XDNS_DOH_SCHEME, XDNS_RECORD_TYPES, XDNS_RESOLVER_KINDS, XDRIVE_SERVICES, XDRIVE_UINT32_FIELDS,
    XHTTP_DOWNLOAD_SECURITIES, XHTTP_MODE_DEFAULT, XHTTP_MODES, XHTTP_PADDING_METHODS,
    XHTTP_PATH_DEFAULT, XHTTP_PLACEMENTS, XHTTP_SESSION_ID_TABLES, XHTTP_UPLINK_METHODS,
    XHTTP3_CONGESTION_MODES, XMC_LEGACY_DEFAULT_USERNAME, XMC_MAX_PASSWORD_BYTES, XdnsDomain,
    XdnsResolver, XdnsSettings, XdriveS3Draft, XdriveSettingsDraft, XdriveXmuxDraft,
    XhttpCoreSettings, XhttpDownloadDraft, XhttpRange, XhttpStreamSettings, XicmpSettings,
    XmcProfile, XmcSettings, XmuxDraft, XrayConfig, XrayConfigParser, XrayConfigSections,
    XrayCoreVersion, add_confdir_file, add_inbound, add_inbound_client, add_outbound,
    add_outbound_shell, add_user, allowed_security_modes, allowed_stream_methods,
    alpn_selects_http3, api_settings_change_summary, api_settings_from_section,
    api_settings_to_new_value, apply_api_settings_to_value,
    apply_burst_observatory_settings_to_value, apply_dns_settings_to_value,
    apply_env_settings_to_value, apply_fakedns_settings_to_value, apply_fallbacks,
    apply_geodata_settings_to_value, apply_inbound_general, apply_inbound_protocol,
    apply_inbound_security, apply_inbound_sniffing, apply_inbound_stream,
    apply_log_settings_to_value, apply_metrics_settings_to_value,
    apply_observatory_settings_to_value, apply_outbound_general, apply_outbound_settings,
    apply_outbound_stream, apply_policy_settings_to_value, apply_routing_settings_to_value,
    apply_tunnel_stream, apply_version_settings_to_value, build_add_inbound_value,
    burst_observatory_settings_change_summary, burst_observatory_settings_from_section,
    burst_observatory_settings_to_new_value, burst_observatory_summary,
    check_inbound_compatibility, check_outbound_compatibility, client_finalmask,
    clients_for_inbound, cmp_policy_level, coerce_display_stream_method,
    coerce_security_mode_for_transport, compose_inbound_shell, delete_inbound,
    delete_inbound_client, delete_outbound, delete_user, dialer_proxy_problem, dns_script_notes,
    dns_script_save_error, dns_settings_change_summary, dns_settings_from_section,
    dns_settings_to_new_value, dns_summary, duplicate_inbound, duplicate_outbound,
    effective_security, env_settings_change_summary, env_settings_from_section,
    env_settings_to_new_value, escape_packet_text, extract_inbound_clients, extract_vless_clients,
    fakedns_settings_change_summary, fakedns_settings_from_section, fakedns_settings_to_new_value,
    fakedns_summary, fallbacks_compatible_on_inbound, fallbacks_transport_compatible,
    filter_settings_to_value, finalmask_layer_type_applies, finalmask_layers_to_value,
    finalmask_tcp_layer_faces_probes, first_failing_gate, first_failing_outbound_gate,
    first_hop_port, format_tag_reference_block, fragment_mask_settings_to_value,
    fragment_packets_mode, g9_hysteria_protocol_transport_ok, g10_hysteria_requires_tls,
    g11_shadowsocks_tcp_only, generate_client_auth, generate_client_uuid, geodata_core_problems,
    geodata_cron_fix, geodata_settings_change_summary, geodata_settings_from_section,
    geodata_settings_to_new_value, header_custom_tcp_settings_to_value,
    header_custom_udp_settings_to_value, hy2_share_obfs, inbound_fingerprint,
    inbound_has_vision_flow, inbound_summaries, inbound_tag_references, inbound_warnings,
    is_custom_mask_format, is_shell_editable_protocol, is_valid_tun_wfp_block_leak,
    join_ws_path_and_ed, log_settings_change_summary, log_settings_from_section,
    log_settings_to_new_value, loopback_routing, matrix_transport, metrics_settings_change_summary,
    metrics_settings_from_section, metrics_settings_to_new_value, migrate_legacy_udp_hop,
    migrate_legacy_xdns_settings, migrate_legacy_xmc_usernames, mkcp_legacy_settings_to_value,
    noise_mask_settings_to_value, normalized_method, observatory_settings_change_summary,
    observatory_settings_from_section, observatory_settings_to_new_value, observatory_summary,
    outbound_protocol_has_transport, outbound_protocol_uses_sockopt, outbound_shell_blocker,
    outbound_summaries, outbound_tag_references, outbound_transports_for_protocol,
    outbound_warnings, parse_fallbacks, parse_file_roots, parse_filter_settings,
    parse_finalmask_layers, parse_fragment_mask_settings, parse_header_custom_tcp_settings,
    parse_header_custom_udp_settings, parse_inbound_general, parse_inbound_protocol,
    parse_inbound_security, parse_inbound_stream, parse_mkcp_legacy_settings,
    parse_noise_mask_settings, parse_outbound_general, parse_outbound_mux, parse_outbound_settings,
    parse_outbound_stream, parse_quic_params, parse_range_values, parse_realm_settings,
    parse_realm_url, parse_reverse, parse_salamander_settings, parse_sniffing_settings,
    parse_sockopt, parse_sudoku_settings, parse_tsudoku_settings, parse_udphop_mode,
    parse_udphop_settings, parse_xdns_settings, parse_xdrive_settings, parse_xicmp_settings,
    parse_xmc_settings, policy_settings_change_summary, policy_settings_from_section,
    policy_settings_to_new_value, policy_summary, port_hop_syntax, port_is_shell_editable,
    quic_bandwidth_bytes_per_sec, quic_params_field_applies, quic_transport_of,
    range_values_from_lines, range_values_to_lines, raw_port_display, realm_ip_mode_is_known,
    realm_settings_to_value, reconcile_inbound_fallbacks, redacted_json_diff,
    redacted_json_diff_bytes, redacted_json_diff_lines, remove_confdir_file, remove_outbound,
    rename_outbound_tag, replace_inbound_raw_json, replace_outbound, replace_outbound_raw_json,
    reverse_to_value, routing_script_notes, routing_script_reference, routing_script_save_error,
    routing_settings_change_summary, routing_settings_from_section, routing_settings_to_new_value,
    routing_summary, routing_wiring_warnings, salamander_settings_to_value,
    selectable_stream_methods, server_finalmask_from_client, sniffing_is_absent_defaults,
    sockopt_field_applies, sockopt_to_value, split_ws_path_and_ed, stats_settings_change_summary,
    stats_settings_from_section, stats_settings_to_value, stats_wiring_warnings,
    sudoku_settings_to_value, supported_user_inbounds, supported_vless_user_inbounds,
    transport_security_allowed, trojan_reality_stream_settings, tsudoku_settings_to_value,
    udphop_layer_from_legacy_udp_hop, udphop_settings_to_value, unescape_packet_text,
    update_api_settings, update_burst_observatory_settings, update_dns_settings,
    update_env_settings, update_fakedns_settings, update_geodata_settings, update_inbound_client,
    update_inbound_general, update_inbound_shell, update_inbound_sniffing, update_log_settings,
    update_metrics_settings, update_observatory_settings, update_outbound_shell,
    update_policy_settings, update_routing_settings, update_stats_settings, update_user,
    update_version_settings, validate_api_settings, validate_api_settings_for_config,
    validate_burst_observatory_settings, validate_custom_mask_format, validate_dns_settings,
    validate_env_settings, validate_fakedns_settings, validate_fallbacks, validate_filter_ip_rule,
    validate_filter_settings, validate_finalmask_layer, validate_finalmask_layers,
    validate_geodata_settings, validate_kcp_settings, validate_listen_address,
    validate_log_settings, validate_metrics_settings, validate_mkcp_legacy_settings,
    validate_observatory_settings, validate_outbound_mux, validate_outbound_stream,
    validate_policy_settings, validate_port_map_target, validate_quic_params,
    validate_quic_params_for_transport, validate_realm_settings, validate_reverse,
    validate_routing_settings, validate_send_through, validate_sockopt, validate_stats_settings,
    validate_stream_quic_params, validate_sudoku_custom_table, validate_sudoku_settings,
    validate_tun_settings, validate_udphop_settings, validate_version_settings,
    validate_xdns_resolver_addr, validate_xdrive_entity, validate_xdrive_settings,
    validate_xhttp_settings, version_settings_change_summary, version_settings_from_section,
    version_settings_to_new_value, vision_active_from_inbound, vless_clients_for_inbound,
    with_warning_suffix, xdns_addr_is_doh, xdns_default_types, xdns_has_legacy_fields,
    xdns_has_string_schema, xdns_has_v26_9_30_objects, xdns_record_type_name,
    xdns_settings_to_value, xdns_tls_config_is_h3, xdns_uses_doh, xdns_uses_names_addrs,
    xdrive_is_active, xdrive_settings_to_value, xdrive_uses_h3, xhttp_extra_json,
    xicmp_settings_to_value, xmc_settings_to_value, xmc_username_is_valid,
};
pub use discovery::{DiscoveryResult, XrayDiscoveryService};
pub use geodata::{
    GeoDataDatabaseSummary, GeoDataError, GeoDataErrorKind, GeoDataManager, GeoDataResolveHints,
    GeoDataResult, GeoDataSummary, parse_asset_dir_from_environment,
};
pub use installation::{
    ConfigSource, DiscoveryErrorKind, DiscoveryState, DiscoveryWarning, InitSystemKind,
    XrayInstallation,
};
pub use installer::{
    AvailableVersions, InstallChannel, InstallerError, InstallerErrorKind, InstallerResult,
    XrayInstaller, normalize_version_tag, parse_beta_tag, parse_latest_tag, version_gt,
};
pub use logs::{
    XrayLogAvailability, XrayLogConfigView, XrayLogDestination, XrayLogEntry, XrayLogError,
    XrayLogErrorKind, XrayLogLineLimit, XrayLogResult, XrayLogSearch, XrayLogService,
    XrayLogSourceKind, XrayLogSourceSummary, XrayLogStreamEvent, log_config_view,
};
pub use manager::XrayManager;
pub use remote_cli::{
    ConfigTestTarget, DebugVars, HealthPingMeasurement, MetricsMemStats, Mldsa65KeyPair,
    ObservatoryOutboundStatus, RemoteCliError, RemoteCliErrorKind, RemoteCliResult, StatCounter,
    SysStats, VlessEncAuthKind, VlessEncOutput, VlessEncPair, X25519KeyPair,
    parse_debug_vars_stdout, parse_mldsa65_stdout, parse_stats_query_stdout,
    parse_stats_sys_stdout, parse_vlessenc_stdout, parse_x25519_stdout, run_config_test,
    run_metrics_scrape, run_mldsa65, run_vlessenc, run_x25519, run_xray_api,
};
pub use secret::SecretString;
pub use share_uri::{
    ParsedShareUri, ShareProtocol, ShareSecurity, ShareTransport, ShareUriError, ShareUriRequest,
    build_share_uri, parse_share_uri, pct_decode, pct_encode,
};
pub use validator::{ConfigValidator, DefaultConfigValidator};
pub use warp::{
    DEFAULT_WARP_OUTBOUND_TAG, WarpAdoptionOutcome, WarpConnectivityResult, WarpCredentials,
    WarpError, WarpErrorKind, WarpIntegrationState, WarpManager, WarpOutboundClassification,
    WarpOwnershipRecord, WarpProposedChange, WarpRemovalPlan, WarpResult, WarpSummary,
    outbound_value_with_tag,
};
pub use x25519_local::public_key_from_private_key;
