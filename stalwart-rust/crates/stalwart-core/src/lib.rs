pub mod anon_tools;
pub mod browser;
pub mod cve_db;
pub mod error;
pub mod gamemode;
pub mod media;
pub mod muxer;
pub mod ollama;
pub mod privacy;
pub mod process;
pub mod search;
pub mod setup;
pub mod state_store;
pub mod telemetry;
pub mod tripwire;
pub mod updater;
pub mod usenet;
pub mod weather;
pub mod workspace;

pub use anon_tools::{
    anon_ct_subdomains, anon_dns_lookup, anon_onion_probe, anon_rdap_lookup, i2p_fetch, ipfs_fetch,
};
pub use usenet::{
    usenet_provider_presets, UsenetConfig, UsenetConfigPublic, UsenetConfigUpdate, UsenetManager,
};

pub use browser::{AgentCursor, BrowserActionReq, BrowserController, BrowserElement, BrowserState};
pub use cve_db::{
    CveDatabase, CveRecord, CveSearchResponse, CveStats, CveSyncResult, CVE_SYNC_INTERVAL_SECS,
};
pub use error::CoreError;
pub use gamemode::{GameModeManager, GameModeState};
pub use media::{
    build_media_workspace_patch, download_media_batch, extract_media_from_bing_images_html,
    extract_media_from_page_html, harvest_media, organize_media_dir, prepare_vision_inspection,
    read_image_dimensions, sniff_media_kind_and_ext, MediaCandidate, MediaDownloadReport,
    MediaHarvestReport, MediaItem, VisionFrameItem, VisionFrameReport,
};
pub use muxer::{
    MuxActionReq, MuxLaneConfig, MuxLaneSummary, MuxOpenReq, MuxStatus, NetworkMuxer, VpnInterface,
};
pub use ollama::{
    ChatMessage, ChatOptions, DetailedModel, OllamaClient, OllamaRunningModel, OllamaTag, StreamChunk,
    DEFAULT_NUM_CTX, DEFAULT_OLLAMA_URL, MIN_NUM_CTX, STALWART_FAST_MODEL, STALWART_HEAVY_MODEL,
};
pub use privacy::{
    is_blocked_clearnet_shell_cmd, is_clandestine_intent, ActiveTransport, PrivacyConfig,
    PrivacyManager, PrivacyStatus, ProtonVpnStatus,
};
pub use process::{
    configure_hidden_std, configure_hidden_tokio, detect_pwsh_path, preferred_powershell_exe,
    run_hidden_command, CREATE_NO_WINDOW,
};
pub use search::{classify_research_intent, ResearchIntent, SearchEngine, SearchHit, SearchReport};
pub use setup::{
    check_env_configured, detect_gpu_tier, detect_ollama_path, detect_webview2,
    gather_setup_status, recommend_models_for_vram, run_setup, ModelRecommendation,
    SetupComponentStatus, SetupLiveProgress, SetupRunReport, SetupStatus,
};
pub use state_store::{
    compute_onboarding_status, CorsetAutomation, CorsetJob, CorsetOperatorProfile,
    CorsetPersistedState, OnboardingChecklistItem, OnboardingStatus, StateStore,
};
pub use telemetry::{
    CpuTelemetry, GpuTelemetry, HandoffEvent, NpuTelemetry, TelemetryCollector, TelemetrySnapshot,
};
pub use tripwire::{inspect_stream_chunk, PoisonHit};
pub use updater::{
    compare_versions, copy_dir_recursive, detect_installed_version, extract_zip_archive,
    fetch_latest_manifest, launch_standalone_updater, maybe_run_apply_update, parse_manifest,
    parse_sha256sums_for_asset, pick_preferred_asset, sha256_file, verify_staged_asset,
    ReleaseAssetInfo, ReleaseManifestInfo, UpdaterManager, UpdaterSettings, UpdaterStatus,
    DEFAULT_UPDATE_FEED_URL, GITHUB_LATEST_API_URL, STALWART_VERSION,
};
pub use weather::{
    beaconfix_data_dir, detect_auto_geo, geocode_place_name, map_wmo_code, offline_fallback_weather,
    parse_auto_geo_json, read_beaconfix_snapshot, AutoGeoFix, BeaconFixLocation, WeatherService,
    WeatherSnapshot,
};
pub use workspace::{
    build_workspace_tree, classify_viewer_and_mime, delete_managed_skill, detect_file_lang,
    discover_skills, discover_workspaces, expand_user, import_external_skills,
    invalidate_git_status_cache, list_git_branches, preload_workspace_files, read_rich_file_sync,
    read_skill_markdown, read_workspace_file_sync, resolve_safe_path, resolve_viewable_path,
    save_managed_skill, scan_workspace_problems, write_workspace_file_sync, CorsetFileEntry,
    CorsetProblem, CorsetSkill, CorsetTreeGroup, CorsetTreeItem, CorsetWorkspace,
    SkillImportReport,
};
