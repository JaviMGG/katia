//! KATIA desktop shell: setup, state, and command registration.
//!
//! Every `#[tauri::command]` function in `commands/` is registered below. Placeholders are not
//! registered: a command exists for the frontend only when it appears in `generate_handler!`.

mod commands;
mod grants;
mod integration;
mod state;

use katia_core::secrets;
use state::AppState;
use tauri::Manager;

pub fn run() -> tauri::Result<()> {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            if let Err(error) = katia_core::logging::init_logging("info") {
                eprintln!("logging: {error}");
            }
            if let Err(error) = secrets::install_default_store() {
                // Non-fatal: the app works without a secret store until one is available.
                tracing::warn!(?error, "almacén de secretos del sistema no disponible");
            }
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            let state = tauri::async_runtime::block_on(AppState::initialize(
                &data_dir.join("katia.sqlite3"),
            ))?;
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // core
            commands::get_app_info,
            commands::get_settings,
            commands::update_settings,
            commands::list_tools,
            commands::list_audit_events,
            commands::get_source_status,
            commands::pick_file,
            commands::dashboard::dashboard_summary,
            commands::history::history_list,
            // agents
            commands::agents::agents_list_roles,
            commands::agents::agents_status,
            commands::agents::agents_start_run,
            commands::agents::agents_cancel_run,
            commands::agents::agents_list_runs,
            commands::agents::agents_get_run,
            // ai
            commands::ai::ai_list_providers,
            commands::ai::ai_save_provider,
            commands::ai::ai_delete_provider,
            commands::ai::ai_set_default_provider,
            commands::ai::ai_test_provider,
            commands::ai::ai_get_policy,
            commands::ai::ai_save_policy,
            commands::ai::ai_preview_request,
            commands::ai::ai_send_message,
            commands::ai::ai_cancel_request,
            commands::ai::ai_list_usage,
            commands::ai::ai_list_conversations,
            // exposure
            commands::exposure::exposure_list_providers,
            commands::exposure::exposure_save_provider,
            commands::exposure::exposure_delete_provider,
            commands::exposure::exposure_domain_ownership_start,
            commands::exposure::exposure_prepare_check,
            commands::exposure::exposure_cancel_check,
            commands::exposure::exposure_run_check,
            commands::exposure::exposure_list_checks,
            commands::exposure::exposure_get_check,
            commands::exposure::exposure_list_alerts,
            commands::exposure::exposure_acknowledge_alert,
            // file
            commands::file::file_inspect,
            commands::file::file_list_analyses,
            commands::file::file_get_analysis,
            // incidents
            commands::incidents::incident_list_cases,
            commands::incidents::incident_create_case,
            commands::incidents::incident_get_case,
            commands::incidents::incident_update_case,
            commands::incidents::incident_add_manual_evidence,
            commands::incidents::incident_import_evidence,
            commands::incidents::incident_update_evidence,
            commands::incidents::incident_remove_evidence,
            commands::incidents::incident_add_timeline_entry,
            commands::incidents::incident_update_timeline_entry,
            commands::incidents::incident_remove_timeline_entry,
            commands::incidents::incident_add_relation,
            commands::incidents::incident_remove_relation,
            commands::incidents::incident_export,
            // integrations
            commands::integrations::integrations_list_sources,
            commands::integrations::integrations_configure_source,
            commands::integrations::integrations_set_api_key,
            commands::integrations::integrations_delete_api_key,
            commands::integrations::integrations_test_source,
            commands::integrations::integrations_list_local_feeds,
            commands::integrations::integrations_import_local_feed,
            commands::integrations::integrations_delete_local_feed,
            // link
            commands::link::link_inspect,
            commands::link::link_qr_read,
            commands::link::link_history,
            // malware
            commands::malware::malware_analyze,
            commands::malware::malware_list_analyses,
            commands::malware::malware_get_analysis,
            commands::malware::malware_compare,
            commands::malware::malware_related,
            commands::malware::yara_engine_status,
            commands::malware::yara_import_rules,
            commands::malware::yara_list_rules,
            commands::malware::yara_update_rule,
            commands::malware::yara_delete_rule,
            // phishing
            commands::phishing::analyze_phishing_text,
            commands::phishing::analyze_phishing_file,
            commands::phishing::list_phishing_history,
            commands::phishing::get_phishing_analysis,
            // privacy
            commands::privacy::privacy_analyze,
            commands::privacy::privacy_export_clean,
            commands::privacy::privacy_list_analyses,
            commands::privacy::privacy_get_analysis,
            // threat intelligence
            commands::threat::threat_classify,
            commands::threat::threat_lookup,
            commands::threat::threat_recent_lookups,
            commands::threat::threat_get_indicator,
            commands::threat::threat_set_classification,
            commands::threat::threat_add_note,
            commands::threat::threat_delete_note,
            commands::threat::threat_add_relation,
            commands::threat::threat_delete_relation,
            commands::threat::threat_export_result,
            commands::threat::threat_export_indicator,
            // vulnerability
            commands::vuln::vuln_scan_file,
            commands::vuln::vuln_list_scans,
            commands::vuln::vuln_get_scan,
            commands::vuln::vuln_compare_scans,
            commands::vuln::vuln_scan_markdown,
            // web audit
            commands::web::web_list_authorized_domains,
            commands::web::web_authorize_domain,
            commands::web::web_revoke_domain,
            commands::web::web_run_audit,
            commands::web::web_list_audits,
            commands::web::web_get_audit,
        ])
        .run(tauri::generate_context!())
}
