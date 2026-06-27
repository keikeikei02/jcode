use anyhow::Result;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

use crate::cli::provider_init::{self, ProviderChoice};

const AUTH_DOCTOR_VALIDATION_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Serialize)]
struct AuthStatusProviderReport {
    id: String,
    display_name: String,
    status: String,
    method: String,
    health: String,
    credential_source: String,
    expiry_confidence: String,
    refresh_support: String,
    validation_method: String,
    last_refresh: Option<String>,
    validation: Option<String>,
    auth_kind: String,
    recommended: bool,
}

#[derive(Debug, Serialize)]
struct AuthStatusReport {
    any_available: bool,
    providers: Vec<AuthStatusProviderReport>,
}

#[derive(Debug, Serialize)]
struct AuthDoctorProviderReport {
    id: String,
    display_name: String,
    auth_kind: String,
    recommended: bool,
    status: String,
    method: String,
    health: String,
    credential_source: String,
    credential_source_detail: String,
    expiry_confidence: String,
    refresh_support: String,
    validation_method: String,
    last_refresh: Option<String>,
    last_refresh_detail: Option<AuthDoctorRefreshDetail>,
    validation: Option<String>,
    validation_detail: Option<AuthDoctorValidationDetail>,
    validation_result: Option<String>,
    diagnostics: Vec<String>,
    needs_attention: bool,
    recommended_actions: Vec<String>,
}

#[derive(Debug, Serialize)]
struct AuthDoctorRefreshDetail {
    last_attempt_ms: i64,
    last_success_ms: Option<i64>,
    last_error: Option<String>,
}

#[derive(Debug, Serialize)]
struct AuthDoctorValidationDetail {
    checked_at_ms: i64,
    success: bool,
    provider_smoke_ok: Option<bool>,
    tool_smoke_ok: Option<bool>,
    stale: bool,
    summary: String,
}

#[derive(Debug, Serialize)]
struct AuthDoctorReport {
    checked_provider: Option<String>,
    validate: bool,
    any_issue: bool,
    providers: Vec<AuthDoctorProviderReport>,
}

#[derive(Debug, Serialize)]
pub(super) struct ProviderListEntry {
    pub(super) id: String,
    pub(super) display_name: String,
    pub(super) auth_kind: Option<String>,
    pub(super) recommended: bool,
    pub(super) aliases: Vec<String>,
    pub(super) detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProviderListReport {
    providers: Vec<ProviderListEntry>,
}

#[derive(Debug, Serialize)]
struct ProviderCurrentReport {
    requested_provider: String,
    requested_model: Option<String>,
    resolved_provider: String,
    selected_model: String,
}

#[derive(Debug, Serialize)]
pub(super) struct VersionReport {
    pub(super) version: String,
    pub(super) semver: String,
    pub(super) base_semver: String,
    pub(super) update_semver: String,
    pub(super) git_hash: String,
    pub(super) git_tag: String,
    pub(super) build_time: String,
    pub(super) git_date: String,
    pub(super) release_build: bool,
}

#[derive(Debug, Serialize)]
struct UsageLimitReport {
    name: String,
    usage_percent: f32,
    resets_at: Option<String>,
    reset_in: Option<String>,
}

#[derive(Debug, Serialize)]
struct UsageProviderReport {
    provider_name: String,
    limits: Vec<UsageLimitReport>,
    extra_info: Vec<(String, String)>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct UsageReport {
    providers: Vec<UsageProviderReport>,
}

#[derive(Debug, Serialize)]
struct StatusInvocationReport {
    requested_provider: String,
    requested_model: Option<String>,
    provider_profile: Option<String>,
    tool_profile: Option<String>,
    tools_allowlist: Option<String>,
    disabled_tools: Option<String>,
    disable_base_tools: bool,
}

#[derive(Debug, Serialize)]
struct StatusForkPolicyReport {
    anthropic_oauth_enabled: bool,
    anthropic_api_key_provider: String,
    disabled_anthropic_oauth_aliases: Vec<String>,
    policy_doc: String,
}

#[derive(Debug, Serialize)]
struct StatusContextFileReport {
    kind: String,
    scope: String,
    label: String,
    path: String,
    loaded: bool,
    chars: Option<usize>,
    content_hash: Option<String>,
    cache_key: Option<String>,
    precedence: usize,
}

#[derive(Debug, Serialize)]
struct StatusContextReport {
    working_dir: String,
    files: Vec<StatusContextFileReport>,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StatusExtensionRootReport {
    scope: String,
    path: String,
    exists: bool,
}

#[derive(Debug, Serialize)]
struct StatusExtensionEntryReport {
    id: Option<String>,
    name: Option<String>,
    version: Option<String>,
    source: String,
    status: String,
    manifest_path: String,
    failure: Option<String>,
    tools: Vec<String>,
    slash_commands: Vec<String>,
    hooks: Vec<String>,
    permissions: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StatusExtensionsReport {
    roots: Vec<StatusExtensionRootReport>,
    disabled_ids: Vec<String>,
    entries: Vec<StatusExtensionEntryReport>,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StatusAdvisorReport {
    manual_command: String,
    backend: String,
    read_only: bool,
    auto_enabled_default: bool,
    model_override: Option<String>,
    output_schema: Vec<String>,
    forbidden_actions: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StatusReport {
    schema_version: String,
    version: VersionReport,
    cwd: String,
    invocation: StatusInvocationReport,
    context: StatusContextReport,
    extensions: StatusExtensionsReport,
    advisor: StatusAdvisorReport,
    auth: AuthStatusReport,
    fork_policy: StatusForkPolicyReport,
}

pub(super) fn run_auth_status_command(emit_json: bool) -> Result<()> {
    let report = build_auth_status_report();
    if emit_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for provider in report.providers {
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                provider.id,
                provider.status,
                provider.auth_kind,
                provider.method,
                provider.health,
                provider.validation.as_deref().unwrap_or("not validated")
            );
        }
    }

    Ok(())
}

fn build_auth_status_report() -> AuthStatusReport {
    build_auth_status_report_from_status(crate::auth::AuthStatus::check())
}

fn build_fast_auth_status_report() -> AuthStatusReport {
    build_auth_status_report_from_status(crate::auth::AuthStatus::check_fast())
}

fn build_auth_status_report_from_status(status: crate::auth::AuthStatus) -> AuthStatusReport {
    let validation = crate::auth::validation::load_all();
    let providers = crate::provider_catalog::auth_status_login_providers();
    let reports = providers
        .into_iter()
        .map(|provider| {
            let assessment = status.assessment_for_provider(provider);
            AuthStatusProviderReport {
                id: provider.id.to_string(),
                display_name: provider.display_name.to_string(),
                status: auth_state_label(assessment.state).to_string(),
                method: assessment.method_detail.clone(),
                health: assessment.health_summary(),
                credential_source: assessment.credential_source.label().to_string(),
                expiry_confidence: assessment.expiry_confidence.label().to_string(),
                refresh_support: assessment.refresh_support.label().to_string(),
                validation_method: assessment.validation_method.label().to_string(),
                last_refresh: assessment
                    .last_refresh
                    .as_ref()
                    .map(crate::auth::refresh_state::format_record_label),
                validation: validation
                    .get(provider.id)
                    .map(crate::auth::validation::format_record_label),
                auth_kind: provider.auth_kind.label().to_string(),
                recommended: provider.recommended,
            }
        })
        .collect::<Vec<_>>();

    AuthStatusReport {
        any_available: status.has_any_available(),
        providers: reports,
    }
}

pub(super) fn run_status_command(
    provider: &ProviderChoice,
    model: Option<&str>,
    emit_json: bool,
) -> Result<()> {
    let report = build_status_report(provider, model);

    if emit_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("version\t{}", report.version.version);
        println!("cwd\t{}", report.cwd);
        println!("provider\t{}", report.invocation.requested_provider);
        if let Some(model) = report.invocation.requested_model.as_deref() {
            println!("model\t{}", model);
        }
        if let Some(profile) = report.invocation.provider_profile.as_deref() {
            println!("provider_profile\t{}", profile);
        }
        println!(
            "anthropic_oauth_enabled\t{}",
            report.fork_policy.anthropic_oauth_enabled
        );
        println!("auth_any_available\t{}", report.auth.any_available);
    }

    Ok(())
}

fn build_status_report(provider: &ProviderChoice, model: Option<&str>) -> StatusReport {
    let working_dir = std::env::current_dir().ok();
    build_status_report_for_working_dir(provider, model, working_dir.as_deref())
}

fn build_status_report_for_working_dir(
    provider: &ProviderChoice,
    model: Option<&str>,
    working_dir: Option<&Path>,
) -> StatusReport {
    StatusReport {
        schema_version: "0.1.0".to_string(),
        version: build_version_report(),
        cwd: working_dir
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        invocation: StatusInvocationReport {
            requested_provider: provider.as_arg_value().to_string(),
            requested_model: model.map(str::to_string),
            provider_profile: env_nonempty("JCODE_PROVIDER_PROFILE_NAME"),
            tool_profile: env_nonempty("JCODE_TOOL_PROFILE"),
            tools_allowlist: env_nonempty("JCODE_TOOLS"),
            disabled_tools: env_nonempty("JCODE_DISABLED_TOOLS"),
            disable_base_tools: env_truthy("JCODE_DISABLE_BASE_TOOLS"),
        },
        context: build_status_context_report(working_dir),
        extensions: build_status_extensions_report(working_dir),
        advisor: build_status_advisor_report(),
        auth: build_fast_auth_status_report(),
        fork_policy: StatusForkPolicyReport {
            anthropic_oauth_enabled: false,
            anthropic_api_key_provider: "anthropic-api".to_string(),
            disabled_anthropic_oauth_aliases: vec![
                "claude-oauth".to_string(),
                "anthropic-oauth".to_string(),
                "claude-oauth:<model>".to_string(),
            ],
            policy_doc: "docs/JCODE_FORK_POLICY.md".to_string(),
        },
    }
}

fn build_status_advisor_report() -> StatusAdvisorReport {
    let cfg = crate::config::config();
    StatusAdvisorReport {
        manual_command: "/advisor".to_string(),
        backend: "one_shot_review_session".to_string(),
        read_only: true,
        auto_enabled_default: cfg.autoreview.enabled,
        model_override: cfg.autoreview.model.clone(),
        output_schema: vec![
            "severity".to_string(),
            "finding".to_string(),
            "evidence".to_string(),
            "suggested_next_action".to_string(),
        ],
        forbidden_actions: vec![
            "edit".to_string(),
            "write".to_string(),
            "multiedit".to_string(),
            "patch".to_string(),
            "apply_patch".to_string(),
            "dispatch".to_string(),
            "continue_implementation".to_string(),
        ],
    }
}

fn build_status_extensions_report(working_dir: Option<&Path>) -> StatusExtensionsReport {
    let discovery = crate::extension::discover_extensions(working_dir);
    StatusExtensionsReport {
        roots: discovery
            .roots
            .into_iter()
            .map(|root| StatusExtensionRootReport {
                scope: root.scope,
                path: root.path.display().to_string(),
                exists: root.exists,
            })
            .collect(),
        disabled_ids: discovery.disabled_ids,
        entries: discovery
            .entries
            .into_iter()
            .map(|entry| StatusExtensionEntryReport {
                id: entry.id,
                name: entry.name,
                version: entry.version,
                source: entry.source,
                status: entry.status,
                manifest_path: entry.manifest_path.display().to_string(),
                failure: entry.failure,
                tools: entry.tools,
                slash_commands: entry.slash_commands,
                hooks: entry.hooks,
                permissions: entry.permissions,
            })
            .collect(),
        warnings: discovery.warnings,
    }
}

fn build_status_context_report(working_dir: Option<&Path>) -> StatusContextReport {
    let files: Vec<StatusContextFileReport> =
        crate::prompt::discover_context_files_from_dir(working_dir)
            .into_iter()
            .map(|file| StatusContextFileReport {
                kind: file.kind,
                scope: file.scope,
                label: file.label,
                path: file.path.display().to_string(),
                loaded: file.loaded,
                chars: file.chars,
                content_hash: file.content_hash,
                cache_key: file.cache_key,
                precedence: file.precedence,
            })
            .collect();

    let mut warnings = Vec::new();
    let project_instruction_count = files
        .iter()
        .filter(|file| file.loaded && file.kind == "project_instructions")
        .count();
    if project_instruction_count > 1 {
        warnings.push("multiple_project_instruction_files_loaded".to_string());
    }

    StatusContextReport {
        working_dir: working_dir
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        files,
        warnings,
    }
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn env_truthy(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .map(|value| {
            let value = value.trim();
            !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
        })
        .unwrap_or(false)
}

pub(super) async fn run_auth_doctor_command(
    provider_arg: Option<&str>,
    validate: bool,
    emit_json: bool,
) -> Result<()> {
    let report = build_auth_doctor_report(provider_arg, validate).await?;

    if emit_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    for (index, provider) in report.providers.iter().enumerate() {
        if index > 0 {
            println!();
        }
        println!("{} ({})", provider.display_name, provider.id);
        println!("auth_kind: {}", provider.auth_kind);
        println!("status: {}", provider.status);
        println!("method: {}", provider.method);
        println!("health: {}", provider.health);
        println!(
            "credential_source: {} ({})",
            provider.credential_source, provider.credential_source_detail
        );
        println!("expiry: {}", provider.expiry_confidence);
        println!("refresh: {}", provider.refresh_support);
        println!("validation_method: {}", provider.validation_method);
        println!(
            "last_refresh: {}",
            provider.last_refresh.as_deref().unwrap_or("not recorded")
        );
        println!(
            "validation: {}",
            provider.validation.as_deref().unwrap_or("not validated")
        );
        if let Some(validation_result) = provider.validation_result.as_deref() {
            println!("validation_run: {}", validation_result);
        }
        println!("needs_attention: {}", provider.needs_attention);
        if !provider.diagnostics.is_empty() {
            println!("diagnostics:");
            for diagnostic in &provider.diagnostics {
                println!("- {}", diagnostic);
            }
        }
        if !provider.recommended_actions.is_empty() {
            println!("next_steps:");
            for action in &provider.recommended_actions {
                println!("- {}", action);
            }
        }
    }

    Ok(())
}

async fn build_auth_doctor_report(
    provider_arg: Option<&str>,
    validate: bool,
) -> Result<AuthDoctorReport> {
    let mut status = crate::auth::AuthStatus::check();
    let providers = select_auth_doctor_providers(provider_arg, &status)?;
    let mut reports = Vec::new();

    for provider in providers {
        let pre_validation_assessment = status.assessment_for_provider(provider);
        let validation_result = if validate && pre_validation_assessment.is_configured() {
            Some(run_auth_doctor_validation(provider).await)
        } else {
            None
        };
        if validation_result.is_some() {
            crate::auth::AuthStatus::invalidate_cache();
            status = crate::auth::AuthStatus::check();
        }
        let assessment = status.assessment_for_provider(provider);
        let validation = assessment
            .last_validation
            .as_ref()
            .map(crate::auth::validation::format_record_label);
        let validation_detail = assessment
            .last_validation
            .as_ref()
            .map(auth_doctor_validation_detail);
        let last_refresh = assessment
            .last_refresh
            .as_ref()
            .map(crate::auth::refresh_state::format_record_label);
        let last_refresh_detail =
            assessment
                .last_refresh
                .as_ref()
                .map(|record| AuthDoctorRefreshDetail {
                    last_attempt_ms: record.last_attempt_ms,
                    last_success_ms: record.last_success_ms,
                    last_error: record.last_error.clone(),
                });
        let recommended_actions = crate::auth::doctor::recommended_actions(
            provider,
            &assessment,
            validation_result.as_deref(),
        );
        let diagnostics =
            crate::auth::doctor::diagnostics(provider, &assessment, validation_result.as_deref());
        let method = assessment.method_detail.clone();
        let health = assessment.health_summary();
        let needs_attention =
            crate::auth::doctor::needs_attention(&assessment, validation_result.as_deref());

        reports.push(AuthDoctorProviderReport {
            id: provider.id.to_string(),
            display_name: provider.display_name.to_string(),
            auth_kind: provider.auth_kind.label().to_string(),
            recommended: provider.recommended,
            status: auth_state_label(assessment.state).to_string(),
            method,
            health,
            credential_source: assessment.credential_source.label().to_string(),
            credential_source_detail: assessment.credential_source_detail.clone(),
            expiry_confidence: assessment.expiry_confidence.label().to_string(),
            refresh_support: assessment.refresh_support.label().to_string(),
            validation_method: assessment.validation_method.label().to_string(),
            last_refresh,
            last_refresh_detail,
            validation,
            validation_detail,
            validation_result,
            diagnostics,
            needs_attention,
            recommended_actions,
        });
    }

    Ok(AuthDoctorReport {
        checked_provider: provider_arg.map(str::to_string),
        validate,
        any_issue: reports.iter().any(|provider| provider.needs_attention),
        providers: reports,
    })
}

async fn run_auth_doctor_validation(
    provider: crate::provider_catalog::LoginProviderDescriptor,
) -> String {
    match tokio::time::timeout(
        Duration::from_secs(AUTH_DOCTOR_VALIDATION_TIMEOUT_SECS),
        super::super::auth_test::run_post_login_validation_quiet(provider),
    )
    .await
    {
        Ok(Ok(())) => "validation passed".to_string(),
        Ok(Err(err)) => err.to_string(),
        Err(_) => format!(
            "validation timed out after {}s; run `jcode auth-test --provider {}` for detailed output",
            AUTH_DOCTOR_VALIDATION_TIMEOUT_SECS, provider.id
        ),
    }
}

fn auth_doctor_validation_detail(
    record: &crate::auth::validation::ProviderValidationRecord,
) -> AuthDoctorValidationDetail {
    AuthDoctorValidationDetail {
        checked_at_ms: record.checked_at_ms,
        success: record.success,
        provider_smoke_ok: record.provider_smoke_ok,
        tool_smoke_ok: record.tool_smoke_ok,
        stale: crate::auth::doctor::validation_is_stale(record.checked_at_ms),
        summary: record.summary.clone(),
    }
}

pub(super) fn run_provider_list_command(emit_json: bool) -> Result<()> {
    let providers = list_cli_providers();

    if emit_json {
        let report = ProviderListReport { providers };
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for provider in providers {
            if let Some(detail) = provider.detail.as_deref() {
                println!("{}\t{}\t{}", provider.id, provider.display_name, detail);
            } else {
                println!("{}\t{}", provider.id, provider.display_name);
            }
        }
    }

    Ok(())
}

pub(super) async fn run_provider_current_command(
    choice: &ProviderChoice,
    model: Option<&str>,
    emit_json: bool,
) -> Result<()> {
    let provider = provider_init::init_provider_quiet(choice, model).await?;
    let report = ProviderCurrentReport {
        requested_provider: choice.as_arg_value().to_string(),
        requested_model: model.map(str::to_string),
        resolved_provider: crate::provider_catalog::runtime_provider_display_name(provider.name()),
        selected_model: provider.model(),
    };

    if emit_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("requested_provider\t{}", report.requested_provider);
        if let Some(requested_model) = report.requested_model.as_deref() {
            println!("requested_model\t{}", requested_model);
        }
        println!("resolved_provider\t{}", report.resolved_provider);
        println!("selected_model\t{}", report.selected_model);
    }

    Ok(())
}

pub(super) fn run_version_command(emit_json: bool) -> Result<()> {
    let report = build_version_report();

    if emit_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("version\t{}", report.version);
        println!("semver\t{}", report.semver);
        println!("base_semver\t{}", report.base_semver);
        println!("update_semver\t{}", report.update_semver);
        println!("git_hash\t{}", report.git_hash);
        println!("git_tag\t{}", report.git_tag);
        println!("build_time\t{}", report.build_time);
        println!("git_date\t{}", report.git_date);
        println!("release_build\t{}", report.release_build);
    }

    Ok(())
}

fn build_version_report() -> VersionReport {
    VersionReport {
        version: jcode_build_meta::VERSION.to_string(),
        semver: jcode_build_meta::SEMVER.to_string(),
        base_semver: jcode_build_meta::BASE_SEMVER.to_string(),
        update_semver: jcode_build_meta::UPDATE_SEMVER.to_string(),
        git_hash: jcode_build_meta::GIT_HASH.to_string(),
        git_tag: jcode_build_meta::GIT_TAG.to_string(),
        build_time: crate::build::current_binary_build_time_string()
            .unwrap_or_else(|| "unknown".to_string()),
        git_date: jcode_build_meta::GIT_DATE.to_string(),
        release_build: jcode_build_meta::is_release_build(),
    }
}

pub(super) async fn run_usage_command(emit_json: bool) -> Result<()> {
    let providers = crate::usage::fetch_all_provider_usage().await;

    let report = UsageReport {
        providers: providers.iter().map(usage_provider_report).collect(),
    };

    if emit_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if report.providers.is_empty() {
        println!("No connected providers");
        println!();
        println!("Next steps:");
        println!("- Use `jcode login --provider claude` to connect Claude OAuth.");
        println!("- Use `jcode login --provider openai` to connect ChatGPT / Codex OAuth.");
        return Ok(());
    }

    for (idx, provider) in report.providers.iter().enumerate() {
        if idx > 0 {
            println!();
        }

        println!("{}", provider.provider_name);
        println!("{}", "-".repeat(provider.provider_name.chars().count()));

        if let Some(error) = &provider.error {
            println!("error: {}", error);
            continue;
        }

        if provider.limits.is_empty() && provider.extra_info.is_empty() {
            println!("No usage data available.");
            continue;
        }

        for limit in &provider.limits {
            match limit.reset_in.as_deref() {
                Some(reset_in) => println!(
                    "{}: {} (resets in {})",
                    limit.name,
                    crate::usage::format_usage_bar(limit.usage_percent, 15),
                    reset_in
                ),
                None => println!(
                    "{}: {}",
                    limit.name,
                    crate::usage::format_usage_bar(limit.usage_percent, 15)
                ),
            }
        }

        if !provider.extra_info.is_empty() {
            if !provider.limits.is_empty() {
                println!();
            }
            for (key, value) in &provider.extra_info {
                println!("{}: {}", key, value);
            }
        }
    }

    Ok(())
}

fn select_auth_doctor_providers(
    provider_arg: Option<&str>,
    status: &crate::auth::AuthStatus,
) -> Result<Vec<crate::provider_catalog::LoginProviderDescriptor>> {
    if let Some(provider_arg) = provider_arg {
        let provider =
            crate::provider_catalog::resolve_login_provider(provider_arg).ok_or_else(|| {
                anyhow::anyhow!(
                    "Unknown provider '{}'. Use `jcode provider list` to see valid provider ids.",
                    provider_arg
                )
            })?;
        return Ok(vec![provider]);
    }

    let configured = crate::provider_catalog::auth_status_login_providers()
        .into_iter()
        .filter(|provider| status.assessment_for_provider(*provider).is_configured())
        .collect::<Vec<_>>();
    if configured.is_empty() {
        Ok(crate::provider_catalog::auth_status_login_providers().to_vec())
    } else {
        Ok(configured)
    }
}

fn usage_provider_report(provider: &crate::usage::ProviderUsage) -> UsageProviderReport {
    UsageProviderReport {
        provider_name: provider.provider_name.clone(),
        limits: provider
            .limits
            .iter()
            .map(|limit| UsageLimitReport {
                name: limit.name.clone(),
                usage_percent: limit.usage_percent,
                resets_at: limit.resets_at.clone(),
                reset_in: limit
                    .resets_at
                    .as_deref()
                    .map(crate::usage::format_reset_time),
            })
            .collect(),
        extra_info: provider.extra_info.clone(),
        error: provider.error.clone(),
    }
}

pub(super) fn list_cli_providers() -> Vec<ProviderListEntry> {
    let choices = [
        ProviderChoice::Jcode,
        ProviderChoice::Claude,
        ProviderChoice::Openai,
        ProviderChoice::Openrouter,
        ProviderChoice::Azure,
        ProviderChoice::Opencode,
        ProviderChoice::OpencodeGo,
        ProviderChoice::Zai,
        ProviderChoice::Kimi,
        ProviderChoice::Groq,
        ProviderChoice::Mistral,
        ProviderChoice::Perplexity,
        ProviderChoice::TogetherAi,
        ProviderChoice::Deepinfra,
        ProviderChoice::Xai,
        ProviderChoice::Chutes,
        ProviderChoice::Cerebras,
        ProviderChoice::AlibabaCodingPlan,
        ProviderChoice::OpenaiCompatible,
        ProviderChoice::Cursor,
        ProviderChoice::Copilot,
        ProviderChoice::Gemini,
        ProviderChoice::Antigravity,
        ProviderChoice::Google,
        ProviderChoice::Auto,
    ];

    choices
        .into_iter()
        .map(|choice| {
            if let Some(provider) = provider_init::login_provider_for_choice(&choice) {
                ProviderListEntry {
                    id: choice.as_arg_value().to_string(),
                    display_name: provider.display_name.to_string(),
                    auth_kind: Some(provider.auth_kind.label().to_string()),
                    recommended: provider.recommended,
                    aliases: provider
                        .aliases
                        .iter()
                        .map(|alias| (*alias).to_string())
                        .collect(),
                    detail: Some(provider.menu_detail.to_string()),
                }
            } else {
                ProviderListEntry {
                    id: choice.as_arg_value().to_string(),
                    display_name: "Auto-detect".to_string(),
                    auth_kind: None,
                    recommended: false,
                    aliases: Vec::new(),
                    detail: Some("Use the best configured provider automatically".to_string()),
                }
            }
        })
        .collect()
}

fn auth_state_label(state: crate::auth::AuthState) -> &'static str {
    match state {
        crate::auth::AuthState::Available => "available",
        crate::auth::AuthState::Expired => "expired",
        crate::auth::AuthState::NotConfigured => "not_configured",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider_status<'a>(
        report: &'a AuthStatusReport,
        provider_id: &str,
    ) -> &'a AuthStatusProviderReport {
        report
            .providers
            .iter()
            .find(|provider| provider.id == provider_id)
            .unwrap_or_else(|| panic!("missing auth status provider `{}`", provider_id))
    }

    fn provider_doctor<'a>(
        report: &'a AuthDoctorReport,
        provider_id: &str,
    ) -> &'a AuthDoctorProviderReport {
        report
            .providers
            .iter()
            .find(|provider| provider.id == provider_id)
            .unwrap_or_else(|| panic!("missing auth doctor provider `{}`", provider_id))
    }

    #[tokio::test]
    async fn cli_auth_status_doctor_and_login_lifecycle_uses_fresh_sandbox() {
        let sandbox = crate::auth::test_sandbox::AuthTestSandbox::new().expect("sandbox");
        let provider = crate::provider_catalog::CEREBRAS_LOGIN_PROVIDER;
        let profile = crate::provider_catalog::CEREBRAS_PROFILE;
        let resolved = crate::provider_catalog::resolve_openai_compatible_profile(profile);
        let env_file = sandbox.env_file_path(&resolved.env_file);

        assert!(
            !env_file.exists(),
            "fresh CLI sandbox should start without {}",
            env_file.display()
        );
        crate::auth::AuthStatus::invalidate_cache();

        let before_status = build_auth_status_report();
        let before_cerebras = provider_status(&before_status, provider.id);
        assert_eq!(before_cerebras.status, "not_configured");
        assert_eq!(before_cerebras.auth_kind, "API key");
        assert_eq!(before_cerebras.credential_source, "none");
        assert_eq!(before_cerebras.method, "not configured");

        let before_doctor = build_auth_doctor_report(Some(provider.id), false)
            .await
            .expect("doctor before login");
        assert_eq!(before_doctor.checked_provider.as_deref(), Some(provider.id));
        assert!(before_doctor.any_issue);
        let before_doctor_provider = provider_doctor(&before_doctor, provider.id);
        assert_eq!(before_doctor_provider.status, "not_configured");
        assert!(before_doctor_provider.needs_attention);
        assert!(before_doctor_provider.diagnostics.iter().any(|line| {
            line == &format!("{} is not configured for jcode yet.", provider.display_name)
        }));
        assert!(
            before_doctor_provider
                .recommended_actions
                .iter()
                .any(|line| {
                    line == &format!("Connect it: jcode login --provider {}", provider.id)
                })
        );

        crate::cli::login::run_login(
            &crate::cli::provider_init::ProviderChoice::Cerebras,
            None,
            crate::cli::login::LoginOptions {
                no_validate: true,
                openai_compatible_api_key: Some("test-cerebras-cli-key".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("CLI login should save Cerebras key in sandbox");

        assert!(
            env_file.exists(),
            "CLI login should create provider env file"
        );
        assert_eq!(
            crate::provider_catalog::load_api_key_from_env_or_config(
                &resolved.api_key_env,
                &resolved.env_file,
            )
            .as_deref(),
            Some("test-cerebras-cli-key")
        );
        crate::env::remove_var(&resolved.api_key_env);
        crate::auth::AuthStatus::invalidate_cache();

        let after_status = build_auth_status_report();
        let after_cerebras = provider_status(&after_status, provider.id);
        assert!(after_status.any_available);
        assert_eq!(after_cerebras.status, "available");
        assert_eq!(after_cerebras.auth_kind, "API key");
        assert_eq!(after_cerebras.credential_source, "app config file");
        assert!(after_cerebras.method.contains(&resolved.api_key_env));
        assert!(
            after_cerebras.health.contains(&resolved.env_file),
            "status should show the sandbox env-file-backed source detail: {:?}",
            after_cerebras
        );

        let after_doctor = build_auth_doctor_report(Some(provider.id), false)
            .await
            .expect("doctor after login");
        assert_eq!(after_doctor.checked_provider.as_deref(), Some(provider.id));
        let after_doctor_provider = provider_doctor(&after_doctor, provider.id);
        assert_eq!(after_doctor_provider.status, "available");
        assert_eq!(after_doctor_provider.credential_source, "app config file");
        assert!(after_doctor_provider.needs_attention);
        assert!(
            after_doctor_provider
                .diagnostics
                .iter()
                .any(|line| { line == "No runtime validation has been recorded." })
        );
        assert!(
            after_doctor_provider
                .recommended_actions
                .iter()
                .any(|line| {
                    line == &format!(
                        "Run runtime verification: jcode auth-test --provider {}",
                        provider.id
                    )
                })
        );
        assert!(
            after_doctor_provider
                .recommended_actions
                .iter()
                .any(|line| { line == "Review current state: jcode auth status --json" })
        );
    }

    #[test]
    fn status_report_includes_invocation_auth_and_fork_policy() {
        let _sandbox = crate::auth::test_sandbox::AuthTestSandbox::new().expect("sandbox");
        crate::auth::AuthStatus::invalidate_cache();

        let report = build_status_report(&ProviderChoice::AnthropicApi, Some("claude-test"));

        assert_eq!(report.schema_version, "0.1.0");
        assert_eq!(report.invocation.requested_provider, "anthropic-api");
        assert_eq!(
            report.invocation.requested_model.as_deref(),
            Some("claude-test")
        );
        assert!(!report.fork_policy.anthropic_oauth_enabled);
        assert!(
            report
                .fork_policy
                .disabled_anthropic_oauth_aliases
                .iter()
                .any(|alias| alias == "claude-oauth")
        );
        assert!(
            report
                .auth
                .providers
                .iter()
                .any(|provider| provider.id == "anthropic-api")
        );
    }

    #[test]
    fn status_report_includes_context_files_hashes_and_conflict_warnings() {
        let _guard = crate::storage::lock_test_env();
        let prev_home = std::env::var_os("JCODE_HOME");
        let temp = tempfile::TempDir::new().unwrap();
        crate::env::set_var("JCODE_HOME", temp.path());

        let project_dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(project_dir.path().join(".git")).unwrap();
        std::fs::write(project_dir.path().join("AGENTS.md"), "root rules").unwrap();
        std::fs::write(project_dir.path().join("Agent.md"), "persona rules").unwrap();

        let report = build_status_report_for_working_dir(
            &ProviderChoice::AnthropicApi,
            None,
            Some(project_dir.path()),
        );

        assert_eq!(
            report.context.working_dir,
            project_dir.path().display().to_string()
        );
        assert!(report.context.files.iter().any(|file| {
            file.label == "Project Instructions (AGENTS.md)"
                && file
                    .content_hash
                    .as_deref()
                    .is_some_and(|hash| hash.len() == 16)
                && file
                    .cache_key
                    .as_deref()
                    .is_some_and(|key| key.contains("context-v1"))
        }));
        assert!(
            report
                .context
                .files
                .iter()
                .any(|file| file.label == "Project Instructions (Agent.md)")
        );
        assert!(
            report
                .context
                .warnings
                .contains(&"multiple_project_instruction_files_loaded".to_string())
        );

        if let Some(prev_home) = prev_home {
            crate::env::set_var("JCODE_HOME", prev_home);
        } else {
            crate::env::remove_var("JCODE_HOME");
        }
    }

    #[test]
    fn status_report_includes_extension_entries_and_warnings() {
        let _guard = crate::storage::lock_test_env();
        let prev_home = std::env::var_os("JCODE_HOME");
        let prev_disabled = std::env::var_os("JCODE_DISABLED_EXTENSIONS");
        let temp = tempfile::TempDir::new().unwrap();
        crate::env::set_var("JCODE_HOME", temp.path());
        crate::env::set_var("JCODE_DISABLED_EXTENSIONS", "disabled.extension");

        let project_dir = tempfile::TempDir::new().unwrap();
        let project_extensions = project_dir.path().join(".jcode/extensions");
        std::fs::create_dir_all(project_extensions.join("active")).unwrap();
        std::fs::write(
            project_extensions.join("active/extension.json"),
            r#"{"id":"active.extension","name":"Active","tools":["read"]}"#,
        )
        .unwrap();
        std::fs::create_dir_all(project_extensions.join("disabled")).unwrap();
        std::fs::write(
            project_extensions.join("disabled/extension.json"),
            r#"{"id":"disabled.extension","name":"Disabled"}"#,
        )
        .unwrap();
        std::fs::write(project_extensions.join("broken.json"), "not-json").unwrap();

        let report = build_status_report_for_working_dir(
            &ProviderChoice::AnthropicApi,
            None,
            Some(project_dir.path()),
        );

        assert!(
            report
                .extensions
                .roots
                .iter()
                .any(|root| root.scope == "project" && root.exists)
        );
        assert!(
            report
                .extensions
                .disabled_ids
                .contains(&"disabled.extension".to_string())
        );
        assert!(report.extensions.entries.iter().any(|entry| {
            entry.id.as_deref() == Some("active.extension") && entry.status == "active"
        }));
        assert!(report.extensions.entries.iter().any(|entry| {
            entry.id.as_deref() == Some("disabled.extension") && entry.status == "disabled"
        }));
        assert!(
            report
                .extensions
                .warnings
                .iter()
                .any(|warning| warning.starts_with("failed_manifest:"))
        );

        if let Some(prev_home) = prev_home {
            crate::env::set_var("JCODE_HOME", prev_home);
        } else {
            crate::env::remove_var("JCODE_HOME");
        }
        if let Some(prev_disabled) = prev_disabled {
            crate::env::set_var("JCODE_DISABLED_EXTENSIONS", prev_disabled);
        } else {
            crate::env::remove_var("JCODE_DISABLED_EXTENSIONS");
        }
    }

    #[test]
    fn status_report_includes_advisor_read_only_policy() {
        let report = build_status_report_for_working_dir(&ProviderChoice::AnthropicApi, None, None);

        assert_eq!(report.advisor.manual_command, "/advisor");
        assert_eq!(report.advisor.backend, "one_shot_review_session");
        assert!(report.advisor.read_only);
        assert!(
            report
                .advisor
                .output_schema
                .contains(&"severity".to_string())
        );
        assert!(
            report
                .advisor
                .forbidden_actions
                .contains(&"apply_patch".to_string())
        );
        assert!(
            report
                .advisor
                .forbidden_actions
                .contains(&"continue_implementation".to_string())
        );
    }
}
