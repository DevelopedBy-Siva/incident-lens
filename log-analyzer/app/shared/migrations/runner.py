from sqlalchemy import text

from app.shared.migrations.versions import (
    v0002_model_lifecycle,
    v0003_dataset_record_count,
    v0004_shared_base_model,
    v0005_remove_remote_model_config,
    v0006_datadog_log_source,
    v0007_remove_datadog_environment,
    v0008_training_job_record_selection,
    v0009_dataset_record_selection,
    v0010_trained_dataset_status,
    v0011_training_job_progress,
    v0012_qwen35_base_model,
    v0013_ingested_log_ledger,
    v0014_analysis_root_cause,
    v0015_remove_training_and_local_models,
    v0016_phase7_scenario_investigations,
    v0017_scenario_investigation_owner_session,
    v0018_scenario_telemetry_source,
    v0019_alerts_integrations_rules_feedback,
    v0020_grafana_supabase_cleanup,
    v0021_guardrails_and_remediation_settings,
    v0022_normalized_alert_events_and_utc_timestamps,
    v0023_disable_github_integration,
)

MIGRATIONS = (
    v0002_model_lifecycle,
    v0003_dataset_record_count,
    v0004_shared_base_model,
    v0005_remove_remote_model_config,
    v0006_datadog_log_source,
    v0007_remove_datadog_environment,
    v0008_training_job_record_selection,
    v0009_dataset_record_selection,
    v0010_trained_dataset_status,
    v0011_training_job_progress,
    v0012_qwen35_base_model,
    v0013_ingested_log_ledger,
    v0014_analysis_root_cause,
    v0015_remove_training_and_local_models,
    v0016_phase7_scenario_investigations,
    v0017_scenario_investigation_owner_session,
    v0018_scenario_telemetry_source,
    v0019_alerts_integrations_rules_feedback,
    v0020_grafana_supabase_cleanup,
    v0021_guardrails_and_remediation_settings,
    v0022_normalized_alert_events_and_utc_timestamps,
    v0023_disable_github_integration,
)


def run_migrations(engine) -> None:
    """Apply pending IncidentLens migrations in version order."""
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version VARCHAR PRIMARY KEY, "
                "applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            )
        )
        applied = {
            row[0]
            for row in connection.execute(text("SELECT version FROM schema_migrations"))
        }

        for migration in MIGRATIONS:
            if migration.VERSION in applied:
                continue
            migration.upgrade(connection)
            connection.execute(
                text("INSERT INTO schema_migrations (version) VALUES (:version)"),
                {"version": migration.VERSION},
            )
