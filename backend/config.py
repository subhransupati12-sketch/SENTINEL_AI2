from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "backend/.env"), extra="ignore")

    app_name: str = "MULTIAGENT Incident Platform"
    environment: str = "development"
    api_key: SecretStr | None = None
    platform_database_url: SecretStr | None = Field(default=None, validation_alias="DATABASE_URL")
    monitored_database_url: SecretStr | None = Field(default=None, validation_alias="MONITORED_DATABASE_URL")
    gemini_api_key: SecretStr | None = None
    gemini_model: str = "gemini-3.8-flash"
    log_file: str | None = None
    prometheus_url: str | None = None
    loki_url: str | None = None
    loki_query: str = '{job=~".+"}'
    azure_log_analytics_workspace_id: str | None = Field(default=None, validation_alias="AZURE_LOG_ANALYTICS_WORKSPACE_ID")
    azure_monitor_token: SecretStr | None = Field(default=None, validation_alias="AZURE_MONITOR_TOKEN")
    azure_monitor_query: str = "search * | take 500"
    deployment_events_url: str | None = None
    deployment_api_token: SecretStr | None = None
    service_health_urls: str | None = None
    poll_health_seconds: int = Field(default=10, ge=5, le=300)
    poll_metrics_seconds: int = Field(default=30, ge=10, le=900)
    connection_timeout_seconds: int = Field(default=5, ge=1, le=30)
    max_request_per_minute: int = Field(default=120, ge=10, le=10000)

    @field_validator("api_key", "platform_database_url", "monitored_database_url", "gemini_api_key", "deployment_api_token", "azure_monitor_token", mode="before")
    @classmethod
    def blank_secrets_are_unset(cls, value):
        if isinstance(value, str) and not value.strip():
            return None
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
