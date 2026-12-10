from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IC_")

    database_url: str = "sqlite+pysqlite:///./ic.db"
    # "dev" = X-User-Id header auth (SIMULATED, local only). "oidc" is PLANNED, not implemented.
    auth_mode: str = "dev"
    l2_approval_ttl_minutes: int = 30
    l3_approval_ttl_minutes: int = 15
    # Live connectors are default-deny: a host must be listed here (comma separated, host or host:port) before any
    # outbound request is made. https is required, except http to a loopback host when the flag below is set (tests).
    connector_allowed_hosts: str = ""
    connector_allow_http_loopback: bool = False
    connector_max_pages: int = 50
    connector_max_events: int = 5000


settings = Settings()
