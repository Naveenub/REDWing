from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IC_")

    database_url: str = "sqlite+pysqlite:///./ic.db"
    # "dev" = X-User-Id header auth (SIMULATED, local only). "oidc" is PLANNED, not implemented.
    auth_mode: str = "dev"
    l2_approval_ttl_minutes: int = 30
    l3_approval_ttl_minutes: int = 15


settings = Settings()
