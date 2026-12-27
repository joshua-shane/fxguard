"""Runtime configuration via environment variables only (OWASP ASVS V14)."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Every secret comes from env; defaults are dev-only and safe to ship."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    env: str = "dev"
    database_url: str = "sqlite:///fxguard.db"
    redis_url: str = "redis://localhost:6379/0"
    use_fakeredis: bool = True  # dev/test mode without a Redis server

    access_token_ttl_s: int = 900
    refresh_token_ttl_s: int = 86_400
    jwt_secret: str = ""  # required in prod; dev falls back to an ephemeral secret

    rate_ttl_s: int = 30
    rate_max_deviation_bps: int = 50

    quote_ttl_s: int = 60
    quote_spread_bps: int = 25
    quote_fee_bps: int = 10

    signing_secret: str = ""  # empty disables signature enforcement (dev default)

    @property
    def jwt_secret_is_ephemeral(self) -> bool:
        return not self.jwt_secret


@lru_cache
def get_settings() -> Settings:
    return Settings()
