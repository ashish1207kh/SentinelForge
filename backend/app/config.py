"""SentinelForge configuration settings."""
from functools import lru_cache
import secrets
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "SentinelForge"
    app_version: str = "1.0.0"
    environment: str = "development"
    database_url: str = "sqlite:///./sentinelforge.db"
    redis_url: str = ""
    secret_key: str = ""
    token_ttl_minutes: int = 480
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://127.0.0.1:8000"
    max_upload_bytes: int = 5 * 1024 * 1024  # 5 MB
    seed_demo_data: bool = True

    def effective_secret_key(self) -> str:
        if self.secret_key:
            return self.secret_key
        # Ephemeral dev fallback; production deployments must set SECRET_KEY.
        return _EPHEMERAL_SECRET

    def parsed_cors_origins(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


_EPHEMERAL_SECRET = secrets.token_urlsafe(32)


@lru_cache
def get_settings() -> Settings:
    return Settings()
