import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str = os.getenv("SPECTRA_DB_PATH", "spectra.db")
    cache_ttl: int = int(os.getenv("SPECTRA_CACHE_TTL", "3600"))
    github_token: str | None = os.getenv("GITHUB_TOKEN") or None
    github_api_url: str = os.getenv("GITHUB_API_URL", "https://api.github.com")


settings = Settings()
