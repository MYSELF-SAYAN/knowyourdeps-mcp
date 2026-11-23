"""KnowYourDeps MCP Server configuration and settings."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables."""

    # Server binding (HTTP mode)
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False

    # Optional credentials for higher rate limits (both completely optional)
    nvd_api_key: str = ""
    github_token: str = ""

    # Future authentication (optional API key)
    knowyourdeps_api_key: str = ""

    # In-memory cache configuration
    cache_max_size: int = 500
    cache_ttl_seconds: int = 600  # 10 minutes default

    # Scanning concurrency limits
    max_concurrent_requests: int = 10

    # User-Agent header for external HTTP calls
    user_agent: str = "KnowYourDeps-MCP/1.0 (+https://knowyourdeps.dev)"

    model_config = SettingsConfigDict(
        env_prefix="KNOWYOURDEPS_",
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
