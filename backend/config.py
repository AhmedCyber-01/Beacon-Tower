"""Runtime configuration, read from environment variables prefixed ``NW_``.

Secrets only ever come from the environment. They are never written to the
database, returned by the API or logged.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


def csv_set(value: str) -> frozenset[str]:
    """Turn ``"a.com, B.com"`` into ``{"a.com", "b.com"}``."""
    return frozenset(part.strip().lower() for part in value.split(",") if part.strip())


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NW_", env_file=".env", extra="ignore")

    # Storage
    database_url: str = "sqlite:///./beacon-tower.db"
    redis_url: str = "redis://localhost:6379/0"

    # API authentication. Empty keys mean "deny everything", never "allow all".
    admin_api_key: SecretStr = SecretStr("")
    read_api_key: SecretStr = SecretStr("")

    # The bundled dashboard reads two harmless endpoints without a key.
    # Turn this off if the API is ever reachable from outside this machine.
    dashboard_open_read: bool = True

    # Network policy (operator controlled, cannot be widened through the API)
    allowed_domains: str = (
        "www.cisa.gov,raw.githubusercontent.com,otx.alienvault.com,"
        "urlhaus-api.abuse.ch,api.telegram.org,api.ransomware.live,"
        "isc.sans.edu,pypi.org"
    )
    misp_hosts: str = ""
    private_hosts: str = ""  # hosts that may resolve to private addresses
    http_hosts: str = ""  # hosts that may be contacted over plain HTTP
    allow_loopback: bool = False  # tests and local demos only
    allowed_ports: str = "443"
    egress_proxy: str = ""
    ca_bundle: str = ""
    user_agent: str = "BeaconTower-Collector/1.0 (defensive threat intelligence)"

    # Hosts that each credential may be sent to
    otx_hosts: str = "otx.alienvault.com"
    urlhaus_hosts: str = "urlhaus-api.abuse.ch"
    telegram_hosts: str = "api.telegram.org"

    # Source credentials
    cred_otx_api_key: SecretStr = SecretStr("")
    cred_urlhaus_auth_key: SecretStr = SecretStr("")
    cred_misp_api_key: SecretStr = SecretStr("")
    cred_telegram_bot_token: SecretStr = SecretStr("")

    cred_virustotal_api_key: SecretStr = SecretStr("")
    cred_abuseipdb_api_key: SecretStr = SecretStr("")
    cred_nvd_api_key: SecretStr = SecretStr("")  # optional: only raises the NVD rate limit
    cred_anthropic_api_key: SecretStr = SecretStr("")
    # Module 5 outbound credentials. Webhook URLs are secrets because the URL is the password.
    cred_slack_webhook_url: SecretStr = SecretStr("")
    cred_discord_webhook_url: SecretStr = SecretStr("")
    cred_alert_telegram_bot_token: SecretStr = SecretStr("")
    cred_smtp_password: SecretStr = SecretStr("")
    cred_splunk_hec_token: SecretStr = SecretStr("")
    cred_misp_push_api_key: SecretStr = SecretStr("")
    cred_openai_api_key: SecretStr = SecretStr("")

    # Module 2: enrichment. Looking up an indicator tells the provider what we are
    # investigating, so every lookup that leaves this machine is off until switched on.
    enrich_external: bool = False
    enrich_extra_hosts: str = ""  # extra RDAP hosts, comma separated
    geoip_city_db: str = ""  # path to a GeoLite2-City .mmdb file
    geoip_asn_db: str = ""  # path to a GeoLite2-ASN .mmdb file
    top_sites_file: str = ""
    sinkholes_file: str = ""
    extract_batch_size: int = 200
    enrich_batch_size: int = 25

    # Module 3: scoring. Half-lives are in days and override the built-in table per type, for
    # example NW_DECAY_HALF_LIFE_DAYS='{"ipv4": 7, "sha256": 365}'.
    decay_half_life_days: dict[str, float] = {}
    score_weights: dict[str, float] = {}  # any of reliability, corroboration, recency, enrichment
    correlation_min_sources: int = 2
    link_expiry_days: int = 90
    rescore_interval_seconds: int = 6 * 3600
    score_batch_size: int = 500

    # Module 4: the optional LLM layer. "none" keeps it off. "ollama" keeps report text on
    # this network. "anthropic" and "openai" send report text to that company, so they also
    # need NW_LLM_ALLOW_EXTERNAL=true and a key.
    llm_provider: str = "none"
    llm_model: str = ""  # empty picks a small default per provider
    llm_base_url: str = "http://ollama:11434"
    llm_allow_external: bool = False
    llm_timeout_seconds: float = 180.0  # CPU-only models are slow
    llm_max_input_chars: int = 6000
    llm_max_output_tokens: int = 400

    # Module 5: alerts and integrations. A channel is on when its settings are filled in.
    alert_telegram_chat_id: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_from: str = ""
    smtp_to: str = ""  # comma separated
    smtp_security: str = "starttls"  # starttls | ssl
    splunk_hec_url: str = ""  # e.g. http://host.docker.internal:8088/services/collector/event
    splunk_index: str = ""
    misp_push_url: str = ""  # a MISP instance I own; push is write access
    alert_max_per_hour: int = 20  # per channel
    alert_renotify_hours: int = 24
    alert_renotify_min_gain: int = 10  # a score must rise this much to alert again
    alert_max_attempts: int = 3

    # Limits
    connect_timeout: float = 10.0
    read_timeout: float = 20.0
    total_timeout: float = 60.0
    max_response_bytes: int = 15 * 1024 * 1024
    max_redirects: int = 3
    max_items_per_run: int = 20000
    max_inline_wait_seconds: float = 120.0

    # Scheduling and retries
    max_retries: int = 4
    retry_base_seconds: int = 30
    retry_max_seconds: int = 3600
    blocked_backoff_seconds: int = 6 * 3600
    scheduler_tick_seconds: int = 60
    task_soft_time_limit: int = 600
    task_time_limit: int = 660

    # Tor isolation
    onion_allowlist: str = ""
    onion_gateway_url: str = "http://onion-gateway:8100"
    onion_gateway_token: SecretStr = SecretStr("")
    tor_socks_url: str = "socks5h://tor:9050"

    seed_sources_file: str = "data/sources.default.json"

    @property
    def allowed_domain_set(self) -> frozenset[str]:
        return csv_set(self.allowed_domains) | csv_set(self.misp_hosts)

    @property
    def allowed_port_set(self) -> frozenset[int]:
        return frozenset(int(p) for p in csv_set(self.allowed_ports))

    def secret_values(self) -> list[str]:
        """Every configured secret, used to scrub error messages."""
        secrets = (
            self.admin_api_key,
            self.read_api_key,
            self.cred_otx_api_key,
            self.cred_urlhaus_auth_key,
            self.cred_misp_api_key,
            self.cred_telegram_bot_token,
            self.cred_virustotal_api_key,
            self.cred_abuseipdb_api_key,
            self.cred_nvd_api_key,
            self.cred_anthropic_api_key,
            self.cred_openai_api_key,
            self.cred_slack_webhook_url,
            self.cred_discord_webhook_url,
            self.cred_alert_telegram_bot_token,
            self.cred_smtp_password,
            self.cred_splunk_hec_token,
            self.cred_misp_push_api_key,
            self.onion_gateway_token,
        )
        return [s.get_secret_value() for s in secrets if s.get_secret_value()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
