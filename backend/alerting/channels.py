"""Where alerts go. Each channel turns one ``AlertMessage`` into one outbound request.

Everything in a message came from a feed an outsider controls, so before it leaves we make it
plain text, defang indicators, and strip anything a chat app would turn into a ping or a link.
"""

from __future__ import annotations

import asyncio
import re
import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import urlsplit

from backend.config import Settings, csv_set
from backend.errors import ConfigurationError
from backend.security.http_client import SafeHttpClient
from backend.security.sanitizer import clean_text
from backend.security.url_guard import UrlPolicy

SLACK_HOSTS = frozenset({"hooks.slack.com"})
DISCORD_HOSTS = frozenset({"discord.com", "discordapp.com"})
CHANNEL_NAMES = ("slack", "discord", "telegram", "email", "splunk")
SMTP_TIMEOUT = 15


@dataclass
class AlertMessage:
    alert_id: int
    watchlist: str
    obs_type: str
    value: str  # already defanged where it is dangerous
    raw_value: str  # for machine channels such as Splunk only
    confidence: int | None
    reason: str
    sources: int
    first_seen: str
    last_seen: str
    is_demo: bool
    facts: dict[str, str] = field(default_factory=dict)


def chat_safe(text: str, limit: int = 300) -> str:
    """Plain text with nothing that pings, links or formats."""
    text = clean_text(text, limit, single_line=True)
    text = text.replace("@", "(at)").replace("<", "(").replace(">", ")")
    text = re.sub(r"[`*_~|\\]", "", text)
    return text


def render_text(message: AlertMessage) -> str:
    demo = "[DEMO DATA] " if message.is_demo else ""
    score = f"{message.confidence}/100" if message.confidence is not None else "not scored yet"
    lines = [
        f"{demo}Beacon-Tower alert: watchlist '{chat_safe(message.watchlist, 80)}'",
        f"Indicator: {message.obs_type} {chat_safe(message.value, 200)}",
        f"Matched on: {chat_safe(message.reason, 120)}",
        f"Confidence: {score} from {message.sources} source(s)",
        f"Last seen: {chat_safe(message.last_seen, 40)}",
    ]
    lines += [f"{chat_safe(k, 40)}: {chat_safe(v, 120)}" for k, v in message.facts.items()]
    lines.append("The indicator is defanged on purpose. Do not open it.")
    return "\n".join(lines)


class Channel(Protocol):
    name: str

    def policy(self) -> UrlPolicy | None:
        """The URL policy for HTTP channels, ``None`` for SMTP."""

    async def send(self, client: SafeHttpClient | None, message: AlertMessage) -> None: ...


def _need(client: SafeHttpClient | None) -> SafeHttpClient:
    if client is None:
        raise ConfigurationError("this channel needs a network client")
    return client


def _webhook_policy(url: str, allowed: frozenset[str], what: str) -> UrlPolicy:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or host not in allowed:
        raise ConfigurationError(
            f"{what} webhook must be an https URL on {', '.join(sorted(allowed))}"
        )
    return UrlPolicy(allowed_hosts=frozenset({host}), allowed_ports=frozenset({443}))


class SlackChannel:
    name = "slack"

    def __init__(self, url: str):
        self._url = url
        self._policy = _webhook_policy(url, SLACK_HOSTS, "Slack")

    def policy(self) -> UrlPolicy:
        return self._policy

    async def send(self, client: SafeHttpClient | None, message: AlertMessage) -> None:
        client = _need(client)
        await client.request(
            "POST",
            self._url,
            json={"text": render_text(message), "mrkdwn": False, "unfurl_links": False},
        )


class DiscordChannel:
    name = "discord"

    def __init__(self, url: str):
        self._url = url
        self._policy = _webhook_policy(url, DISCORD_HOSTS, "Discord")

    def policy(self) -> UrlPolicy:
        return self._policy

    async def send(self, client: SafeHttpClient | None, message: AlertMessage) -> None:
        client = _need(client)
        await client.request(
            "POST",
            self._url,
            json={
                "content": render_text(message)[:1900],
                "allowed_mentions": {"parse": []},  # never ping anyone
            },
            ok_statuses=(200, 204),
        )


class TelegramChannel:
    name = "telegram"
    host = "api.telegram.org"

    def __init__(self, token: str, chat_id: str):
        self._token = token
        self._chat = chat_id

    def policy(self) -> UrlPolicy:
        return UrlPolicy(allowed_hosts=frozenset({self.host}), allowed_ports=frozenset({443}))

    async def send(self, client: SafeHttpClient | None, message: AlertMessage) -> None:
        client = _need(client)
        await client.request(
            "POST",
            f"https://{self.host}/bot{self._token}/sendMessage",
            json={
                "chat_id": self._chat,
                "text": render_text(message)[:3500],
                "disable_web_page_preview": True,  # and no parse_mode, so it stays plain text
            },
        )


class SplunkChannel:
    """Splunk HTTP Event Collector. It is the only channel that carries the raw value, because
    a SIEM needs something it can match, and it is not a chat window anyone clicks in."""

    name = "splunk"

    def __init__(self, url: str, token: str, index: str = ""):
        self._url = url
        self._token = token
        self._index = index

    def policy(self) -> UrlPolicy:
        parts = urlsplit(self._url)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        # I run Splunk myself, so the address may be private and may be plain http.
        return UrlPolicy(
            allowed_hosts=frozenset({host}),
            allowed_ports=frozenset({port}),
            private_hosts=frozenset({host}),
            http_hosts=frozenset({host}) if parts.scheme == "http" else frozenset(),
            allow_loopback=host in ("localhost", "127.0.0.1"),
        )

    def event(self, message: AlertMessage) -> dict:
        body: dict = {
            "sourcetype": "beacon-tower:alert",
            "source": "beacon-tower",
            "event": {
                "alert_id": message.alert_id,
                "watchlist": message.watchlist,
                "type": message.obs_type,
                "indicator": message.raw_value,
                "confidence": message.confidence,
                "matched_on": message.reason,
                "source_count": message.sources,
                "first_seen": message.first_seen,
                "last_seen": message.last_seen,
                "demo_data": message.is_demo,
            },
        }
        if self._index:
            body["index"] = self._index
        return body

    async def send(self, client: SafeHttpClient | None, message: AlertMessage) -> None:
        client = _need(client)
        await client.request(
            "POST",
            self._url,
            secret_headers={"Authorization": f"Splunk {self._token}"},
            json=self.event(message),
        )


class EmailChannel:
    name = "email"

    def __init__(self, settings: Settings):
        self._host = settings.smtp_host
        self._port = settings.smtp_port
        self._user = settings.smtp_user
        self._password = settings.cred_smtp_password.get_secret_value()
        self._from = settings.smtp_from
        self._to = sorted(csv_set(settings.smtp_to))
        self._security = settings.smtp_security

    def policy(self) -> None:
        return None

    def _send_blocking(self, message: AlertMessage) -> None:
        mail = EmailMessage()
        label = "DEMO DATA " if message.is_demo else ""
        subject = f"[Beacon-Tower] {label}{message.obs_type} match"
        mail["Subject"] = chat_safe(subject, 120)
        mail["From"] = self._from
        mail["To"] = ", ".join(self._to)
        mail.set_content(render_text(message))  # plain text only, never HTML
        context = ssl.create_default_context()
        if self._security == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(
                self._host, self._port, timeout=SMTP_TIMEOUT, context=context
            )
        else:
            server = smtplib.SMTP(self._host, self._port, timeout=SMTP_TIMEOUT)
        with server:
            if self._security != "ssl":
                server.starttls(context=context)  # no silent fallback to plain text
            if self._user:
                server.login(self._user, self._password)
            server.send_message(mail)

    async def send(self, client: SafeHttpClient | None, message: AlertMessage) -> None:
        await asyncio.to_thread(self._send_blocking, message)


def build_channels(settings: Settings) -> tuple[dict[str, Channel], dict[str, str]]:
    """Return (channels that are fully configured, problems by channel name).

    A channel with nothing set is simply absent. One that is set but wrong is reported.
    """
    channels: dict[str, Channel] = {}
    problems: dict[str, str] = {}
    slack = settings.cred_slack_webhook_url.get_secret_value()
    discord = settings.cred_discord_webhook_url.get_secret_value()
    token = settings.cred_alert_telegram_bot_token.get_secret_value()
    hec_token = settings.cred_splunk_hec_token.get_secret_value()
    try:
        if slack:
            channels["slack"] = SlackChannel(slack)
    except ConfigurationError as exc:
        problems["slack"] = str(exc)
    try:
        if discord:
            channels["discord"] = DiscordChannel(discord)
    except ConfigurationError as exc:
        problems["discord"] = str(exc)
    if token and settings.alert_telegram_chat_id:
        channels["telegram"] = TelegramChannel(token, settings.alert_telegram_chat_id)
    if settings.smtp_host and settings.smtp_from and csv_set(settings.smtp_to):
        if settings.smtp_security in ("starttls", "ssl"):
            channels["email"] = EmailChannel(settings)
        else:
            problems["email"] = "NW_SMTP_SECURITY must be starttls or ssl"
    if settings.splunk_hec_url and hec_token:
        scheme = urlsplit(settings.splunk_hec_url).scheme
        if scheme in ("http", "https"):
            channels["splunk"] = SplunkChannel(
                settings.splunk_hec_url, hec_token, settings.splunk_index
            )
        else:
            problems["splunk"] = "NW_SPLUNK_HEC_URL must start with http:// or https://"
    return channels, problems


def channel_report(settings: Settings) -> list[dict[str, object]]:
    """Which channels are on. Never includes a URL, token or address."""
    channels, problems = build_channels(settings)
    return [
        {"channel": name, "configured": name in channels, "problem": problems.get(name)}
        for name in CHANNEL_NAMES
    ]
