from __future__ import annotations

import os

import pytest

from backend.config import Settings
from backend.database.db import init_db, make_engine, make_session_factory
from backend.database.models import Base, Source
from backend.scheduler.locks import MemoryCoordinator
from backend.services.runner import execute_collection
from backend.tests.helpers import public_resolver


@pytest.fixture(autouse=True)
def _isolate_environment(monkeypatch):
    """Tests must never pick up real credentials from the developer's shell."""
    for name in list(os.environ):
        if name.startswith("NW_") and not name.startswith(("NW_TEST_", "NW_LIVE_")):
            monkeypatch.delenv(name)


@pytest.fixture
def settings(tmp_path):
    return Settings(
        _env_file=None,
        database_url=os.environ.get("NW_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}",
        admin_api_key="test-admin-key",
        read_api_key="test-read-key",
        allowed_domains="feeds.example.org,www.cisa.gov,otx.alienvault.com,"
        "urlhaus-api.abuse.ch,api.telegram.org,api.ransomware.live,pages.example.org",
        misp_hosts="misp.example.org",
        cred_otx_api_key="synthetic-otx-key",
        cred_urlhaus_auth_key="synthetic-urlhaus-key",
        cred_misp_api_key="synthetic-misp-key",
        cred_telegram_bot_token="123456:SYNTHETIC-token_value",
        max_inline_wait_seconds=5,
    )


@pytest.fixture
def engine(settings):
    engine = make_engine(settings.database_url)
    Base.metadata.drop_all(engine)
    init_db(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def factory(engine):
    return make_session_factory(engine)


class NoWaitCoordinator(MemoryCoordinator):
    """Real locking, but no pauses between mocked requests."""

    def reserve_slot(self, name, interval):
        return 0.0


@pytest.fixture
def coordinator():
    return NoWaitCoordinator()


@pytest.fixture
def make_source(factory):
    counter = iter(range(1, 1000))

    def build(source_type="cisa_kev", base_url="https://feeds.example.org/kev.json", **fields):
        from urllib.parse import urlsplit

        fields.setdefault("source_name", f"source-{next(counter)}")
        fields.setdefault("allowed_domains", [urlsplit(base_url).hostname])
        fields.setdefault("enabled", True)
        with factory() as session:
            source = Source(source_type=source_type, base_url=base_url, **fields)
            session.add(source)
            session.commit()
            return source.id

    return build


@pytest.fixture
def run(factory, coordinator, settings):
    def execute(source_id, router, **overrides):
        return execute_collection(
            source_id,
            session_factory=factory,
            coordinator=coordinator,
            settings=overrides.pop("settings", settings),
            transport=router.transport,
            resolver=public_resolver,
            **overrides,
        )

    return execute
