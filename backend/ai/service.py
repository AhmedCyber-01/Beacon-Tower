"""Run one analysis on one record, check what came back, and keep an audit row.

The order matters. Build the prompt from sanitised text, call the model, parse its reply as
JSON, validate it against the schema, then check any claim we can check ourselves (a quoted
piece of evidence must appear in the record). Only the validated result is stored and shown.
If anything goes wrong, or no model is configured, the caller still gets a plain extractive
summary that is clearly marked as such.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from typing import Any

import httpx
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.ai.prompts import PROMPT_VERSION, build_prompt, schema_json
from backend.ai.providers import LlmProvider, LlmReply, make_provider
from backend.ai.schemas import SCHEMAS, SummaryOut, TechniqueSuggestionsOut
from backend.config import Settings
from backend.database.models import AiAnalysis, IntelligenceRecord
from backend.errors import CollectionFault
from backend.scoring.attack import load_techniques
from backend.security.http_client import SafeHttpClient
from backend.security.sanitizer import clean_text
from backend.security.url_guard import Resolver, system_resolver

log = logging.getLogger("beacon-tower.ai")
KINDS = tuple(SCHEMAS)
NOTICE = "Written by a language model from the report text. It can be wrong. Check the source."
FALLBACK_NOTICE = "No model answer was used. This is a plain extract of the report."
_SENTENCE = re.compile(r"(?<=[.!?])\s+")
_FENCE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")


def record_text(record: IntelligenceRecord) -> str:
    return record.content or record.description or ""


def input_hash(kind: str, model: str, title: str, body: str) -> str:
    raw = json.dumps([kind, PROMPT_VERSION, model, title, body], ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def parse_reply(text: str, kind: str) -> Any:
    """Strict: the whole reply must be one JSON object (a code fence is tolerated)."""
    cleaned = _FENCE.sub("", text.strip()).strip()
    if not cleaned.startswith("{"):
        raise ValueError("reply is not a JSON object")
    return SCHEMAS[kind].model_validate(json.loads(cleaned))


def _norm(text: str) -> str:
    return " ".join(text.lower().split())


def check_summary(parsed: SummaryOut) -> dict[str, Any]:
    return {
        "summary": clean_text(parsed.summary, 900, single_line=True),
        "key_points": [clean_text(p, 200, single_line=True) for p in parsed.key_points],
        "severity": parsed.severity,
        "caveats": clean_text(parsed.caveats, 300, single_line=True),
    }


def check_suggestions(parsed: TechniqueSuggestionsOut, source_text: str) -> dict[str, Any]:
    """Keep a suggestion only if the technique exists in our list and the quote is in the text."""
    known = load_techniques()
    haystack = _norm(source_text)
    kept, dropped = [], 0
    for item in parsed.suggestions:
        technique = known.get(item.technique_id)
        evidence = _norm(clean_text(item.evidence, 300, single_line=True))
        if technique is None or not evidence or evidence not in haystack:
            dropped += 1
            continue
        kept.append(
            {
                "technique_id": technique.id,
                "name": technique.name,
                "tactic": technique.tactic,
                "evidence": clean_text(item.evidence, 300, single_line=True),
            }
        )
    return {"suggestions": kept, "dropped": dropped, "status": "suggested, not applied"}


def extractive(kind: str, title: str, body: str) -> dict[str, Any]:
    """The fallback. No model involved, so nothing in it can be invented."""
    if kind == "attack_suggestions":
        return {"suggestions": [], "dropped": 0, "status": "no model answer"}
    sentences = [s for s in _SENTENCE.split(clean_text(body, 3000, single_line=True)) if s]
    text = " ".join(sentences[:3])[:500] or clean_text(title, 300, single_line=True)
    return {"summary": text, "key_points": [], "severity": "unknown", "caveats": FALLBACK_NOTICE}


def present(row: AiAnalysis, *, cached: bool) -> dict[str, Any]:
    ok = row.status == "ok"
    return {
        "id": row.id,
        "event_id": row.event_id,
        "kind": row.kind,
        "status": row.status,
        "method": row.method,
        "degraded": not ok,
        "cached": cached,
        "provider": row.provider,
        "model": row.model,
        "result": row.result,
        "error": row.error,
        "notice": NOTICE if ok else FALLBACK_NOTICE,
        "input_tokens": row.input_tokens,
        "output_tokens": row.output_tokens,
        "latency_ms": row.latency_ms,
        "created_at": row.created_at,
        "is_demo": row.is_demo,
        "label": "DEMO DATA" if row.is_demo else None,
    }


def latest(session: Session, event_id: str, kind: str) -> AiAnalysis | None:
    return session.scalar(
        select(AiAnalysis)
        .where(AiAnalysis.event_id == event_id, AiAnalysis.kind == kind)
        .order_by(AiAnalysis.id.desc())
        .limit(1)
    )


async def _call(
    provider: LlmProvider,
    settings: Settings,
    kind: str,
    system: str,
    user: str,
    transport: httpx.AsyncBaseTransport | None,
    resolver: Resolver,
) -> LlmReply:
    limits = settings.model_copy(
        update={
            "read_timeout": settings.llm_timeout_seconds,
            "total_timeout": settings.llm_timeout_seconds + 10,
            "max_response_bytes": 1024 * 1024,
        }
    )
    client = SafeHttpClient(
        limits, provider.policy(settings), transport=transport, resolver=resolver
    )
    return await provider.complete(
        client, system, user, settings.llm_max_output_tokens, schema_json(kind)
    )


def analyse(
    session: Session,
    settings: Settings,
    record: IntelligenceRecord,
    kind: str,
    *,
    refresh: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = system_resolver,
) -> dict[str, Any]:
    if kind not in SCHEMAS:
        raise ValueError(f"unknown analysis kind '{kind}'")
    provider, reason = make_provider(settings)
    body = clean_text(record_text(record), settings.llm_max_input_chars)
    title = clean_text(record.title, 300, single_line=True)

    if provider is None:
        # Nothing was sent anywhere, so there is nothing to audit. Just degrade.
        return {
            "id": None, "event_id": record.event_id, "kind": kind, "status": "disabled",
            "method": "extractive", "degraded": True, "cached": False, "provider": "none",
            "model": "", "result": extractive(kind, title, body), "error": reason,
            "notice": FALLBACK_NOTICE, "input_tokens": None, "output_tokens": None,
            "latency_ms": None, "created_at": None, "is_demo": record.is_demo,
            "label": "DEMO DATA" if record.is_demo else None,
        }  # fmt: skip

    digest = input_hash(kind, provider.model, title, body)
    previous = latest(session, record.event_id, kind)
    if not refresh and previous and previous.status == "ok" and previous.input_hash == digest:
        return present(previous, cached=True)

    system, user = build_prompt(kind, title, body, settings.llm_max_input_chars)
    started = time.monotonic()
    status, error, result = "ok", None, {}
    reply = None
    try:
        reply = asyncio.run(_call(provider, settings, kind, system, user, transport, resolver))
        parsed = parse_reply(reply.text, kind)
        result = (
            check_summary(parsed)
            if kind == "summary"
            else check_suggestions(parsed, f"{title}\n{body}")
        )
    except CollectionFault as exc:
        status, error = "error", f"{exc.error_type}: {_scrub(str(exc), settings)}"
    except (ValueError, ValidationError) as exc:
        # json.JSONDecodeError and pydantic's ValidationError are both ValueErrors.
        status, error = "invalid", f"model reply rejected ({type(exc).__name__})"
    except Exception as exc:  # network oddities must degrade, never crash the request
        status, error = "error", f"{type(exc).__name__}"
    latency = int((time.monotonic() - started) * 1000)
    if status != "ok":
        result = extractive(kind, title, body)

    row = AiAnalysis(
        event_id=record.event_id,
        kind=kind,
        status=status,
        method="llm" if status == "ok" else "extractive",
        provider=provider.name,
        model=(reply.model if reply else provider.model)[:120],
        prompt_version=PROMPT_VERSION,
        input_hash=digest,
        input_tokens=reply.input_tokens if reply else None,
        output_tokens=reply.output_tokens if reply else None,
        latency_ms=latency,
        result=result,
        error=(error or None) and error[:300],
        is_demo=record.is_demo,
    )
    session.add(row)
    session.flush()
    log.info(
        "llm call",
        extra={
            "provider": provider.name, "model": row.model, "kind": kind, "status": status,
            "input_hash": digest[:16], "input_tokens": row.input_tokens,
            "output_tokens": row.output_tokens, "latency_ms": latency,
            "off_machine": provider.sends_data_off_machine,
        },
    )  # fmt: skip
    return present(row, cached=False)


def _scrub(message: str, settings: Settings) -> str:
    for secret in settings.secret_values():
        message = message.replace(secret, "[redacted]")
    return clean_text(message, 200, single_line=True)


def history(session: Session, event_id: str, limit: int = 20) -> list[AiAnalysis]:
    return list(
        session.scalars(
            select(AiAnalysis)
            .where(AiAnalysis.event_id == event_id)
            .order_by(AiAnalysis.id.desc())
            .limit(limit)
        )
    )
