import uuid

import pytest
from presidio_analyzer.nlp_engine import SpacyNlpEngine
from sqlalchemy import select

from gatekeeper import db, pipeline, scrub
from gatekeeper.config import settings
from gatekeeper.models import ApprovalTicket, Decision
from tests.conftest import OrgFactory
from tests.test_pipeline import (
    UPSTREAM_NAME,
    AgentKeyFactory,
    decided_events,
    seed_upstream,
)

GITHUB_TOKEN = "ghp_" + "a1B2" * 9
GEMINI_KEY = "AIza" + "x" * 35
EMAIL = "jane.doe@acme.com"
PHONE = "+1 415 555 0100"


def test_patterns_are_replaced_with_typed_placeholders() -> None:
    text = f"mail {EMAIL} or call {PHONE}. token {GITHUB_TOKEN} key {GEMINI_KEY}"

    scrubbed, mapping = scrub.scrub_text(text)

    for placeholder, original in (
        ("<EMAIL_1>", EMAIL),
        ("<PHONE_1>", PHONE),
        ("<GITHUB_TOKEN_1>", GITHUB_TOKEN),
        ("<GEMINI_KEY_1>", GEMINI_KEY),
    ):
        assert original not in scrubbed
        assert placeholder in scrubbed
        assert mapping[placeholder] == original


@pytest.mark.parametrize(
    ("original", "placeholder"),
    [
        ("Bearer abcdefgh12345678abcdefgh", "<BEARER_1>"),
        ("bearer abcdefgh12345678abcdefgh", "<BEARER_1>"),
        ("github_pat_" + "A" * 30, "<GITHUB_TOKEN_1>"),
        ("AKIA" + "B" * 16, "<AWS_KEY_1>"),
        ("gka_0123abcd." + "s" * 32, "<GATEKEEPER_KEY_1>"),
        ("4111 1111 1111 1111", "<CARD_1>"),
        ("9876543210", "<PHONE_1>"),
        ("(415) 555-0100", "<PHONE_1>"),
    ],
)
def test_each_pattern_rule(original: str, placeholder: str) -> None:
    assert scrub.scrub_text(original)[0] == placeholder


def test_dates_ids_and_failed_checksums_are_left_alone() -> None:
    text = "on 2026-12-18 10:57 issue 4521 order 1234567890123 version 3.14.0"

    assert scrub.scrub_text(text)[0] == text


def test_the_same_value_gets_the_same_placeholder_across_fields() -> None:
    arguments = {"title": f"from {EMAIL}", "cc": [EMAIL, "other@acme.com"], "count": 3}

    scrubbed = scrub.scrub_value(arguments)

    assert scrubbed == {"title": "from <EMAIL_1>", "cc": ["<EMAIL_1>", "<EMAIL_2>"], "count": 3}
    assert arguments["cc"] == [EMAIL, "other@acme.com"]


def test_numbers_and_keys_are_scrubbed_too() -> None:
    scrubbed = scrub.scrub_value({EMAIL: 4111111111111111, "open": True})

    assert scrubbed == {"<EMAIL_1>": "<CARD_1>", "open": True}


def test_names_places_and_organizations_are_replaced() -> None:
    scrubbed = scrub.scrub_text("Please email Maria Gonzalez in Madrid about Acme Corporation.")[0]

    assert scrubbed == "Please email <PERSON_1> in <LOCATION_1> about <ORGANIZATION_1>."


def test_the_analyzer_uses_the_small_english_model() -> None:
    engine = scrub.analyzer().nlp_engine

    assert isinstance(engine, SpacyNlpEngine)
    assert engine.models == [{"lang_code": "en", "model_name": "en_core_web_sm"}]


async def held_call(organization_id: uuid.UUID, key: str) -> Decision:
    await seed_upstream(organization_id, [("list_*", "read", "allow")])
    return await pipeline.decide(
        "mcp",
        key,
        UPSTREAM_NAME,
        "create_issue",
        {"body": f"reach me at {EMAIL}"},
        request_id="request-00000001",
    )


async def tickets_of(organization_id: uuid.UUID) -> list[ApprovalTicket]:
    async with db.tenant_session(organization_id) as session:
        rows = await session.scalars(select(ApprovalTicket))
        return list(rows.all())


def break_name_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**kwargs: object) -> None:
        raise RuntimeError("model is broken")

    monkeypatch.setattr(scrub.analyzer(), "analyze", fail)


@pytest.mark.usefixtures("migrated_db")
async def test_a_held_call_stores_only_the_scrubbed_copy(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()

    decision = await held_call(org, await agent_key_factory(org))

    expected = {"body": "reach me at <EMAIL_1>"}
    assert decision.scrubbed_arguments == expected
    ticket = (await tickets_of(org))[0]
    assert ticket.scrubbed_arguments == expected
    assert EMAIL not in ticket.summary
    event = (await decided_events(org))[0]
    assert event.event_metadata["scrubbed_arguments"] == expected


@pytest.mark.usefixtures("migrated_db")
async def test_name_detection_failure_refuses_the_call_when_fail_closed(
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "scrub_fail_closed", True)
    break_name_detection(monkeypatch)
    org = await org_factory()

    decision = await held_call(org, await agent_key_factory(org))

    assert (decision.action, decision.reason, decision.http_status) == ("deny", "scrub_failed", 503)
    assert await tickets_of(org) == []
    event = (await decided_events(org))[0]
    assert event.event_metadata["scrubbed_arguments"] == {}


@pytest.mark.usefixtures("migrated_db")
async def test_name_detection_failure_falls_back_to_patterns(
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "scrub_fail_closed", False)
    break_name_detection(monkeypatch)
    org = await org_factory()

    decision = await held_call(org, await agent_key_factory(org))

    assert decision.action == "hold"
    assert (await tickets_of(org))[0].scrubbed_arguments == {"body": "reach me at <EMAIL_1>"}
