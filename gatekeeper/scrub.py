"""Make the copy of a call's arguments that is safe to store.

Pattern rules catch values with a recognisable shape (keys, emails, cards, phones). A small spaCy
model, run through Presidio, then catches names, places and organisations. The copy goes into
tickets and the audit log. The upstream still gets the original arguments.
"""

import functools
import re
from typing import Any

import structlog
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import SpacyRecognizer

from gatekeeper.config import settings

NER_MODEL = "en_core_web_sm"
NER_ENTITIES = ["PERSON", "LOCATION", "ORGANIZATION"]
NER_MIN_SCORE = 0.6
PHONE_MIN_DIGITS = 9

# Applied in this order, so a key is replaced before a looser rule can take part of it.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("BEARER", re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE)),
    ("GITHUB_TOKEN", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}")),
    ("AWS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GEMINI_KEY", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("GATEKEEPER_KEY", re.compile(r"gk[awd]_[0-9a-f]{8}\.[A-Za-z0-9_-]{20,}")),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("CARD", re.compile(r"(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])")),
    (
        "PHONE",
        re.compile(
            r"\+\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){2,5}"  # +country code
            r"|(?<![\w-])(?:\(\d{3}\) ?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w-])"  # 3-3-4
            r"|(?<![\w-])\d{5}[ -]\d{5}(?![\w-])"  # 5-5
            r"|(?<![\w.-])\d{10}(?![\w-])"  # ten digits in a row
        ),
    ),
]
PLACEHOLDER_PATTERN = re.compile(r"(<[A-Z_]+_\d+>)")

log = structlog.get_logger()


class ScrubError(Exception):
    """Name detection failed and SCRUB_FAIL_CLOSED says not to store a weaker copy."""


@functools.cache
def analyzer() -> AnalyzerEngine:
    """Built on first use: loading the model takes a few seconds."""
    nlp_engine = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": NER_MODEL}],
        }
    ).create_engine()
    # Only the model's recognizer. Presidio's default set includes some that go to the network.
    registry = RecognizerRegistry(
        recognizers=[SpacyRecognizer(supported_entities=NER_ENTITIES)], supported_languages=["en"]
    )
    return AnalyzerEngine(nlp_engine=nlp_engine, registry=registry, supported_languages=["en"])


def placeholder_for(entity: str, original: str, mapping: dict[str, str]) -> str:
    """The same value always gets the same placeholder. New ones are numbered per type."""
    count = 0
    for placeholder, known in mapping.items():
        if placeholder.startswith(f"<{entity}_"):
            if known == original:
                return placeholder
            count += 1
    placeholder = f"<{entity}_{count + 1}>"
    mapping[placeholder] = original
    return placeholder


def passes_luhn(digits: str) -> bool:
    """The checksum every real card number has, so most other long numbers are left alone."""
    total = 0
    for position, character in enumerate(reversed(digits)):
        number = int(character)
        if position % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


def scrub_text(text: str, mapping: dict[str, str] | None = None) -> tuple[str, dict[str, str]]:
    """Return the text with sensitive values replaced, and placeholder -> original.

    Pass the same mapping to several calls to number placeholders across all of them.
    """
    if mapping is None:
        mapping = {}

    for entity, pattern in PATTERNS:
        pieces = []
        copied_to = 0
        for match in pattern.finditer(text):
            found = match.group()
            digits = re.sub(r"\D", "", found)
            if entity == "CARD" and not passes_luhn(digits):
                continue
            if entity == "PHONE" and len(digits) < PHONE_MIN_DIGITS:
                continue
            pieces.append(text[copied_to : match.start()])
            pieces.append(placeholder_for(entity, found, mapping))
            copied_to = match.end()
        pieces.append(text[copied_to:])
        text = "".join(pieces)

    # Name detection sees only the text between placeholders, so it cannot damage one.
    parts = PLACEHOLDER_PATTERN.split(text)
    for index, part in enumerate(parts):
        if PLACEHOLDER_PATTERN.fullmatch(part) or not part.strip():
            continue
        try:
            results = analyzer().analyze(
                text=part, language="en", entities=NER_ENTITIES, score_threshold=NER_MIN_SCORE
            )
        except Exception as exc:
            # The message of a library error can quote the text, so only its type is logged.
            log.error("scrub.ner_failed", error=type(exc).__name__)
            if settings.scrub_fail_closed:
                raise ScrubError("name detection failed") from exc
            continue

        # Replaced from the end, so earlier positions stay valid.
        replaced_from = len(part)
        for result in sorted(results, key=lambda found_entity: found_entity.start, reverse=True):
            if result.end > replaced_from:
                continue
            found = part[result.start : result.end]
            placeholder = placeholder_for(result.entity_type, found, mapping)
            part = part[: result.start] + placeholder + part[result.end :]
            replaced_from = result.start
        parts[index] = part

    return "".join(parts), mapping


def scrub_value(value: Any, mapping: dict[str, str] | None = None) -> Any:
    """Scrub every string, key and number inside a JSON value."""
    if mapping is None:
        mapping = {}

    if isinstance(value, str):
        return scrub_text(value, mapping)[0]
    if isinstance(value, dict):
        scrubbed = {}
        for key, item in value.items():
            scrubbed[scrub_text(key, mapping)[0]] = scrub_value(item, mapping)
        return scrubbed
    if isinstance(value, list):
        return [scrub_value(item, mapping) for item in value]
    if isinstance(value, int) and not isinstance(value, bool):
        # A card or phone number sent as a JSON number is just as sensitive.
        text = str(value)
        scrubbed_text = scrub_text(text, mapping)[0]
        if scrubbed_text != text:
            return scrubbed_text
    return value
