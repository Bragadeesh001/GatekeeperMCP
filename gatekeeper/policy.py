"""Tool policies: which rule applies to a tool, and what that rule says to do."""

from fnmatch import fnmatchcase

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeper.models import PolicyResult, Risk, ToolPolicy, Upstream


def evaluate(policies: list[ToolPolicy], tool: str, risk_hint: Risk | None) -> PolicyResult:
    """Pick the most specific matching rule. No match means a write that must be held."""
    matches = [row for row in policies if fnmatchcase(tool, row.tool_pattern)]
    if not matches:
        return PolicyResult(risk="write", action="hold")

    # A deny rule always wins, however specific the other matches are.
    denied = [row for row in matches if row.action == "deny"]
    candidates = denied if denied else matches

    # Most specific first: the longest pattern, then the one with the fewest wildcards.
    best = sorted(
        candidates, key=lambda row: (-len(row.tool_pattern), row.tool_pattern.count("*"))
    )[0]
    risk: Risk = best.risk  # type: ignore[assignment]
    action = best.action

    # The caller says this is a write, but the rule calls it a safe read: hold it for review.
    if risk_hint == "write" and risk == "read" and action == "allow":
        action = "hold"
    return PolicyResult(
        risk=risk,
        action=action,
        argument_rules=best.argument_rules,
        matched_pattern=best.tool_pattern,
    )


async def load_policies(
    session: AsyncSession, upstream_name: str
) -> tuple[Upstream, list[ToolPolicy]] | None:
    """The organization's upstream with this name and its rules, or None if there is none."""
    upstream = (
        await session.scalars(select(Upstream).where(Upstream.name == upstream_name))
    ).first()
    if upstream is None:
        return None
    rows = (
        await session.scalars(select(ToolPolicy).where(ToolPolicy.upstream_id == upstream.id))
    ).all()
    return upstream, list(rows)
