"""Redis counters that stop a runaway agent: rate, steps per run, loops and daily spend.

Every operation that touches more than one Redis command runs in one MULTI transaction, so two
concurrent calls can never both slip under a limit.
"""

import time
import uuid
from datetime import date

from gatekeeper import db

RATE_WINDOW_SECONDS = 60
RATE_KEY_TTL_SECONDS = 120
RUN_TTL_SECONDS = 86400
SPEND_TTL_SECONDS = 172800  # two days, so a reservation made just before midnight can still settle
MICRO_USD_PER_USD = 1_000_000


async def check_rate(api_key_id: uuid.UUID, limit_per_minute: int) -> bool:
    """True if this call is within the key's calls-per-minute limit (sliding 60 second window)."""
    key = f"rate:{api_key_id}"
    now = time.time()
    async with db.redis_client.pipeline(transaction=True) as pipe:
        pipe.zremrangebyscore(key, 0, now - RATE_WINDOW_SECONDS)
        # The member must be unique, or two calls in the same instant would count as one.
        pipe.zadd(key, {f"{now}:{uuid.uuid4().hex}": now})
        pipe.zcard(key)
        pipe.expire(key, RATE_KEY_TTL_SECONDS)
        results = await pipe.execute()
    calls_in_window: int = results[2]
    return calls_in_window <= limit_per_minute


async def count_step(organization_id: uuid.UUID, run_id: str, max_calls: int) -> bool:
    """True if this call is within the run's call budget. Counts the call either way."""
    key = f"steps:{organization_id}:{run_id}"
    async with db.redis_client.pipeline(transaction=True) as pipe:
        pipe.incr(key)
        pipe.expire(key, RUN_TTL_SECONDS)
        results = await pipe.execute()
    calls_in_run: int = results[0]
    return calls_in_run <= max_calls


async def check_loop(
    organization_id: uuid.UUID, run_id: str, call_hash: str, threshold: int
) -> bool:
    """True if this call is a loop: the last `threshold` calls in the run were all this one."""
    key = f"loop:{organization_id}:{run_id}"
    async with db.redis_client.pipeline(transaction=True) as pipe:
        pipe.lpush(key, call_hash)
        pipe.ltrim(key, 0, threshold - 1)
        pipe.expire(key, RUN_TTL_SECONDS)
        pipe.lrange(key, 0, -1)
        results = await pipe.execute()
    recent_calls: list[str] = results[3]
    return len(recent_calls) == threshold and all(call == call_hash for call in recent_calls)


async def reserve_spend(
    organization_id: uuid.UUID, micro_usd: int, cap_micro_usd: int, day: date
) -> bool:
    """Book an estimated cost against the day's cap. False, and nothing booked, if over the cap."""
    key = f"spend:{organization_id}:{day.isoformat()}"
    async with db.redis_client.pipeline(transaction=True) as pipe:
        pipe.incrby(key, micro_usd)
        pipe.expire(key, SPEND_TTL_SECONDS)
        results = await pipe.execute()
    new_total: int = results[0]
    if new_total > cap_micro_usd:
        await db.redis_client.decrby(key, micro_usd)
        return False
    return True


async def read_spend(organization_id: uuid.UUID, day: date) -> int:
    """What the organization has spent (or reserved) today, in micro-USD."""
    value = await db.redis_client.get(f"spend:{organization_id}:{day.isoformat()}")
    if value is None:
        return 0
    return int(value)


async def settle_spend(
    organization_id: uuid.UUID, reserved_micro_usd: int, actual_micro_usd: int, day: date
) -> None:
    """Replace a reservation with the real cost, so the day's total stays accurate."""
    key = f"spend:{organization_id}:{day.isoformat()}"
    await db.redis_client.incrby(key, actual_micro_usd - reserved_micro_usd)
