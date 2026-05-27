# minioutscan/api/security.py
"""Redis-based security helpers: rate limiter, account lockout, refresh token JTI whitelist."""

import logging
from typing import Optional

import redis.asyncio as aioredis
from slowapi import Limiter
from slowapi.util import get_remote_address

from config import settings

logger = logging.getLogger(__name__)

# ── Slowapi rate limiter ──────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)

# ── Redis singleton ───────────────────────────────────────────────────────────
_redis_client: Optional[aioredis.Redis] = None


async def get_redis() -> aioredis.Redis:
    global _redis_client
    if _redis_client is None:
        _redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    return _redis_client


# ── Account lockout ───────────────────────────────────────────────────────────
_ATTEMPTS_KEY = "login:attempts:{}"
_BLOCKED_KEY = "login:blocked:{}"


async def is_locked_out(email: str) -> bool:
    """Returns True if the account is currently locked."""
    r = await get_redis()
    return bool(await r.get(_BLOCKED_KEY.format(email)))


async def record_failed_login(email: str) -> int:
    """Increments failed attempt counter. Triggers lockout at MAX_LOGIN_ATTEMPTS."""
    r = await get_redis()
    key = _ATTEMPTS_KEY.format(email)
    ttl = settings.LOCKOUT_MINUTES * 60
    count = await r.incr(key)
    await r.expire(key, ttl)
    if count >= settings.MAX_LOGIN_ATTEMPTS:
        await r.setex(_BLOCKED_KEY.format(email), ttl, "1")
        logger.warning(
            "Compte verrouillé après %d tentatives échouées : %s", count, email
        )
    return count


async def reset_login_attempts(email: str) -> None:
    """Clears failed attempt counter after successful login."""
    r = await get_redis()
    await r.delete(_ATTEMPTS_KEY.format(email))
    await r.delete(_BLOCKED_KEY.format(email))


# ── Refresh token JTI whitelist ───────────────────────────────────────────────
# On stocke le JTI (UUID du refresh token) en whitelist Redis.
# À chaque rotation, l'ancien JTI est consommé et le nouveau est enregistré.
# Le logout supprime le JTI → le refresh token devient immédiatement invalide.

_JTI_KEY = "refresh:jti:{}"


async def store_refresh_jti(jti: str, user_id: int, ttl_seconds: int) -> None:
    r = await get_redis()
    await r.setex(_JTI_KEY.format(jti), ttl_seconds, str(user_id))


async def consume_refresh_jti(jti: str) -> Optional[int]:
    """Atomically validates and deletes a JTI. Returns user_id or None if invalid/absent."""
    r = await get_redis()
    value = await r.getdel(_JTI_KEY.format(jti))
    return int(value) if value is not None else None
