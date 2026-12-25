"""Optional Redis cache with graceful in-memory fallback."""
import json
import time
from typing import Any, Optional
from app.config import get_settings

_mem_cache: dict = {}
_redis_client = None


def _get_redis():
    global _redis_client
    if _redis_client is not None:
        return _redis_client if _redis_client is not False else None
    settings = get_settings()
    if not settings.redis_url:
        _redis_client = False
        return None
    try:
        import redis
        client = redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=1)
        client.ping()
        _redis_client = client
        return client
    except Exception:
        _redis_client = False
        return None


def cache_get(key: str) -> Optional[Any]:
    client = _get_redis()
    if client:
        try:
            raw = client.get(key)
            return json.loads(raw) if raw else None
        except Exception:
            pass
    entry = _mem_cache.get(key)
    if entry and entry[1] > time.time():
        return entry[0]
    _mem_cache.pop(key, None)
    return None


def cache_set(key: str, value: Any, ttl_seconds: int = 30) -> None:
    client = _get_redis()
    if client:
        try:
            client.setex(key, ttl_seconds, json.dumps(value, default=str))
            return
        except Exception:
            pass
    _mem_cache[key] = (value, time.time() + ttl_seconds)


def cache_clear_prefix(prefix: str) -> None:
    client = _get_redis()
    if client:
        try:
            for k in client.scan_iter(match=f"{prefix}*"):
                client.delete(k)
        except Exception:
            pass
    for k in list(_mem_cache.keys()):
        if k.startswith(prefix):
            _mem_cache.pop(k, None)
