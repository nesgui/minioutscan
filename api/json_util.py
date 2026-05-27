# minioutscan/api/json_util.py
"""Safely decode JSON text columns (tags, scan targets) stored in the database."""

import json
import logging
from typing import Any, List, Optional

logger = logging.getLogger(__name__)


def safe_target_strings(raw: Optional[str], *, context: str) -> Optional[List[str]]:
    """Decode JSON array stored for scan targets → list[str], or None if invalid."""
    lst = safe_json_list(raw, context=context)
    if lst is None:
        return None
    return [str(x) for x in lst]


def safe_json_list(raw: Optional[str], *, context: str = "field") -> Optional[List[Any]]:
    """Return a list if *raw* is valid JSON array, else None (no exception)."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        data = json.loads(s)
    except json.JSONDecodeError as exc:
        logger.warning("%s: JSON invalide — %s", context, exc)
        return None
    if isinstance(data, list):
        return data
    logger.warning("%s: attendu une liste JSON, reçu %s", context, type(data).__name__)
    return None
