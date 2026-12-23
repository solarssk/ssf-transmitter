"""Fetch users from Authentik via its REST API.

Requires:
  AUTHENTIK_URL   — base URL of your Authentik instance (e.g. https://idp.example.com)
  AUTHENTIK_TOKEN — API token with read access to users (create in Authentik:
                    Admin → Directory → Tokens → Create, type "API")
  APPLE_SCIM_GROUP_ID — (optional) Authentik group UUID; only members of this
                        group will be synced.  Leave unset to sync all internal users.

Return values:
  SourceDirectory — SCIM-mapped users and the count excluded during mapping
  None        — upstream error (network failure, auth error, etc.)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

from app.config import settings
from app.runtime_settings import active_options
from app.security.http_logging import response_metadata

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SourceDirectory:
    users: list[dict]
    skipped: int


def _map_to_scim(user: dict) -> dict:
    """Convert an Authentik user dict to an Apple SCIM 2.0 User object.

    Field mapping:
      Authentik pk    → externalId   (stable identifier used to match records)
      Authentik email → userName     (Apple uses email as the primary login)
      Authentik name  → name.givenName / name.familyName
      Authentik email → emails[].value
      Authentik is_active → active
    """
    full_name: str = user.get("name") or ""

    # UI-CONFIGURABLE(v1.x): scim.name_split_mode
    # Current: split display name on first space → givenName / familyName.
    # Works for European names; CJK/Arabic names may need a different strategy.
    # Future modes: "space" (default), "attributes" (Authentik first_name/last_name),
    # "full_as_given" (entire name → givenName, empty familyName for CJK).
    parts = full_name.split(" ", 1)
    given_name = parts[0]
    family_name = parts[1] if len(parts) > 1 else ""

    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "externalId": str(user["pk"]),
        "userName": (user.get("email") or user.get("username", "")).strip(),
        "name": {
            "givenName": given_name,
            "familyName": family_name,
            "formatted": full_name,
        },
        "emails": [{"value": (user.get("email") or "").strip(), "primary": True, "type": "work"}],
        "active": user.get("is_active", True),
    }


def _build_initial_users_url(base: str, group_id: str) -> str:
    """Return the first-page Authentik users URL, filtered by group if configured."""
    if group_id:
        logger.info("Apple SCIM: Authentik group filtering enabled group_id=%s", group_id)
        return f"{base}/api/v3/core/users/?groups_by_pk={group_id}&type=internal&page_size=500"
    logger.info("Apple SCIM: Authentik group filtering disabled — syncing all internal users")
    return f"{base}/api/v3/core/users/?type=internal&page_size=500"


def _log_page_error(resp: httpx.Response, group_id: str) -> None:
    """Log an appropriate error for a non-200 Authentik users-list response."""
    if group_id and resp.status_code == 403:
        logger.error(
            "Apple SCIM: configured APPLE_SCIM_GROUP_ID=%s could not be read "
            "(Authentik status=%s). Verify AUTHENTIK_TOKEN has permission to list users "
            "filtered by group membership.",
            group_id,
            resp.status_code,
        )
    else:
        logger.error("Authentik API error response=%s", response_metadata(resp))


def _validate_user(row: object) -> None:
    if not isinstance(row, dict) or not isinstance(row.get("is_active"), bool):
        raise ValueError
    if any(row.get(k) is not None and not isinstance(row[k], str) for k in ("name", "email")):
        raise ValueError
    if row.get("pk") is not None and type(row["pk"]) is not int:
        raise ValueError


def _read_page(data: object, page: int) -> tuple[list[dict], int, int]:
    if not isinstance(data, dict):
        raise ValueError
    rows = data.get("results")
    meta = data.get("pagination")
    if not isinstance(rows, list) or not isinstance(meta, dict):
        raise ValueError
    if any(type(meta.get(key)) is not int for key in ("current", "next", "count", "total_pages")):
        raise ValueError
    count, pages = meta["count"], meta["total_pages"]
    if meta["current"] != page or pages < page or meta["next"] != (page + 1 if page < pages else 0):
        raise ValueError
    if count < 0 or pages > max(1, count) or (not rows and count):
        raise ValueError
    return rows, count, pages


async def _fetch_page(
    client: httpx.AsyncClient, base_url: str, headers: dict, group_id: str, page: int
) -> tuple[list[dict], int, int] | None:
    # Only the page number changes. Keep the configured origin and filters.
    url = base_url if page == 1 else f"{base_url}&page={page}"
    resp = await client.get(url, headers=headers)
    if resp.status_code != 200:
        _log_page_error(resp, group_id)
        return None
    try:
        data = resp.json()
    except ValueError, RecursionError:
        logger.error("Authentik API returned non-JSON response=%s", response_metadata(resp))
        return None
    return _read_page(data, page)


def _append_users(rows: list[dict], users: list[dict], seen: set[int]) -> None:
    for row in rows:
        _validate_user(row)
        if pk := row.get("pk"):
            if pk in seen:
                raise ValueError
            seen.add(pk)
        users.append(row)


async def _fetch_all_users(base_url: str, headers: dict, group_id: str) -> list[dict] | None:
    """Finish the entire source read before allowing reconciliation."""
    users: list[dict] = []
    seen: set[int] = set()
    page = 1
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            first = await _fetch_page(client, base_url, headers, group_id, page)
            if first is None:
                return None
            rows, count, pages = first
            _append_users(rows, users, seen)
            for page in range(2, pages + 1):
                if len(users) >= count:
                    raise ValueError
                result = await _fetch_page(client, base_url, headers, group_id, page)
                if result is None:
                    return None
                if result[1:] != (count, pages):
                    raise ValueError
                _append_users(result[0], users, seen)
            if len(users) != count:
                raise ValueError
            return users
    except ValueError:
        logger.error("Authentik users listing incomplete or invalid on page %d", page)
        return None
    except httpx.HTTPError:
        logger.exception("Failed to fetch users from Authentik")
        return None


def _filter_and_map_users(all_users: list[dict]) -> list[dict]:
    """Drop users that cannot be represented in SCIM and map the rest."""
    mapped = []
    for u in all_users:
        pk = u.get("pk")
        if not pk:
            logger.warning("Apple SCIM: skipping Authentik user with missing pk — cannot map to SCIM externalId")
            continue
        ext_id = str(pk)
        email = (u.get("email") or "").strip()
        name = u.get("name") or ""
        if not email:
            # Log as ERROR — a user without email that was previously synced to Apple
            # will NOT receive an active=false deactivation update because we cannot
            # build a valid SCIM record without a userName. Clear the email in
            # Authentik only after disabling the account so the deactivation syncs first.
            logger.error(
                "Apple SCIM: skipping Authentik user pk=%s (no email) — "
                "cannot provision or deactivate in Apple without a userName; "
                "disable the account before removing the email",
                ext_id,
            )
            continue
        if not name.strip():
            logger.warning(
                "Apple SCIM: Authentik user pk=%s has no display name — givenName will be empty",
                ext_id,
            )
        mapped.append(_map_to_scim(u))
    return mapped


async def get_users() -> SourceDirectory | None:
    """Return all eligible Authentik users mapped to SCIM format.

    If APPLE_SCIM_GROUP_ID is set only members of that group are returned.
    Only internal accounts (type=internal) are included; service accounts are
    excluded regardless of the group filter.

    Returns:
        SourceDirectory: mapped accounts and the number excluded during mapping.
        None:       An upstream error occurred (misconfiguration, network, auth).
    """
    if not settings.authentik_url or not settings.authentik_token:
        logger.error("Authentik URL or token not configured")
        return None

    headers = {"Authorization": f"Bearer {settings.authentik_token}"}
    base = settings.authentik_url.rstrip("/")
    options = active_options()
    group_id = (options.group_id if options is not None else settings.apple_scim_group_id) or ""
    group_id = group_id.strip()
    url = _build_initial_users_url(base, group_id)

    all_users = await _fetch_all_users(url, headers, group_id)
    if all_users is None:
        return None

    if group_id:
        logger.info("Fetched %d Authentik users from Apple SCIM group %s", len(all_users), group_id)
    else:
        logger.info("Fetched %d internal Authentik users", len(all_users))

    mapped = _filter_and_map_users(all_users)
    return SourceDirectory(mapped, len(all_users) - len(mapped))
