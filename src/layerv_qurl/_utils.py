"""Shared utilities for sync and async clients.

Underscore-prefixed helpers here (e.g. :func:`_validate_batch_create_shape`)
are **package-internal**, not strict module-private: they're imported
by both ``client.py`` and ``async_client.py`` to keep sync/async logic
in lockstep, but are excluded from the public ``from layerv_qurl import``
surface and carry no stability guarantees. Downstream consumers should
not import them directly.
"""

from __future__ import annotations

import base64
import dataclasses
import functools
import logging
import random
import re
import secrets
import time
import unicodedata
import uuid
from collections.abc import Iterable, Mapping, Set
from datetime import datetime, timedelta
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from ipaddress import ip_address
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.parse import quote, urlsplit

import httpx

from layerv_qurl.crid import key_matches
from layerv_qurl.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    GoneError,
    NotFoundError,
    QURLError,
    RateLimitError,
    ServerError,
    ValidationError,
)
from layerv_qurl.types import (
    QURL,
    AccessCode,
    AccessCodeListOutput,
    AccessGrant,
    AccessPolicy,
    AccessRule,
    AccessRuleLinkLimits,
    AccessRulePayment,
    AccessRules,
    AccessToken,
    AIAgentPolicy,
    APIKey,
    APIKeyListOutput,
    BatchCreateOutput,
    BatchItemError,
    BatchItemResult,
    CheckDetail,
    CheckoutSession,
    ConnectorInstallation,
    ConnectorInstallationCapabilities,
    ConnectorInstallationListOutput,
    ConnectorInstallationStats,
    CreateOutput,
    CredentialClaim,
    CurrentPeriodUsage,
    Customer,
    DailyUsage,
    DNSRecord,
    Domain,
    DomainListOutput,
    DomainVerifyOutput,
    InboxState,
    Invoice,
    InvoiceListOutput,
    LinkDefaults,
    ListOutput,
    MintOutput,
    Portal,
    PortalSession,
    Publisher,
    Quota,
    RateLimits,
    ReceivedHistory,
    ReceivedLink,
    RedeemAccessCodeOutput,
    ResolveOutput,
    Resource,
    ResourceDetail,
    ResourceHandle,
    ResourceListOutput,
    Session,
    SessionListOutput,
    SessionTerminateOutput,
    ShareLink,
    Usage,
    UsageCostEstimate,
    UsageDailyEntry,
    Webhook,
    WebhookDelivery,
    WebhookDeliveryListOutput,
    WebhookEventTypeInfo,
    WebhookEventTypesOutput,
    WebhookListOutput,
    _parse_dt,
)

if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger("layerv_qurl")
_T = TypeVar("_T")

DEFAULT_BASE_URL = "https://api.layerv.ai"
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RETRIES = 3
RETRYABLE_STATUS = {429, 502, 503, 504}
# POST and PATCH can consume tokens or extend expiry after committing;
# service 5xx responses are not cached for durable replay.
RETRYABLE_STATUS_NON_IDEMPOTENT = {429}
# POST/PATCH, plus any future PUT endpoints from the API contract, carry a
# qurl-service replay key so retried writes are tied to one logical operation.
# DELETE keeps the wider HTTP retry set without a key because repeated deletes
# are safe by HTTP semantics.
IDEMPOTENCY_METHODS = {"POST", "PUT", "PATCH"}

_RESOURCE_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]+$")

_ERROR_CLASS_MAP: dict[int, type[QURLError]] = {
    400: ValidationError,
    401: AuthenticationError,
    403: AuthorizationError,
    404: NotFoundError,
    409: ConflictError,
    410: GoneError,
    422: ValidationError,
    429: RateLimitError,
}


class UnsetType:
    """Sentinel for fields where omitted and explicit null differ."""


UNSET = UnsetType()


@functools.lru_cache(maxsize=1)
def default_user_agent() -> str:
    """Return the default User-Agent string, caching the version lookup."""
    try:
        v = _pkg_version("qurl-python")
    except PackageNotFoundError:
        v = "dev"
    return f"qurl-python-sdk/{v}"


def validate_base_url(base_url: str) -> str:
    """Normalize an HTTPS API URL or an HTTP URL for loopback development."""
    try:
        url = httpx.URL(base_url)
    except httpx.InvalidURL:
        raise ValueError("base_url must be a valid HTTP or HTTPS URL") from None
    if url.scheme not in ("http", "https") or not url.host:
        raise ValueError("base_url must be a valid HTTP or HTTPS URL")
    if url.userinfo or "?" in base_url or "#" in base_url:
        raise ValueError("base_url must not include credentials, a query, or a fragment")
    if url.scheme == "http" and url.host != "localhost":
        try:
            loopback = ip_address(url.host).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ValueError("base_url must use HTTPS unless it targets loopback")
    return str(url).rstrip("/")


def validate_id(value: str, name: str = "resource_id", *, sensitive: bool = False) -> str:
    """Validate that an ID is non-empty and contains no path traversal characters."""
    if not value or not _RESOURCE_ID_RE.fullmatch(value):
        shown = "<redacted>" if sensitive else repr(value)
        raise ValueError(f"Invalid {name}: {shown}")
    return value


def _serialize_value(v: Any) -> Any:
    """Serialize a single value for JSON, handling dataclasses/datetimes/lists/dicts.

    Unlike :func:`build_body` (which strips top-level ``None`` values so the
    request body only carries fields the caller explicitly set), this
    recursive helper preserves ``None`` values inside lists and nested
    dicts. This matters because some API fields use explicit ``null`` as a
    signalling value (e.g. ``"access_policy": {"ai_agent_policy": null}``
    to clear a policy). Dataclass fields still skip ``None`` because the
    dataclass itself distinguishes "unset" from "explicitly null".
    """
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.isoformat()
    if dataclasses.is_dataclass(v) and not isinstance(v, type):
        data: dict[str, Any] = {}
        for f in dataclasses.fields(v):
            value = getattr(v, f.name)
            if f.metadata.get("unmodeled"):
                # Response fields the SDK does not model, sent back as read (raw JSON);
                # a modeled name in it never overrides the modeled field, even when unset.
                data = {**_unmodeled(value, type(v)), **data}
            elif value is not None:
                data[f.name] = _serialize_value(value)
        return data
    if isinstance(v, list):
        return [_serialize_value(item) for item in v]
    if isinstance(v, dict):
        # Preserve explicit None inside nested dicts — callers who want
        # "drop this field" should omit it from the dict, not set it to None.
        return {k: _serialize_value(val) for k, val in v.items()}
    return v


def build_body(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Build a request body dict from kwargs, dropping top-level None values.

    Only strips ``None`` at the top level — nested values are preserved
    as-is by :func:`_serialize_value`. Always returns a dict (at least
    ``{}``) so POST/PATCH endpoints receive a valid JSON body. Nested
    dataclasses are recursively serialized to dicts.
    """
    body: dict[str, Any] = {}
    for k, v in kwargs.items():
        if v is None:
            continue
        body[k] = _serialize_value(v)
    return body


def build_credential_scopes(
    kind: str, scopes: Any, target: Any = None, claims: Any = None
) -> list[str] | None:
    """Validate the kind-dependent credential fields and return ``scopes``.

    The three fields are mutually exclusive by kind, and the server
    returns 400 ``invalid_input`` for either mismatch. Account ``api_key``
    credentials carry caller-chosen ``scopes`` and accept neither
    ``target`` nor ``claims``; ``enrollment_token`` scopes are
    server-assigned from ``target``, so sending ``scopes`` is rejected.
    """
    if kind == "enrollment_token":
        if scopes is not None:
            raise ValueError(
                "scopes: not accepted for kind='enrollment_token'; the server "
                "assigns them from target"
            )
        return None
    for field, value in (("target", target), ("claims", claims)):
        if value is not None:
            raise ValueError(f"{field}: only accepted for kind='enrollment_token'")
    if scopes is None:
        raise ValueError(f"scopes: required for kind={kind!r}")
    return build_string_list(scopes, "scopes")


def build_string_list(value: Any, field: str, *, allow_empty: bool = False) -> list[str]:
    """Build a non-empty list of strings without accepting strings or mappings."""
    if isinstance(value, str):
        raise ValueError(f"{field}: must be an iterable of strings, not a string")
    if isinstance(value, Mapping):
        raise ValueError(f"{field}: must be an iterable of strings, not a mapping")
    if isinstance(value, Set):
        raise ValueError(f"{field}: must be an ordered iterable of strings, not a set")
    if not isinstance(value, Iterable):
        raise ValueError(f"{field}: must be an iterable of strings")
    items = list(value)
    if not items and not allow_empty:
        raise ValueError(f"{field}: cannot be empty; pass at least one value")
    if any(not isinstance(item, str) for item in items):
        raise ValueError(f"{field}: all values must be strings")
    return items


def build_query_params(pairs: dict[str, Any]) -> dict[str, str]:
    """Build query params from optional values, dropping ``None`` values."""
    return {k: _query_value(v) for k, v in pairs.items() if v is not None}


def _query_value(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    if value is True:
        return "true"
    if value is False:
        return "false"
    return str(value)


def idempotency_headers(
    idempotency_key: str | None, *, min_length: int = 1
) -> dict[str, str] | None:
    """Build the optional Idempotency-Key header."""
    if idempotency_key is None:
        return None
    if len(idempotency_key) < min_length:
        raise ValueError(
            f"idempotency_key: must be at least {min_length} characters "
            f"(got {len(idempotency_key)})"
        )
    if len(idempotency_key) > 256:
        raise ValueError(
            f"idempotency_key: must be 256 characters or fewer (got {len(idempotency_key)})"
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in idempotency_key):
        raise ValueError("idempotency_key: must not contain control characters")
    return {"Idempotency-Key": idempotency_key}


def ensure_mutation_idempotency(method: str, headers: dict[str, str]) -> None:
    """Generate a per-call idempotency key for supported mutating requests."""
    if method.upper() not in IDEMPOTENCY_METHODS:
        return
    if any(key.lower() == "idempotency-key" for key in headers):
        return
    headers["Idempotency-Key"] = _uuid7()


def _uuid7() -> str:
    """Generate a UUIDv7 string for Python versions before stdlib uuid7.

    The random fields are for uniqueness, not monotonic ordering.
    """
    timestamp_ms = time.time_ns() // 1_000_000
    rand_a = secrets.randbits(12)
    rand_b = secrets.randbits(62)
    value = (
        (timestamp_ms << 80)
        | (0x7 << 76)
        | (rand_a << 64)
        | (0b10 << 62)
        | rand_b
    )
    return str(uuid.UUID(int=value))


def _meta_page(meta: dict[str, Any] | None) -> tuple[str | None, bool]:
    if not meta:
        return None, False
    return meta.get("next_cursor"), meta.get("has_more", False)


def _parse_list_items(data: Any, parser: Callable[[dict[str, Any]], _T]) -> list[_T]:
    if not isinstance(data, list):
        return []
    items: list[_T] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        try:
            items.append(parser(item))
        except KeyError as exc:
            missing = exc.args[0] if exc.args else "<unknown>"
            parser_name = getattr(parser, "__name__", "parser")
            logger.debug(
                "Skipping malformed API list item in %s: missing %r",
                parser_name,
                missing,
            )
            continue
    return items


def domain_path_segment(domain: str) -> str:
    """Encode a custom domain for use as one URL path segment."""
    return quote(domain, safe="")


def require_nonempty_update(body: dict[str, Any], method: str, fields: str) -> None:
    """Raise a consistent error when an update method has no fields."""
    if not body:
        raise ValueError(f"{method}: at least one field ({fields}) must be provided")


# ---- Spec-derived input validation --------------------------------------
# These mirror the constraints documented on each request schema in
# qurl/api/openapi.yaml so obvious mistakes fail fast with a ValueError
# instead of round-tripping to the API and coming back as a generic 400.

MAX_TARGET_URL = 2048
MAX_LABEL = 500
MAX_DESCRIPTION = 500
MAX_RESOURCE_NAME = 100
MAX_CUSTOM_DOMAIN = 253
MAX_MAX_SESSIONS = 1000
MAX_TAGS = 10
MAX_TAG_LENGTH = 50
# Tag item pattern mirrored from the OpenAPI spec schema
# `UpdateQurlRequest.tags.items.pattern` in qurl/api/openapi.yaml.
# Keep in lockstep with the spec — if the server pattern ever relaxes
# (e.g. allowing colons) the SDK must widen this regex or it will
# reject strings the API would otherwise accept.
_TAG_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9 _-]*$")
_ALIAS_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,62}[a-z0-9]$")
_JWT_LIKE_PATTERN = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_RESERVED_ALIASES = frozenset(
    {
        "setalias",
        "unsetalias",
        "get",
        "aliases",
        "admin",
        "claim",
        "register",
        "agent",
        "knock",
        "token",
        "bootstrap",
        "status",
        "info",
        "whoami",
        "revoke",
        "delete",
        "enable",
        "disable",
        "audit",
        "version",
        "health",
        "create",
        "new",
        "list",
        "help",
        "all",
        "frpc",
        "frps",
        "tunnel",
        "qurl",
        "me",
        "*",
    }
)
# target_url must use an http(s) scheme per the API's SSRF protection.
# This is a cheap client-side sanity check — the server is still the
# authoritative validator (e.g. it rejects localhost, cloud metadata,
# and private-range hosts; the SDK doesn't need to duplicate that).
_ALLOWED_URL_SCHEMES = ("http://", "https://")


def _require_max_length(value: str | None, field_name: str, maximum: int) -> None:
    if value is not None and len(value) > maximum:
        raise ValueError(
            f"{field_name}: must be {maximum} characters or fewer (got {len(value)})"
        )


def validate_required_string(value: str, field_name: str) -> None:
    """Validate required string request fields that have no richer local schema."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name}: must be a non-empty string")


def validate_alias(value: str | None, field_name: str = "alias") -> None:
    """Validate resource alias strings against the qurl-service contract."""
    if value is None:
        return
    if not isinstance(value, str) or not _ALIAS_PATTERN.match(value):
        raise ValueError(
            f"{field_name}: must be 3-64 lowercase alphanumeric characters or "
            "hyphens, start with a letter, and end alphanumeric"
        )
    if value in _RESERVED_ALIASES:
        raise ValueError(f"{field_name}: reserved alias")


def validate_nonnegative_int(value: int, field_name: str) -> None:
    """Validate required non-negative integer request fields."""
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field_name}: must be a non-negative integer")


def _require_http_url(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.startswith(_ALLOWED_URL_SCHEMES):
        raise ValueError(
            f"{field_name}: must start with http:// or https:// (got {repr(value)[:40]})"
        )
    _require_max_length(value, field_name, MAX_TARGET_URL)


def _require_max_sessions_in_range(value: int | None) -> None:
    if value is None:
        return
    # `bool` is a subclass of `int` in Python (True == 1, False == 0), so
    # a caller passing `max_sessions=True` would sneak through an
    # `isinstance(value, int)` check alone. Reject bool explicitly so
    # obvious type confusion fails loudly instead of silently meaning 1.
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"max_sessions: must be an integer (got {type(value).__name__})")
    if value < 0 or value > MAX_MAX_SESSIONS:
        raise ValueError(
            f"max_sessions: must be an integer between 0 and {MAX_MAX_SESSIONS} (got {value})"
        )


def _require_valid_tags(tags: list[str] | None) -> None:
    if tags is None:
        return
    if len(tags) > MAX_TAGS:
        raise ValueError(f"tags: max {MAX_TAGS} items allowed (got {len(tags)})")
    for tag in tags:
        if not isinstance(tag, str) or len(tag) < 1 or len(tag) > MAX_TAG_LENGTH:
            raise ValueError(
                f"tags: each tag must be 1-{MAX_TAG_LENGTH} characters "
                f"(got {len(tag) if isinstance(tag, str) else type(tag).__name__})"
            )
        if not _TAG_PATTERN.match(tag):
            raise ValueError(
                "tags: each tag must start with an alphanumeric and contain only "
                "letters, numbers, spaces, underscores, or hyphens"
            )


def validate_resource_name(name: str | None) -> None:
    """Mirror the API's ValidatePreviewName rule (100 characters, one line, no hidden chars)."""
    if name is None:
        return
    validate_required_string(name, "name")
    _require_max_length(name, "name", MAX_RESOURCE_NAME)
    # Same rule as the service's ValidatePreviewName (100 code points; refuses
    # Cc, Cf -- including ZWJ emoji sequences -- U+2028/9 and padding).
    if name.strip() != name or any(
        unicodedata.category(c) in {"Cc", "Cf", "Zl", "Zp"} for c in name
    ):
        raise ValueError(
            "name: must be one line without hidden characters or surrounding whitespace"
        )


def validate_create_input(
    *,
    target_url: str,
    name: str | None = None,
    label: str | None = None,
    max_sessions: int | None = None,
    custom_domain: str | None = None,
) -> None:
    """Validate a single create_qurl input against spec-documented constraints.

    Used by both ``create()`` and ``batch_create()`` (for each item).
    Raises ``ValueError`` on constraint violations so obvious mistakes
    fail fast instead of round-tripping to the API.
    """
    # `repr(...)[:40]` inside `_require_http_url` avoids the old
    # `target_url[:32]!r` trap for non-subscriptable inputs (None, int,
    # bool, ...), surfacing a clean ValueError instead of TypeError.
    _require_http_url(target_url, "target_url")
    validate_resource_name(name)
    _require_max_length(label, "label", MAX_LABEL)
    _require_max_length(custom_domain, "custom_domain", MAX_CUSTOM_DOMAIN)
    _require_max_sessions_in_range(max_sessions)


def validate_update_input(
    *,
    description: str | None = None,
    tags: list[str] | None = None,
    custom_domain: str | None = None,
) -> None:
    """Validate update_qurl input against spec-documented constraints."""
    _require_max_length(description, "description", MAX_DESCRIPTION)
    _require_max_length(custom_domain, "custom_domain", MAX_CUSTOM_DOMAIN)
    _require_valid_tags(tags)


def validate_domain_input(domain: str) -> None:
    """Validate custom-domain strings before using them in URL path segments."""
    validate_required_string(domain, "domain")
    _require_max_length(domain, "domain", MAX_CUSTOM_DOMAIN)


def validate_webhook_url(url: str) -> None:
    """Validate webhook callback URLs with the same basic HTTP(S) guard."""
    _require_http_url(url, "url")


def validate_mint_input(
    *,
    label: str | None = None,
    max_sessions: int | None = None,
) -> None:
    """Validate mint_link input against spec-documented constraints."""
    _require_max_length(label, "label", MAX_LABEL)
    _require_max_sessions_in_range(max_sessions)


def validate_resource_qurl_ids(resource_id: str, qurl_id: str) -> None:
    """Keep bearer tokens out of token-management paths and errors."""
    validate_resource_locator(resource_id)
    validate_id(qurl_id, "qurl_id", sensitive=True)
    if not qurl_id.startswith("q_") or len(qurl_id) == 2:
        raise ValueError("qurl_id must be the qURL display ID returned by the API")


def validate_resource_locator(resource_id: str) -> None:
    """Keep token IDs off resource-wide deletion; the API validates public keys."""
    validate_id(resource_id, sensitive=True)
    if resource_id.startswith(("q_", "at_")):
        raise ValueError(
            f"resource locator cannot start with {resource_id[:2]!r}; "
            "use a CRID or resource public key, or revoke_resource_qurl for one token"
        )


def _parse_access_policy(data: dict[str, Any] | None) -> AccessPolicy | None:
    """Parse an AccessPolicy from API response data."""
    if data is None:
        return None
    ai_policy = None
    ap = data.get("ai_agent_policy")
    # Guard against non-dict values (e.g. API returning a bare string
    # or boolean for ai_agent_policy). Without this, `.get("block_all")`
    # would raise AttributeError. Consistent with the defensive posture
    # in `_validate_batch_create_shape`.
    if isinstance(ap, dict):
        ai_policy = AIAgentPolicy(
            block_all=ap.get("block_all"),
            deny_categories=ap.get("deny_categories"),
            allow_categories=ap.get("allow_categories"),
        )
    return AccessPolicy(
        ip_allowlist=data.get("ip_allowlist"),
        ip_denylist=data.get("ip_denylist"),
        geo_allowlist=data.get("geo_allowlist"),
        geo_denylist=data.get("geo_denylist"),
        user_agent_allow_regex=data.get("user_agent_allow_regex"),
        user_agent_deny_regex=data.get("user_agent_deny_regex"),
        ai_agent_policy=ai_policy,
    )


def parse_access_token(data: dict[str, Any]) -> AccessToken:
    """Parse a qURL token summary."""
    return AccessToken(
        qurl_id=data["qurl_id"],
        status=data["status"],
        one_time_use=data.get("one_time_use", False),
        max_sessions=data.get("max_sessions", 0),
        session_duration=data.get("session_duration", 0),
        use_count=data.get("use_count", 0),
        label=data.get("label"),
        qurl_site=data.get("qurl_site"),
        access_policy=_parse_access_policy(data.get("access_policy")),
        created_at=_parse_dt(data.get("created_at")),
        expires_at=_parse_dt(data.get("expires_at")),
    )


def _parse_access_token_preview_items(data: Any) -> list[AccessToken]:
    if not isinstance(data, list):
        return []
    return [
        parse_access_token(item)
        for item in data
        if isinstance(item, dict) and "qurl_id" in item and "status" in item
    ]


def parse_qurl(data: dict[str, Any]) -> QURL:
    """Parse a qURL resource from API response data."""
    tokens = None
    # API returns "qurls" array; SDK exposes as "access_tokens" for clarity.
    raw_tokens = data.get("qurls") if "qurls" in data else data.get("access_tokens")
    if raw_tokens is not None:
        tokens = _parse_list_items(raw_tokens, parse_access_token)
    return QURL(
        resource_id=data["resource_id"],
        target_url=data.get("target_url"),
        status=data["status"],
        created_at=_parse_dt(data.get("created_at")),
        expires_at=_parse_dt(data.get("expires_at")),
        description=data.get("description"),
        tags=data.get("tags") or [],
        qurl_site=data.get("qurl_site"),
        custom_domain=data.get("custom_domain"),
        slug=data.get("slug"),
        qurl_count=data.get("qurl_count"),
        access_tokens=tokens,
    )


def parse_create_output(data: dict[str, Any]) -> CreateOutput:
    """Parse a CreateOutput from API response data."""
    # Normalize empty-string `qurl_id` → None for idiomatic truthiness
    # checks. Intentionally asymmetric with `label` (preserved as-is):
    # `""` is never a meaningful identifier but IS a meaningful "cleared"
    # value for user-facing metadata.
    qurl_id = data.get("qurl_id") or None
    return CreateOutput(
        resource_id=data["resource_id"],
        qurl_link=data["qurl_link"],
        qurl_site=data["qurl_site"],
        expires_at=_parse_dt(data.get("expires_at")),
        qurl_id=qurl_id,
        label=data.get("label"),
        branded_domain=data.get("branded_domain"),
        resource_type=data.get("type"),
    )


def parse_mint_output(data: dict[str, Any]) -> MintOutput:
    """Parse a MintOutput from API response data."""
    return MintOutput(
        qurl_link=data["qurl_link"],
        qurl_id=data.get("qurl_id") or None,
        expires_at=_parse_dt(data.get("expires_at")),
        branded_domain=data.get("branded_domain"),
        resource_type=data.get("type"),
    )


def _parse_access_grant(data: dict[str, Any] | None) -> AccessGrant | None:
    if data is None:
        return None
    return AccessGrant(
        expires_in=data["expires_in"],
        granted_at=_parse_dt(data.get("granted_at")),
        src_ip=data.get("src_ip", ""),
    )


def parse_resolve_output(data: dict[str, Any]) -> ResolveOutput:
    """Parse a ResolveOutput from API response data."""
    return ResolveOutput(
        target_url=data.get("target_url"),
        resource_id=data["resource_id"],
        access_grant=_parse_access_grant(data.get("access_grant")),
    )


# ---- Portal verbs (mirrors qurl-go) --------------------------------------
# Shared by client.py and async_client.py so the portal surface stays in
# lockstep between the sync and async clients and with qurl-go's
# client-side option guardrails.

#: Client-side floor for portal lifetimes, mirroring qurl-go's ``ValidFor``.
#: The LayerV API remains the source of truth for account limits; there is
#: intentionally no SDK-side maximum.
MIN_PORTAL_VALID_FOR_SECONDS = 60
#: Client-side floor for session durations, mirroring qurl-go's
#: ``WithSessionDuration`` (at least one second; zero is rejected rather
#: than treated as the server default).
MIN_SESSION_DURATION_SECONDS = 1


def serialize_api_duration(
    value: str | timedelta | None, *, field_name: str, minimum_seconds: int
) -> str | None:
    """Serialize a duration option to the API's h/m/s duration grammar.

    Strings pass through unvalidated — the server is authoritative, same
    as the REST-shaped ``expires_in`` fields. :class:`~datetime.timedelta`
    values get qurl-go's client-side guardrails: whole seconds only and at
    least ``minimum_seconds``. Serialized with hours as the largest unit
    so all API duration fields use the same grammar across SDKs.
    """
    if value is None:
        return None
    if isinstance(value, str):
        if not value.strip():
            raise ValueError(f"{field_name}: must be a non-empty duration string")
        return value
    if isinstance(value, timedelta):
        total = value.total_seconds()
        # Minimum before whole-seconds, matching qurl-go's check order so
        # e.g. 30.5s reports "at least 60s" in both SDKs.
        if total < minimum_seconds:
            raise ValueError(f"{field_name}: must be at least {minimum_seconds}s")
        seconds = int(total)
        if seconds != total:
            raise ValueError(f"{field_name}: must be whole seconds")
        if seconds % 3600 == 0:
            return f"{seconds // 3600}h"
        if seconds % 60 == 0:
            return f"{seconds // 60}m"
        return f"{seconds}s"
    raise ValueError(
        f"{field_name}: must be a duration string (e.g. '5m') or datetime.timedelta"
    )


def validate_portal_target_url(target_url: str) -> None:
    """Reject malformed target URLs and embedded credentials (qurl-go parity).

    The portal verbs mirror qurl-go's ``ProtectURL`` guardrails: http(s)
    scheme, a host, and no userinfo. The REST-shaped compatibility layer
    keeps its original prefix-only check so its accepted inputs don't
    change.

    A userinfo URL contains credentials that must stay out of logs and
    tracebacks, so the userinfo check runs FIRST with a non-echoing error
    — before ``_require_http_url``, which echoes its input. Otherwise a
    credentialed URL with a bad scheme (``ftp://user:pass@host``) would
    leak the password through the scheme error before ever reaching the
    userinfo branch.
    """
    if not isinstance(target_url, str) or not target_url.strip():
        raise ValueError("target_url: must be a non-empty string")
    try:
        parts = urlsplit(target_url)
        # Accessed inside the try: .hostname can also raise ValueError
        # for malformed netlocs (e.g. unbalanced IPv6 brackets).
        username, password, hostname = parts.username, parts.password, parts.hostname
    except ValueError:
        raise ValueError("target_url: malformed URL") from None
    if username is not None or password is not None:
        # Reject credentials before any echoing validator sees the URL.
        raise ValueError(
            "target_url: must not include embedded credentials (userinfo)"
        )
    # Safe to echo now: the URL carries no userinfo. This enforces the
    # http(s) scheme and length and gives a helpful (input-echoing) error
    # for credential-free malformed URLs.
    _require_http_url(target_url, "target_url")
    if not hostname:
        raise ValueError("target_url: must include a host")


def build_protect_body(
    *,
    target_url: str,
    name: str | None,
    description: str | None,
    tags: list[str] | None,
    custom_domain: str | None,
    alias: str | None,
    private: bool | None = None,
) -> dict[str, Any]:
    """Validate protect-url inputs and build the create-resource request body."""
    validate_portal_target_url(target_url)
    validate_resource_name(name)
    validate_optional_bool(private, "private")
    validate_update_input(
        description=description, tags=tags, custom_domain=custom_domain
    )
    validate_alias(alias)
    return build_body(
        {
            "target_url": target_url,
            "name": name,
            "description": description,
            "tags": tags,
            "custom_domain": custom_domain,
            "alias": alias,
            "private": private,
        }
    )


def require_connector_resource(
    resources: list[Resource], connector_id: str
) -> Resource:
    """Select the single slug-matching resource from a connector lookup.

    Like qurl-go's ``GetConnectorResourceBySlug``, validate the immutable
    slug rather than the optional, mutable alias. The lookup must return
    exactly one resource whose slug equals the connector id.
    Raises the portal surface's client-detected errors (``status=0``)
    otherwise — see :meth:`QURLClient.connector_resource` for the mapping.

    ASSUMPTION: ``resources`` is the complete result set for the slug —
    ``slug`` is an exact, unique server-side filter, so a connector maps
    to at most one resource. This is the same contract qurl-go relies on;
    the caller passes a single ``list_resources(slug=...)`` page and does
    not paginate. If ``slug`` ever became a non-exact (prefix/substring)
    filter whose matches could span pages, the ``len > 1`` ambiguity guard
    below could be evaded and this lookup would need to page through the
    full set.
    """
    if not resources:
        raise NotFoundError(
            status=0,
            code="resource_not_found",
            title="Resource Not Found",
            detail=f"connector_resource: no resource found for connector {connector_id!r}",
        )
    if len(resources) > 1:
        raise QURLError(
            status=0,
            code="ambiguous_resource",
            title="Ambiguous Resource",
            detail=(
                f"connector_resource: connector {connector_id!r} returned "
                f"{len(resources)} resources"
            ),
        )
    resource = resources[0]
    if resource.slug != connector_id:
        raise ValidationError(
            status=0,
            code="unexpected_response",
            title="Unexpected Response",
            detail=(
                f"connector_resource: connector {connector_id!r} returned a "
                "resource with a missing or different slug"
            ),
        )
    return resource


def build_portal_body(
    *,
    valid_for: str | timedelta | None,
    label: str | None,
    one_time_use: bool | None,
    max_sessions: int | None,
    session_duration: str | timedelta | None,
) -> dict[str, Any]:
    """Validate portal options and build a create-portal request body."""
    # qurl-go's WithLabel rejects empty labels; the REST-shaped mint_link
    # keeps its permissive behavior, so the check lives here rather than
    # in validate_mint_input.
    if label is not None and not label.strip():
        raise ValueError("label: must not be empty")
    validate_mint_input(label=label, max_sessions=max_sessions)
    return build_body(
        {
            "expires_in": serialize_api_duration(
                valid_for,
                field_name="valid_for",
                minimum_seconds=MIN_PORTAL_VALID_FOR_SECONDS,
            ),
            "label": label,
            "one_time_use": one_time_use,
            "max_sessions": max_sessions,
            "session_duration": serialize_api_duration(
                session_duration,
                field_name="session_duration",
                minimum_seconds=MIN_SESSION_DURATION_SECONDS,
            ),
        }
    )


def parse_portal(data: dict[str, Any]) -> Portal:
    """Parse a Portal from a create-portal API response.

    Fails closed like qurl-go when the response lacks its identity
    fields — a portal without a resource id or link is not actionable.
    Everything else is optional because the two mint endpoints differ in
    which ancillary fields they return.
    """
    resource_id = data.get("resource_id")
    qurl_link = data.get("qurl_link")
    if not resource_id or not qurl_link:
        raise ValidationError(
            status=0,
            code="unexpected_response",
            title="Unexpected Response",
            detail="create portal: API response is missing resource_id or qurl_link",
        )
    validate_response_identity(data)
    return Portal(
        resource_id=resource_id,
        crid=data.get("crid"),
        link=qurl_link,
        site=data.get("qurl_site"),
        expires_at=_parse_dt(data.get("expires_at")),
        # Same empty-string → None normalization as parse_create_output.
        qurl_id=data.get("qurl_id") or None,
        label=data.get("label"),
    )


# qurl-go's offline signed-fragment links have the four-part shape
# <version>.<claims>.<secret>.<sig>. We match any fragment of 3+
# dot-separated base64url parts — broad enough to catch malformed or
# future-versioned signed links — only to give them a precise error below
# (a bare access token never contains a dot, so there's no overlap).
_SIGNED_FRAGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2,}$")
# Access tokens carry the stable ``at_`` prefix and a lowercase
# base64url-ish charset (the server enforces the exact
# ``^at_[a-z0-9_-]{22}$`` form). We pin the prefix and charset — both
# stable — but leave the length open so a future token-length change
# doesn't make the SDK reject links the platform still mints. This is a
# cheap "looks like a token" sanity check; the server stays authoritative.
#
# INVARIANT: this pattern must stay a strict subset of ``_RESOURCE_ID_RE``.
# ``enter_portal`` validates the extracted token here (a non-echoing error)
# and then hands it to ``resolve`` → ``validate_id``, whose error DOES echo
# the value. As long as anything matching this pattern also matches
# ``_RESOURCE_ID_RE``, that echoing check never fires on the enter_portal
# path, so a credential can't leak into a ``validate_id`` error. Loosening
# this charset beyond ``_RESOURCE_ID_RE`` would reopen that leak.
_ACCESS_TOKEN_RE = re.compile(r"^at_[a-z0-9_-]+$")


def extract_access_token(qurl_link: str) -> str:
    """Extract the access token from a qURL link, or pass a bare token through.

    Platform-issued links carry the access token in the URL fragment
    (``https://qurl.link/#at_...``); a bare ``at_...`` token is accepted
    as-is. Error messages deliberately do not echo the input — qURL links
    are credentials and must stay out of logs and tracebacks.
    """
    if not isinstance(qurl_link, str) or not qurl_link.strip():
        raise ValueError("qurl_link: must be a non-empty string")
    # Tolerate surrounding whitespace/newlines from a copy-paste.
    qurl_link = qurl_link.strip()
    # The platform fragment is exactly the token (qurl-service builds
    # links as ``https://<domain>/#<tokenID>`` with nothing appended), so
    # the whole fragment is the token. If links ever grew fragment
    # parameters (``#at_xxx&ref=...``), this would need to parse the token
    # out of the fragment rather than equate them.
    token = qurl_link.split("#", 1)[1] if "#" in qurl_link else qurl_link
    if _SIGNED_FRAGMENT_RE.match(token):
        raise ValueError(
            "qurl_link: this is a signed qURL link (offline fragment format), "
            "which cannot be opened through the API resolver — enter_portal "
            "only accepts platform links (https://qurl.link/#at_...) or bare "
            "access tokens"
        )
    if not _ACCESS_TOKEN_RE.match(token):
        raise ValueError(
            "qurl_link: no access token found — pass a platform qURL link "
            "(https://qurl.link/#at_...) or a bare access token (at_...)"
        )
    return token


def resource_handle_from_resolve(out: ResolveOutput) -> ResourceHandle:
    """Map a ResolveOutput onto the portal-verb ResourceHandle.

    Fails closed like qurl-go's ``EnterPortal``: a grant that carries no
    resource URL is not actionable, so raise instead of handing back an
    empty handle. Uses the same client-detected-failure convention as
    the batch_create shape guard (``status=0``, ``unexpected_response``).
    """
    if not out.target_url:
        raise ValidationError(
            status=0,
            code="unexpected_response",
            title="Unexpected Response",
            detail="enter_portal: access was granted but the API returned no resource URL",
        )
    open_seconds = out.access_grant.expires_in if out.access_grant else 0
    return ResourceHandle(
        resource_url=out.target_url,
        open_seconds=open_seconds,
        resource_id=out.resource_id,
    )


def parse_quota(data: dict[str, Any]) -> Quota:
    """Parse a Quota from API response data."""
    return Quota(
        # Fall back to the same sentinel the dataclass default uses
        # (see ``Quota.plan`` in types.py) so a malformed API response
        # that omits the field produces a consistent "not-yet-populated"
        # value regardless of whether the Quota was constructed via
        # parse_quota or directly. In practice the /v1/quota endpoint
        # always returns a populated plan string, so this fallback is
        # only hit for malformed responses or internal bootstrap paths.
        plan=data.get("plan", "unknown"),
        period_start=_parse_dt(data.get("period_start")),
        period_end=_parse_dt(data.get("period_end")),
        rate_limits=_parse_rate_limits(data.get("rate_limits")),
        usage=_parse_usage_block(data.get("usage")),
    )


def _parse_rate_limits(data: dict[str, Any] | None) -> RateLimits | None:
    if data is None:
        return None
    return RateLimits(
        create_per_minute=data.get("create_per_minute", 0),
        create_per_hour=data.get("create_per_hour", 0),
        list_per_minute=data.get("list_per_minute", 0),
        resolve_per_minute=data.get("resolve_per_minute", 0),
        max_active_qurls=data.get("max_active_qurls"),
        max_expiry_seconds=data.get("max_expiry_seconds", 0),
        max_active_resources=data.get("max_active_resources"),
        max_data_transfer_bytes=data.get("max_data_transfer_bytes"),
    )


def _parse_usage_block(data: dict[str, Any] | None) -> Usage | None:
    if data is None:
        return None
    return Usage(
        qurls_created=data.get("qurls_created", 0),
        active_qurls=data.get("active_qurls"),
        # Nullable per the API spec — the field is null when
        # max_active_qurls is unlimited.
        active_qurls_percent=data.get("active_qurls_percent"),
        total_accesses=data.get("total_accesses", 0),
        active_resources=data.get("active_resources"),
        active_resources_percent=data.get("active_resources_percent"),
        data_transfer_bytes=data.get("data_transfer_bytes"),
    )


def parse_list_output(data: Any, meta: dict[str, Any] | None) -> ListOutput:
    """Parse a ListOutput from API response data."""
    next_cursor, has_more = _meta_page(meta)
    qurls = _parse_list_items(data, parse_qurl)
    return ListOutput(qurls=qurls, next_cursor=next_cursor, has_more=has_more)


def _parse_resource(data: dict[str, Any], *, strict_identity: bool) -> Resource:
    resource_id = data["resource_id"] if strict_identity else data.get("resource_id", "")
    status = data["status"] if strict_identity else data.get("status", "unknown")
    validate_response_identity(data)
    private = data.get("private")
    access_requests = data.get("access_requests")
    for value in (private, access_requests):
        if value is not None and not isinstance(value, bool):
            raise unexpected_response("invalid resource privacy or access_requests")
    device_keys = data.get("allowed_device_keys")
    if device_keys is not None and (
        not isinstance(device_keys, list) or any(not isinstance(key, str) for key in device_keys)
    ):
        raise unexpected_response("invalid resource allowed_device_keys")
    return Resource(
        resource_id=resource_id,
        crid=data.get("crid"),
        private=private,
        access_requests=access_requests,
        allowed_device_keys=device_keys,
        status=status,
        resource_type=data.get("type"),
        target_url=data.get("target_url"),
        knock_resource_id=data.get("knock_resource_id"),
        description=data.get("description"),
        tags=data.get("tags") or [],
        custom_domain=data.get("custom_domain"),
        alias=data.get("alias"),
        slug=data.get("slug"),
        preserve_host=data.get("preserve_host", False),
        session_duration_cap=data.get("session_duration_cap"),
        qurl_count=data.get("qurl_count"),
        created_at=_parse_dt(data.get("created_at")),
        expires_at=_parse_dt(data.get("expires_at")),
        tombstoned_at=_parse_dt(data.get("tombstoned_at")),
        link_defaults=_parse_link_defaults(data.get("link_defaults")),
    )


def _parse_link_defaults(data: Any) -> LinkDefaults | None:
    if data is None:
        return None
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("expires_in"), str)
        or not isinstance(data.get("one_time_use", False), bool)
        or _mistyped(data, ("session_duration", "rule_name"), optional=True)
    ):
        raise unexpected_response("invalid resource link_defaults")
    return LinkDefaults(
        expires_in=data["expires_in"],
        one_time_use=data.get("one_time_use", False),
        session_duration=data.get("session_duration"),
        rule_name=data.get("rule_name"),
    )


def parse_resource(data: dict[str, Any]) -> Resource:
    """Parse a resource-management API resource."""
    return _parse_resource(data, strict_identity=True)


def parse_resource_detail(data: dict[str, Any]) -> ResourceDetail:
    """Parse a resource detail response."""
    raw_resource = data.get("resource")
    resource = _parse_resource(
        raw_resource if isinstance(raw_resource, dict) else {},
        strict_identity=False,
    )
    qurls = _parse_access_token_preview_items(data.get("qurls"))
    return ResourceDetail(resource=resource, qurls=qurls)


def parse_resource_list_output(
    data: Any, meta: dict[str, Any] | None
) -> ResourceListOutput:
    """Parse a resource list response."""
    next_cursor, has_more = _meta_page(meta)
    resources = _parse_list_items(data, parse_resource)
    return ResourceListOutput(resources=resources, next_cursor=next_cursor, has_more=has_more)


def parse_session(data: dict[str, Any]) -> Session:
    """Parse an active resource session."""
    return Session(
        session_id=data["session_id"],
        qurl_id=data.get("qurl_id"),
        src_ip=data.get("src_ip"),
        user_agent=data.get("user_agent"),
        created_at=_parse_dt(data.get("created_at")),
        last_seen_at=_parse_dt(data.get("last_seen_at")),
    )


def parse_session_list_output(data: Any) -> SessionListOutput:
    """Parse an active session list response."""
    sessions = _parse_list_items(data, parse_session)
    return SessionListOutput(sessions=sessions)


def parse_session_terminate_output(data: dict[str, Any] | None) -> SessionTerminateOutput:
    """Parse a session termination response."""
    return SessionTerminateOutput(terminated=(data or {}).get("terminated", 0))


def _parse_dns_record(data: dict[str, Any]) -> DNSRecord:
    return DNSRecord(
        type=data.get("type", ""),
        name=data.get("name", ""),
        value=data.get("value", ""),
        verified=data.get("verified", False),
    )


# Object identity fields stay strict so malformed rows fail at the parser,
# while ancillary fields use defaults for partial-payload tolerance.
def parse_domain(data: dict[str, Any]) -> Domain:
    """Parse a custom domain response."""
    return Domain(
        domain=data["domain"],
        status=data["status"],
        verification_token=data.get("verification_token"),
        token_expires_at=_parse_dt(data.get("token_expires_at")),
        acme_cname_target=data.get("acme_cname_target"),
        created_at=_parse_dt(data.get("created_at")),
        verified_at=_parse_dt(data.get("verified_at")),
        activated_at=_parse_dt(data.get("activated_at")),
        ready_for_qurls=data.get("ready_for_qurls", False),
        dns_records=[
            _parse_dns_record(r)
            for r in data.get("dns_records") or []
            if isinstance(r, dict)
        ],
    )


def parse_domain_list_output(data: Any, meta: dict[str, Any] | None) -> DomainListOutput:
    """Parse a custom-domain list response."""
    next_cursor, has_more = _meta_page(meta)
    domains = _parse_list_items(data, parse_domain)
    return DomainListOutput(domains=domains, next_cursor=next_cursor, has_more=has_more)


def _parse_check_detail(data: dict[str, Any]) -> CheckDetail:
    return CheckDetail(
        verified=data.get("verified", False),
        error=data.get("error"),
        found=data.get("found"),
    )


def parse_domain_verify_output(data: dict[str, Any]) -> DomainVerifyOutput:
    """Parse custom-domain verification output."""
    checks = {
        name: _parse_check_detail(check)
        for name, check in data.get("checks", {}).items()
        if isinstance(check, dict)
    }
    return DomainVerifyOutput(
        domain=data["domain"],
        status=data["status"],
        checks=checks,
    )


def parse_webhook(data: dict[str, Any]) -> Webhook:
    """Parse webhook subscription data."""
    return Webhook(
        webhook_id=data["webhook_id"],
        owner_id=data.get("owner_id"),
        url=data.get("url", ""),
        events=data.get("events") or [],
        status=data.get("status"),
        description=data.get("description"),
        created_at=_parse_dt(data.get("created_at")),
        updated_at=_parse_dt(data.get("updated_at")),
        failure_count=data.get("failure_count", 0),
        last_delivery_success=data.get("last_delivery_success"),
        last_delivery_time=data.get("last_delivery_time"),
        secret=data.get("secret"),
    )


def parse_webhook_list_output(data: Any, meta: dict[str, Any] | None) -> WebhookListOutput:
    """Parse a webhook list response."""
    next_cursor, has_more = _meta_page(meta)
    webhooks = _parse_list_items(data, parse_webhook)
    return WebhookListOutput(webhooks=webhooks, next_cursor=next_cursor, has_more=has_more)


def parse_webhook_delivery(data: dict[str, Any]) -> WebhookDelivery:
    """Parse webhook delivery data."""
    return WebhookDelivery(
        delivery_id=data["delivery_id"],
        webhook_id=data.get("webhook_id"),
        event_type=data.get("event_type"),
        status=data.get("status"),
        response_code=data.get("response_code"),
        response_body=data.get("response_body"),
        error_message=data.get("error_message"),
        duration_ms=data.get("duration_ms"),
        retry_count=data.get("retry_count", 0),
        created_at=_parse_dt(data.get("created_at")),
        completed_at=_parse_dt(data.get("completed_at")),
    )


def parse_webhook_delivery_list_output(
    data: Any, meta: dict[str, Any] | None
) -> WebhookDeliveryListOutput:
    """Parse a webhook delivery list response."""
    next_cursor, has_more = _meta_page(meta)
    deliveries = _parse_list_items(data, parse_webhook_delivery)
    return WebhookDeliveryListOutput(
        deliveries=deliveries, next_cursor=next_cursor, has_more=has_more
    )


def _parse_event_type_info(data: dict[str, Any]) -> WebhookEventTypeInfo:
    return WebhookEventTypeInfo(
        type=data.get("type", ""),
        category=data.get("category"),
        description=data.get("description"),
    )


def parse_webhook_event_types_output(data: Any) -> WebhookEventTypesOutput:
    """Parse supported webhook event types."""
    events = [
        event
        for event in _parse_list_items(data, _parse_event_type_info)
        if event.type
    ]
    return WebhookEventTypesOutput(events=events)


def _parse_credential_claim(data: dict[str, Any]) -> CredentialClaim:
    return CredentialClaim(type=data.get("type", ""), id=data.get("id", ""))


def parse_api_key(data: dict[str, Any]) -> APIKey:
    """Parse credential metadata."""
    return APIKey(
        key_id=data["key_id"],
        key_prefix=data["key_prefix"],
        name=data.get("name", ""),
        kind=data.get("kind"),
        scopes=data.get("scopes") or [],
        status=data.get("status"),
        created_at=_parse_dt(data.get("created_at")),
        updated_at=_parse_dt(data.get("updated_at")),
        last_used_at=_parse_dt(data.get("last_used_at")),
        expires_at=_parse_dt(data.get("expires_at")),
        target=data.get("target"),
        claims=_parse_list_items(data.get("claims"), _parse_credential_claim),
        api_key=data.get("api_key"),
    )


def parse_api_key_list_output(data: Any, meta: dict[str, Any] | None) -> APIKeyListOutput:
    """Parse an API key list response."""
    next_cursor, has_more = _meta_page(meta)
    api_keys = _parse_list_items(data, parse_api_key)
    return APIKeyListOutput(api_keys=api_keys, next_cursor=next_cursor, has_more=has_more)


def parse_redeem_access_code_output(data: dict[str, Any]) -> RedeemAccessCodeOutput:
    """Parse public access-code redemption output."""
    return RedeemAccessCodeOutput(redirect_url=data["redirect_url"])


def parse_access_code(data: dict[str, Any]) -> AccessCode:
    """Parse access-code metadata."""
    return AccessCode(
        access_code_id=data["access_code_id"],
        resource_id=data["resource_id"],
        name=data.get("name"),
        status=data.get("status"),
        max_uses=data.get("max_uses", 0),
        use_count=data.get("use_count", 0),
        created_at=_parse_dt(data.get("created_at")),
        expires_at=_parse_dt(data.get("expires_at")),
        code=data.get("code"),
    )


def parse_access_code_list_output(
    data: Any, meta: dict[str, Any] | None
) -> AccessCodeListOutput:
    """Require the complete, unpaginated access-code contract."""
    next_cursor, has_more = _meta_page(meta)
    if next_cursor or has_more:
        raise QURLError(
            status=0,
            code="unexpected_response",
            title="Access-code listing unexpectedly returned pagination metadata",
        )
    return AccessCodeListOutput(access_codes=_parse_list_items(data, parse_access_code))


def _parse_usage_cost(data: dict[str, Any] | None) -> UsageCostEstimate | None:
    if data is None:
        return None
    return UsageCostEstimate(
        currency=data.get("currency", ""),
        amount_cents=data.get("amount_cents", 0),
        description=data.get("description", ""),
    )


def parse_current_period_usage(data: dict[str, Any]) -> CurrentPeriodUsage:
    """Parse current-period usage."""
    return CurrentPeriodUsage(
        tier=data.get("tier", "unknown"),
        period_start=_parse_dt(data.get("period_start")),
        period_end=_parse_dt(data.get("period_end")),
        qurls_created=data.get("qurls_created", 0),
        active_qurls=data.get("active_qurls"),
        cost_estimate=_parse_usage_cost(data.get("cost_estimate")),
        active_resources=data.get("active_resources"),
        data_transfer_bytes=data.get("data_transfer_bytes"),
    )


def parse_daily_usage(data: dict[str, Any]) -> DailyUsage:
    """Parse daily usage breakdown."""
    return DailyUsage(
        tier=data.get("tier", "unknown"),
        period_start=_parse_dt(data.get("period_start")),
        period_end=_parse_dt(data.get("period_end")),
        daily=[
            UsageDailyEntry(
                date=item.get("date", ""),
                qurls_created=item.get("qurls_created", 0),
            )
            for item in data.get("daily") or []
            if isinstance(item, dict)
        ],
    )


def _sync_document(data: Any, what: str, *lists: str) -> dict[str, Any]:
    """Fail closed: a missing version or list must not read as a new, empty document.

    These documents are replaced whole on save, so a partial read written back
    would delete the missing entries.
    """
    version = data.get("version") if isinstance(data, dict) else None
    if (
        not isinstance(version, int)
        or isinstance(version, bool)
        or version < 0
        or any(not isinstance(data.get(name), list) for name in lists)
    ):
        raise unexpected_response(f"incomplete {what}")
    return data  # type: ignore[no-any-return]


def _parse_sync_items(
    items: list[Any], parser: Callable[[dict[str, Any]], _T], what: str
) -> list[_T]:
    try:
        return [parser(item) for item in items]
    except (AttributeError, KeyError, TypeError):
        raise unexpected_response(f"invalid {what} item") from None


def _mistyped(
    data: dict[str, Any],
    strs: tuple[str, ...] = (),
    ints: tuple[str, ...] = (),
    bools: tuple[str, ...] = (),
    *,
    optional: bool = False,
) -> bool:
    """Whether a field has the wrong type; ``optional`` fields may also be absent or null.

    A missing required key raises ``KeyError``: call it through ``_parse_sync_items``.
    """
    checks = (
        [(k, str) for k in strs] + [(k, int) for k in ints] + [(k, bool) for k in bools]
    )
    for key, kind in checks:
        value = data.get(key) if optional else data[key]
        if optional and value is None:
            continue
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            return True
    return False


def _require_types(
    data: dict[str, Any],
    strs: tuple[str, ...] = (),
    ints: tuple[str, ...] = (),
    bools: tuple[str, ...] = (),
    *,
    optional: bool = False,
) -> None:
    """Raise TypeError (reported as unexpected_response) for a mistyped field."""
    if _mistyped(data, strs, ints, bools, optional=optional):
        raise TypeError("mistyped field")


def _unmodeled(data: dict[str, Any], cls: type[Any]) -> dict[str, Any]:
    """Keep the fields ``cls`` does not model so a save sends them back unchanged."""
    known = {f.name for f in dataclasses.fields(cls) if not f.metadata.get("unmodeled")}
    return {k: v for k, v in data.items() if k not in known}


def _parse_access_rule(data: dict[str, Any]) -> AccessRule:
    _require_types(data, ("id", "name", "mode"))
    _require_types(data, ("email_domain", "contract_id", "approval_expires_in"), optional=True)
    limits = data.get("link_limits")
    payment = data.get("payment")
    allowed_emails = data.get("allowed_emails")
    if allowed_emails is not None and (
        not isinstance(allowed_emails, list) or any(not isinstance(e, str) for e in allowed_emails)
    ):
        raise TypeError("allowed_emails")
    if limits is not None:
        _require_types(limits, ("expires_in",))
        _require_types(limits, ("session_duration",), bools=("one_time_use",), optional=True)
    if payment is not None:
        _require_types(payment, ("price_id",), ("access_seconds",))
    return AccessRule(
        id=data["id"],
        name=data["name"],
        mode=data["mode"],
        email_domain=data.get("email_domain"),
        allowed_emails=allowed_emails,
        contract_id=data.get("contract_id"),
        link_limits=None if limits is None else AccessRuleLinkLimits(
            expires_in=limits["expires_in"],
            one_time_use=limits.get("one_time_use"),
            session_duration=limits.get("session_duration"),
            extra=_unmodeled(limits, AccessRuleLinkLimits),
        ),
        approval_expires_in=data.get("approval_expires_in"),
        payment=None if payment is None else AccessRulePayment(
            price_id=payment["price_id"],
            access_seconds=payment["access_seconds"],
            extra=_unmodeled(payment, AccessRulePayment),
        ),
        extra=_unmodeled(data, AccessRule),
    )


def parse_access_rules(data: Any) -> AccessRules:
    """Parse the account access-rule library."""
    doc = _sync_document(data, "access rules", "items", "built_ins")
    if (
        not isinstance(doc.get("account_id"), str)
        or not doc["account_id"]
        or _mistyped(doc, ("quick_share_rule_id",), optional=True)
    ):
        raise unexpected_response("incomplete access rules")
    return AccessRules(
        account_id=doc["account_id"],
        version=doc["version"],
        items=_parse_sync_items(doc["items"], _parse_access_rule, "access rule"),
        built_ins=_parse_sync_items(doc["built_ins"], _parse_access_rule, "access rule"),
        quick_share_rule_id=doc.get("quick_share_rule_id"),
    )


def build_access_rules_body(version: int, items: Iterable[AccessRule]) -> dict[str, Any]:
    """Build ``PUT /v1/me/access-rules``; ``quick_share_rule_id`` is never sent."""
    validate_nonnegative_int(version, "version")
    rules = []
    for rule in items:
        if not isinstance(rule, AccessRule):
            raise ValueError("items: every rule must be an AccessRule")
        _require_utf8(rule.name, "access rule name")
        data = _serialize_value(rule)
        if data.get("allowed_emails") == []:
            del data["allowed_emails"]  # the API requires one or more; empty means none
        rules.append(data)
    return {"version": version, "items": rules}


def _require_utf8(value: str | None, field: str) -> None:
    """Refuse lone surrogates, which JSON would carry as a different string.

    Applied to free-text display names only; the service restricts the other
    fields (ids, CRIDs, domains, inbox keys) to patterns that refuse them anyway.
    """
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{field}: must be a string")
    try:
        if value is not None:
            value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{field}: must be valid Unicode text") from None


def parse_inbox_state(data: Any) -> InboxState:
    """Parse the approvals-inbox state."""
    doc = _sync_document(data, "inbox state", "dismissed")
    if any(not isinstance(key, str) for key in doc["dismissed"]):
        raise unexpected_response("invalid inbox state dismissed key")
    if _mistyped(doc, ("seen_through",), optional=True):
        raise unexpected_response("invalid inbox state seen_through")
    try:
        seen_through = _parse_dt(doc.get("seen_through"))
        if seen_through is not None and seen_through.utcoffset() is None:
            raise ValueError("naive")  # RFC 3339 always carries an offset
    except ValueError:
        raise unexpected_response("invalid inbox state seen_through") from None
    return InboxState(version=doc["version"], dismissed=doc["dismissed"], seen_through=seen_through)


def build_inbox_state_body(
    version: int, dismissed: Iterable[str], seen_through: datetime | None
) -> dict[str, Any]:
    """Build ``PUT /v1/me/inbox-state``; ``dismissed`` is the complete list."""
    validate_nonnegative_int(version, "version")
    if seen_through is not None and not isinstance(seen_through, datetime):
        raise ValueError("seen_through: must be a datetime")
    if seen_through is not None and seen_through.utcoffset() is None:
        raise ValueError("seen_through: must be timezone-aware")
    return build_body({
        "version": version,
        "dismissed": build_string_list(dismissed, "dismissed", allow_empty=True),
        "seen_through": seen_through,
    })


def _parse_received_link(data: dict[str, Any]) -> ReceivedLink:
    _require_types(data, ("crid",), ("opened_at",))
    _require_types(data, ("name",), ("added_at",), optional=True)
    return ReceivedLink(
        crid=data["crid"],
        opened_at=data["opened_at"],
        name=data.get("name"),
        added_at=data.get("added_at"),
        extra=_unmodeled(data, ReceivedLink),
    )


def parse_received_history(data: Any) -> ReceivedHistory:
    """Parse the received-link history."""
    doc = _sync_document(data, "received history", "items")
    if _mistyped(doc, ints=("cleared_at",), optional=True):
        raise unexpected_response("invalid received history cleared_at")
    return ReceivedHistory(
        version=doc["version"],
        items=_parse_sync_items(doc["items"], _parse_received_link, "received link"),
        cleared_at=doc.get("cleared_at"),
    )


def build_received_history_body(version: int, items: Iterable[ReceivedLink]) -> dict[str, Any]:
    """Build ``PUT /v1/me/received-history``; ``cleared_at`` is never sent."""
    validate_nonnegative_int(version, "version")
    links = []
    for link in items:
        if not isinstance(link, ReceivedLink):
            raise ValueError("items: every entry must be a ReceivedLink")
        _require_utf8(link.name, "received link name")
        links.append(_serialize_value(link))
    return {"version": version, "items": links}


def build_link_defaults(
    link_defaults: LinkDefaults | None | UnsetType, custom_domain: str | None
) -> dict[str, Any]:
    """``UNSET`` keeps saved defaults, ``None`` clears them, an object replaces them whole."""
    if isinstance(link_defaults, UnsetType):
        return {}
    if link_defaults is not None and not isinstance(link_defaults, LinkDefaults):
        raise ValueError("link_defaults: must be a LinkDefaults or None")
    if custom_domain is not None:
        raise ValueError("link_defaults and custom_domain must be updated separately")
    if link_defaults is not None:
        _require_utf8(link_defaults.rule_name, "link_defaults.rule_name")
    return {"link_defaults": _serialize_value(link_defaults)}


def parse_customer(data: dict[str, Any]) -> Customer:
    """Parse customer profile data."""
    # The current OpenAPI schema is an integer; tolerate older/future object
    # wrappers without letting bool sneak through Python's int hierarchy.
    current_period_usage = data.get("current_period_usage", 0)
    if isinstance(current_period_usage, bool):
        current_period_usage_count = 0
    elif isinstance(current_period_usage, int):
        current_period_usage_count = current_period_usage
    elif isinstance(current_period_usage, dict):
        count = current_period_usage.get("count", 0)
        current_period_usage_count = (
            count if isinstance(count, int) and not isinstance(count, bool) else 0
        )
    else:
        current_period_usage_count = 0
    return Customer(
        tier=data.get("tier", "unknown"),
        spending_cap_cents=data.get("spending_cap_cents", 0),
        # Wire name is `current_period_usage`; SDK suffixes `_count` to
        # avoid confusion with the richer CurrentPeriodUsage response.
        current_period_usage_count=current_period_usage_count,
        frozen=data.get("frozen", False),
        frozen_reason=data.get("frozen_reason"),
    )


def parse_checkout_session(data: dict[str, Any]) -> CheckoutSession:
    """Parse a Stripe checkout session response."""
    return CheckoutSession(url=data["url"])


def parse_portal_session(data: dict[str, Any]) -> PortalSession:
    """Parse a Stripe billing portal session response."""
    return PortalSession(url=data["url"])


def parse_invoice(data: dict[str, Any]) -> Invoice:
    """Parse a billing invoice summary."""
    return Invoice(
        id=data.get("id", ""),
        amount_cents=data.get("amount_cents", 0),
        status=data.get("status", ""),
        created_at=_parse_dt(data.get("created_at")),
        pdf_url=data.get("pdf_url"),
    )


def parse_invoice_list_output(
    data: Any, meta: dict[str, Any] | None
) -> InvoiceListOutput:
    """Parse billing invoice list output."""
    next_cursor, has_more = _meta_page(meta)
    # qurl-service returns billing invoices as {"invoices": [...]}, unlike
    # the top-level array shape used by most list endpoints.
    if isinstance(data, dict):
        raw_invoices = data.get("invoices")
        if raw_invoices is None and data:
            logger.debug(
                "parse_invoice_list_output: expected data.invoices, got keys=%s",
                list(data.keys()),
            )
    else:
        raw_invoices = None
        if data:
            logger.debug(
                "parse_invoice_list_output: expected object with invoices, got %s",
                type(data).__name__,
            )
    invoices = _parse_list_items(raw_invoices, parse_invoice)
    return InvoiceListOutput(invoices=invoices, next_cursor=next_cursor, has_more=has_more)


def _parse_connector_stats(data: dict[str, Any] | None) -> ConnectorInstallationStats | None:
    if data is None:
        return None
    return ConnectorInstallationStats(
        resources=data.get("resources", 0),
        qurls=data.get("qurls", 0),
        accesses_24h=data.get("accesses_24h", 0),
        accesses_7d=data.get("accesses_7d", 0),
        errors_24h=data.get("errors_24h", 0),
    )


def _parse_connector_capabilities(
    data: dict[str, Any] | None,
) -> ConnectorInstallationCapabilities | None:
    if data is None:
        return None
    return ConnectorInstallationCapabilities(
        configure=data.get("configure", False),
        disconnect=data.get("disconnect", False),
        reauth=data.get("reauth", False),
        view_activity=data.get("view_activity", False),
    )


def parse_connector_installation(data: dict[str, Any]) -> ConnectorInstallation:
    """Parse a connector installation summary."""
    return ConnectorInstallation(
        installation_id=data["installation_id"],
        plugin_id=data["plugin_id"],
        label=data["label"],
        subject_kind=data["subject_kind"],
        subject_display_name=data["subject_display_name"],
        status=data["status"],
        installed_at=_parse_dt(data.get("installed_at")),
        last_activity_at=_parse_dt(data.get("last_activity_at")),
        stats=_parse_connector_stats(data.get("stats")),
        capabilities=_parse_connector_capabilities(data.get("capabilities")),
    )


def parse_connector_installation_list_output(
    data: Any, meta: dict[str, Any] | None
) -> ConnectorInstallationListOutput:
    """Parse connector installation list output."""
    next_cursor, has_more = _meta_page(meta)
    installations = _parse_list_items(data, parse_connector_installation)
    return ConnectorInstallationListOutput(
        installations=installations, next_cursor=next_cursor, has_more=has_more
    )


def _validate_batch_create_shape(data: Any) -> None:
    """Defense-in-depth structural check for batch_create responses.

    The ``batch_create`` endpoint whitelists HTTP 400 into the success
    path so the populated ``BatchCreateOutput`` body is surfaced instead
    of being swallowed by the generic error path. If the API ever returns
    400 with a *different* body (e.g., a plain validation error envelope,
    a proxy error, or malformed JSON), ``parse_batch_create_output`` would
    silently produce ``(succeeded=0, failed=0, results=[])`` via its
    ``.get()`` defaults — the caller would get no indication anything went
    wrong.

    Raise a clear error instead when the shape doesn't match. The error
    message intentionally does not embed the raw body — an unexpected
    body could contain sensitive data (auth details, request echoes)
    and error strings may end up in client-side logs. Structural hints
    (type name, top-level keys) are emitted at DEBUG level for
    production triage, which is safe because JSON key names come from
    the API's published schema — not user-supplied data.
    """

    def _fail(reason: str, *, top_level_keys: list[str] | None = None) -> ValidationError:
        # DEBUG log carries structural hints (type + top-level key names
        # only — JSON keys come from the published schema, not user
        # data) so operators can triage shape-guard trips without
        # leaking raw body content into logs.
        logger.debug(
            "batch_create shape guard tripped: %s (type=%s, top_level_keys=%s)",
            reason,
            type(data).__name__,
            top_level_keys,
        )
        # Uses `ValidationError` (subclass) not bare `QURLError` so
        # `except ValidationError` catches shape-guard trips; `code=
        # "unexpected_response"` distinguishes from client-side
        # preflight (`client_validation`). `status=0` is the SDK
        # convention for all client-detected failures (not real HTTP
        # status). See qurl-typescript's `unexpectedResponseError`.
        return ValidationError(
            status=0,
            code="unexpected_response",
            title="Unexpected Response",
            detail="Unexpected response shape from POST /v1/qurls/batch",
        )

    if not isinstance(data, dict):
        raise _fail("not a dict")
    top_keys = sorted(data.keys())
    # `bool` is a subclass of `int` in Python, so a response with
    # `"succeeded": True` would silently pass an `isinstance(..., int)`
    # check and then slip a truthy bool into the counts. Reject
    # explicitly — matches the same guard in `_require_max_sessions_in_range`.
    succeeded = data.get("succeeded")
    failed = data.get("failed")
    if (
        not isinstance(succeeded, int)
        or isinstance(succeeded, bool)
        or not isinstance(failed, int)
        or isinstance(failed, bool)
    ):
        raise _fail("succeeded/failed missing or wrong type", top_level_keys=top_keys)
    if not isinstance(data.get("results"), list):
        raise _fail("results missing or not a list", top_level_keys=top_keys)
    results = data["results"]
    # Arithmetic invariant: `succeeded + failed` must equal the number of
    # result entries. A mismatch indicates either a proxy/middleware
    # mangled the response or the API returned inconsistent counts —
    # both cases warrant raising rather than trusting the data.
    if succeeded + failed != len(results):
        raise _fail(
            f"counts/results length mismatch (succeeded={succeeded}, "
            f"failed={failed}, len(results)={len(results)})",
            top_level_keys=top_keys,
        )
    # Each entry must carry a boolean `success` discriminant so consumers
    # can reliably branch on it — anything else would break the
    # BatchItemResult contract. Deeper per-field validation is
    # intentionally left to the API.
    for i, entry in enumerate(results):
        if not isinstance(entry, dict) or not isinstance(entry.get("success"), bool):
            raise _fail(
                f"results[{i}] missing boolean 'success' discriminant",
                top_level_keys=top_keys,
            )


def parse_batch_create_output(data: dict[str, Any]) -> BatchCreateOutput:
    """Parse a BatchCreateOutput from API response data.

    Runs :func:`_validate_batch_create_shape` internally before
    parsing, so a malformed envelope raises :class:`ValidationError`
    here rather than silently producing an empty result. This enforces
    the shape contract at the parser boundary rather than relying on
    every call site to remember to validate first — previously the
    validation was called explicitly by ``batch_create`` and a future
    refactor that forgot the step would silently get ``(succeeded=0,
    failed=0, results=[])`` from the ``.get()`` defaults below.
    """
    _validate_batch_create_shape(data)
    results: list[BatchItemResult] = []
    for item in data.get("results") or []:
        err = None
        if item.get("error"):
            e = item["error"]
            err = BatchItemError(
                code=e.get("code", ""),
                message=e.get("message", ""),
            )
        results.append(
            BatchItemResult(
                index=item.get("index", 0),
                success=item.get("success", False),
                resource_id=item.get("resource_id"),
                qurl_link=item.get("qurl_link"),
                qurl_site=item.get("qurl_site"),
                branded_domain=item.get("branded_domain"),
                expires_at=_parse_dt(item.get("expires_at")),
                error=err,
            )
        )
    return BatchCreateOutput(
        succeeded=data.get("succeeded", 0),
        failed=data.get("failed", 0),
        results=results,
    )


def parse_error(response: httpx.Response) -> QURLError:
    """Parse an API error response into the appropriate QURLError subclass.

    Handles the full RFC 7807 Problem Details shape (``type``, ``title``,
    ``status``, ``detail``, ``instance``, ``code``) plus the pre-RFC-7807
    legacy ``{error: {code, message}}`` envelope for backward compatibility.

    The ``detail`` fallback chain is:
        1. ``err.detail``  — RFC 7807 primary
        2. ``err.message`` — legacy pre-RFC-7807 shape
        3. ``err.title``   — RFC 7807 required field
        4. ``HTTP {status}`` — final safety net

    This prevents ``"Title (403): "`` when the API omits ``detail``.
    """
    retry_after = None
    if response.status_code == 429:
        retry_after_header = response.headers.get("Retry-After")
        # Per RFC 7231 §7.1.3, `Retry-After` can be either a
        # delay-seconds integer OR an HTTP-date. The `.isdigit()` check
        # accepts only the integer form — HTTP-date strings contain
        # letters/spaces/commas and deliberately fall through to `None`,
        # which causes the retry path to use exponential backoff
        # instead. This is a safe fallback: we don't honor the server's
        # exact hint, but we also don't hang waiting for a parsed date
        # value or crash on an unexpected header format. If full
        # HTTP-date support becomes a requirement, replace `.isdigit()`
        # with a `parsedate_to_datetime`-based parse.
        if retry_after_header and retry_after_header.isdigit():
            retry_after = int(retry_after_header)

    # Pick the right subclass, defaulting to ServerError for 5xx or QURLError
    cls: type[QURLError]
    if response.status_code >= 500:
        cls = ServerError
    else:
        cls = _ERROR_CLASS_MAP.get(response.status_code, QURLError)

    try:
        envelope = response.json()
        # `.get("error") or {}` — not the more-common `.get("error", {})` —
        # because the API may return `"error": null` explicitly, not just
        # omit the key. Both cases must collapse to the empty-dict default
        # so the subsequent `err.get(...)` chains don't raise
        # `AttributeError` on `None`. Same pattern is applied to `meta`
        # below and to `envelope.get("data")` callers elsewhere.
        err = envelope.get("error") or {}
        title = err.get("title") or response.reason_phrase or ""
        detail = (
            err.get("detail")
            or err.get("message")  # legacy envelope
            or title
            or f"HTTP {response.status_code}"
        )
        return cls(
            status=err.get("status", response.status_code),
            code=err.get("code", "unknown"),
            title=title,
            detail=detail,
            type=err.get("type"),
            instance=err.get("instance"),
            invalid_fields=err.get("invalid_fields"),
            request_id=(envelope.get("meta") or {}).get("request_id"),
            meta=envelope.get("meta"),
            retry_after=retry_after,
        )
    except (ValueError, KeyError, TypeError):
        return cls(
            status=response.status_code,
            code="unknown",
            title=response.reason_phrase or "",
            detail=response.text or f"HTTP {response.status_code}",
            retry_after=retry_after,
        )


def should_retry_transport(method: str, error: httpx.TransportError) -> bool:
    """Only replay POST/PATCH before sending; retain idempotent method retries."""
    return method not in {"POST", "PATCH"} or isinstance(
        error, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
    )


def retry_delay(attempt: int, last_error: Exception | None) -> float:
    """Compute retry delay with exponential backoff, jitter, and Retry-After cap."""
    if isinstance(last_error, QURLError) and last_error.retry_after:
        return min(float(last_error.retry_after), 30.0)
    base: float = 0.5 * (2 ** (attempt - 1))
    jitter = random.random() * base * 0.5  # noqa: S311
    return min(base + jitter, 30.0)


def build_list_params(
    limit: int | None,
    cursor: str | None,
    *,
    status: str | None = None,
    q: str | None = None,
    sort: str | None = None,
    created_after: datetime | str | None = None,
    created_before: datetime | str | None = None,
    expires_before: datetime | str | None = None,
    expires_after: datetime | str | None = None,
) -> dict[str, str]:
    """Build query params for list endpoints, dropping None values."""
    # Per the OpenAPI spec (GET /v1/qurls → limit: integer, minimum: 1,
    # maximum: 100, default: 20). Client-side validation catches obvious
    # mistakes before a round-trip, matching the existing style for
    # max_sessions, tag count, URL length. Omitting `limit` (None) lets
    # the server apply its default page size.
    if limit is not None:
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise ValueError(
                f"limit: must be an integer between 1 and 100 (got {type(limit).__name__})"
            )
        if limit < 1 or limit > 100:
            raise ValueError(
                f"limit: must be an integer between 1 and 100 (got {limit})"
            )
    # ``status`` is a QURLStatus (Literal | str) — covered by the ``str`` arm.
    # Ordered most-specific to least-specific: datetime/int are concrete
    # types, str is the widening arm, None is the "drop" sentinel.
    pairs: dict[str, datetime | int | str | None] = {
        "limit": limit,
        "cursor": cursor,
        "status": status,
        "q": q,
        "sort": sort,
        "created_after": created_after,
        "created_before": created_before,
        "expires_before": expires_before,
        "expires_after": expires_after,
    }
    return build_query_params(pairs)


def mask_key(api_key: str) -> str:
    """Mask an API key for display, hiding JWT suffix fragments."""
    if api_key.startswith("eyJ") and _JWT_LIKE_PATTERN.match(api_key):
        return api_key[:4] + "***"
    if len(api_key) > 8:
        return api_key[:4] + "***" + api_key[-4:]
    return "***"


def validate_optional_bool(value: bool | None, name: str) -> None:
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"{name}: must be a bool")


def check_response_crid(data: dict[str, Any], expected: str) -> None:
    if data.get("crid") != expected:
        raise unexpected_response("resource CRID is missing or differs from request")


def build_share_body(ttl: timedelta | None, session_duration: timedelta | None) -> dict[str, Any]:
    body: dict[str, Any] = {}
    for name, value in (("ttl", ttl), ("session_duration", session_duration)):
        if value is None:
            continue
        if not isinstance(value, timedelta) or value < timedelta(0) or value.microseconds:
            raise ValueError(f"{name}: must be a nonnegative timedelta of whole seconds")
        seconds = value.days * 86400 + value.seconds
        if seconds:
            if name == "ttl":
                body["ttl_seconds"] = seconds
            else:
                body["session_duration"] = f"{seconds}s"
    return body


def parse_share_link(data: dict[str, Any], expected: str) -> ShareLink:
    if not isinstance(data, dict):
        raise unexpected_response("share response must be an object")
    check_response_crid(data, expected)
    for field_name, expected_type in (
        ("qurl_id", str), ("type", str), ("expires_in_seconds", int), ("single_use", bool)
    ):
        value = data.get(field_name)
        if value is not None and type(value) is not expected_type:
            raise unexpected_response(f"invalid share field: {field_name}")
    if (data.get("expires_in_seconds") or 0) < 0:
        raise unexpected_response("negative share expires_in_seconds")
    link = data.get("qurl")
    if not isinstance(link, str) or not link.strip():
        raise unexpected_response("share response is missing qurl")
    publisher = data.get("publisher")
    if publisher is None:
        publisher = {}
    if not isinstance(publisher, dict):
        raise unexpected_response("invalid publisher metadata")
    name = publisher.get("name")
    if name is None:
        name = ""
    verified = publisher.get("verified")
    if not isinstance(name, str) or (verified is not None and not isinstance(verified, bool)):
        raise unexpected_response("invalid publisher metadata")
    return ShareLink(
        link=link, crid=expected, qurl_id=data.get("qurl_id") or None,
        type=data.get("type"), expires_at=parse_share_timestamp(data.get("expires_at")),
        expires_in_seconds=data.get("expires_in_seconds") or 0,
        single_use=data.get("single_use") is True,
        resource_created_at=parse_share_timestamp(data.get("resource_created_at")),
        publisher=Publisher(name=name, verified=verified is True),
    )


def build_device_grants(
    *, allowed_device_keys: Iterable[str] | None = None,
    allowed_device_keys_add: Iterable[str] | None = None,
    allowed_device_keys_remove: Iterable[str] | None = None,
    custom_domain: str | None = None,
) -> dict[str, Any]:
    """Preserve explicit empty lists; validate the API's two grant update forms."""
    body: dict[str, Any] = {}
    for name, value in (("allowed_device_keys", allowed_device_keys),
                        ("allowed_device_keys_add", allowed_device_keys_add),
                        ("allowed_device_keys_remove", allowed_device_keys_remove)):
        if value is None:
            continue
        keys = build_string_list(value, name, allow_empty=True)
        if len(keys) > 256 or len(set(keys)) != len(keys):
            raise ValueError(f"{name}: at most 256 unique keys are allowed")
        for key in keys:
            try:
                decoded = base64.b64decode(key, validate=True)
            except ValueError:
                raise ValueError(
                    f"{name}: keys must be canonical base64 X25519 public keys"
                ) from None
            if len(decoded) != 32 or base64.b64encode(decoded).decode() != key:
                raise ValueError(f"{name}: keys must be canonical base64 X25519 public keys")
        body[name] = keys
    if "allowed_device_keys" in body and len(body) > 1:
        raise ValueError("allowed_device_keys cannot be combined with add/remove")
    if body and custom_domain is not None:
        raise ValueError("device grants and custom_domain must be updated separately")
    added = set(body.get("allowed_device_keys_add", []))
    if added & set(body.get("allowed_device_keys_remove", [])):
        raise ValueError("a device key cannot be added and removed together")
    return body


def unexpected_response(detail: str) -> ValidationError:
    return ValidationError(status=0, code="unexpected_response", title="Unexpected Response",
                           detail=detail)


def validate_response_identity(data: dict[str, Any]) -> None:
    """Bind a reported CRID to its resource key, matching Go's resource parser.

    Older responses omit CRID; REST compatibility callers can still use their
    resource_id. A reported CRID must never be accepted without its key binding.
    """
    crid = data.get("crid")
    if crid is None:
        return
    key = data.get("resource_id")
    if not isinstance(crid, str) or not isinstance(key, str):
        raise unexpected_response("invalid resource identity")
    try:
        der = base64.b64decode(key + "=" * (-len(key) % 4), altchars=b"-_", validate=True)
        canonical = base64.urlsafe_b64encode(der).decode().rstrip("=") == key
        if not canonical or not key_matches(crid, der):
            raise ValueError("key binding")
    except ValueError:
        raise unexpected_response("invalid resource key-bound CRID") from None


def parse_share_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})", value
    ):
        raise unexpected_response("invalid share timestamp")
    try:
        parsed = _parse_dt(value)
    except ValueError:
        raise unexpected_response("invalid share timestamp") from None
    return None if value == "0001-01-01T00:00:00Z" else parsed
