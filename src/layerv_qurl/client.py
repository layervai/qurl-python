"""Synchronous qURL API client.

NOTE: Business logic mirrors async_client.py — keep both in sync. Input
validation, body construction, and error handling must match exactly.
"""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any, cast

import httpx

from layerv_qurl import _issuer
from layerv_qurl._pagination import pages
from layerv_qurl._utils import (
    DEFAULT_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT,
    RETRYABLE_STATUS,
    RETRYABLE_STATUS_NON_IDEMPOTENT,
    UNSET,
    UnsetType,
    build_access_rules_body,
    build_body,
    build_credential_scopes,
    build_device_grants,
    build_inbox_state_body,
    build_link_defaults,
    build_list_params,
    build_portal_body,
    build_protect_body,
    build_query_params,
    build_received_history_body,
    build_share_body,
    build_string_list,
    check_response_crid,
    default_user_agent,
    domain_path_segment,
    ensure_mutation_idempotency,
    extract_access_token,
    idempotency_headers,
    logger,
    mask_key,
    parse_access_code,
    parse_access_code_list_output,
    parse_access_rules,
    parse_access_token,
    parse_api_key,
    parse_api_key_list_output,
    parse_batch_create_output,
    parse_checkout_session,
    parse_connector_installation_list_output,
    parse_create_output,
    parse_current_period_usage,
    parse_customer,
    parse_daily_usage,
    parse_domain,
    parse_domain_list_output,
    parse_domain_verify_output,
    parse_error,
    parse_inbox_state,
    parse_invoice_list_output,
    parse_list_output,
    parse_mint_output,
    parse_portal,
    parse_portal_session,
    parse_quota,
    parse_qurl,
    parse_received_history,
    parse_redeem_access_code_output,
    parse_resolve_output,
    parse_resource,
    parse_resource_detail,
    parse_resource_list_output,
    parse_session_list_output,
    parse_session_terminate_output,
    parse_share_link,
    parse_webhook,
    parse_webhook_delivery_list_output,
    parse_webhook_event_types_output,
    parse_webhook_list_output,
    require_connector_resource,
    require_nonempty_update,
    resource_handle_from_resolve,
    retry_delay,
    should_retry_transport,
    validate_alias,
    validate_base_url,
    validate_create_input,
    validate_domain_input,
    validate_id,
    validate_mint_input,
    validate_nonnegative_int,
    validate_optional_bool,
    validate_portal_target_url,
    validate_required_string,
    validate_resource_locator,
    validate_resource_name,
    validate_resource_qurl_ids,
    validate_update_input,
    validate_webhook_url,
)
from layerv_qurl.crid import matches_shape
from layerv_qurl.crid import validate as validate_crid
from layerv_qurl.errors import QURLError, QURLNetworkError, QURLTimeoutError

if TYPE_CHECKING:
    # The `list()` method on QURLClient shadows the `list` type inside the
    # class body, so parameter/return annotations that need the builtin
    # must reference `builtins.list[...]` explicitly. The import lives in
    # a TYPE_CHECKING block because it's only needed for type annotations.
    import builtins
    from collections.abc import Iterable, Iterator, Sequence
    from datetime import datetime, timedelta

    from layerv_qurl.types import (
        QURL,
        AccessCode,
        AccessCodeListOutput,
        AccessPolicy,
        AccessRule,
        AccessRules,
        AccessToken,
        APIKey,
        APIKeyListOutput,
        BatchCreateItem,
        BatchCreateOutput,
        CheckoutSession,
        ConnectorInstallation,
        ConnectorInstallationListOutput,
        CreateOutput,
        CredentialClaim,
        CurrentPeriodUsage,
        Customer,
        DailyUsage,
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
        Quota,
        QURLStatus,
        ReceivedHistory,
        ReceivedLink,
        RedeemAccessCodeOutput,
        ResolveOutput,
        Resource,
        ResourceDetail,
        ResourceHandle,
        ResourceListOutput,
        SessionListOutput,
        SessionTerminateOutput,
        ShareLink,
        Webhook,
        WebhookDelivery,
        WebhookDeliveryListOutput,
        WebhookEventTypesOutput,
        WebhookListOutput,
    )


class QURLClient:
    """Synchronous qURL API client.

    Usage::

        from layerv_qurl import QURLClient

        client = QURLClient(api_key="lv_live_xxx")

        # Portal flow: protect a private URL once, then mint short-lived
        # portal links for it. Recipients need no LayerV credentials.
        resource = client.protect_url("https://internal.example.com/dashboard", name="Dashboard")
        portal = resource.create_portal(valid_for="5m")
        print(portal.link)  # Share this link

        # Programmatic opener (requires the qurl:resolve scope)
        handle = client.enter_portal(portal.link)
        print(handle.resource_url)

        # REST-shaped compatibility surface
        result = client.create(target_url="https://example.com", name="Example", expires_in="24h")
        access = client.resolve("at_k8xqp9h2sj9lx7r4a")
        qurl = client.extend(saved_crid, "7d")
        qurl = client.update(saved_crid, description="updated")
        for qurl in client.list_all(status="active"):
            print(qurl.resource_id)

    ``api_key`` may be omitted for public endpoints such as
    :meth:`redeem_access_code`; authenticated endpoints will return 401
    without credentials.

    Enable debug logging to see requests::

        import logging
        logging.getLogger("layerv_qurl").setLevel(logging.DEBUG)
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        user_agent: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        if api_key is not None and not api_key.strip():
            raise ValueError("api_key must not be empty")

        self._base_url = validate_base_url(base_url)
        self._api_key = api_key
        self._max_retries = max_retries
        self._user_agent = user_agent or default_user_agent()
        self._client = http_client or httpx.Client(timeout=timeout)
        self._owns_client = http_client is None
        self._base_headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": self._user_agent,
        }
        if api_key is not None:
            self._base_headers["Authorization"] = f"Bearer {api_key}"

    def __repr__(self) -> str:
        api_key = mask_key(self._api_key) if self._api_key is not None else None
        return f"QURLClient(api_key={api_key!r}, base_url='{self._base_url}')"

    def close(self) -> None:
        """Close the underlying HTTP client (only if owned by this instance)."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> QURLClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # --- Portal API (mirrors qurl-go: ProtectURL → CreatePortal → EnterPortal) ---

    def protect_url(
        self,
        target_url: str,
        *,
        name: str | None = None,
        description: str | None = None,
        tags: builtins.list[str] | None = None,
        custom_domain: str | None = None,
        alias: str | None = None,
        private: bool | None = None,
        idempotency_key: str | None = None,
    ) -> ProtectedResource:
        """Protect a private URL — create or reuse its LayerV resource.

        The first step of the portal flow (qurl-go: ``Client.ProtectURL``).
        Protect the URL once, then mint short-lived links for it with
        :meth:`ProtectedResource.create_portal`::

            resource = client.protect_url("https://internal.example.com/app", name="App")
            portal = resource.create_portal(valid_for="5m")
            share(portal.link)

        Protecting the same target URL again returns the existing
        resource. Malformed URLs and URLs with embedded credentials
        (userinfo) are rejected before any request, mirroring qurl-go.
        REST-shaped equivalent: :meth:`create_resource`.

        Args:
            target_url: The private URL to protect. Max length 2048.
            name: Public name recipients see on the qURL page, in link
                previews, and on their saved passkey (``description`` stays
                a private owner note). Sent only when given, and needs a
                qURL API version that accepts it. The API requires it when
                this call creates a resource (HTTP 400 ``name_required``
                otherwise) and ignores it when a resource is reused.
            description: Optional resource-level metadata. Max length 500.
            tags: Optional resource-level tags. Max 10 items.
            custom_domain: Custom domain already verified in LayerV.
            alias: Owner-scoped handle for the resource.
            idempotency_key: Optional idempotency key for safe retries.

        Raises:
            ValueError: If any field violates the documented API constraints.
        """
        resp = self._request(
            "POST",
            "/v1/resources",
            body=build_protect_body(
                target_url=target_url,
                name=name,
                description=description,
                tags=tags,
                custom_domain=custom_domain,
                alias=alias,
                private=private,
            ),
            headers=idempotency_headers(idempotency_key),
        )
        resource = parse_resource(resp)
        return ProtectedResource(
            self,
            resource.crid or resource.resource_id,
            # Some resource types redact target_url in responses; fall
            # back to the caller-supplied URL so the handle stays useful.
            target_url=resource.target_url or target_url,
            details=resource,
        )

    def resource_by_crid(self, crid: str) -> ProtectedResource:
        """Bind a validated CRID without network I/O, like Go ResourceByCRID."""
        return ProtectedResource(self, validate_crid(crid))

    def share_resource(
        self,
        crid: str,
        *,
        ttl: timedelta | None = None,
        session_duration: timedelta | None = None,
    ) -> ShareLink:
        """Mint a fresh CRID-addressed link, matching Go ShareResource.

        Durations must be nonnegative whole seconds; zero/None use server
        defaults. Each call mints a new link: the service excludes this route
        from idempotency replay. Signed links can be opened in a browser or
        with qurl-go; Python enter_portal still only opens platform tokens.
        """
        validate_crid(crid)
        body = build_share_body(ttl, session_duration)
        resp = self._request("POST", f"/v1/resources/{crid}/share", body=body, retry=False)
        return parse_share_link(resp, crid)

    def resource_by_id(self, resource_id: str) -> ProtectedResource:
        """Return a portal-minting handle for a stored resource id (no API call).

        Use when you persisted a LayerV resource id and want to mint more
        portals for it. Prefer :meth:`resource_by_crid` for current resources::

            resource = client.resource_by_id(saved_resource_public_key)
            portal = resource.create_portal(valid_for="1h")

        The handle carries no server metadata; use :meth:`get_resource`
        when you need the full resource details.
        """
        validate_id(resource_id)
        return ProtectedResource(self, resource_id)

    def connector_resource(self, connector_id: str) -> ProtectedResource:
        """Return the resource qURL Connector created for ``connector_id``.

        Use when qURL Connector already protects the service — do not
        call :meth:`protect_url` again for the same service. The
        connector id is the resource's immutable slug; the SDK confirms
        the returned slug matches ``connector_id`` before binding the
        handle. The optional alias is display metadata and may differ.

        Raises:
            NotFoundError: If no resource exists for the connector id
                (client-detected, ``status=0``).
            QURLError: With ``code="ambiguous_resource"`` if the lookup
                returns more than one resource.
            ValidationError: With ``code="unexpected_response"`` if the
                returned resource's slug is missing or does not match.
        """
        validate_required_string(connector_id, "connector_id")
        connector_id = connector_id.strip()
        resource = require_connector_resource(
            self.list_resources(slug=connector_id).resources, connector_id
        )
        return ProtectedResource(
            self,
            resource.crid or resource.resource_id,
            target_url=resource.target_url,
            details=resource,
        )

    def create_portal(
        self,
        resource: ProtectedResource | str,
        *,
        not_before: str | None = None,
        expires_at: str | None = None,
        valid_for: str | timedelta | None = None,
        label: str | None = None,
        one_time_use: bool | None = None,
        max_sessions: int | None = None,
        session_duration: str | timedelta | None = None,
        idempotency_key: str | None = None,
    ) -> Portal:
        """Mint a short-lived qURL link (a portal) for a protected resource.

        A portal is cryptographic, just-in-time permission for one actor
        to reach one private resource. Recipients open ``portal.link``
        directly and need no LayerV credentials. Prefer short lifetimes
        such as ``valid_for="5m"``. REST-shaped equivalents:
        :meth:`mint_link` / :meth:`create_qurl_for_resource`.

        Args:
            resource: A :class:`ProtectedResource` handle, or a resource
                id string — the CRID a handle carries or that
                :meth:`protect_url` returns. CRID-shaped IDs are validated
                locally; the service validates other identifier forms.
            not_before: Future opening time as an RFC 3339 timestamp.
                An early attempt does not consume a single-use link.
            expires_at: Absolute expiry as an RFC 3339 timestamp. With
                ``not_before``, it also caps active sessions. Use it in
                place of ``valid_for``.
            valid_for: How long the link stays valid — a duration string
                (``"5m"``, ``"24h"``) or :class:`datetime.timedelta`. A
                timedelta must be whole seconds and **at least one minute**;
                the one-minute floor is a client-side guardrail on the
                timedelta form only — a duration **string** is passed to
                the server as-is and validated there (matching
                :meth:`mint_link`'s ``expires_in``). Omit to use the API
                default lifetime.
            label: Human-readable label for the link. Max length 500.
            one_time_use: If True, the link expires after its first
                successful use.
            max_sessions: Concurrent session limit. 0 is sent explicitly
                and means unlimited; omit to keep the server default.
            session_duration: How long access lasts *after* the link is
                opened (a different knob from ``valid_for``) — a duration
                string or timedelta. A timedelta must be whole seconds and
                **at least one second** (again a guardrail on the timedelta
                form only; strings pass through to the server).
            idempotency_key: Optional idempotency key for safe retries.

        Raises:
            ValueError: If an option violates the client-side guardrails
                or ``resource`` is bound to a different client.
            ValidationError: With ``code="unexpected_response"`` if the
                API response is missing its identity fields (fails
                closed rather than returning a partial portal).
        """
        if isinstance(resource, ProtectedResource):
            if resource._client is not self:
                raise ValueError(
                    "create_portal: resource is bound to a different client"
                )
            resource_id = resource.id
        elif isinstance(resource, str):
            resource_id = resource
        else:
            # Covers the wrong-handle-class case (e.g. an
            # AsyncProtectedResource passed to the sync client): fail with
            # a clear ValueError instead of letting validate_id trip over
            # a non-string and raise TypeError.
            raise ValueError(
                "create_portal: resource must be a ProtectedResource or a "
                "resource id string"
            )
        validate_id(resource_id)
        if matches_shape(resource_id):
            validate_crid(resource_id)
        body = build_portal_body(
            valid_for=valid_for,
            label=label,
            one_time_use=one_time_use,
            max_sessions=max_sessions,
            session_duration=session_duration,
        )
        if expires_at is not None and "expires_in" in body:
            raise ValueError("expires_at cannot be combined with valid_for")
        if not_before is not None:
            body["not_before"] = not_before
        if expires_at is not None:
            body["expires_at"] = expires_at
        resp = self._request(
            "POST",
            f"/v1/resources/{resource_id}/qurls",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        if matches_shape(resource_id):
            check_response_crid(resp, resource_id)
        return parse_portal(resp)

    def create_portal_for_url(
        self,
        target_url: str,
        *,
        name: str | None = None,
        valid_for: str | timedelta | None = None,
        label: str | None = None,
        one_time_use: bool | None = None,
        max_sessions: int | None = None,
        session_duration: str | timedelta | None = None,
        private: bool | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[Portal, ProtectedResource]:
        """Protect ``target_url`` and mint a portal in one API call.

        Convenience for one-off scripts (qurl-go:
        ``Client.CreatePortalForURL``). The returned resource handle is
        reusable for minting more portals but carries only the resource
        id and the caller-supplied target URL; use :meth:`protect_url`
        when you need the full server-populated resource metadata.
        Portal options match :meth:`create_portal`; ``target_url`` gets
        the same malformed-URL and embedded-credentials rejection as
        :meth:`protect_url`. ``name`` is the public resource name, as on
        :meth:`protect_url`; the API requires it when this call creates the
        resource.
        """
        validate_optional_bool(private, "private")
        validate_portal_target_url(target_url)
        validate_resource_name(name)
        body = build_portal_body(
            valid_for=valid_for,
            label=label,
            one_time_use=one_time_use,
            max_sessions=max_sessions,
            session_duration=session_duration,
        )
        body["target_url"] = target_url
        if name is not None:
            body["name"] = name
        if private is not None:
            body["private"] = private
        resp = self._request(
            "POST",
            "/v1/qurls",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        portal = parse_portal(resp)
        return portal, ProtectedResource(
            self, portal.crid or portal.resource_id, target_url=target_url
        )

    def enter_portal(
        self, qurl_link: str, *, idempotency_key: str | None = None
    ) -> ResourceHandle:
        """Open a qURL link programmatically and return the reachable resource.

        For services and agents that open received qURL links in code —
        human recipients just open the link. Accepts a full platform
        link (``https://qurl.link/#at_...``) or a bare access token.
        Triggers an NHP knock that grants network access for the
        caller's IP and returns a :class:`ResourceHandle` with the
        reachable resource URL and access lifetime.

        Unlike qurl-go's ``EnterPortal`` (which verifies links locally
        and needs no LayerV credentials), this SDK opens links through
        the LayerV API: the client needs an API key with the
        ``qurl:resolve`` scope. REST-shaped equivalent: :meth:`resolve`.

        Opening is **not a free, idempotent read**: the knock is a side
        effect (it opens IP access) and can consume a one-time-use
        portal. ``idempotency_key`` is threaded through to make a single
        logical open retry-safe, but do not treat repeated
        ``enter_portal`` calls as cheap polling.

        Raises:
            ValueError: If no access token can be extracted from
                ``qurl_link``.
            ValidationError: With ``code="unexpected_response"`` if
                access is granted but the API reports no resource URL
                (fails closed rather than returning an empty handle).
        """
        token = extract_access_token(qurl_link)
        return resource_handle_from_resolve(
            self.resolve(token, idempotency_key=idempotency_key)
        )

    # --- Public API ---

    def create(
        self,
        target_url: str,
        *,
        name: str | None = None,
        resource_type: str | None = None,
        expires_in: str | None = None,
        label: str | None = None,
        one_time_use: bool | None = None,
        max_sessions: int | None = None,
        session_duration: str | None = None,
        access_policy: AccessPolicy | None = None,
        custom_domain: str | None = None,
        idempotency_key: str | None = None,
    ) -> CreateOutput:
        """Create a new qURL.

        Portal-flow equivalent: :meth:`create_portal_for_url` (same
        endpoint, returns a :class:`Portal` plus a reusable resource
        handle).

        Returns a :class:`CreateOutput` with the ``resource_id``, ``qurl_link``,
        ``qurl_site``, and ``expires_at``. Use :meth:`get` to fetch the full
        :class:`QURL` object with status, timestamps, and policy details.

        Note: ``tags`` and ``description`` are not accepted on create — they
        live on the resource and must be set via :meth:`update` after
        creation. The API uses different field names for the create-time
        token label (``label``) and the resource-level description on
        update/get responses.

        Args:
            target_url: The URL to protect. Max length 2048.
            name: Public resource name, as on :meth:`protect_url`.
            resource_type: Resource type to create. Defaults to ``"url"``
                server-side. Public callers usually omit this.
            expires_in: Duration string (e.g. ``"24h"``, ``"7d"``). The API
                uses ``expires_in`` on create; use :meth:`update` with
                ``expires_at`` if you need an absolute expiry afterwards.
            label: Human-readable label for the qURL. Max length 500.
            one_time_use: If True, the qURL is consumed on first access.
            max_sessions: Maximum concurrent sessions (0 = unlimited).
                Must be between 0 and 1000 inclusive.
            session_duration: Duration string for sessions (e.g. ``"1h"``).
            access_policy: IP/geo/user-agent access restrictions.
            custom_domain: Custom domain for the qURL link. Max length 253.
            idempotency_key: Optional idempotency key for safe retries.

        Raises:
            ValueError: If any field violates the documented API constraints.
        """
        validate_create_input(
            target_url=target_url,
            name=name,
            label=label,
            max_sessions=max_sessions,
            custom_domain=custom_domain,
        )
        body = build_body(
            {
                "type": resource_type,
                "target_url": target_url,
                "name": name,
                "expires_in": expires_in,
                "label": label,
                "one_time_use": one_time_use,
                "max_sessions": max_sessions,
                "session_duration": session_duration,
                "access_policy": access_policy,
                "custom_domain": custom_domain,
            }
        )
        resp = self._request(
            "POST",
            "/v1/qurls",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_create_output(resp)

    def get(self, resource_id: str) -> QURL:
        """Get a qURL resource and its access tokens.

        Accepts a resource CRID, resource public key, or a qURL display ID
        (``q_`` prefix); the API resolves ``q_`` IDs to the parent resource
        automatically.

        Args:
            resource_id: The resource or qURL display ID.
        """
        validate_id(resource_id)
        resp = self._request("GET", f"/v1/qurls/{resource_id}")
        return parse_qurl(resp)

    def list(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: QURLStatus | None = None,
        q: str | None = None,
        sort: str | None = None,
        created_after: datetime | str | None = None,
        created_before: datetime | str | None = None,
        expires_before: datetime | str | None = None,
        expires_after: datetime | str | None = None,
    ) -> ListOutput:
        """List qURLs with optional filters.

        Args:
            limit: Maximum number of results per page.
            cursor: Pagination cursor from a previous response.
            status: Filter by qURL status (``"active"``, ``"revoked"``).
            q: Search query string.
            sort: Sort order (e.g. ``"created_at"``, ``"-created_at"``).
            created_after: Filter qURLs created after this timestamp.
                Accepts a :class:`datetime` (serialized via ``.isoformat()``)
                or a string. String values must be ISO 8601 / RFC 3339
                format (e.g. ``"2026-04-01T00:00:00Z"``) and are passed
                through to the API unvalidated — the server rejects
                malformed timestamps with a 400.
            created_before: Filter qURLs created before this timestamp.
                Same format rules as ``created_after``.
            expires_before: Filter qURLs expiring before this timestamp.
                Same format rules as ``created_after``.
            expires_after: Filter qURLs expiring after this timestamp.
                Same format rules as ``created_after``.
        """
        params = build_list_params(
            limit,
            cursor,
            status=status,
            q=q,
            sort=sort,
            created_after=created_after,
            created_before=created_before,
            expires_before=expires_before,
            expires_after=expires_after,
        )
        data, meta = self._raw_request("GET", "/v1/qurls", params=params)
        return parse_list_output(data, meta)

    def list_all(
        self,
        *,
        status: QURLStatus | None = None,
        q: str | None = None,
        sort: str | None = None,
        page_size: int = 50,
        created_after: datetime | str | None = None,
        created_before: datetime | str | None = None,
        expires_before: datetime | str | None = None,
        expires_after: datetime | str | None = None,
    ) -> Iterator[QURL]:
        """Iterate over all qURLs, automatically paginating.

        Yields individual :class:`QURL` objects, fetching pages transparently.

        Args:
            status: Filter by status (``"active"``, ``"revoked"``).
            q: Search query string.
            sort: Sort order.
            page_size: Number of items per page (default 50).
            created_after: Filter qURLs created after this timestamp.
                Accepts a :class:`datetime` (serialized via ``.isoformat()``)
                or a string. String values must be ISO 8601 / RFC 3339
                format (e.g. ``"2026-04-01T00:00:00Z"``) and are passed
                through to the API unvalidated — the server rejects
                malformed timestamps with a 400.
            created_before: Filter qURLs created before this timestamp.
                Same format rules as ``created_after``.
            expires_before: Filter qURLs expiring before this timestamp.
                Same format rules as ``created_after``.
            expires_after: Filter qURLs expiring after this timestamp.
                Same format rules as ``created_after``.
        """
        cursor: str | None = None
        while True:
            page = self.list(
                limit=page_size,
                cursor=cursor,
                status=status,
                q=q,
                sort=sort,
                created_after=created_after,
                created_before=created_before,
                expires_before=expires_before,
                expires_after=expires_after,
            )
            yield from page.qurls
            if not page.has_more or not page.next_cursor:
                break
            cursor = page.next_cursor

    def delete(self, resource_id: str) -> None:
        """Revoke a resource and all its links using its CRID or public key.

        For one link use revoke_resource_qurl instead. Legacy resource IDs
        are forwarded for compatibility; the current service rejects them.
        """
        validate_resource_locator(resource_id)
        self._request("DELETE", f"/v1/qurls/{resource_id}")

    def extend(self, resource_id: str, duration: str) -> QURL:
        """Extend a qURL's expiration.

        Convenience method — equivalent to ``update(resource_id, extend_by=duration)``.
        Accepts a resource CRID, resource public key, or a qURL display ID
        (``q_`` prefix); the API resolves ``q_`` IDs to the parent resource
        automatically.

        Args:
            resource_id: Resource or qURL display ID.
            duration: Duration to add (e.g. ``"7d"``, ``"24h"``).
        """
        return self.update(resource_id, extend_by=duration)

    def update(
        self,
        resource_id: str,
        *,
        extend_by: str | None = None,
        expires_at: datetime | str | None = None,
        description: str | None = None,
        tags: builtins.list[str] | None = None,
        idempotency_key: str | None = None,
    ) -> QURL:
        """Update a qURL — extend expiration, change description, set tags.

        Accepts a resource CRID, resource public key, or a qURL display ID
        (``q_`` prefix). All fields are optional, but at least one must be
        provided. ``extend_by`` and ``expires_at`` are mutually exclusive.

        **Cannot change `access_policy`** — the policy is immutable after
        create, per the OpenAPI spec's ``UpdateQurlRequest``. To change
        access policy, either create a new resource via :meth:`create`
        with the new policy, or mint a new access token on the existing
        resource via :meth:`mint_link` with a policy override (per-token
        scope, base resource policy unchanged).

        Args:
            resource_id: Resource or qURL display ID.
            extend_by: Duration to add (e.g. ``"7d"``). Mutually exclusive
                with ``expires_at``.
            expires_at: New absolute expiry. Mutually exclusive with
                ``extend_by``.
            description: New resource description. Pass an empty string to
                clear. Max length 500.
            tags: Replacement tag list — this is always a REPLACE, never
                a merge. Pass ``tags=[]`` to clear all tags (always a
                real clear operation, even if no tags were set); pass
                ``None`` (the default) to leave the existing tags
                unchanged. Max 10 items, each 1-50 chars matching
                ``^[a-zA-Z0-9][a-zA-Z0-9 _-]*$``.
            idempotency_key: Optional idempotency key for safe retries.

        Raises:
            ValueError: If ``extend_by`` and ``expires_at`` are both set, if
                no update fields are provided, or if any field violates the
                documented API constraints.
        """
        validate_id(resource_id)
        if extend_by is not None and expires_at is not None:
            raise ValueError(
                "update: `extend_by` and `expires_at` are mutually exclusive "
                "— provide at most one"
            )
        validate_update_input(description=description, tags=tags)
        # `build_body` strips top-level ``None`` only — falsy values like
        # ``tags=[]`` and ``description=""`` are preserved. This is
        # load-bearing: ``tags=[]`` is an intentional "clear all tags"
        # API operation and ``description=""`` clears the description.
        # A future refactor that adds a truthiness check here would
        # silently drop both.
        body = build_body(
            {
                "extend_by": extend_by,
                "expires_at": expires_at,
                "description": description,
                "tags": tags,
            }
        )
        require_nonempty_update(
            body, "update", "extend_by, expires_at, description, tags"
        )
        resp = self._request(
            "PATCH",
            f"/v1/qurls/{resource_id}",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_qurl(resp)

    def mint_link(
        self,
        resource_id: str,
        *,
        expires_at: datetime | str | None = None,
        expires_in: str | None = None,
        label: str | None = None,
        one_time_use: bool | None = None,
        max_sessions: int | None = None,
        session_duration: str | None = None,
        access_policy: AccessPolicy | None = None,
        idempotency_key: str | None = None,
    ) -> MintOutput:
        """Mint a new access link for a qURL.

        Portal-flow equivalent: :meth:`create_portal`.

        Accepts a resource CRID, resource public key, or a qURL display ID
        (``q_`` prefix). ``expires_in`` and ``expires_at`` are mutually
        exclusive — if neither is set, the link defaults to 24 hours.

        Args:
            resource_id: Resource or qURL display ID.
            expires_at: Absolute expiry for the minted link. Mutually
                exclusive with ``expires_in``.
            expires_in: Duration string for the link (e.g. ``"24h"``).
                Mutually exclusive with ``expires_at``.
            label: Human-readable label for the link. Max length 500.
            one_time_use: If True, the link can only be used once.
            max_sessions: Maximum concurrent sessions allowed.
                Must be between 0 and 1000 inclusive.
            session_duration: Duration string for sessions (e.g. ``"1h"``).
            access_policy: IP/geo/user-agent access restrictions.
            idempotency_key: Optional idempotency key for safe retries.

        Raises:
            ValueError: If ``expires_in`` and ``expires_at`` are both set
                or if any field violates the documented API constraints.
        """
        validate_id(resource_id)
        if expires_in is not None and expires_at is not None:
            raise ValueError(
                "mint_link: `expires_in` and `expires_at` are mutually exclusive "
                "— provide at most one"
            )
        validate_mint_input(label=label, max_sessions=max_sessions)
        body = build_body(
            {
                "expires_at": expires_at,
                "expires_in": expires_in,
                "label": label,
                "one_time_use": one_time_use,
                "max_sessions": max_sessions,
                "session_duration": session_duration,
                "access_policy": access_policy,
            }
        )
        resp = self._request(
            "POST",
            f"/v1/qurls/{resource_id}/mint_link",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_mint_output(resp)

    def batch_create(
        self,
        items: Sequence[BatchCreateItem],
        *,
        idempotency_key: str | None = None,
    ) -> BatchCreateOutput:
        """Create multiple qURLs at once (1-100 items).

        Each item is validated against the same spec constraints as
        :meth:`create` before the request is sent, with per-item errors
        attributed by index (``items[N]: ...``).

        **Partial failures do not raise.** Two API status codes resolve
        normally with structured per-item results:

        - **HTTP 207 Multi-Status** (some succeeded, some failed).
        - **HTTP 400** (every item failed validation) — the API returns a
          populated ``BatchCreateOutput`` body on this path, so the SDK
          whitelists 400 and surfaces the per-item errors instead of
          raising a generic :class:`ValidationError`.

        Other error statuses (401, 403, 429, 5xx) still raise the
        appropriate :class:`QURLError` subclass. Inspect
        ``result.failed > 0`` and iterate ``result.results`` to see
        which items succeeded and which errored.

        Args:
            items: List of dicts, each with at least ``target_url``.

        Raises:
            ValueError: If ``items`` is empty, exceeds 100 items, or any
                item violates the documented API constraints.
        """
        if not items:
            raise ValueError("batch_create requires at least 1 item")
        if len(items) > 100:
            raise ValueError(
                f"batch_create accepts at most 100 items (got {len(items)})"
            )
        # Validate each item against the same spec constraints as single
        # create() so obvious mistakes fail fast with the offending index.
        for i, item in enumerate(items):
            try:
                validate_create_input(
                    target_url=item["target_url"],
                    name=item.get("name"),
                    label=item.get("label"),
                    max_sessions=item.get("max_sessions"),
                    custom_domain=item.get("custom_domain"),
                )
            except KeyError as exc:
                raise ValueError(
                    f"batch_create items[{i}]: missing required field 'target_url'"
                ) from exc
            except ValueError as exc:
                raise ValueError(f"batch_create items[{i}]: {exc}") from exc
        # `BatchCreateItem` is structurally a `dict[str, Any]` at runtime —
        # TypedDicts compile to plain dicts and carry no runtime overhead.
        # The `cast` narrows the type for `build_body` without any runtime
        # conversion.
        serialized = [build_body(cast("dict[str, Any]", item)) for item in items]
        # HTTP 400 carries structured per-item errors on this endpoint —
        # whitelist it so the generic error path doesn't swallow the body.
        # `allow_statuses=(400,)` only — HTTP 207 Multi-Status (partial
        # success) flows through the normal `status_code < 400` success
        # path automatically, so it doesn't need to be whitelisted. Only
        # the total-failure 400 needs the opt-in, because the API
        # populates a `BatchCreateOutput` body there that the generic
        # error path would otherwise swallow.
        resp = self._request(
            "POST",
            "/v1/qurls/batch",
            body={"items": serialized},
            allow_statuses=(400,),
            headers=idempotency_headers(idempotency_key),
        )
        # `parse_batch_create_output` runs the shape guard internally
        # (see its docstring) — so if the API returns 400 with an
        # unexpected body shape, the parser raises ValidationError
        # rather than silently producing `(succeeded=0, failed=0,
        # results=[])`. The guard is enforced at the parser boundary,
        # not documented by convention at every call site.
        return parse_batch_create_output(resp)

    def resolve(
        self, access_token: str, *, idempotency_key: str | None = None
    ) -> ResolveOutput:
        """Resolve a qURL access token (headless).

        Portal-flow equivalent: :meth:`enter_portal` (also accepts full
        qURL links and fails closed when no resource URL is returned).

        Triggers an NHP knock to grant network access for the caller's IP.
        Requires ``qurl:resolve`` scope on the API key.

        Args:
            access_token: The access token string (e.g. ``"at_k8xqp9h2sj9lx7r4a"``).
        """
        validate_id(access_token, "access_token", sensitive=True)
        resp = self._request(
            "POST",
            "/v1/resolve",
            body={"access_token": access_token},
            headers=idempotency_headers(idempotency_key),
        )
        return parse_resolve_output(resp)

    def get_quota(self) -> Quota:
        """Get quota and usage information."""
        resp = self._request("GET", "/v1/quota")
        return parse_quota(resp)

    # --- Resources ---

    def list_resources(
        self,
        *,
        cursor: str | None = None,
        limit: int | None = None,
        alias: str | None = None,
        slug: str | None = None,
        status: str | None = None,
        resource_type: str | None = None,
    ) -> ResourceListOutput:
        """List resources.

        ``resource_type`` serializes to the API's ``type`` query parameter.
        Supported public filter values are ``"url"`` and ``"tunnel"``.
        ``alias`` filters use the same format and reserved-word validation
        as resource alias writes.
        """
        validate_alias(alias)
        params = build_list_params(limit, cursor, status=status)
        params.update(
            build_query_params({"alias": alias, "slug": slug, "type": resource_type})
        )
        data, meta = self._raw_request("GET", "/v1/resources", params=params)
        return parse_resource_list_output(data, meta)

    def list_resources_all(
        self,
        *,
        page_size: int = 50,
        alias: str | None = None,
        slug: str | None = None,
        status: str | None = None,
        resource_type: str | None = None,
    ) -> Iterator[Resource]:
        """Iterate all resources, fetching pages only as needed."""
        for page in pages(
            lambda cursor: self.list_resources(
                limit=page_size,
                cursor=cursor,
                alias=alias,
                slug=slug,
                status=status,
                resource_type=resource_type,
            )
        ):
            yield from page.resources

    def create_resource(
        self,
        *,
        name: str | None = None,
        resource_type: str | None = None,
        target_url: str | None = None,
        description: str | None = None,
        tags: builtins.list[str] | None = None,
        custom_domain: str | None = None,
        alias: str | None = None,
        slug: str | None = None,
        find_or_create: bool | None = None,
        private: bool | None = None,
        allowed_device_keys: Iterable[str] | None = None,
        idempotency_key: str | None = None,
    ) -> Resource:
        """Create or find a resource.

        Portal-flow equivalent for URL resources: :meth:`protect_url`
        (returns a portal-minting handle).

        ``resource_type`` serializes to the API's ``type`` request field.
        Tunnel resources use ``slug`` and may set ``find_or_create=True``.
        ``find_or_create=False`` is treated the same as omitting it because
        the API default is false. ``name`` is the public resource name, as
        on :meth:`protect_url`; the API requires it when this call creates a
        URL or tunnel resource and ignores it when ``find_or_create`` reuses
        one.
        """
        validate_optional_bool(private, "private")
        validate_resource_name(name)
        validate_alias(alias)
        if target_url is not None:
            validate_create_input(target_url=target_url, custom_domain=custom_domain)
        # `validate_create_input` already checks custom_domain with target_url.
        validate_update_input(
            description=description,
            tags=tags,
            custom_domain=None if target_url is not None else custom_domain,
        )
        if find_or_create is False and not any(
            value is not None
            for value in (
                resource_type,
                target_url,
                description,
                tags,
                custom_domain,
                alias,
                slug,
                private,
                allowed_device_keys,
            )
        ):
            raise ValueError(
                "create_resource: find_or_create=False is the API default; "
                "provide at least one resource field"
            )
        body = build_body(
            {
                "private": private,
                "name": name,
                "type": resource_type,
                "target_url": target_url,
                "description": description,
                "tags": tags,
                "custom_domain": custom_domain,
                "alias": alias,
                "slug": slug,
                "find_or_create": True if find_or_create is True else None,
            }
        )
        body.update(build_device_grants(allowed_device_keys=allowed_device_keys))
        require_nonempty_update(
            body,
            "create_resource",
            "type, target_url, description, tags, custom_domain, alias, slug, find_or_create",
        )
        resp = self._request(
            "POST",
            "/v1/resources",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_resource(resp)

    def get_resource(self, resource_id: str) -> ResourceDetail:
        """Get resource details and a bounded qURL token preview."""
        validate_id(resource_id)
        resp = self._request("GET", f"/v1/resources/{resource_id}")
        return parse_resource_detail(resp)

    def update_resource(
        self,
        resource_id: str,
        *,
        description: str | None = None,
        tags: builtins.list[str] | None = None,
        custom_domain: str | None = None,
        preserve_host: bool | None = None,
        alias: str | None | UnsetType = UNSET,
        allowed_device_keys: Iterable[str] | None = None,
        allowed_device_keys_add: Iterable[str] | None = None,
        allowed_device_keys_remove: Iterable[str] | None = None,
        link_defaults: LinkDefaults | None | UnsetType = UNSET,
        idempotency_key: str | None = None,
    ) -> Resource:
        """Update resource metadata.

        ``alias`` is tri-state: omit for no change, pass a string to set
        or rebind, and pass ``None`` to clear.
        """
        validate_id(resource_id)
        validate_update_input(
            description=description, tags=tags, custom_domain=custom_domain
        )
        if alias is not UNSET:
            validate_alias(cast("str | None", alias))
        body = build_body(
            {
                "description": description,
                "tags": tags,
                "custom_domain": custom_domain,
                "preserve_host": preserve_host,
            }
        )
        if alias is not UNSET:
            body["alias"] = alias
        body.update(build_device_grants(
            allowed_device_keys=allowed_device_keys,
            allowed_device_keys_add=allowed_device_keys_add,
            allowed_device_keys_remove=allowed_device_keys_remove,
            custom_domain=custom_domain,
        ))
        body.update(build_link_defaults(link_defaults, custom_domain))
        require_nonempty_update(
            body,
            "update_resource",
            "description, tags, custom_domain, preserve_host, alias, link_defaults",
        )
        resp = self._request(
            "PATCH",
            f"/v1/resources/{resource_id}",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_resource(resp)

    def delete_resource(self, resource_id: str) -> None:
        """Revoke a resource and all qURLs associated with it."""
        validate_resource_locator(resource_id)
        self._request("DELETE", f"/v1/resources/{resource_id}")

    def create_qurl_for_resource(
        self,
        resource_id: str,
        *,
        not_before: str | None = None,
        expires_at: str | None = None,
        expires_in: str | None = None,
        label: str | None = None,
        one_time_use: bool | None = None,
        max_sessions: int | None = None,
        session_duration: str | None = None,
        access_policy: AccessPolicy | None = None,
        idempotency_key: str | None = None,
    ) -> CreateOutput:
        """Mint a qURL against an existing resource.

        Portal-flow equivalent: :meth:`create_portal` (same endpoint).
        """
        validate_id(resource_id)
        validate_mint_input(label=label, max_sessions=max_sessions)
        if expires_at is not None and expires_in is not None:
            raise ValueError("expires_at cannot be combined with expires_in")
        body = build_body(
            {
                "not_before": not_before,
                "expires_at": expires_at,
                "expires_in": expires_in,
                "label": label,
                "one_time_use": one_time_use,
                "max_sessions": max_sessions,
                "session_duration": session_duration,
                "access_policy": access_policy,
            }
        )
        resp = self._request(
            "POST",
            f"/v1/resources/{resource_id}/qurls",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_create_output(resp)

    def update_resource_qurl(
        self,
        resource_id: str,
        qurl_id: str,
        *,
        extend_by: str | None = None,
        expires_at: datetime | str | None = None,
        label: str | None = None,
        access_policy: AccessPolicy | None = None,
        max_sessions: int | None = None,
        session_duration: str | None = None,
        idempotency_key: str | None = None,
    ) -> AccessToken:
        """Update a specific qURL token on a resource."""
        validate_resource_qurl_ids(resource_id, qurl_id)
        if extend_by is not None and expires_at is not None:
            raise ValueError(
                "update_resource_qurl: `extend_by` and `expires_at` are mutually "
                "exclusive — provide at most one"
            )
        validate_mint_input(label=label, max_sessions=max_sessions)
        body = build_body(
            {
                "extend_by": extend_by,
                "expires_at": expires_at,
                "label": label,
                "access_policy": access_policy,
                "max_sessions": max_sessions,
                "session_duration": session_duration,
            }
        )
        require_nonempty_update(
            body,
            "update_resource_qurl",
            "extend_by, expires_at, label, access_policy, max_sessions, session_duration",
        )
        resp = self._request(
            "PATCH",
            f"/v1/resources/{resource_id}/qurls/{qurl_id}",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_access_token(resp)

    def revoke_resource_qurl(self, resource_id: str, qurl_id: str) -> None:
        """Revoke one qURL token without revoking the parent resource."""
        validate_resource_qurl_ids(resource_id, qurl_id)
        self._request("DELETE", f"/v1/resources/{resource_id}/qurls/{qurl_id}")

    def list_resource_sessions(self, resource_id: str) -> SessionListOutput:
        """List all active sessions for a resource."""
        validate_id(resource_id)
        resp = self._request("GET", f"/v1/resources/{resource_id}/sessions")
        return parse_session_list_output(resp)

    def terminate_all_resource_sessions(
        self, resource_id: str
    ) -> SessionTerminateOutput:
        """Terminate all active sessions for a resource."""
        validate_id(resource_id)
        resp = self._request("DELETE", f"/v1/resources/{resource_id}/sessions")
        return parse_session_terminate_output(resp)

    def terminate_resource_session(self, resource_id: str, session_id: str) -> None:
        """Terminate a specific active session."""
        validate_id(resource_id)
        validate_id(session_id, "session_id")
        self._request(
            "DELETE",
            f"/v1/resources/{resource_id}/sessions/{session_id}",
        )

    # --- Custom Domains ---

    def register_domain(
        self, domain: str, *, idempotency_key: str | None = None
    ) -> Domain:
        """Register a custom domain and return DNS setup records."""
        validate_domain_input(domain)
        resp = self._request(
            "POST",
            "/v1/domains",
            body={"domain": domain},
            headers=idempotency_headers(idempotency_key),
        )
        return parse_domain(resp)

    def list_domains(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> DomainListOutput:
        """List custom domains."""
        data, meta = self._raw_request(
            "GET",
            "/v1/domains",
            params=build_list_params(limit, cursor),
        )
        return parse_domain_list_output(data, meta)

    def list_domains_all(
        self,
        *,
        page_size: int = 50,
    ) -> Iterator[Domain]:
        """Iterate all domains, fetching pages only as needed."""
        for page in pages(lambda cursor: self.list_domains(limit=page_size, cursor=cursor)):
            yield from page.domains

    def get_domain(self, domain: str) -> Domain:
        """Get custom-domain status and DNS configuration."""
        validate_domain_input(domain)
        resp = self._request("GET", f"/v1/domains/{domain_path_segment(domain)}")
        return parse_domain(resp)

    def delete_domain(self, domain: str) -> None:
        """Remove a custom-domain registration."""
        validate_domain_input(domain)
        self._request("DELETE", f"/v1/domains/{domain_path_segment(domain)}")

    def verify_domain(
        self, domain: str, *, idempotency_key: str | None = None
    ) -> DomainVerifyOutput:
        """Trigger DNS verification for a custom domain."""
        validate_domain_input(domain)
        resp = self._request(
            "POST",
            f"/v1/domains/{domain_path_segment(domain)}/verify",
            headers=idempotency_headers(idempotency_key),
        )
        return parse_domain_verify_output(resp)

    def regenerate_domain_token(
        self, domain: str, *, idempotency_key: str | None = None
    ) -> Domain:
        """Regenerate a custom-domain verification token."""
        validate_domain_input(domain)
        resp = self._request(
            "POST",
            f"/v1/domains/{domain_path_segment(domain)}/regenerate-token",
            headers=idempotency_headers(idempotency_key),
        )
        return parse_domain(resp)

    # --- Webhooks ---

    def list_webhooks(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        event: str | None = None,
    ) -> WebhookListOutput:
        """List webhook subscriptions."""
        data, meta = self._raw_request(
            "GET",
            "/v1/webhooks",
            params={
                **build_list_params(limit, cursor),
                **build_query_params({"event": event}),
            },
        )
        return parse_webhook_list_output(data, meta)

    def list_webhooks_all(
        self,
        *,
        page_size: int = 50,
        event: str | None = None,
    ) -> Iterator[Webhook]:
        """Iterate all webhooks, fetching pages only as needed."""
        for page in pages(
            lambda cursor: self.list_webhooks(limit=page_size, cursor=cursor, event=event)
        ):
            yield from page.webhooks

    def create_webhook(
        self,
        *,
        url: str,
        events: Iterable[str],
        description: str | None = None,
        idempotency_key: str | None = None,
    ) -> Webhook:
        """Create a webhook subscription.

        The returned ``Webhook.secret`` is only available on create and
        regenerate-secret responses.
        """
        validate_webhook_url(url)
        body = build_body(
            {
                "url": url,
                "events": build_string_list(events, "events"),
                "description": description,
            }
        )
        resp = self._request(
            "POST",
            "/v1/webhooks",
            body=body,
            headers=idempotency_headers(idempotency_key),
            retry=False,
        )
        return parse_webhook(resp)

    def get_webhook(self, webhook_id: str) -> Webhook:
        """Get webhook subscription details."""
        validate_id(webhook_id, "webhook_id")
        resp = self._request("GET", f"/v1/webhooks/{webhook_id}")
        return parse_webhook(resp)

    def update_webhook(
        self,
        webhook_id: str,
        *,
        url: str | None = None,
        events: Iterable[str] | None = None,
        description: str | None = None,
        status: str | None = None,
        idempotency_key: str | None = None,
    ) -> Webhook:
        """Update a webhook subscription."""
        validate_id(webhook_id, "webhook_id")
        if url is not None:
            validate_webhook_url(url)
        body = build_body(
            {
                "url": url,
                "events": build_string_list(events, "events") if events is not None else None,
                "description": description,
                "status": status,
            }
        )
        require_nonempty_update(
            body,
            "update_webhook",
            "url, events, description, status",
        )
        resp = self._request(
            "PATCH",
            f"/v1/webhooks/{webhook_id}",
            body=body,
            headers=idempotency_headers(idempotency_key),
            retry=False,
        )
        return parse_webhook(resp)

    def delete_webhook(self, webhook_id: str) -> None:
        """Delete a webhook subscription."""
        validate_id(webhook_id, "webhook_id")
        self._request("DELETE", f"/v1/webhooks/{webhook_id}")

    def regenerate_webhook_secret(
        self, webhook_id: str, *, idempotency_key: str | None = None
    ) -> Webhook:
        """Regenerate a webhook signing secret."""
        validate_id(webhook_id, "webhook_id")
        resp = self._request(
            "POST",
            f"/v1/webhooks/{webhook_id}/secret",
            headers=idempotency_headers(idempotency_key),
            retry=False,
        )
        return parse_webhook(resp)

    def list_webhook_deliveries(
        self,
        webhook_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> WebhookDeliveryListOutput:
        """List delivery attempts for a webhook."""
        validate_id(webhook_id, "webhook_id")
        data, meta = self._raw_request(
            "GET",
            f"/v1/webhooks/{webhook_id}/deliveries",
            params=build_list_params(limit, cursor),
        )
        return parse_webhook_delivery_list_output(data, meta)

    def list_webhook_deliveries_all(
        self,
        webhook_id: str,
        *,
        page_size: int = 50,
    ) -> Iterator[WebhookDelivery]:
        """Iterate all webhook deliveries, fetching pages only as needed."""
        for page in pages(
            lambda cursor: self.list_webhook_deliveries(webhook_id, limit=page_size, cursor=cursor)
        ):
            yield from page.deliveries

    def list_webhook_event_types(self) -> WebhookEventTypesOutput:
        """List supported webhook event types."""
        resp = self._request("GET", "/v1/webhooks/events")
        return parse_webhook_event_types_output(resp)

    # --- API Keys ---

    def create_api_key(
        self,
        *,
        name: str,
        kind: str = "api_key",
        scopes: Iterable[str] | None = None,
        target: str | None = None,
        claims: Iterable[CredentialClaim] | None = None,
        expires_in: str | None = None,
        idempotency_key: str | None = None,
    ) -> APIKey:
        """Create a credential.

        ``kind="api_key"`` mints an account key with caller-chosen
        ``scopes``. JWT callers can mint durable keys; account keys with
        ``qurl:keys`` can mint bounded children under the API's delegation
        rules. ``kind="enrollment_token"``
        mints a one-shot (<=24h) Connector/agent enrollment credential:
        pass ``target`` and ``claims`` instead of ``scopes`` (the server
        assigns them), and the caller must hold ``qurl:agent``.

        If provided, ``idempotency_key`` must be 32-256 characters for
        this security-sensitive endpoint so replay keys have enough
        caller-controlled entropy.
        """
        validate_required_string(name, "name")
        validate_required_string(kind, "kind")
        claim_list = list(claims) if claims is not None else None
        body = build_body(
            {
                "kind": kind,
                "name": name,
                "scopes": build_credential_scopes(kind, scopes, target, claim_list),
                "target": target,
                "claims": claim_list,
                "expires_in": expires_in,
            }
        )
        resp = self._request(
            "POST",
            "/v1/api-keys",
            body=body,
            headers=idempotency_headers(
                idempotency_key,
                min_length=32,  # API-key issuance uses a higher entropy floor.
            ),
        )
        return parse_api_key(resp)

    def list_api_keys(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | None = None,
    ) -> APIKeyListOutput:
        """List API keys. JWT auth is required by the API."""
        data, meta = self._raw_request(
            "GET",
            "/v1/api-keys",
            params=build_list_params(limit, cursor, status=status),
        )
        return parse_api_key_list_output(data, meta)

    def list_api_keys_all(
        self,
        *,
        page_size: int = 50,
        status: str | None = None,
    ) -> Iterator[APIKey]:
        """Iterate all api keys, fetching pages only as needed."""
        for page in pages(
            lambda cursor: self.list_api_keys(limit=page_size, cursor=cursor, status=status)
        ):
            yield from page.api_keys

    def update_api_key(
        self,
        key_id: str,
        *,
        name: str | None = None,
        scopes: Iterable[str] | None = None,
        idempotency_key: str | None = None,
    ) -> APIKey:
        """Update API key name or scopes. JWT auth is required by the API."""
        validate_id(key_id, "key_id")
        body = build_body(
            {
                "name": name,
                "scopes": build_string_list(scopes, "scopes")
                if scopes is not None
                else None,
            }
        )
        require_nonempty_update(body, "update_api_key", "name, scopes")
        resp = self._request(
            "PATCH",
            f"/v1/api-keys/{key_id}",
            body=body,
            headers=idempotency_headers(idempotency_key),
        )
        return parse_api_key(resp)

    def revoke_api_key(self, key_id: str) -> None:
        """Revoke an API key. JWT auth is required by the API."""
        validate_id(key_id, "key_id")
        self._request("DELETE", f"/v1/api-keys/{key_id}")

    # --- Access Codes ---

    def redeem_access_code(
        self,
        *,
        code: str,
        honeypot: str | None = None,
        elapsed_ms: int | None = None,
        idempotency_key: str | None = None,
    ) -> RedeemAccessCodeOutput:
        """Redeem a public access code and return its redirect URL."""
        validate_required_string(code, "code")
        if elapsed_ms is not None:
            validate_nonnegative_int(elapsed_ms, "elapsed_ms")
        body = build_body({"code": code, "honeypot": honeypot, "elapsed_ms": elapsed_ms})
        resp = self._request(
            "POST",
            "/v1/access-codes/redeem",
            body=body,
            headers=idempotency_headers(idempotency_key),
            include_auth=False,
        )
        return parse_redeem_access_code_output(resp)

    def create_access_code(
        self,
        *,
        resource_id: str,
        name: str | None = None,
        max_uses: int | None = None,
        expires_at: datetime | str | None = None,
        idempotency_key: str | None = None,
    ) -> AccessCode:
        """Create an access code for a resource."""
        validate_id(resource_id)
        body = build_body(
            {
                "resource_id": resource_id,
                "name": name,
                "max_uses": max_uses,
                "expires_at": expires_at,
            }
        )
        resp = self._request(
            "POST",
            "/v1/access-codes",
            body=body,
            headers=idempotency_headers(idempotency_key),
            retry=False,
        )
        return parse_access_code(resp)

    def list_access_codes(self) -> AccessCodeListOutput:
        """List all access codes. The API does not accept pagination parameters."""
        data, meta = self._raw_request("GET", "/v1/access-codes")
        return parse_access_code_list_output(data, meta)

    def list_access_codes_all(self) -> Iterator[AccessCode]:
        """Lazily fetch the complete list once and yield its access codes."""
        yield from self.list_access_codes().access_codes

    def revoke_access_code(self, access_code_id: str) -> None:
        """Revoke an access code."""
        validate_id(access_code_id, "access_code_id")
        self._request("DELETE", f"/v1/access-codes/{access_code_id}")

    # --- Usage, Customer, Billing, Connectors, Agent ---

    def get_usage_current_period(self) -> CurrentPeriodUsage:
        """Get current billing-period usage. JWT auth is required by the API."""
        resp = self._request("GET", "/v1/usage/current-period")
        return parse_current_period_usage(resp)

    def get_usage_daily(self) -> DailyUsage:
        """Get daily qURL creation counts. JWT auth is required by the API."""
        resp = self._request("GET", "/v1/usage/daily")
        return parse_daily_usage(resp)

    def get_customer(self) -> Customer:
        """Get the authenticated customer profile. JWT auth is required by the API."""
        resp = self._request("GET", "/v1/customer")
        return parse_customer(resp)

    def update_customer(
        self, *, spending_cap_cents: int, idempotency_key: str | None = None
    ) -> Customer:
        """Update customer billing settings. JWT auth is required by the API."""
        validate_nonnegative_int(spending_cap_cents, "spending_cap_cents")
        resp = self._request(
            "PATCH",
            "/v1/customer",
            body={"spending_cap_cents": spending_cap_cents},
            headers=idempotency_headers(idempotency_key),
        )
        return parse_customer(resp)

    # --- Account sync (saved rules, inbox state, received history) ---
    # Saves are version-checked and the service never replays them, so they are
    # never retried automatically: a repeated save that landed would raise
    # ConflictError. After a lost response, re-read before saving again.

    def get_access_rules(self) -> AccessRules:
        """Get the account's saved access rules and the built-in choices.

        Accepts an account JWT, an account API key, or a registered device
        linked to the account (``qurl:read``).
        """
        resp = self._request("GET", "/v1/me/access-rules")
        return parse_access_rules(resp)

    def save_access_rules(
        self,
        *,
        version: int,
        items: Iterable[AccessRule],
    ) -> AccessRules:
        """Replace the custom rule library if ``version`` matches the last read.

        ``items`` is the complete library; built-ins are read-only. A stale
        version raises :class:`ConflictError`: read, merge, and retry. The
        saved quick-share choice is Desktop's and is never sent; the service
        keeps it unless ``items`` drops the custom rule it names.
        """
        resp = self._request(
            "PUT",
            "/v1/me/access-rules",
            body=build_access_rules_body(version, items),
            retry=False,
        )
        return parse_access_rules(resp)

    def get_inbox_state(self) -> InboxState:
        """Get the approvals-inbox state. JWT auth is required by the API."""
        resp = self._request("GET", "/v1/me/inbox-state")
        return parse_inbox_state(resp)

    def save_inbox_state(
        self,
        *,
        version: int,
        dismissed: Iterable[str],
        seen_through: datetime | None = None,
    ) -> InboxState:
        """Replace the inbox state at ``version``. JWT auth is required by the API.

        ``dismissed`` is the complete cleared list, oldest first; the service
        keeps the newest 500 keys. ``seen_through`` never moves backwards, and
        omitting it keeps the stored time. A stale version raises
        :class:`ConflictError`: read, merge, and retry.
        """
        resp = self._request(
            "PUT",
            "/v1/me/inbox-state",
            body=build_inbox_state_body(version, dismissed, seen_through),
            retry=False,
        )
        return parse_inbox_state(resp)

    def get_received_history(self) -> ReceivedHistory:
        """Get the received-link history. JWT auth is required by the API."""
        resp = self._request("GET", "/v1/me/received-history")
        return parse_received_history(resp)

    def save_received_history(
        self,
        *,
        version: int,
        items: Iterable[ReceivedLink],
    ) -> ReceivedHistory:
        """Replace the received-link history at ``version``. JWT auth is required.

        The service merges repeated CRIDs, drops entries opened at or before
        ``cleared_at``, and keeps the newest 200. A save that changes nothing
        keeps the version. A stale version raises :class:`ConflictError`.
        """
        resp = self._request(
            "PUT",
            "/v1/me/received-history",
            body=build_received_history_body(version, items),
            retry=False,
        )
        return parse_received_history(resp)

    def clear_received_history(self) -> ReceivedHistory:
        """Clear the received-link history regardless of version. JWT auth is required.

        The service sets ``cleared_at`` so other devices do not save older
        entries again. Only a 409 from racing clears is retried.
        Repeating a successful clear could remove newer links.
        """
        resp = self._request(
            "DELETE", "/v1/me/received-history", retry_only_on=frozenset({409})
        )
        return parse_received_history(resp)

    def create_billing_checkout(
        self, *, plan: str, idempotency_key: str | None = None
    ) -> CheckoutSession:
        """Create a Stripe checkout session. JWT auth is required by the API."""
        validate_required_string(plan, "plan")
        resp = self._request(
            "POST",
            "/v1/billing/checkout",
            body={"plan": plan},
            headers=idempotency_headers(idempotency_key),
        )
        return parse_checkout_session(resp)

    def create_billing_portal(
        self, *, idempotency_key: str | None = None
    ) -> PortalSession:
        """Create a Stripe billing portal session. JWT auth is required by the API."""
        resp = self._request(
            "POST",
            "/v1/billing/portal",
            headers=idempotency_headers(idempotency_key),
        )
        return parse_portal_session(resp)

    def list_billing_invoices(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> InvoiceListOutput:
        """List billing invoices. JWT auth is required by the API."""
        data, meta = self._raw_request(
            "GET",
            "/v1/billing/invoices",
            params=build_list_params(limit, cursor),
        )
        return parse_invoice_list_output(data, meta)

    def list_billing_invoices_all(
        self,
        *,
        page_size: int = 50,
    ) -> Iterator[Invoice]:
        """Iterate all billing invoices, fetching pages only as needed."""
        for page in pages(
            lambda cursor: self.list_billing_invoices(limit=page_size, cursor=cursor)
        ):
            yield from page.invoices

    def list_connector_installations(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> ConnectorInstallationListOutput:
        """List normalized connector installations."""
        data, meta = self._raw_request(
            "GET",
            "/v1/connectors/installations",
            params=build_list_params(limit, cursor),
        )
        return parse_connector_installation_list_output(data, meta)

    def list_connector_installations_all(
        self,
        *,
        page_size: int = 50,
    ) -> Iterator[ConnectorInstallation]:
        """Iterate all connector installations, fetching pages only as needed."""
        for page in pages(
            lambda cursor: self.list_connector_installations(limit=page_size, cursor=cursor)
        ):
            yield from page.installations

    # --- Internal HTTP plumbing ---

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        allow_statuses: tuple[int, ...] = (),
        headers: dict[str, str] | None = None,
        include_auth: bool = True,
        retry: bool = True,
        retry_only_on: frozenset[int] | None = None,
    ) -> Any:
        return self._raw_request(
            method,
            path,
            body=body,
            params=params,
            allow_statuses=allow_statuses,
            headers=headers,
            include_auth=include_auth,
            retry=retry,
            retry_only_on=retry_only_on,
        )[0]

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        allow_statuses: tuple[int, ...] = (),
        headers: dict[str, str] | None = None,
        include_auth: bool = True,
        retry: bool = True,
        retry_only_on: frozenset[int] | None = None,
    ) -> tuple[Any, dict[str, Any] | None]:
        """Issue an HTTP request and parse the JSON envelope.

        ``retry_only_on`` replaces the default retry statuses and disables
        transport retries when the outcome of a write is uncertain.

        ``retry=False`` prevents an ambiguous transport failure from repeating
        a mutation that has no server-side replay protection.

        ``include_auth=False`` is for public flows such as
        :meth:`redeem_access_code`, where the bearer token should stay off
        the wire even when the client was constructed with one.

        ``allow_statuses`` lets a caller opt specific non-2xx codes out of
        the default raise-on-error path and receive the parsed body
        instead. This is used by :meth:`batch_create`, where the API
        returns a structured ``BatchCreateOutput`` on HTTP 400 (all items
        rejected) — raising would drop the per-item errors.

        **`allow_statuses` takes precedence over retries.** The check
        order in the response-handling loop is:

        1. ``response.status_code < 400 or in allow_statuses`` →
           return the parsed body immediately as a success.
        2. Otherwise, build an error and check the retry filter
           (``RETRYABLE_STATUS_NON_IDEMPOTENT`` for POST/PATCH, ``RETRYABLE_STATUS``
           for everything else).

        This means a status listed in ``allow_statuses`` is returned
        to the caller **without ever running through the retry
        filter**, even if that status would normally be retried. For
        the only current use case (``batch_create`` with
        ``allow_statuses=(400,)``) the interaction is harmless because
        400 isn't in any retry set — a 400 carries the authoritative
        per-item errors and retrying would just reproduce them.

        Callers adding a *retryable* status (e.g. 429 or 5xx) to
        ``allow_statuses`` should be aware this bypasses the SDK's
        retry path entirely: the status is surfaced on the first
        attempt with no transparent backoff. If that's not what you
        want, leave the status out of ``allow_statuses`` and let the
        normal retry logic handle it.
        """
        body, issuer = _issuer.prepare(self._base_url, method, path, body)
        url = f"{self._base_url}{path}"
        last_error: Exception | None = None
        request_headers = dict(self._base_headers)
        if not include_auth:
            request_headers.pop("Authorization", None)
        if headers:
            request_headers.update(headers)
        ensure_mutation_idempotency(method, request_headers)

        max_retries = self._max_retries if retry else 0
        transport_retries = max_retries if retry_only_on is None else 0
        for attempt in range(max_retries + 1):
            if attempt > 0:
                delay = retry_delay(attempt, last_error)
                logger.debug("Retry %d/%d after %.1fs", attempt, self._max_retries, delay)
                time.sleep(delay)

            logger.debug("%s %s", method, url)

            try:
                response = self._client.request(
                    method,
                    url,
                    json=body,
                    params=params,
                    headers=request_headers,
                )
            except httpx.TimeoutException as exc:
                logger.debug("%s %s timed out", method, url)
                if attempt < transport_retries and should_retry_transport(method, exc):
                    last_error = exc
                    continue
                raise QURLTimeoutError(str(exc), cause=exc) from exc
            except httpx.TransportError as exc:
                logger.debug("%s %s transport error: %s", method, url, exc)
                if attempt < transport_retries and should_retry_transport(method, exc):
                    last_error = exc
                    continue
                raise QURLNetworkError(str(exc), cause=exc) from exc

            logger.debug("%s %s → %d", method, url, response.status_code)

            if response.status_code < 400 or response.status_code in allow_statuses:
                if response.status_code == 204 or not response.content:
                    return None, None
                try:
                    envelope = response.json()
                except (json.JSONDecodeError, ValueError):
                    # If a whitelisted status (e.g. 400 on batch_create)
                    # comes back with a non-JSON body — a proxy HTML
                    # error page, a truncated response, a gateway's own
                    # plaintext error — we CAN'T surface it as success.
                    # Fall through to `parse_error`, which handles
                    # non-JSON error bodies gracefully and returns a
                    # well-formed QURLError using the response status
                    # and reason phrase. `raise ... from None` hides
                    # the JSONDecodeError chain since it's noise: the
                    # QURLError already captures "the body wasn't a
                    # parseable envelope" as its detail.
                    raise parse_error(response) from None
                if issuer and response.status_code < 400:
                    _issuer.verify(issuer, path, envelope.get("data"))
                return envelope.get("data"), envelope.get("meta")

            err = parse_error(response)
            # 429-only for POST/PATCH: resolve can consume tokens and PATCH
            # can extend expiry before an error response.
            retryable: set[int] | frozenset[int] = (
                RETRYABLE_STATUS_NON_IDEMPOTENT
                if method in {"POST", "PATCH"}
                else RETRYABLE_STATUS
            )
            if retry_only_on is not None:
                retryable = retry_only_on
            if response.status_code in retryable and attempt < max_retries:
                last_error = err
                continue
            raise err

        if isinstance(last_error, httpx.TimeoutException):
            raise QURLTimeoutError(str(last_error), cause=last_error) from last_error
        if isinstance(last_error, httpx.TransportError):
            raise QURLNetworkError(str(last_error), cause=last_error) from last_error
        raise last_error or QURLError(
            status=0, code="unknown", title="Request failed", detail="Exhausted retries"
        )


class ProtectedResource:
    """A LayerV-protected resource, bound to the client that produced it.

    Obtained from :meth:`QURLClient.protect_url`,
    :meth:`QURLClient.connector_resource`, or
    :meth:`QURLClient.resource_by_id` — not constructed directly. Mint
    short-lived access links for the resource with :meth:`create_portal`
    (qurl-go: ``qurl.Resource``).

    Attributes:
        id: The resource CRID, or public key for older responses.
        target_url: The private URL protected by this resource, when known.
        details: Full server-populated :class:`~layerv_qurl.types.Resource`
            metadata when the handle came from an API response; ``None``
            for :meth:`QURLClient.resource_by_id` handles.
    """

    def __init__(
        self,
        client: QURLClient,
        resource_id: str,
        *,
        target_url: str | None = None,
        details: Resource | None = None,
    ) -> None:
        self._client = client
        self.id = resource_id
        self.target_url = target_url
        self.details = details

    def __repr__(self) -> str:
        return f"ProtectedResource(id={self.id!r}, target_url={self.target_url!r})"

    def create_portal(
        self,
        *,
        not_before: str | None = None,
        expires_at: str | None = None,
        valid_for: str | timedelta | None = None,
        label: str | None = None,
        one_time_use: bool | None = None,
        max_sessions: int | None = None,
        session_duration: str | timedelta | None = None,
        idempotency_key: str | None = None,
    ) -> Portal:
        """Mint a short-lived qURL link for this resource.

        See :meth:`QURLClient.create_portal` for option details.
        """
        return self._client.create_portal(
            self,
            not_before=not_before,
            expires_at=expires_at,
            valid_for=valid_for,
            label=label,
            one_time_use=one_time_use,
            max_sessions=max_sessions,
            session_duration=session_duration,
            idempotency_key=idempotency_key,
        )
