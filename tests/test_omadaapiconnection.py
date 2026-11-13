"""Tests for the low-level Omada API connection."""

import asyncio
import time
from typing import Any, cast

import pytest
from aiohttp import ClientSession

from tplink_omada_client.omadaapiconnection import OmadaApiConnection


class FakeResponse:
    """Minimal aiohttp response stand-in."""

    def __init__(self, content_type: str, payload: dict[str, Any] | None = None) -> None:
        self.status = 200
        self.content_type = content_type
        self._payload = payload or {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None

    async def json(self, encoding: str = "utf-8") -> dict[str, Any]:
        return self._payload


class FakeSession[ResponseT: FakeResponse | BaseException]:
    """Minimal aiohttp session stand-in."""

    def __init__(self, responses: list[ResponseT]) -> None:
        self.responses = responses
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.cookie_jar = FakeCookieJar()

    def request(self, method: str, url: str, **kwargs) -> ResponseT:
        self.requests.append((method, url, kwargs.get("headers", {})))
        return self.responses.pop(0)


class FakeCookieJar:
    """Minimal aiohttp cookie jar stand-in."""

    def __init__(self) -> None:
        self.cleared_domains: list[str] = []

    def clear_domain(self, domain: str) -> None:
        self.cleared_domains.append(domain)


def test_authenticated_request_relogs_after_closed_session():
    """Authenticated requests retry once when Omada invalidates the session."""
    session = FakeSession(
        [
            FakeResponse("text/html"),
            FakeResponse(
                "application/json",
                {
                    "errorCode": 0,
                    "result": {
                        "controllerVer": "6.2.10.17",
                        "omadacId": "controller-id",
                    },
                },
            ),
            FakeResponse(
                "application/json",
                {"errorCode": 0, "result": {"token": "new-token"}},
            ),
            FakeResponse("application/json", {"errorCode": 0, "result": {"ok": True}}),
        ]
    )
    connection = OmadaApiConnection(
        "https://omada.example:8043", "user", "pass", session
    )
    connection._controller_id = "controller-id"
    connection._csrf_token = "old-token"
    connection._last_logon = time.time()

    result = asyncio.run(connection.request("get", "https://omada.example/request"))

    assert result == {"ok": True}
    assert connection._csrf_token == "new-token"
    assert session.requests[0][2]["Csrf-Token"] == "old-token"
    assert session.requests[-1][2]["Csrf-Token"] == "new-token"
    assert session.cookie_jar.cleared_domains == ["omada.example"]


def test_authenticated_request_clears_stale_login_state_before_login():
    """A failed login-status check does not leak stale authentication into login."""
    session = FakeSession(
        [
            FakeResponse("text/html"),
            FakeResponse(
                "application/json",
                {
                    "errorCode": 0,
                    "result": {
                        "controllerVer": "6.2.10.17",
                        "omadacId": "controller-id",
                    },
                },
            ),
            FakeResponse(
                "application/json",
                {"errorCode": 0, "result": {"token": "new-token"}},
            ),
            FakeResponse("application/json", {"errorCode": 0, "result": {"ok": True}}),
        ]
    )
    connection = OmadaApiConnection(
        "https://omada.example:8043", "user", "pass", session
    )
    connection._controller_id = "controller-id"
    connection._csrf_token = "old-token"
    connection._last_logon = 0

    result = asyncio.run(connection.request("get", "https://omada.example/request"))

    assert result == {"ok": True}
    assert session.requests[0][2]["Csrf-Token"] == "old-token"
    assert "Csrf-Token" not in session.requests[1][2]
    assert "Csrf-Token" not in session.requests[2][2]
    assert session.requests[3][2]["Csrf-Token"] == "new-token"
    assert session.cookie_jar.cleared_domains == ["omada.example"]


class ScriptedSession(FakeSession[FakeResponse | BaseException]):
    """Exercise the real transport using only local response/exception scripts."""

    def request(self, method: str, url: str, **kwargs) -> FakeResponse:
        self.requests.append((method, url, kwargs.get("headers", {})))
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _connection(session, *, stale=False):
    connection = OmadaApiConnection("https://omada.example", "user", "pass", session)
    connection._controller_id = "controller-id"
    connection._csrf_token = "old-token"
    connection._last_logon = 0 if stale else time.time()
    return connection


def _login_responses():
    return [
        FakeResponse("application/json", {"errorCode": 0, "result": {"controllerVer": "6.2.0", "omadacId": "controller-id"}}),
        FakeResponse("application/json", {"errorCode": 0, "result": {"token": "new-token"}}),
    ]


def test_cancelled_login_status_never_logs_in_or_mutates():
    async def scenario():
        entered = asyncio.Event()

        class WaitingResponse(FakeResponse):
            async def __aenter__(self) -> FakeResponse:
                entered.set()
                await asyncio.Event().wait()
                return self

        session = ScriptedSession([WaitingResponse("application/json"), *_login_responses(),
                                   FakeResponse("application/json", {"errorCode": 0})])
        connection = _connection(session, stale=True)
        task = asyncio.create_task(connection.request("patch", "https://omada.example/group"))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert [row[0] for row in session.requests] == ["get"]

    asyncio.run(scenario())


@pytest.mark.parametrize("during_login, expected_attempts", [(True, 0), (False, 1)])
def test_timeout_phase_tracks_real_session_handoff(during_login, expected_attempts):
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    session = ScriptedSession([TimeoutError("same failure")])
    connection = _connection(session)
    if during_login:
        connection._csrf_token = None
    observation = _RequestObservation()
    with pytest.raises(TimeoutError, match="same failure"):
        asyncio.run(connection.request("patch", "https://omada.example/group", observation=observation))
    assert observation.attempt_count == expected_attempts
    assert observation.has_unresolved_attempt is (not during_login)


@pytest.mark.parametrize("payload, rejected", [({"errorCode": 42, "msg": "in use"}, True),
                                              ({"msg": "not an acknowledgement"}, False)])
def test_application_rejection_is_not_inferred_from_exception_class(payload, rejected):
    from tplink_omada_client.exceptions import RequestFailed
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    session = ScriptedSession([FakeResponse("application/json", payload)])
    observation = _RequestObservation()
    with pytest.raises(RequestFailed) as caught:
        asyncio.run(_connection(session).request("post", "https://omada.example/group", observation=observation))
    assert observation.attempt_count == 1
    assert observation.has_unresolved_attempt is (not rejected)
    assert caught.value.application_rejection is rejected


def test_rejection_after_unresolved_attempt_does_not_erase_uncertainty():
    from tplink_omada_client.exceptions import RequestFailed
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    session = ScriptedSession([FakeResponse("text/html"), *_login_responses(),
                               FakeResponse("application/json", {"errorCode": 42, "msg": "in use"})])
    observation = _RequestObservation()
    with pytest.raises(RequestFailed):
        asyncio.run(_connection(session).request("post", "https://omada.example/group", observation=observation))
    assert observation.attempt_count == 2
    assert observation.has_unresolved_attempt
    assert [row[0] for row in session.requests] == ["post", "get", "post", "post"]


def test_observation_is_operation_local_and_acknowledges_success():
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    async def scenario():
        session = ScriptedSession([FakeResponse("application/json", {"errorCode": 0}), TimeoutError("lost")])
        connection = _connection(session)
        first, second = _RequestObservation(), _RequestObservation()
        results = await asyncio.gather(
            connection.request("post", "https://omada.example/first", observation=first),
            connection.request("post", "https://omada.example/second", observation=second),
            return_exceptions=True,
        )
        assert results[0] == {"errorCode": 0}
        assert isinstance(results[1], TimeoutError)
        assert (first.attempt_count, first.has_unresolved_attempt) == (1, False)
        assert (second.attempt_count, second.has_unresolved_attempt) == (1, True)

    asyncio.run(scenario())


class FailingResponse(FakeResponse):
    """Raise at the real session context boundary, without network I/O."""

    def __init__(self, error: BaseException):
        super().__init__("application/json")
        self.error = error

    async def __aenter__(self):
        raise self.error


def test_cancelled_login_status_does_not_dispatch_acl():
    """Cancelling an expired authentication check must stop the whole operation."""
    session = FakeSession([FailingResponse(asyncio.CancelledError())])
    connection = OmadaApiConnection("https://omada.example", "user", "pass", cast(ClientSession, session))
    connection._controller_id = "controller-id"
    connection._csrf_token = "synthetic-token"
    connection._last_logon = 0

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(connection.request("post", connection.format_url("setting/firewall/acls", "site-id")))

    assert [(method, url.rsplit("/", 1)[-1]) for method, url, _ in session.requests] == [
        ("get", "loginStatus")
    ]


def authenticated_connection(responses):
    """Use the production request wrapper with a local scripted session."""
    session = FakeSession(responses)
    connection = OmadaApiConnection("https://omada.example", "user", "pass", cast(ClientSession, session))
    connection._controller_id = "controller-id"
    connection._csrf_token = "synthetic-token"
    connection._last_logon = time.time()
    return connection, session


def login_responses():
    return [
        FakeResponse("application/json", {"errorCode": 0, "result": {
            "controllerVer": "5.15.8.12", "omadacId": "controller-id",
        }}),
        FakeResponse("application/json", {"errorCode": 0, "result": {"token": "synthetic-token"}}),
    ]


@pytest.mark.parametrize("during_login, attempts", [(True, 0), (False, 1)])
def test_acl_timeout_retains_actual_handoff_boundary(during_login, attempts):
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    connection, session = authenticated_connection([FailingResponse(TimeoutError("synthetic timeout"))])
    if during_login:
        connection._csrf_token = None
    observation = _RequestObservation()
    with pytest.raises(TimeoutError, match="synthetic timeout"):
        asyncio.run(connection.request("post", connection.format_url("setting/firewall/acls", "site-id"),
                                       observation=observation))
    assert observation.attempt_count == attempts
    assert observation.has_unresolved_attempt is (not during_login)
    assert len(session.requests) == 1


@pytest.mark.parametrize("payload, rejected", [
    ({"errorCode": 42, "msg": "synthetic rejection"}, True),
    ({"msg": "missing acknowledgement"}, False),
    ({"errorCode": False}, False),
    ({"errorCode": "42", "msg": "wrong type"}, False),
])
def test_acl_rejection_requires_definitive_application_provenance(payload, rejected):
    from tplink_omada_client.exceptions import RequestFailed
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    connection, _ = authenticated_connection([FakeResponse("application/json", payload)])
    observation = _RequestObservation()
    with pytest.raises(RequestFailed) as caught:
        asyncio.run(connection.request("put", connection.format_url("setting/firewall/acls/rule-id", "site-id"),
                                       observation=observation))
    assert observation.attempt_count == 1
    assert observation.has_unresolved_attempt is (not rejected)
    assert caught.value.application_rejection is rejected


def test_acl_http_error_is_not_definitive_application_rejection():
    from tplink_omada_client.exceptions import RequestFailed
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    response = FakeResponse("application/json", {"errorCode": 0})
    response.status = 503
    connection, _ = authenticated_connection([response])
    observation = _RequestObservation()
    with pytest.raises(RequestFailed):
        asyncio.run(connection.request("delete", connection.format_url("setting/firewall/acls/rule-id", "site-id"),
                                       observation=observation))
    assert observation._attempts == ["unresolved"]


def test_acl_rejection_after_relogin_keeps_earlier_unresolved_handoff():
    from tplink_omada_client.exceptions import RequestFailed
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    connection, session = authenticated_connection([
        FakeResponse("text/html"), *login_responses(),
        FakeResponse("application/json", {"errorCode": 42, "msg": "synthetic rejection"}),
    ])
    observation = _RequestObservation()
    with pytest.raises(RequestFailed):
        asyncio.run(connection.request("post", connection.format_url("setting/firewall/acls", "site-id"),
                                       observation=observation))
    assert observation._attempts == ["unresolved", "rejected"]
    assert observation.has_unresolved_attempt
    assert [method for method, _, _ in session.requests] == ["post", "get", "post", "post"]


def test_acl_observations_are_operation_local():
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    async def scenario():
        connection, _ = authenticated_connection([
            FakeResponse("application/json", {"errorCode": 0, "result": {"id": "new-rule"}}),
            FailingResponse(TimeoutError("synthetic timeout")),
        ])
        first, second = _RequestObservation(), _RequestObservation()
        results = await asyncio.gather(
            connection.request("post", "https://omada.example/first", observation=first),
            connection.request("post", "https://omada.example/second", observation=second),
            return_exceptions=True,
        )
        assert results[0] == {"id": "new-rule"}
        assert isinstance(results[1], TimeoutError)
        assert first._attempts == ["acknowledged"]
        assert second._attempts == ["unresolved"]

    asyncio.run(scenario())


def test_acl_cancellation_after_handoff_propagates_and_retains_uncertainty():
    from tplink_omada_client.omadaapiconnection import _RequestObservation

    async def scenario():
        entered = asyncio.Event()

        class WaitingResponse(FakeResponse):
            async def __aenter__(self):
                entered.set()
                await asyncio.Event().wait()
                return self

        connection, session = authenticated_connection([WaitingResponse("application/json")])
        observation = _RequestObservation()
        task = asyncio.create_task(connection.request("post", "https://omada.example/rule", observation=observation))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert observation._attempts == ["unresolved"]
        assert len(session.requests) == 1

    asyncio.run(scenario())
