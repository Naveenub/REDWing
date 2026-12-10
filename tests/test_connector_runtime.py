import pytest

from app.config import settings
from app.connectors import runtime as rt
from app.connectors.adapters import ADAPTERS
from app.connectors.base import ConnectorError, ErrorKind, Request, Response
from tests.connector_helpers import Clock, FixedRng, OktaServer, resp


def test_token_bucket_allows_a_burst_then_paces():
    c = Clock()
    b = rt.TokenBucket(2.0, 3, clock=c.now, sleeper=c.sleep)
    assert [b.acquire() for _ in range(3)] == [0.0, 0.0, 0.0] and c.sleeps == []
    assert b.acquire() == pytest.approx(0.5) and c.sleeps == [pytest.approx(0.5)]
    c.t += 10  # idle time refills, capped at the burst size
    assert [b.acquire() for _ in range(3)] == [0.0, 0.0, 0.0]
    assert b.acquire() > 0
    with pytest.raises(ValueError):
        rt.TokenBucket(0, 1)
    with pytest.raises(ValueError):
        rt.TokenBucket(1, 0)


def retry(fn, policy=None, clock=None):
    c = clock or Clock()
    stats = rt.RetryStats()
    return c, stats, lambda: rt.call_with_retry(fn, policy or rt.RetryPolicy(), stats, sleeper=c.sleep, rng=FixedRng(), clock=c.now)


def flaky(failures):
    calls = {"n": 0}

    def fn():
        calls["n"] += 1
        if calls["n"] <= len(failures):
            raise failures[calls["n"] - 1]
        return "ok"
    return fn, calls


def test_retry_backs_off_exponentially_then_succeeds():
    fn, calls = flaky([ConnectorError(ErrorKind.TRANSIENT, "x")] * 3)
    c, stats, go = retry(fn)
    assert go() == "ok" and calls["n"] == 4 and stats.retries == 3
    assert c.sleeps == [0.5, 1.0, 2.0] and stats.waited_s == 3.5


def test_retry_honors_retry_after_and_refuses_to_park_a_worker_for_long():
    fn, _ = flaky([ConnectorError(ErrorKind.RATE_LIMITED, "x", retry_after=7)])
    c, _, go = retry(fn)
    assert go() == "ok" and c.sleeps == [7]
    fn2, calls = flaky([ConnectorError(ErrorKind.RATE_LIMITED, "x", retry_after=600)])
    c2, _, go2 = retry(fn2)
    with pytest.raises(ConnectorError) as e:
        go2()
    assert e.value.kind == ErrorKind.RATE_LIMITED and calls["n"] == 1 and c2.sleeps == []


def test_retry_never_retries_fatal_errors_and_respects_limits():
    for kind in (ErrorKind.AUTH, ErrorKind.BAD_REQUEST, ErrorKind.CONFIG, ErrorKind.SCHEMA):
        fn, calls = flaky([ConnectorError(kind, "x")])
        c, _, go = retry(fn)
        with pytest.raises(ConnectorError):
            go()
        assert calls["n"] == 1 and c.sleeps == []
    fn, calls = flaky([ConnectorError(ErrorKind.TRANSIENT, "x")] * 10)
    _, _, go = retry(fn, rt.RetryPolicy(max_attempts=3))
    with pytest.raises(ConnectorError):
        go()
    assert calls["n"] == 3
    fn, calls = flaky([ConnectorError(ErrorKind.TRANSIENT, "x")] * 10)
    _, _, go = retry(fn, rt.RetryPolicy(max_attempts=10, base_delay=40, max_delay=40, deadline_s=60))
    with pytest.raises(ConnectorError):
        go()
    assert calls["n"] == 2  # the next 40 s wait would blow the 60 s deadline


@pytest.mark.parametrize("status,kind,retryable", [(401, ErrorKind.AUTH, False), (403, ErrorKind.AUTH, False), (429, ErrorKind.RATE_LIMITED, True),
                                                   (500, ErrorKind.TRANSIENT, True), (503, ErrorKind.TRANSIENT, True), (408, ErrorKind.TRANSIENT, True),
                                                   (400, ErrorKind.BAD_REQUEST, False), (404, ErrorKind.BAD_REQUEST, False), (302, ErrorKind.BAD_REQUEST, False)])
def test_status_mapping(status, kind, retryable):
    with pytest.raises(ConnectorError) as e:
        rt.raise_for_status(resp(status))
    assert e.value.kind == kind and e.value.retryable == retryable and e.value.status == status


def test_rate_limit_hints_are_read_from_either_header():
    with pytest.raises(ConnectorError) as e:
        rt.raise_for_status(resp(429, {"Retry-After": "3"}))
    assert e.value.retry_after == 3
    with pytest.raises(ConnectorError) as e:
        rt.raise_for_status(resp(429, {"X-Rate-Limit-Reset": "1000"}), now=lambda: 990.0)
    assert e.value.retry_after == 10
    rt.raise_for_status(resp(200))  # success is silent


def test_redactor_removes_secrets_and_credential_shaped_text():
    r = rt.Redactor(["s3cr3t-token-value"])
    assert "s3cr3t" not in r("failed: token s3cr3t-token-value was rejected")
    for text in ("Authorization: SSWS 00abcDEF123456", "Bearer eyJhbGciOi.payload.sig", "ApiKey abcdef123456", '{"api_key": "abc12345678"}', "password=hunter2hunter2"):
        out = r(text)
        assert "[REDACTED]" in out and not any(x in out for x in ("00abcDEF123456", "eyJhbGciOi", "abcdef123456", "abc12345678", "hunter2hunter2")), out
    assert r("plain status message") == "plain status message"
    assert rt.Redactor(["ab"])("ab ab") == "ab ab"  # very short strings are not treated as secrets


def test_auth_resolves_at_call_time_and_never_reveals_the_value(monkeypatch):
    store = rt.EnvSecretStore()
    assert store.var("okta-prod.main") == "REDWING_SECRET_OKTA_PROD_MAIN"
    a = rt.Auth("SSWS", "okta-prod", store)
    with pytest.raises(ConnectorError) as e:
        a.resolve()
    assert e.value.kind == ErrorKind.CONFIG and "REDWING_SECRET_OKTA_PROD" in str(e.value)
    with pytest.raises(ConnectorError):
        rt.Auth("SSWS", None).resolve()
    monkeypatch.setenv("REDWING_SECRET_OKTA_PROD", "tok-123456")
    out = a.apply(Request("GET", "https://x.example/api"))
    assert out.headers["Authorization"] == "SSWS tok-123456" and a.secrets() == ["tok-123456"]


def test_host_policy_is_default_deny(monkeypatch):
    monkeypatch.setattr(settings, "connector_allowed_hosts", "")
    with pytest.raises(ConnectorError, match="default-deny"):
        rt.check_host("https://acme.okta.com")
    monkeypatch.setattr(settings, "connector_allowed_hosts", "acme.okta.com, 127.0.0.1:9999")
    rt.check_host("https://acme.okta.com")
    rt.check_host("https://ACME.okta.com/path")
    for bad in ("https://evil.example.com", "http://acme.okta.com", "ftp://acme.okta.com", "https://acme.okta.com.evil.example"):
        with pytest.raises(ConnectorError):
            rt.check_host(bad)
    with pytest.raises(ConnectorError, match="https"):
        rt.check_host("http://127.0.0.1:9999")  # http to loopback needs the explicit flag
    monkeypatch.setattr(settings, "connector_allow_http_loopback", True)
    rt.check_host("http://127.0.0.1:9999")
    with pytest.raises(ConnectorError):
        rt.check_host("http://127.0.0.1:1234")  # right host, port not allowed


def test_http_transport_does_not_follow_redirects(monkeypatch):
    with OktaServer([]) as srv:
        r = rt.HttpTransport(timeout=3).send(Request("GET", srv.url + "/redirect-me"))
        assert r.status == 302
        with pytest.raises(ConnectorError) as e:
            rt.raise_for_status(r)
        assert e.value.kind == ErrorKind.BAD_REQUEST
    with pytest.raises(ConnectorError) as e:  # nothing listening
        rt.HttpTransport(timeout=1).send(Request("GET", "http://127.0.0.1:9/x"))
    assert e.value.kind == ErrorKind.TRANSIENT and "ConnectionRefusedError" in str(e.value)


def test_repeated_headers_are_joined():
    with OktaServer([[{"uuid": "x"}]]) as srv:
        r = rt.HttpTransport(timeout=3).send(Request("GET", srv.url + "/api/v1/logs", headers={"Authorization": "SSWS test-token"}))
        assert 'rel="self"' in r.headers["link"] and 'rel="next"' in r.headers["link"]
        assert ADAPTERS["okta_system_log"].parse_response(r).next_cursor == "1"
