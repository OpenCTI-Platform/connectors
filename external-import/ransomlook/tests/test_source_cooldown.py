"""Offline controls for source refusal and post routing."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import connector.api_client as module
import pytest
import requests


def response(status, body=b"{}", headers=None):
    value = MagicMock(spec=requests.Response)
    value.status_code = status
    value.headers = headers or {}
    value.iter_content.return_value = [body]
    if status >= 400:
        value.raise_for_status.side_effect = requests.HTTPError("rejected")
    return value


def client():
    return module.RansomLookAPIClient(MagicMock(), "https://example.test/api")


def test_post_title_is_query_parameter():
    c = client()
    c._get = MagicMock(return_value={})
    assert c.get_post("space group", "victim/name") == {}
    c._get.assert_called_once_with(
        "post/space%20group",
        params={"title": "victim/name"},
        allow_404=True,
        log_errors=False,
    )


def test_429_persists_and_stops_subsequent_network():
    c = client()
    saved = []
    c.on_cooldown = saved.append
    reply = response(429, headers={"Retry-After": "600"})
    c.session.get = MagicMock(return_value=reply)
    with pytest.raises(module.RansomLookSourceDeferred) as first:
        c._get("posts")
    assert first.value.status_code == 429
    assert first.value.endpoint == "posts"
    assert first.value.retry_source == "retry_after"
    assert c.request_attempts == 1 and len(saved) == 1
    assert set(saved[0]) == {"source_key", "retry_not_before"}
    c.helper.connector_logger.debug.assert_any_call(
        "RansomLook request received an error response",
        meta={"endpoint": "posts", "status_code": 429, "request_attempts": 1},
    )
    reply.close.assert_called_once()
    other = client()
    other.restore_cooldown(saved[0])
    other.session.get = MagicMock()
    with pytest.raises(module.RansomLookSourceDeferred) as restored:
        other._get("posts")
    assert str(first.value) == str(restored.value)
    assert saved[0]["retry_not_before"] in str(restored.value)
    other.session.get.assert_not_called()
    other.retry_not_before = datetime.now(timezone.utc) - timedelta(seconds=1)
    other.session.get.return_value = response(200)
    assert other._get("posts") == {}


def test_supplied_naive_cooldown_deadline_is_rejected_without_staging():
    c = client()
    saved = []
    c.on_cooldown = saved.append
    previous = datetime.now(timezone.utc) + timedelta(minutes=5)
    c.retry_not_before = previous
    deadline = datetime(2026, 1, 1)

    with pytest.raises(ValueError, match="timezone-aware"):
        c._defer_source(response(503), "posts", deadline)

    assert c.retry_not_before == previous
    assert saved == []


@pytest.mark.parametrize("retry_after", ["60", "Sat, 21 Nov 2026 12:01:00 GMT"])
def test_retry_after_rejects_naive_reference_time(retry_after):
    with pytest.raises(ValueError, match="reference time must be timezone-aware"):
        module.RansomLookAPIClient._retry_after_deadline(
            retry_after, datetime(2026, 11, 21, 12)
        )


def test_retry_after_accepts_aware_reference_time_with_offset():
    now = datetime(2026, 11, 21, 7, tzinfo=timezone(timedelta(hours=-5)))
    deadline = module.RansomLookAPIClient._retry_after_deadline("60", now)
    assert deadline == now + timedelta(seconds=60)
    assert deadline.utcoffset() is not None


def test_supplied_aware_cooldown_deadline_is_normalized_to_utc():
    c = client()
    saved = []
    c.on_cooldown = saved.append
    deadline = (datetime.now(timezone.utc) + timedelta(minutes=5)).astimezone(
        timezone(timedelta(hours=2))
    )

    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._defer_source(response(503), "posts", deadline)

    assert deferred.value.retry_source == "retry_after"
    assert c.retry_not_before == deadline.astimezone(timezone.utc)
    assert c.retry_not_before.tzinfo == timezone.utc
    assert saved == [c.export_cooldown()]


@pytest.mark.parametrize("source", ["explicit", "header", "default"])
def test_repeated_deferral_does_not_shorten_cooldown(source):
    c = client()
    saved = []
    c.on_cooldown = saved.append
    now = datetime.now(timezone.utc)
    previous = now + timedelta(hours=2)
    c.retry_not_before = previous
    headers = {"Retry-After": "60"} if source == "header" else None
    deadline = now + timedelta(minutes=10) if source == "explicit" else None

    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._defer_source(response(429, headers=headers), "posts", deadline)

    assert c.retry_not_before == previous
    assert saved == [c.export_cooldown()]
    assert previous.isoformat() in str(deferred.value)
    assert deferred.value.retry_source == (
        "default" if source == "default" else "retry_after"
    )


def test_repeated_deferral_can_extend_cooldown():
    c = client()
    saved = []
    c.on_cooldown = saved.append
    now = datetime.now(timezone.utc)
    c.retry_not_before = now + timedelta(minutes=10)
    later = now + timedelta(hours=2)

    with pytest.raises(module.RansomLookSourceDeferred):
        c._defer_source(response(503), "posts", later)

    assert c.retry_not_before == later
    assert saved == [c.export_cooldown()]


def test_torrent_429_reports_standardized_category():
    c = client()
    c.session.get = MagicMock(return_value=response(429))
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c.get_torrents()
    assert deferred.value.endpoint == "torrents"
    c.helper.connector_logger.debug.assert_any_call(
        "RansomLook request received an error response",
        meta={"endpoint": "torrents", "status_code": 429, "request_attempts": 1},
    )


def test_restored_utc_z_cooldown_blocks_requests():
    c = client()
    deadline = datetime.now(timezone.utc) + timedelta(minutes=5)
    c.restore_cooldown(
        {
            "source_key": c.source_key,
            "retry_not_before": deadline.isoformat().replace("+00:00", "Z"),
        }
    )
    assert c.retry_not_before == deadline
    c.session.get = MagicMock()
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.retry_source == "restored"
    c.session.get.assert_not_called()


def test_restore_utc_z_with_parser_that_requires_explicit_offset(monkeypatch):
    class OlderDatetime(datetime):
        @classmethod
        def fromisoformat(cls, value):
            if value.endswith("Z"):
                raise ValueError("Z suffix unsupported")
            return super().fromisoformat(value)

    c = client()
    deadline = datetime.now(timezone.utc) + timedelta(minutes=5)
    monkeypatch.setattr(module, "datetime", OlderDatetime)
    c.restore_cooldown(
        {
            "source_key": c.source_key,
            "retry_not_before": deadline.isoformat().replace("+00:00", "Z"),
        }
    )
    c.session.get = MagicMock()
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("posts")
    assert c.retry_not_before == deadline
    c.session.get.assert_not_called()


def test_restore_cooldown_rejects_timestamp_without_timezone():
    c = client()
    c.restore_cooldown(
        {"source_key": c.source_key, "retry_not_before": "2026-11-21T12:00:00"}
    )
    assert c.retry_not_before is None


def test_retry_after_http_date_and_source_binding():
    c = client()
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    from email.utils import format_datetime

    c.session.get = MagicMock(
        return_value=response(
            429, headers={"Retry-After": format_datetime(future, usegmt=True)}
        )
    )
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.status_code == 429
    assert deferred.value.endpoint == "posts"
    assert deferred.value.retry_source == "retry_after"
    assert c.retry_not_before >= future.replace(microsecond=0)
    other = module.RansomLookAPIClient(MagicMock(), "https://different.test/api")
    other.restore_cooldown(c.export_cooldown())
    assert other.retry_not_before is None


@pytest.mark.parametrize("retry_after", ["60", "Sat, 21 Nov 2026 12:01:00 GMT"])
def test_503_uses_one_clock_read_to_stage_deadline(monkeypatch, retry_after):
    class Clock(datetime):
        calls = 0

        @classmethod
        def now(cls, tz=None):
            cls.calls += 1
            current = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
            return current if tz else current.replace(tzinfo=None)

    monkeypatch.setattr(module, "datetime", Clock)
    c = client()
    c.session.get = MagicMock(
        return_value=response(503, headers={"Retry-After": retry_after})
    )
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.retry_source == "retry_after"
    assert c.retry_not_before == datetime(2026, 11, 21, 12, 1, tzinfo=timezone.utc)
    assert Clock.calls == 1


@pytest.mark.parametrize("header_format", ["seconds", "http_date"])
def test_503_future_retry_after_defers_and_restores(header_format, monkeypatch):
    from email.utils import format_datetime

    class Clock(datetime):
        current = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)

        @classmethod
        def now(cls, tz=None):
            return cls.current if tz else cls.current.replace(tzinfo=None)

    monkeypatch.setattr(module, "datetime", Clock)
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    c = client()
    c.max_run_duration_seconds = 60
    c.begin_run()
    saved = []
    c.on_cooldown = saved.append
    deadline = Clock.current + timedelta(minutes=10)
    header = (
        "600" if header_format == "seconds" else format_datetime(deadline, usegmt=True)
    )
    reply = response(503, headers={"Retry-After": header})
    c.session.get = MagicMock(return_value=reply)

    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.status_code == 503
    assert deferred.value.retry_source == "retry_after"
    assert c.retry_not_before == deadline
    assert saved == [c.export_cooldown()]
    reply.close.assert_called_once()

    c.begin_run()
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("group/example")
    assert c.session.get.call_count == 1

    restored = client()
    restored.restore_cooldown(saved[0])
    restored.session.get = MagicMock(return_value=response(200))
    with pytest.raises(module.RansomLookSourceDeferred):
        restored._get("posts")
    restored.session.get.assert_not_called()
    Clock.current = deadline
    assert restored._get("posts") == {}


def test_final_503_attempt_honors_retry_after(monkeypatch):
    c = client()
    saved = []
    c.on_cooldown = saved.append
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    final = response(503, headers={"Retry-After": "3600"})
    c.session.get = MagicMock(side_effect=[response(500) for _ in range(4)] + [final])

    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.status_code == 503
    assert c.request_attempts == 5
    assert saved == [c.export_cooldown()]
    final.close.assert_called_once()


@pytest.mark.parametrize(
    "retry_after",
    [
        None,
        "invalid",
        "0",
        "-1",
        "Sat, 21 Nov 2026 11:59:00 GMT",
    ],
)
def test_503_without_future_retry_after_uses_existing_backoff(monkeypatch, retry_after):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            current = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
            return current if tz else current.replace(tzinfo=None)

    monkeypatch.setattr(module, "datetime", Clock)
    sleep = MagicMock()
    monkeypatch.setattr(module.time, "sleep", sleep)
    c = client()
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    c.session.get = MagicMock(
        side_effect=[response(503, headers=headers), response(200)]
    )

    assert c._get("posts") == {}
    sleep.assert_called_once_with(1.0)
    assert c.retry_not_before is None
    assert c.request_attempts == 2


@pytest.mark.parametrize("retry_after", ["315537897600", "999999999999999999999"])
def test_503_oversized_retry_after_stops_at_run_deadline(monkeypatch, retry_after):
    sleep = MagicMock()
    monkeypatch.setattr(module.time, "sleep", sleep)
    c = client()
    c.session.get = MagicMock(
        return_value=response(503, headers={"Retry-After": retry_after})
    )

    with pytest.raises(module.RansomLookCycleBudgetExhausted):
        c._get("posts")
    assert c.retry_not_before is None
    c.session.get.assert_called_once()
    sleep.assert_not_called()


def test_503_cooldown_staging_failure_stops_run():
    c = client()
    c.on_cooldown = MagicMock(side_effect=RuntimeError("save failed"))
    reply = response(503, headers={"Retry-After": "3600"})
    c.session.get = MagicMock(return_value=reply)

    with pytest.raises(module.RansomLookCooldownPersistenceError):
        c._get("posts")
    assert c.session.get.call_count == 1
    reply.close.assert_called_once()


def test_503_on_optional_endpoint_defers_the_source():
    c = client()
    c.session.get = MagicMock(return_value=response(503, headers={"Retry-After": "60"}))

    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("notes/group/example", optional_capability="notes")
    assert deferred.value.status_code == 503
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("posts")
    c.session.get.assert_called_once()


@pytest.mark.parametrize(
    "retry_after",
    [
        None,
        "invalid",
        "-1",
        "315537897600",
        "999999999999999999999",
        "Sat, 21 Nov 2026 12:00:00",
        "Sat, 21 Nov 2026 11:59:00 GMT",
        "Sat, 21 Nov 2026 12:00:00 GMT",
    ],
)
@pytest.mark.parametrize("status", [429, 403])
def test_invalid_or_missing_retry_after_uses_one_hour_cooldown(
    monkeypatch, retry_after, status
):
    class Clock(datetime):
        current = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)

        @classmethod
        def now(cls, tz=None):
            return cls.current if tz else cls.current.replace(tzinfo=None)

    monkeypatch.setattr(module, "datetime", Clock)
    c = client()
    saved = []
    c.on_cooldown = saved.append
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    c.session.get = MagicMock(
        side_effect=[response(status, headers=headers), response(200)]
    )
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.retry_source == "default"
    assert c.retry_not_before == Clock.current + timedelta(hours=1)
    assert saved[0]["retry_not_before"] == c.retry_not_before.isoformat()
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("posts")
    assert c.session.get.call_count == 1
    Clock.current += timedelta(hours=1)
    assert c._get("posts") == {}
    assert c.session.get.call_count == 2


@pytest.mark.parametrize("status", [429, 403])
def test_zero_retry_after_stops_run_without_one_hour_cooldown(monkeypatch, status):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            current = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
            return current if tz else current.replace(tzinfo=None)

    monkeypatch.setattr(module, "datetime", Clock)
    c = client()
    saved = []
    c.on_cooldown = saved.append
    c.session.get = MagicMock(
        side_effect=[response(status, headers={"Retry-After": "0"}), response(200)]
    )
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.retry_source == "retry_after"
    assert c.retry_not_before == Clock.now(timezone.utc)
    assert saved == [c.export_cooldown()]
    assert c.session.get.call_count == 1
    assert c._get("posts") == {}
    assert c.session.get.call_count == 2


def test_distinct_core_403_stops_but_optional_403_does_not():
    c = client()
    c.session.get = MagicMock(return_value=response(403))
    with pytest.raises(module.RansomLookCapabilityUnavailable):
        c._get("actors/", optional_capability="actors")
    assert not c._denied_resources
    with pytest.raises(module.RansomLookAPIError):
        c._get("post/g", params={"title": "one"})
    assert c.retry_not_before is None
    with pytest.raises(module.RansomLookAPIError):
        c._get("post/g", params={"title": "one"})
    assert c.retry_not_before is None
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("post/g", params={"title": "two"})
    assert c.request_attempts == 4


def test_core_403_normalizes_leading_slashes_before_counting():
    c = client()
    c.session.get = MagicMock(return_value=response(403))
    for path in ("post/g", "/post/g"):
        with pytest.raises(module.RansomLookAPIError):
            c._get(path, params={"title": "one"})
    assert c.retry_not_before is None
    assert len(c._denied_resources) == 1
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("post/g", params={"title": "two"})


def test_posts_index_403_persists_cooldown_before_another_request():
    c = client()
    saved = []
    c.on_cooldown = saved.append
    reply = response(403, headers={"Retry-After": "600"})
    c.session.get = MagicMock(return_value=reply)
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("posts")
    assert deferred.value.status_code == 403
    assert deferred.value.endpoint == "posts"
    assert deferred.value.retry_source == "retry_after"
    assert len(saved) == 1
    c.helper.connector_logger.debug.assert_any_call(
        "RansomLook request received an error response",
        meta={"endpoint": "posts", "status_code": 403, "request_attempts": 1},
    )
    assert saved[0]["retry_not_before"] == c.retry_not_before.isoformat()
    reply.close.assert_called_once()
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("post/g", params={"title": "one"})
    assert c.session.get.call_count == 1
    assert c.request_attempts == 1


def test_cooldown_diagnostics_do_not_expose_unknown_paths():
    c = client()
    c.session.get = MagicMock(return_value=response(429))
    with pytest.raises(module.RansomLookSourceDeferred) as deferred:
        c._get("sensitive-identifier/path", params={"title": "private"})
    assert deferred.value.endpoint == "other"
    assert deferred.value.retry_source == "default"


@pytest.mark.parametrize(
    "headers, retry_source", [({}, "default"), ({"Retry-After": "60"}, "retry_after")]
)
def test_failed_cooldown_staging_still_logs_source_status(headers, retry_source):
    c = client()
    c.helper.connector_logger = MagicMock(
        spec_set=["debug", "info", "warning", "error"]
    )
    c.on_cooldown = MagicMock(side_effect=RuntimeError("save failed"))
    c.session.get = MagicMock(return_value=response(403, headers=headers))
    with pytest.raises(module.RansomLookCooldownPersistenceError):
        c._get("posts")
    c.helper.connector_logger.error.assert_called_once_with(
        "Unable to stage RansomLook source cooldown",
        meta={
            "status_code": 403,
            "endpoint": "posts",
            "retry_not_before": c.retry_not_before.isoformat(),
            "retry_source": retry_source,
            "request_attempts": 1,
        },
    )


@pytest.mark.parametrize(
    "path, log_errors, endpoint",
    [("posts", True, "posts"), ("private-path", False, "other")],
)
def test_timeout_log_survives_request_budget_exhaustion(
    monkeypatch, path, log_errors, endpoint
):
    c = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_requests_per_run=2
    )
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    c.session.get = MagicMock(
        side_effect=requests.ConnectTimeout("private exception detail")
    )
    with pytest.raises(module.RansomLookCycleBudgetExhausted):
        c._get(path, params={"title": "private-value"}, log_errors=log_errors)
    log = (
        c.helper.connector_logger.warning
        if log_errors
        else c.helper.connector_logger.debug
    )
    for attempt in (1, 2):
        log.assert_any_call(
            "RansomLook request attempt failed",
            meta={
                "endpoint": endpoint,
                "status_code": None,
                "error_type": "ConnectTimeout",
                "request_attempts": attempt,
            },
        )
    logs = repr(log.call_args_list)
    assert "private" not in logs


def test_falsey_http_error_response_keeps_status_in_debug_log(monkeypatch):
    c = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_requests_per_run=1
    )
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    reply = requests.Response()
    reply.status_code = 503
    reply._content = b""
    reply._content_consumed = True
    c.session.get = MagicMock(return_value=reply)
    with pytest.raises(module.RansomLookCycleBudgetExhausted) as budget:
        c._get("posts")
    assert budget.value.transport_reason is None
    c.helper.connector_logger.warning.assert_any_call(
        "RansomLook request attempt failed",
        meta={
            "endpoint": "posts",
            "status_code": 503,
            "error_type": "HTTPError",
            "request_attempts": 1,
        },
    )


def test_initial_and_later_http_errors_use_same_diagnostic(monkeypatch):
    c = client()
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    c.session.get = MagicMock(side_effect=[response(503), response(200), response(429)])
    assert c._get("posts") == {}
    with pytest.raises(module.RansomLookSourceDeferred):
        c._get("posts")
    for status, attempt in ((503, 1), (429, 3)):
        c.helper.connector_logger.debug.assert_any_call(
            "RansomLook request received an error response",
            meta={
                "endpoint": "posts",
                "status_code": status,
                "request_attempts": attempt,
            },
        )


def test_invalid_json_logs_safe_reason():
    c = client()
    c.session.get = MagicMock(return_value=response(200, body=b"private invalid JSON"))
    with pytest.raises(module.RansomLookAPIError, match="invalid JSON"):
        c._get("posts")
    message, meta = c.helper.connector_logger.error.call_args.args
    assert message == "RansomLook API response rejected"
    assert meta["reason"] == "invalid_json"
    assert "private" not in repr(meta)
