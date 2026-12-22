"""Conditional device tenant updates and strict inventory metadata."""
import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest
import requests

from netbox_engine import NetboxEngine
from netbox_spoke import NetboxSpoke


class Response:
    """Minimal HTTP response for the conditional API."""

    def __init__(self, status=200, body=None, version="4.6", etag='W/"one"'):
        self.status_code = status
        self.body = body
        self.headers = {"API-Version": version, "ETag": etag}

    def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


def engine(responses):
    """Create an engine with a deterministic detail API and empty caches."""
    eng = NetboxEngine.__new__(NetboxEngine)
    eng.calls = []
    cache = Mock()
    cache.build_lock = threading.Lock()
    eng._device_cache = lambda: cache

    def request(method, path, **kwargs):
        eng.calls.append((method, path, kwargs))
        value = responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    eng._api_detail_request = request
    eng.cache = cache
    return eng


def device(owner, device_id=7):
    """Return a detail representation with a tenant."""
    return {"id": device_id, "tenant": None if owner is None else {"id": owner}}


def test_conditional_patch_uses_detail_etag_and_expected_owner():
    eng = engine([Response(body=device(1)), Response(body=device(2))])
    assert eng.set_device_tenant(7, 1, 2) == {
        "status": "SUCCESS", "changed": True, "tenant_id": 2}
    assert eng.calls[1] == ("PATCH", "/api/dcim/devices/7/",
                            {"headers": {"If-Match": 'W/"one"'}, "json": {"tenant": 2}})
    eng.cache.clear.assert_called_once()


@pytest.mark.parametrize("device_id,expected,target", [
    (True, None, 2), (0, None, 2), (7, False, 2), (7, 1, None), (7, 1, "2"),
])
def test_invalid_ids_never_read_or_write(device_id, expected, target):
    eng = engine([])
    assert eng.set_device_tenant(device_id, expected, target)["code"] == "invalid_input"
    assert eng.calls == []


@pytest.mark.parametrize("reply,code", [
    (Response(body=device(1), version="4.5"), "unsupported"),
    (Response(body=device(1), version="5.0"), "unsupported"),
    (Response(body=device(1), etag="*"), "unsupported"),
    (Response(body={"id": 7}), "invalid_response"),
    (Response(body=device(3)), "tenant_changed"),
    (Response(status=503), "read_failed"),
    (requests.Timeout(), "read_failed"),
])
def test_read_failures_never_patch(reply, code):
    eng = engine([reply])
    assert eng.set_device_tenant(7, 1, 2)["code"] == code
    assert len(eng.calls) == 1


@pytest.mark.parametrize("reply,code", [
    (Response(status=412), "conflict"),
    (Response(status=409), "conflict"),
    (Response(status=400), "update_failed"),
    (Response(status=503), "outcome_unknown"),
    (Response(status=302), "outcome_unknown"),
    (requests.Timeout(), "outcome_unknown"),
    (Response(body=ValueError("invalid JSON")), "outcome_unknown"),
    (Response(body=device(1)), "outcome_unknown"),
])
def test_patch_failures_are_reported_without_retry(reply, code):
    eng = engine([Response(body=device(1)), reply])
    assert eng.set_device_tenant(7, 1, 2)["code"] == code
    assert len(eng.calls) == 2
    eng.cache.clear.assert_called_once()


def test_noop_does_not_patch():
    eng = engine([Response(body=device(2))])
    assert eng.set_device_tenant(7, 2, 2)["changed"] is False
    assert len(eng.calls) == 1


def test_concurrent_change_is_rejected_by_receiver():
    eng = engine([])
    barrier = threading.Barrier(2)
    lock = threading.Lock()
    state = {"tenant": 1, "revision": 0}

    def request(method, path, **kwargs):
        if method == "GET":
            with lock:
                reply = Response(body=device(state["tenant"]), etag=f'"{state["revision"]}"')
            barrier.wait(timeout=5)
            return reply
        with lock:
            if kwargs["headers"]["If-Match"] != f'"{state["revision"]}"':
                return Response(status=412)
            state["tenant"] = kwargs["json"]["tenant"]
            state["revision"] += 1
            return Response(body=device(state["tenant"]))

    eng._api_detail_request = request
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda target: eng.set_device_tenant(7, 1, target), (2, 3)))
    assert sorted(result["status"] for result in results) == ["ERROR", "SUCCESS"]
    assert next(result for result in results if result["status"] == "ERROR")["code"] == "conflict"


def test_timed_out_write_is_not_reported_as_success_or_retried():
    eng = engine([Response(body=device(1)), requests.Timeout(), Response(body=device(2))])
    assert eng.set_device_tenant(7, 1, 2)["code"] == "outcome_unknown"
    assert eng.set_device_tenant(7, 1, 2)["code"] == "tenant_changed"
    assert [call[0] for call in eng.calls] == ["GET", "PATCH", "GET"]


def test_inventory_actual_tenant_and_unknown_metadata():
    eng = engine([])
    row = {"id": 7, "name": "D", "tenant": {"id": 2, "slug": "tenant-b"}}
    eng._api_get_all = lambda *args: [row]
    result = eng.get_devices(tenant_group="group", include_tenant=True)
    assert result["devices"][0]["tenant_id"] == 2
    assert result["devices"][0]["tenant_slug"] == "tenant-b"
    row.pop("tenant")
    assert eng.get_devices(include_tenant=True)["status"] == "ERROR"
    assert "tenant_id" not in eng.get_devices()["devices"][0]


def test_dispatch_requires_expected_tenant_and_inventory_is_fresh():
    sp = NetboxSpoke.__new__(NetboxSpoke)
    sp._picklist_cache = {}
    sp.engine = Mock()
    sp.engine.get_devices.return_value = {"status": "SUCCESS", "devices": []}

    async def run():
        missing = await sp.handle_command("NETBOX_SET_DEVICE_TENANT", {"device_id": 7})
        assert missing["code"] == "invalid_input"
        await sp.handle_command("NETBOX_GET_DEVICES", {"include_tenant": True})
        await sp.handle_command("NETBOX_GET_DEVICES", {"include_tenant": True})
    asyncio.run(run())
    assert sp.engine.get_devices.call_count == 2


def test_detail_requests_do_not_follow_redirects():
    eng = NetboxEngine.__new__(NetboxEngine)
    eng.url = "https://netbox.example"
    eng.nb = Mock()
    eng._api_detail_request("PATCH", "/api/dcim/devices/7/", json={"tenant": 2})
    args, kwargs = eng.nb.http_session.request.call_args
    assert args == ("PATCH", "https://netbox.example/api/dcim/devices/7/")
    assert kwargs["allow_redirects"] is False
    assert kwargs["timeout"] > 0
