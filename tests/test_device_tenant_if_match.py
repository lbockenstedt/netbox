"""Conditional NetBox tenant updates reject stale or unsupported writes."""

import asyncio
import os
import sys
from types import SimpleNamespace

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from fake_netbox import make_engine  # noqa: E402
from netbox_dcim import DcimMixin  # noqa: E402
from netbox_engine import NetboxEngine  # noqa: E402
from netbox_spoke import NetboxSpoke  # noqa: E402
from test_sync_devices_fake_netbox import _add_device, _world  # noqa: E402


class Response:
    def __init__(self, status, data, headers=None):
        self.status_code = status
        self.ok = status < 400
        self.data = data
        self.headers = headers or {}

    def raise_for_status(self):
        if not self.ok:
            raise requests.HTTPError(str(self.status_code))

    def json(self):
        return self.data


class Session:
    def __init__(self, version="4.6", etag='W/"revision-1"', tenant=1):
        self.version = version
        self.etag = etag
        self.tenant = tenant
        self.patches = []
        self.patch_status = 200
        self.timeout = False

    def get(self, url, **kwargs):
        tenant = {"id": self.tenant} if self.tenant is not None else None
        return Response(200, {"id": 7, "tenant": tenant},
                        {"API-Version": self.version, "ETag": self.etag})

    def patch(self, url, json, headers, **kwargs):
        self.patches.append((url, json, headers))
        if self.timeout:
            raise requests.Timeout("reply lost")
        if self.patch_status != 200:
            return Response(self.patch_status, {})
        self.tenant = json["tenant"]
        return Response(200, {"id": 7, "tenant": {"id": self.tenant}})


class Engine(DcimMixin):
    _api_get_with_headers = NetboxEngine._api_get_with_headers
    _api_patch_with_etag = NetboxEngine._api_patch_with_etag

    def __init__(self, session):
        self.url = "https://netbox.invalid"
        self.nb = SimpleNamespace(http_session=session)
        self.cache_drops = 0

    def _device_cache(self):
        return None

    def _drop_device_cache(self):
        self.cache_drops += 1


def test_conditional_update_uses_exact_weak_etag_and_is_idempotent():
    session = Session()
    engine = Engine(session)
    old_search = engine.__dict__.setdefault("_search_inv_cache", {"old": "stale"})
    assert engine.set_device_tenant_if_match(7, 1, 2) == {
        "status": "SUCCESS", "changed": True, "tenant_id": 2}
    old_search["inflight"] = "stale"
    assert engine._search_inv_cache == {}
    assert session.patches == [
        ("https://netbox.invalid/api/dcim/devices/7/", {"tenant": 2},
         {"If-Match": 'W/"revision-1"'})]
    assert engine.set_device_tenant_if_match(7, 1, 2)["changed"] is False
    assert len(session.patches) == 1


def test_conditional_update_can_assign_an_untenanted_device():
    session = Session(tenant=None)
    assert Engine(session).set_device_tenant_if_match(7, None, 2)["changed"] is True
    assert len(session.patches) == 1


@pytest.mark.parametrize("version,etag", [
    ("4.5", 'W/"revision-1"'), ("", 'W/"revision-1"'), ("4.6", ""),
    ("4.6", "*"), ("4.6", 'W/"bad\nheader"'),
])
def test_unsupported_version_or_etag_never_writes(version, etag):
    session = Session(version=version, etag=etag)
    assert Engine(session).set_device_tenant_if_match(7, 1, 2)["code"] == "unsupported"
    assert session.patches == []


def test_changed_tenant_and_conditional_conflict_never_succeed():
    session = Session(tenant=3)
    engine = Engine(session)
    assert engine.set_device_tenant_if_match(7, 1, 2)["code"] == "tenant_changed"
    assert session.patches == []
    session.tenant = 1
    session.patch_status = 412
    assert engine.set_device_tenant_if_match(7, 1, 2)["code"] == "conflict"
    assert len(session.patches) == 1
    assert engine.cache_drops == 1


def test_lost_patch_reply_has_unknown_outcome():
    session = Session()
    session.timeout = True
    engine = Engine(session)
    assert engine.set_device_tenant_if_match(7, 1, 2)["code"] == "outcome_unknown"
    assert len(session.patches) == 1
    assert engine.cache_drops == 1


def test_server_error_has_unknown_outcome():
    session = Session()
    session.patch_status = 500
    assert Engine(session).set_device_tenant_if_match(7, 1, 2)["code"] == "outcome_unknown"
    assert len(session.patches) == 1


def test_read_failure_never_writes():
    session = Session()

    def failed_get(*args, **kwargs):
        raise requests.ConnectionError("unavailable")

    session.get = failed_get
    assert Engine(session).set_device_tenant_if_match(7, 1, 2)["code"] == "read_failed"
    assert session.patches == []


@pytest.mark.parametrize("device_id,expected,target", [
    (0, 1, 2), (True, 1, 2), (7, False, 2), (7, 1, None),
])
def test_invalid_ids_never_write(device_id, expected, target):
    session = Session()
    assert Engine(session).set_device_tenant_if_match(device_id, expected, target)["code"] == "invalid_input"
    assert session.patches == []


def test_spoke_dispatch_requires_expected_tenant_and_invalidates_lists():
    calls = []
    spoke = NetboxSpoke.__new__(NetboxSpoke)
    spoke._picklist_cache = {"stale": True}
    spoke._list_cache = {"stale": True}
    spoke.engine = SimpleNamespace(
        set_device_tenant_if_match=lambda *args: calls.append(args) or {"status": "SUCCESS"})

    async def run_sync(func, *args):
        return func(*args)

    spoke._run_sync = run_sync

    async def exercise():
        missing = await spoke._handle_command("NETBOX_SET_DEVICE_TENANT",
                                              {"device_id": 7, "target_tenant_id": 2})
        assert missing["status"] == "ERROR"
        result = await spoke._handle_command("NETBOX_SET_DEVICE_TENANT",
                                             {"device_id": 7, "expected_tenant_id": None,
                                              "target_tenant_id": 2})
        assert result["status"] == "SUCCESS"

    asyncio.run(exercise())
    assert calls == [(7, None, 2)]
    assert spoke._picklist_cache == {}
    assert spoke._list_cache == {}


def test_device_list_separates_tenant_metadata_cache_entries():
    calls = []
    spoke = NetboxSpoke.__new__(NetboxSpoke)
    spoke.engine = SimpleNamespace(get_devices=lambda **kwargs: kwargs)

    async def run_list(key, func, **kwargs):
        calls.append((key, kwargs))
        return func(**kwargs)

    spoke._run_list = run_list

    async def exercise():
        await spoke._handle_command("NETBOX_GET_DEVICES", {})
        await spoke._handle_command("NETBOX_GET_DEVICES", {"include_tenant": True})
        await spoke._handle_command("NETBOX_GET_DEVICES", {"include_tenant": "true"})

    asyncio.run(exercise())
    assert calls[0][0] != calls[1][0]
    assert [args["include_tenant"] for _, args in calls] == [False, True, False]


@pytest.mark.parametrize("outcome", ["success", "conflict", "lost_reply"])
def test_conditional_update_keeps_device_cache_safe(monkeypatch, outcome):
    fake, _ = _world()
    _add_device(fake, 7, "SW-1", "", "", "", {}, tenant_id=1)
    engine = make_engine(NetboxEngine, fake)
    cache = engine._device_cache()
    engine._all_devices_cached()
    assert cache.full_row(7)["tenant"]["id"] == 1
    send = fake.send

    def conditional_send(request, **kwargs):
        if request.method == "PATCH":
            assert request.headers["If-Match"] == 'W/"revision-1"'
            if outcome == "conflict":
                response = requests.Response()
                response.status_code = 412
                response._content = b"{}"
                response.url = request.url
                response.request = request
                return response
            response = send(request, **kwargs)
            if outcome == "lost_reply":
                raise requests.Timeout("reply lost after write")
            return response
        response = send(request, **kwargs)
        if request.url.endswith("/api/dcim/devices/7/"):
            response.headers["API-Version"] = "4.6"
            response.headers["ETag"] = 'W/"revision-1"'
        return response

    monkeypatch.setattr(fake, "send", conditional_send)
    result = engine.set_device_tenant_if_match(7, 1, 2)
    if outcome == "success":
        assert result["status"] == "SUCCESS"
        assert cache.full_row(7)["tenant"]["id"] == 2
    else:
        assert result["code"] == ("conflict" if outcome == "conflict" else "outcome_unknown")
        assert cache.load() is False
