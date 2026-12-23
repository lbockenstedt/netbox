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


def device(owner, device_id=7, marker="auto"):
    """Return a detail representation with a tenant."""
    if marker == "auto":
        marker = owner if owner is not None else 0
    return {"id": device_id, "tenant": None if owner is None else {"id": owner},
            "custom_fields": {"lm_auto_tenant_id": marker}}


def test_conditional_patch_uses_detail_etag_and_expected_owner():
    eng = engine([Response(body=device(1)), Response(body=device(2))])
    assert eng.set_device_tenant(7, 1, 2, "automatic") == {
        "status": "SUCCESS", "changed": True, "tenant_id": 2, "lm_auto_tenant_id": 2}
    assert eng.calls[1] == ("PATCH", "/api/dcim/devices/7/",
                            {"headers": {"If-Match": 'W/"one"'}, "json": {
                                "tenant": 2, "custom_fields": {"lm_auto_tenant_id": 2}}})
    eng.cache.clear.assert_called_once()


@pytest.mark.parametrize("device_id,expected,target", [
    (True, None, 2), (0, None, 2), (7, False, 2), (7, 1, None), (7, 1, "2"),
])
def test_invalid_ids_never_read_or_write(device_id, expected, target):
    eng = engine([])
    assert eng.set_device_tenant(device_id, expected, target, "automatic")["code"] == "invalid_input"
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
    assert eng.set_device_tenant(7, 1, 2, "automatic")["code"] == code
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
    assert eng.set_device_tenant(7, 1, 2, "automatic")["code"] == code
    assert len(eng.calls) == 2
    eng.cache.clear.assert_called_once()


def test_noop_does_not_patch():
    eng = engine([Response(body=device(2))])
    assert eng.set_device_tenant(7, 2, 2, "automatic")["changed"] is False
    assert len(eng.calls) == 1


@pytest.mark.parametrize("marker", [None, -1, True, "1", 2])
def test_automatic_move_rejects_unknown_or_mismatched_marker(marker):
    eng = engine([Response(body=device(1, marker=marker))])
    assert eng.set_device_tenant(7, 1, 2, "automatic")["code"] == "ownership_unknown"
    assert len(eng.calls) == 1


def test_automatic_move_accepts_explicit_unassigned_marker():
    eng = engine([Response(body=device(None)), Response(body=device(2))])
    assert eng.set_device_tenant(7, None, 2, "automatic")["status"] == "SUCCESS"
    assert eng.calls[1][2]["json"]["custom_fields"] == {"lm_auto_tenant_id": 2}


def test_manual_move_clears_legacy_marker_and_can_pin_same_tenant():
    eng = engine([Response(body=device(1, marker="invalid")),
                  Response(body=device(1, marker=None))])
    result = eng.set_device_tenant(7, 1, 1, "manual")
    assert result["status"] == "SUCCESS"
    assert eng.calls[1][2]["json"] == {
        "tenant": 1, "custom_fields": {"lm_auto_tenant_id": None}}


def test_mode_and_provisioned_field_are_required():
    eng = engine([])
    assert eng.set_device_tenant(7, 1, 2)["code"] == "invalid_input"
    eng = engine([Response(body={"id": 7, "tenant": {"id": 1}, "custom_fields": {}})])
    assert eng.set_device_tenant(7, 1, 2, "manual")["code"] == "unsupported"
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
        results = list(pool.map(lambda target: eng.set_device_tenant(7, 1, target, "automatic"), (2, 3)))
    assert sorted(result["status"] for result in results) == ["ERROR", "SUCCESS"]
    assert next(result for result in results if result["status"] == "ERROR")["code"] == "conflict"


def test_timed_out_write_is_not_reported_as_success_or_retried():
    eng = engine([Response(body=device(1)), requests.Timeout(), Response(body=device(2))])
    assert eng.set_device_tenant(7, 1, 2, "automatic")["code"] == "outcome_unknown"
    assert eng.set_device_tenant(7, 1, 2, "automatic")["code"] == "tenant_changed"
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


def test_owned_nw_command_requires_marker_and_bypasses_inventory_queue():
    sp = NetboxSpoke.__new__(NetboxSpoke)
    sp._picklist_cache = {}
    sp.engine = Mock()
    sp.engine.sync_nw_device.return_value = {
        "status": "SUCCESS", "ownership_created": True, "auto_tenant_id": 0}

    async def run():
        missing = await sp.handle_command("NETBOX_SYNC_NW_DEVICE_OWNED", {})
        assert missing["code"] == "invalid_input"
        result = await sp.handle_command("NETBOX_SYNC_NW_DEVICE_OWNED", {
            "device": {"id": "nw"}, "auto_tenant_id": 0})
        assert result["ownership_created"] is True
    asyncio.run(run())
    assert sp.engine.sync_nw_device.call_args.kwargs["auto_tenant_id"] == 0
    assert "NETBOX_SYNC_NW_DEVICE_OWNED" not in sp.BACKGROUND_COMMANDS


def test_sweep_dispatch_propagates_dedupe_pending():
    sp = NetboxSpoke.__new__(NetboxSpoke)
    sp._picklist_cache = {}
    sp.engine = Mock()
    sp.engine.staleness_sweep.return_value = {"status": "SUCCESS", "errors": 0}
    sp.engine.dedupe_devices.return_value = {
        "status": "PARTIAL", "errors": 1, "ownership_pending": [42], "message": "pending"}
    result = asyncio.run(sp.handle_command("NETBOX_STALENESS_SWEEP", {}))
    assert result["status"] == "PARTIAL"
    assert result["ownership_pending"] == [42]
    assert result["errors"] == 1


@pytest.mark.parametrize("rows", [
    [], [{"id": True, "slug": "tenant-a"}], [{"id": 1, "slug": "other"}],
    [{"id": 1, "slug": "tenant-a"}, {"id": 2, "slug": "tenant-a"}],
])
def test_fresh_tenant_slug_lookup_rejects_unknown_or_ambiguous(rows):
    eng = engine([])
    eng._api_get_all = Mock(return_value=rows)
    assert eng.resolve_tenant_slug("tenant-a")["code"] == "tenant_unknown"
    eng._api_get_all.assert_called_once_with("/api/tenancy/tenants/",
                                             {"slug": "tenant-a", "limit": 2},
                                             max_pages=2, meta={})


def test_fresh_tenant_slug_lookup_returns_verified_identity():
    eng = engine([])
    eng._api_get_all = Mock(return_value=[{"id": 7, "slug": "tenant-a"}])
    assert eng.resolve_tenant_slug("tenant-a") == {
        "status": "SUCCESS", "tenant": {"id": 7, "slug": "tenant-a"}}


def test_detail_requests_do_not_follow_redirects():
    eng = NetboxEngine.__new__(NetboxEngine)
    eng.url = "https://netbox.example"
    eng.nb = Mock()
    eng._api_detail_request("PATCH", "/api/dcim/devices/7/", json={"tenant": 2})
    args, kwargs = eng.nb.http_session.request.call_args
    assert args == ("PATCH", "https://netbox.example/api/dcim/devices/7/")
    assert kwargs["allow_redirects"] is False
    assert kwargs["timeout"] > 0


# ── automatic cleanup (_clean_up_device) ──────────────────────────────────────

def cleanup_engine(responses, ips=()):
    """An engine whose device holds ``ips`` (an exception fails that read)."""
    eng = engine(responses)
    eng._api_get_all = Mock(side_effect=ips) if isinstance(ips, Exception) else Mock(return_value=list(ips))
    return eng


def clean_up(eng, expected=1, still_ok=lambda live: True, patch=None):
    """Run one cleanup of device 7."""
    return eng._clean_up_device(7, expected, still_ok, patch)


@pytest.mark.parametrize("owner", [1, None])
def test_cleanup_delete_is_conditional_on_the_fresh_etag(owner):
    eng = cleanup_engine([Response(body=device(owner), etag='W/"fresh"'), Response(status=204)],
                         ips=[{"tenant": None}] + ([{"tenant": {"id": owner}}] if owner else []))
    assert clean_up(eng, owner) == "done"
    assert eng.calls[1] == ("DELETE", "/api/dcim/devices/7/", {"headers": {"If-Match": 'W/"fresh"'}})


def test_cleanup_patch_sends_only_the_given_fields():
    eng = cleanup_engine([Response(body=device(1)), Response(body=device(1))])
    assert clean_up(eng, patch={"status": "offline"}) == "done"
    assert eng.calls[1] == ("PATCH", "/api/dcim/devices/7/",
                            {"headers": {"If-Match": 'W/"one"'}, "json": {"status": "offline"}})
    eng._api_get_all.assert_not_called()


@pytest.mark.parametrize("reply,outcome", [
    (Response(body=device(1), version="4.5"), "unsupported"),
    (Response(body=device(1), etag=""), "unsupported"),
    (Response(body={"id": 7, "tenant": None, "custom_fields": {}}), "unsupported"),
    (Response(body=device(2)), "tenant_changed"),
    (Response(body=device(None)), "tenant_changed"),
    (Response(body=device(1, marker=None)), "ownership_unknown"),
    (Response(body=device(1, marker=2)), "ownership_unknown"),
    (Response(body=device(1, marker=True)), "ownership_unknown"),
    (Response(status=404), "gone"),
    (Response(status=503), "read_failed"),
    (requests.Timeout(), "read_failed"),
])
def test_cleanup_never_writes_without_proven_ownership(reply, outcome):
    eng = cleanup_engine([reply])
    assert clean_up(eng) == outcome
    assert len(eng.calls) == 1


def test_cleanup_skips_a_device_that_no_longer_qualifies():
    eng = cleanup_engine([Response(body=device(1))])
    assert clean_up(eng, still_ok=lambda live: False) == "not_eligible"
    assert len(eng.calls) == 1


@pytest.mark.parametrize("owner,ips,outcome", [
    (1, [{"tenant": {"id": 2}}], "ownership_unknown"),
    (None, [{"tenant": {"id": 2}}], "ownership_unknown"),
    (1, RuntimeError("503"), "read_failed"),
])
def test_cleanup_never_deletes_another_tenants_ip(owner, ips, outcome):
    eng = cleanup_engine([Response(body=device(owner))], ips)
    assert clean_up(eng, owner) == outcome
    assert len(eng.calls) == 1


@pytest.mark.parametrize("patch", [None, {"status": "offline"}])
@pytest.mark.parametrize("reply,outcome", [
    (Response(status=412), "conflict"),
    (Response(status=409), "conflict"),
    (Response(status=404), "gone"),
    (Response(status=403), "update_failed"),
    (Response(status=408), "outcome_unknown"),
    (Response(status=429), "outcome_unknown"),
    (Response(status=502), "outcome_unknown"),
    (Response(status=302), "outcome_unknown"),
    (requests.Timeout(), "outcome_unknown"),
])
def test_cleanup_reports_a_refused_or_uncertain_write_once(reply, outcome, patch):
    eng = cleanup_engine([Response(body=device(1)), reply])
    assert clean_up(eng, patch=patch) == outcome
    assert len(eng.calls) == 2  # never retried
    assert eng.cache.clear.called == (outcome == "outcome_unknown")
