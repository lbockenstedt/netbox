"""sync_devices against the REAL pynetbox client and an in-memory NetBox.

``tests/test_sync_devices.py`` pins each matching/ownership rule with
MagicMocks. These tests cover what mocks can't see — the request traffic and
pynetbox's Record semantics that the B3 performance work relies on:

* an unchanged device costs ZERO per-device requests (one live Record per
  device, built from the listing; IPs batch-prefetched);
* custom fields are PATCHed delta-only, so a Record read at batch start can't
  revert another sync's newer value;
* a device matched by two records in one batch sees the first one's writes;
* a FAILED write (e.g. rename 400) doesn't poison later writes to the device;
* the create path still re-reads the new device before setting primary_ip4;
* the single global listing still feeds the tenant + global indexes, and
  falls back to the tenant listing when the global one fails;
* a device deleted by someone else after the listing is a silent no-op.

See fake_netbox.py for the modelled NetBox semantics.
"""
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from netbox_engine import NetboxEngine  # noqa: E402
from fake_netbox import FakeNetBox, make_engine  # noqa: E402

NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
TENANT = {"id": 1, "slug": "t1", "name": "T1"}


def _world(n_owned=0, page_size=50):
    """A NetBox with tenant t1, site/role/type 'discovered'-ready, and
    ``n_owned`` firewall-owned devices that are fully up to date (name =
    hostname, MAC on device + IP, dns_name set, fresh last_seen)."""
    f = FakeNetBox(page_size=page_size)
    f.add("tenants", TENANT)
    f.add("tenants", {"id": 2, "slug": "t2", "name": "T2"})
    f.add("sites", {"id": 21, "slug": "lab", "name": "Lab"})
    f.add("device-roles", {"id": 31, "slug": "discovered", "name": "Discovered"})
    f.add("device-types", {"id": 41, "slug": "discovered", "model": "Discovered Device"})
    feed = []
    for i in range(n_owned):
        mac = f"aa:bb:cc:00:01:{i:02x}"
        ip = f"10.1.0.{i + 10}"
        host = f"ws-{i:02d}"
        _add_device(f, 100 + i * 3, host.upper(), mac, ip, host,
                    {"discovered_from": "opnsense", "mac_address": mac, "last_seen": NOW})
        feed.append({"ip": ip, "mac": mac, "hostname": host})
    return f, feed


def _add_device(f, dev_id, name, mac, ip, dns, dev_cf, tenant_id=1, ip_cf=None):
    f.add("devices", {"id": dev_id, "name": name, "serial": "", "tenant_id": tenant_id,
                      "site_id": 21, "role_id": 31, "device_type_id": 41,
                      "status": "active", "custom_fields": dict(dev_cf),
                      "primary_ip4_id": None})
    if ip:
        f.add("interfaces", {"id": dev_id + 1, "device_id": dev_id, "name": "mgmt",
                             "type": "other"})
        f.add("ip-addresses", {"id": dev_id + 2, "address": f"{ip}/32", "vrf_id": None,
                               "tenant_id": tenant_id, "dns_name": dns,
                               "assigned_object_type": "dcim.interface",
                               "assigned_object_id": dev_id + 1,
                               "custom_fields": dict(ip_cf if ip_cf is not None else
                                                     {"mac_address": mac, "last_seen": NOW})})
        f.db["devices"][dev_id]["primary_ip4_id"] = dev_id + 2


def _sync(f, feed, **kw):
    eng = make_engine(NetboxEngine, f)
    kw.setdefault("tenant_slug", "t1")
    kw.setdefault("defaults", {"site": "lab"})
    f.log.clear()
    return eng, eng.sync_devices(feed, **kw)


def _writes(f):
    return [x for x in f.log if x[0] != "GET"]


def _gets(f):
    return [x for x in f.log if x[0] == "GET"]


# ── request budget ────────────────────────────────────────────────────────

def test_unchanged_devices_cost_no_per_device_requests():
    # Steady state (the ~2,200 syncs/day case): nothing changed → zero writes,
    # and the GET count does NOT grow with the number of devices (it used to
    # be 1 IP GET + 2 device GETs per device: 88 s for 107 devices).
    counts = {}
    for n in (3, 30):
        f, feed = _world(n_owned=n, page_size=500)
        _, res = _sync(f, feed)
        assert res["status"] == "SUCCESS", res
        assert res["pushed"] == n
        assert _writes(f) == [], _writes(f)
        counts[n] = len(_gets(f))
    assert counts[3] == counts[30], counts
    assert counts[30] <= 8, counts  # tenant, listing, IP prefetch, refs…


def test_device_listing_is_paged_once_for_a_tenant_sync():
    f, feed = _world(n_owned=4, page_size=2)
    _sync(f, feed)
    device_list_gets = [x for x in _gets(f) if x[1] == "/api/dcim/devices/"]
    # 4 devices / page_size 2 = 2 pages — one walk, not tenant + global (4).
    assert len(device_list_gets) == 2, device_list_gets
    assert all("tenant=" not in x[2] for x in device_list_gets)


def test_ip_prefetch_is_chunked_by_id():
    f, feed = _world(n_owned=3, page_size=500)
    _sync(f, feed)
    ip_lists = [x for x in _gets(f) if x[1] == "/api/ipam/ip-addresses/" and "id=" in x[2]]
    assert len(ip_lists) == 1
    assert sorted(ip_lists[0][2].split("&")) == sorted(
        ["id=102", "id=105", "id=108", "limit=500"])


def test_incremental_syncs_reuse_the_cached_device_listing():
    # Each push paged every device in NetBox. All pushes now share the cached
    # listing; a replace sync (which deletes) first asks NetBox what changed.
    f, feed = _world(n_owned=3, page_size=500)
    eng = make_engine(NetboxEngine, f)
    real = eng._api_get_all
    walks = []

    def counting(path, params=None):
        if path == "/api/dcim/devices/" and set(params or {}) <= {"limit"}:
            walks.append(1)
        return real(path, params)
    eng._api_get_all = counting

    for replace in (False, False):
        assert eng.sync_devices(feed, tenant_slug="t1", replace=replace,
                                defaults={"site": "lab"})["status"] == "SUCCESS"
    assert len(walks) == 1
    assert eng.sync_devices(feed, tenant_slug="t1", replace=True,
                            defaults={"site": "lab"})["status"] == "SUCCESS"
    assert len(walks) == 1


def test_role_and_type_lookups_are_cached_across_syncs():
    f, feed = _world(n_owned=1)
    eng = make_engine(NetboxEngine, f)
    eng.sync_devices(feed, tenant_slug="t1", defaults={"site": "lab"})
    f.log.clear()
    eng.sync_devices(feed, tenant_slug="t1", defaults={"site": "lab"})
    paths = [x[1] for x in _gets(f)]
    assert "/api/dcim/device-roles/" not in paths
    assert "/api/dcim/device-types/" not in paths


# ── delta-only custom fields / live Records ───────────────────────────────

def test_custom_field_patch_sends_only_the_changed_key():
    f, feed = _world(n_owned=1)
    feed[0]["source_switch_port"] = "1/1/7"
    _sync(f, feed)
    dev_patches = [x for x in _writes(f) if x[1].startswith("/api/dcim/devices/")]
    assert dev_patches == [("PATCH", "/api/dcim/devices/", "",
                            [{"id": 100, "custom_fields": {"switch_port": "1/1/7"}}])]
    assert f.db["devices"][100]["custom_fields"]["discovered_from"] == "opnsense"


def test_value_written_by_another_sync_mid_batch_is_not_reverted():
    # The Record is built from the listing at batch start. If another sync
    # (cppm, nw) changes a custom field afterwards, our later PATCH of a
    # DIFFERENT key must not write the listing's old value back.
    f, feed = _world(n_owned=1)
    f.db["devices"][100]["custom_fields"]["lm_auto_tenant_id"] = 1
    feed[0]["source_switch_port"] = "1/1/7"
    eng = make_engine(NetboxEngine, f)
    orig = eng._prefetch_primary_ips

    def _concurrent_writer(run, incoming):
        f.db["devices"][100]["custom_fields"]["switch_name"] = "set-by-other-sync"
        f.db["devices"][100]["custom_fields"]["lm_auto_tenant_id"] = None
        return orig(run, incoming)

    eng._prefetch_primary_ips = _concurrent_writer
    eng.sync_devices(feed, tenant_slug="t1", defaults={"site": "lab"})
    cf = f.db["devices"][100]["custom_fields"]
    assert cf["switch_name"] == "set-by-other-sync"
    assert cf["switch_port"] == "1/1/7"
    assert cf["lm_auto_tenant_id"] is None


def test_device_matched_twice_in_one_batch_sees_first_records_writes():
    # Two feed rows for one machine (same MAC, a second address): both match
    # device 100 by MAC; the second must build on the first's writes.
    f, feed = _world(n_owned=1)
    feed[0]["source_switch_port"] = "1/1/1"
    feed.append({"ip": "", "mac": feed[0]["mac"], "hostname": "",
                 "source_switch_name": "sw9", "source_switch_port": "1/1/2"})
    _, res = _sync(f, feed)
    assert res["pushed"] == 2, res
    cf = f.db["devices"][100]["custom_fields"]
    assert (cf["switch_name"], cf["switch_port"]) == ("sw9", "1/1/2")
    assert cf["mac_address"] == feed[0]["mac"]
    dev_gets = [x for x in _gets(f) if x[1] == "/api/dcim/devices/100/"]
    assert dev_gets == []  # one live Record from the listing, never re-fetched


def test_failed_rename_does_not_poison_later_writes_to_the_device():
    # Device 100 (ours, "OLD") is renamed to "WS-TAKEN", which a human's device
    # in the same site+tenant already holds → NetBox 400. A failed save keeps
    # the unsent name on the Record; the device's NEXT write (a second feed
    # row stamping switch fields) must not re-send it and fail as well.
    f, _ = _world()
    mac = "aa:bb:cc:00:09:01"
    _add_device(f, 100, "OLD", mac, "10.1.0.9", "old",
                {"discovered_from": "opnsense", "mac_address": mac, "last_seen": NOW})
    f.add("devices", {"id": 200, "name": "WS-TAKEN", "serial": "", "tenant_id": 1,
                      "site_id": 21, "role_id": 31, "device_type_id": 41,
                      "status": "active", "custom_fields": {}, "primary_ip4_id": None})
    feed = [{"ip": "10.1.0.9", "mac": mac, "hostname": "ws-taken"},
            {"ip": "", "mac": mac, "hostname": "", "source_switch_name": "sw1",
             "source_switch_port": "7"}]
    _sync(f, feed)
    assert f.db["devices"][100]["name"] == "OLD"  # the rename really failed …
    cf = f.db["devices"][100]["custom_fields"]
    assert (cf.get("switch_name"), cf.get("switch_port")) == ("sw1", "7")  # … the stamp didn't


def test_create_path_rereads_the_new_device_before_setting_primary_ip():
    # History: re-sending the best-effort custom fields stamped on the create
    # response 400'd on NetBoxes missing those fields and left every new
    # device without primary_ip4 (→ re-created every sync). Keep the fresh GET.
    f, _ = _world()
    _, res = _sync(f, [{"ip": "10.9.9.9", "mac": "aa:bb:cc:09:09:09", "hostname": "new-box"}])
    assert res["pushed"] == 1, res
    new_id = next(d["id"] for d in f.db["devices"].values() if d["name"] == "NEW-BOX")
    log = [(m, p) for m, p, _q, _b in f.log]
    i_get = log.index(("GET", f"/api/dcim/devices/{new_id}/"))
    patch = f.log[i_get + 1]
    assert patch[:2] == ("PATCH", f"/api/dcim/devices/{new_id}/")
    assert set(patch[3]) == {"primary_ip4"}
    assert f.db["devices"][new_id]["primary_ip4_id"] is not None


# ── listing / identities / deletes ────────────────────────────────────────

def test_other_tenants_mac_is_pending_and_not_duplicated():
    # 2d95909: MAC is global — a t1 record whose MAC only t2 has recorded
    # updates t2's device instead of minting a duplicate.
    f, _ = _world()
    mac = "aa:bb:cc:00:02:02"
    _add_device(f, 300, "DEVICE-AABBCC000202", mac, "", "",
                {"discovered_from": "Network Devices", "mac_address": mac}, tenant_id=2)
    _, res = _sync(f, [{"ip": "", "mac": mac, "hostname": ""}])
    assert res["status"] == "PARTIAL" and res["ownership_pending"] == [300], res
    assert res["pushed"] == 0
    assert not _writes(f)
    assert len(f.db["devices"]) == 1


def test_other_tenants_device_keeps_its_switch_sighting():
    # Live churn: tenants ra and dxp both see one MAC; each push wrote its own
    # switch/port onto the single device, flipping it twice every cycle.
    f, _ = _world()
    mac = "aa:bb:cc:00:02:02"
    _add_device(f, 300, "FW1", mac, "", "",
                {"mac_address": mac, "switch_name": "edge", "switch_port": "1/1/14"},
                tenant_id=2)
    _sync(f, [{"ip": "", "mac": mac, "hostname": "", "source_switch_name": "peer",
               "source_switch_port": "1/1/3"}])
    cf = f.db["devices"][300]["custom_fields"]
    assert (cf["switch_name"], cf["switch_port"]) == ("edge", "1/1/14")
    assert not [w for w in _writes(f) if "switch_" in str(w[3])]


def test_physical_port_is_not_replaced_by_a_logical_one():
    f, feed = _world(n_owned=1)
    f.db["devices"][100]["custom_fields"].update(switch_name="edge", switch_port="1/1/14")
    for port in ("lag255", "vxlan1(10.0.0.5)", "vlan10"):
        feed[0].update(source_switch_name="peer", source_switch_port=port)
        _sync(f, feed)
        assert f.db["devices"][100]["custom_fields"]["switch_port"] == "1/1/14", port
    # A move to another physical port is still recorded.
    feed[0].update(source_switch_name="edge2", source_switch_port="1/1/2")
    _sync(f, feed)
    assert f.db["devices"][100]["custom_fields"]["switch_port"] == "1/1/2"


def test_same_lag_on_the_peer_switch_is_not_a_move():
    # VSX/MC-LAG: both peers learn the MAC on lag33 and cycles alternate.
    f, feed = _world(n_owned=1)
    f.db["devices"][100]["custom_fields"].update(
        switch_name="SPSW-1-1", switch_ip="10.0.4.12", switch_port="lag33")
    feed[0].update(source_switch_name="SPSW-1-2", source_switch_ip="10.130.6.3",
                   source_switch_port="lag33")
    _sync(f, feed)
    cf = f.db["devices"][100]["custom_fields"]
    assert (cf["switch_name"], cf["switch_ip"]) == ("SPSW-1-1", "10.0.4.12")
    # A different LAG, or a physical port, is still recorded.
    feed[0].update(source_switch_port="lag34")
    _sync(f, feed)
    assert f.db["devices"][100]["custom_fields"]["switch_port"] == "lag34"


def test_switch_stamps_go_out_in_paced_bulk_batches():
    # 120 devices that each moved port: 3 bulk PATCHes (50+50+20), not 120.
    f, feed = _world(n_owned=120, page_size=500)
    for r in feed:
        r["source_switch_port"] = "1/1/9"
    _sync(f, feed)
    patches = [x for x in _writes(f) if x[0] == "PATCH"]
    assert [len(x[3]) for x in patches] == [50, 50, 20]
    assert all(f.db["devices"][100 + i * 3]["custom_fields"]["switch_port"] == "1/1/9"
               for i in range(120))


def test_a_rejected_bulk_batch_is_retried_device_by_device():
    f, feed = _world(n_owned=3)
    for r in feed:
        r["source_switch_port"] = "1/1/9"
    f.fail = {("PATCH", "devices", 103)}
    _sync(f, feed)
    cf = {i: f.db["devices"][i]["custom_fields"].get("switch_port") for i in (100, 103, 106)}
    assert cf == {100: "1/1/9", 103: None, 106: "1/1/9"}


def test_untenanted_device_holding_the_ip_waits_for_ownership_decision():
    f, _ = _world()
    _add_device(f, 300, "DEVICE-AABBCC000303", "aa:bb:cc:00:03:03", "10.1.0.50", "",
                {"discovered_from": "Network Devices"}, tenant_id=None)
    f.db["ip-addresses"][302]["tenant_id"] = 1
    _, res = _sync(f, [{"ip": "10.1.0.50", "mac": "", "hostname": ""}], source="Network Sweep")
    assert res["status"] == "PARTIAL" and res["ownership_pending"] == [300]
    assert res["pushed"] == 0 and res["errors"] == 1, res
    assert list(f.db["devices"]) == [300] and f.db["devices"][300]["tenant_id"] is None


def test_untenanted_device_on_another_tenants_ip_is_not_adopted():
    f, _ = _world()
    _add_device(f, 300, "DEVICE-AABBCC000303", "aa:bb:cc:00:03:03", "10.1.0.50", "",
                {"discovered_from": "Network Devices"}, tenant_id=None)
    f.db["ip-addresses"][302]["tenant_id"] = 2
    _sync(f, [{"ip": "10.1.0.50", "mac": "", "hostname": ""}], source="Network Sweep")
    assert f.db["devices"][300]["tenant_id"] is None


def test_global_listing_failure_fails_the_sync_instead_of_duplicating():
    # Matching on the tenant's rows alone can't see another tenant's record of
    # the same MAC/serial, so it would mint a copy: fail and retry instead.
    f, feed = _world(n_owned=2)
    before = dict(f.db["devices"])
    f.fail.add(("GET", "devices", "list-global"))
    _, res = _sync(f, feed)
    assert res["status"] == "ERROR", res
    assert f.db["devices"] == before


def test_replace_delete_of_a_device_already_gone_is_a_silent_noop():
    f, feed = _world(n_owned=2)
    eng = make_engine(NetboxEngine, f)
    orig = eng._index_sync_rows

    def _someone_deletes_it(run, rows):
        orig(run, rows)
        del f.db["devices"][103]  # gone after our listing

    eng._index_sync_rows = _someone_deletes_it
    res = eng.sync_devices(feed[:1], tenant_slug="t1", replace=True,
                           defaults={"site": "lab"})
    assert res["status"] == "SUCCESS", res
    assert (res["deleted"], res["errors"]) == (0, 0)


def test_replace_delete_leaves_auto_owned_device_and_its_ip_pending():
    f, feed = _world(n_owned=2)
    f.db["devices"][103]["custom_fields"].pop("last_seen")
    f.db["devices"][103]["custom_fields"]["lm_auto_tenant_id"] = 1
    _, res = _sync(f, feed[:1], replace=True)
    assert res["status"] == "PARTIAL" and res["ownership_pending"] == [103]
    assert res["deleted"] == 0, res
    assert 103 in f.db["devices"] and 105 in f.db["ip-addresses"]
    assert 100 in f.db["devices"]


def test_replace_delete_leaves_unknown_ownership_pending():
    f, feed = _world(n_owned=2)
    f.db["devices"][103]["custom_fields"].pop("last_seen")
    _, res = _sync(f, feed[:1], replace=True)
    assert res["status"] == "PARTIAL"
    assert res["ownership_pending"] == [103]
    assert 103 in f.db["devices"]
    assert not any(m == "DELETE" and p == "/api/dcim/devices/103/"
                   for m, p, _, _ in f.log)


def test_replace_delete_leaves_entire_batch_when_one_candidate_is_unknown():
    f, feed = _world(n_owned=3)
    for dev_id in (103, 106):
        f.db["devices"][dev_id]["custom_fields"].pop("last_seen")
    f.db["devices"][103]["custom_fields"]["lm_auto_tenant_id"] = 1
    _, res = _sync(f, feed[:1], replace=True)
    assert res["status"] == "PARTIAL"
    assert res["ownership_pending"] == [103, 106]
    assert res["deleted"] == 0
    assert 103 in f.db["devices"] and 106 in f.db["devices"]


def test_replace_delete_remains_pending_after_cached_marker_cleared():
    f, feed = _world(n_owned=2)
    f.db["devices"][103]["custom_fields"].pop("last_seen")
    f.db["devices"][103]["custom_fields"]["lm_auto_tenant_id"] = 1
    eng = make_engine(NetboxEngine, f)
    eng._all_devices_cached()
    f.db["devices"][103]["custom_fields"]["lm_auto_tenant_id"] = None
    res = eng.sync_devices(feed[:1], tenant_slug="t1", replace=True,
                           defaults={"site": "lab"})
    assert res["status"] == "PARTIAL"
    assert res["ownership_pending"] == [103]
    assert 103 in f.db["devices"]


def test_replace_leaves_a_vanished_seen_device_to_the_staleness_sweep():
    f, feed = _world(n_owned=2)
    _, res = _sync(f, feed[:1], replace=True)
    assert res["deleted"] == 0 and 103 in f.db["devices"], res


def test_netbox_source_of_truth_fills_only_empty_values_delta_only():
    # c245c7e: NetBox authoritative → fill EMPTY mac only; the PATCH carries
    # just that key (never the rest of the listing's custom fields).
    f, _ = _world()
    _add_device(f, 100, "KEEP-NAME", "", "10.1.0.5", "", {"discovered_from": "human"},
                ip_cf={"mac_address": "11:11:11:11:11:11", "last_seen": NOW})
    _sync(f, [{"ip": "10.1.0.5", "mac": "aa:bb:cc:05:05:05", "hostname": "x"}],
          source_of_truth="netbox")
    dev = f.db["devices"][100]
    assert dev["name"] == "KEEP-NAME"
    assert dev["custom_fields"]["mac_address"] == "aa:bb:cc:05:05:05"
    assert f.db["ip-addresses"][102]["custom_fields"]["mac_address"] == "11:11:11:11:11:11"
    assert f.db["ip-addresses"][102]["dns_name"] == "x"  # empty → filled
    dev_patches = [x[3] for x in _writes(f) if x[1] == "/api/dcim/devices/100/"]
    assert {"custom_fields": {"mac_address": "aa:bb:cc:05:05:05"}} in dev_patches


def test_matched_generic_device_takes_the_records_model_and_role():
    f, feed = _world(n_owned=1)
    feed[0].update(model="JL635A", manufacturer="Aruba", role="switch")
    _sync(f, feed)
    dev = f.db["devices"][100]
    dtype = f.db["device-types"][dev["device_type_id"]]
    assert dtype["model"] == "JL635A"
    assert f.db["device-roles"][dev["role_id"]]["slug"] == "switch"


def test_matched_generic_device_is_typed_from_its_name():
    f, feed = _world(n_owned=1)
    f.db["devices"][100]["name"] = "U36-AP-02"
    feed[0]["hostname"] = "unknown"
    _sync(f, feed)
    assert f.db["device-roles"][f.db["devices"][100]["role_id"]]["slug"] == "access-point"


def test_new_device_role_comes_from_its_probe_profile():
    f, _ = _world()
    _sync(f, [{"ip": "10.1.0.9", "mac": "", "hostname": "",
               "profile": {"http_title": "HPE Integrated Lights-Out 5"}}])
    dev = next(d for d in f.db["devices"].values() if d["name"] != "")
    assert f.db["device-roles"][dev["role_id"]]["slug"] == "bmc"


def test_sighting_of_a_vm_address_creates_no_device():
    f, _ = _world()
    f.add("ip-addresses", {"address": "10.1.0.40/24", "vrf_id": None,
                           "assigned_object_type": "virtualization.vminterface",
                           "assigned_object_id": 7, "custom_fields": {}})
    _, res = _sync(f, [{"ip": "10.1.0.40", "mac": "", "hostname": "vm-a"}])
    assert res["skipped"] == 1 and not f.db["devices"]


def test_matched_device_keeps_a_type_someone_set():
    f, feed = _world(n_owned=1)
    f.add("device-types", {"id": 42, "slug": "8325-48y8c", "model": "8325-48Y8C"})
    f.db["devices"][100]["device_type_id"] = 42
    feed[0].update(model="JL635A", manufacturer="Aruba")
    _sync(f, feed)
    assert f.db["devices"][100]["device_type_id"] == 42


def test_record_spec_enriches_the_bare_model_type_and_sets_role():
    f, feed = _world(n_owned=1)
    f.add("device-types", {"id": 42, "slug": "juniper-srx345", "model": "SRX345"})
    f.db["devices"][100]["device_type_id"] = 42
    spec = {"manufacturer": "Juniper", "model": "SRX345", "role": "firewall",
            "u_height": 1, "ports": [], "power": [], "console": None,
            "comments": "Juniper SRX345 firewall"}
    feed[0].update(model="SRX345", manufacturer="Juniper", role="firewall", spec=spec)
    _sync(f, feed)
    dev = f.db["devices"][100]
    assert dev["device_type_id"] == 42                       # same model: type enriched in place
    assert f.db["device-types"][42]["comments"] == "Juniper SRX345 firewall"
    assert f.db["device-roles"][dev["role_id"]]["slug"] == "firewall"


def test_second_identical_cycle_with_switch_sighting_makes_zero_writes():
    # fleet-rules 4.8: a feeder re-sending the same sighting (same switch/port)
    # must not rewrite NetBox; the first cycle creates, the second is free.
    f, _ = _world()
    feed = [{"ip": "10.1.0.77", "mac": "aa:bb:cc:00:09:09", "hostname": "newhost",
             "source_switch_name": "SW-A", "source_switch_ip": "10.0.0.1",
             "source_switch_port": "Gi1/0/5"}]
    _, res = _sync(f, feed)
    assert res["status"] == "SUCCESS", res
    assert _writes(f), "first cycle should create the device"
    eng = make_engine(NetboxEngine, f)
    f.log.clear()
    res2 = eng.sync_devices(feed, tenant_slug="t1", defaults={"site": "lab"})
    assert res2["status"] == "SUCCESS", res2
    assert _writes(f) == [], _writes(f)


def test_nw_poll_sets_interface_mac_once_then_makes_zero_writes():
    # NetBox 4.2+ ignores writes to an interface's mac_address (MACs are their
    # own records), so the old sync re-PATCHed every polled interface on every
    # poll. Now the MAC lands as a primary MAC record and a repeat poll is free.
    f, _ = _world()
    eng = make_engine(NetboxEngine, f)
    dev = {"id": "nw-1", "name": "sw1", "address": "10.0.0.1"}
    ifaces = [{"name": "1/1/1", "mac": "AA-BB-CC-00-00-01", "speed": 1_000_000_000},
              {"name": "1/1/2", "mac": "aa:bb:cc:00:00:02"}]
    defaults = {"device_type": "discovered", "role": "discovered", "site": "lab"}
    res = eng.sync_nw_device(device=dev, interfaces=ifaces, tenant_slug="t1",
                             defaults=defaults)
    assert res["errors"] == 0, res
    macs = {i["name"]: f.render("interfaces", i)["mac_address"]
            for i in f.db["interfaces"].values()}
    assert macs == {"1/1/1": "AA:BB:CC:00:00:01", "1/1/2": "AA:BB:CC:00:00:02"}
    f.log.clear()
    res2 = eng.sync_nw_device(device=dev, interfaces=ifaces, tenant_slug="t1",
                              defaults=defaults)
    assert res2["errors"] == 0, res2
    assert _writes(f) == [], _writes(f)


def test_repeated_nw_pushes_never_page_the_device_list():
    # A fleet poll pushes switches seconds apart. Each push used to page the
    # tenant's whole device list (plus the global one) -- ~90 full listings an
    # hour on the live NetBox, then one per create and per TTL. With the device
    # cache as the source of truth, pushes read no listing at all; a new
    # device costs one filtered lookup (by name here) before its create, and
    # the next push finds it in the cache.
    f, _ = _world(n_owned=3, page_size=2)
    eng = make_engine(NetboxEngine, f)
    defaults = {"device_type": "discovered", "role": "discovered", "site": "lab"}

    def push(nw_id, name, ip):
        res = eng.sync_nw_device(device={"id": nw_id, "name": name, "address": ip},
                                 interfaces=[], tenant_slug="t1", defaults=defaults)
        assert res["errors"] == 0, res
        return res["device_id"]

    def device_listings():
        return [x[2] for x in _gets(f) if x[1] == "/api/dcim/devices/"]

    first = push("nw-1", "sw1", "10.0.0.1")
    f.log.clear()
    for _ in range(20):
        assert push("nw-1", "sw1", "10.0.0.1") == first
    push("nw-2", "sw2", "10.0.0.2")
    for _ in range(3):
        assert push("nw-2", "sw2", "10.0.0.2") is not None
    assert len([d for d in f.db["devices"].values() if d["name"] in ("SW1", "SW2")]) == 2
    assert device_listings() == ["limit=500&name__ie=sw2&tenant_id=1"]


def test_replace_pending_reuses_the_cached_listing():
    # Reporting a vanished candidate must not force another full device listing.
    f, feed = _world(n_owned=3)
    eng = make_engine(NetboxEngine, f)
    eng.sync_devices(feed, tenant_slug="t1", replace=True, defaults={"site": "lab"})
    f.db["devices"][103]["custom_fields"].pop("last_seen")
    f.db["devices"][103]["custom_fields"]["lm_auto_tenant_id"] = 1
    f.db["devices"][103]["last_updated"] = f._stamp()  # NetBox stamps every edit
    eng.reconcile_device_cache("t1")  # the daily reconcile sees the edit
    f.log.clear()
    res = eng.sync_devices(feed[:1] + feed[2:], tenant_slug="t1", replace=True,
                           defaults={"site": "lab"})
    assert res["status"] == "PARTIAL" and res["ownership_pending"] == [103]
    assert res["deleted"] == 0, res
    assert 103 in {r["id"] for r in eng._all_devices_cached()}
    eng.sync_devices(feed[:1] + feed[2:], tenant_slug="t1", replace=True,
                     defaults={"site": "lab"})
    full = [q for m, p, q, _ in f.log
            if m == "GET" and p == "/api/dcim/devices/" and "last_updated__gte" not in q
            and "id=" not in q and "id__in" not in q and "limit=1" not in q.split("&")]
    assert full == []


def test_device_deleted_outside_lm_is_recreated_after_the_reconcile():
    # A feed record that is unchanged writes nothing, so a device deleted in
    # the NetBox UI used to stay missing until the daily full relist. The
    # tenant's daily reconcile drops it from the cache; the next sync creates it.
    f, feed = _world(n_owned=2)
    eng = make_engine(NetboxEngine, f)
    eng.sync_devices(feed, tenant_slug="t1", defaults={"site": "lab"})
    del f.db["devices"][100]
    eng.sync_devices(feed, tenant_slug="t1", defaults={"site": "lab"})
    assert sorted(d["name"] for d in f.db["devices"].values()) == ["WS-01"]
    eng.reconcile_device_cache("t1")
    eng.sync_devices(feed, tenant_slug="t1", defaults={"site": "lab"})
    assert sorted(d["name"] for d in f.db["devices"].values()) == ["WS-00", "WS-01"]


def test_mac_added_in_netbox_since_the_cache_matches_instead_of_creating():
    # The cache holds device 100 without a MAC. Someone adds its MAC in
    # NetBox; a record with that MAC (new IP, no hostname) must update 100.
    # The lookup before create used to drop rows whose id the run already
    # had, so the stale indexes missed the MAC and a duplicate was created.
    f, _ = _world()
    _add_device(f, 100, "PRINTER", "", "10.1.0.50", "printer", {}, ip_cf={})
    eng = make_engine(NetboxEngine, f)
    assert 100 in {r["id"] for r in eng._all_devices_cached()}
    mac = "aa:bb:cc:00:09:99"
    f.db["devices"][100]["custom_fields"]["mac_address"] = mac
    f.db["devices"][100]["last_updated"] = f._stamp()
    res = eng.sync_devices([{"ip": "10.1.0.99", "mac": mac}], tenant_slug="t1",
                           defaults={"site": "lab"})
    assert res["status"] == "SUCCESS", res
    assert set(f.db["devices"]) == {100}, sorted(f.db["devices"])


def test_old_mac_no_longer_matches_a_device_whose_mac_changed_in_netbox():
    # Device 100's MAC changed from A to B in NetBox. The record with B
    # updates 100; a later record in the same batch still using A is a
    # different machine and must not be folded into 100.
    f, _ = _world()
    old, new = "aa:bb:cc:00:09:01", "aa:bb:cc:00:09:02"
    _add_device(f, 100, "PRINTER", old, "10.1.0.50", "printer", {"mac_address": old})
    eng = make_engine(NetboxEngine, f)
    eng._all_devices_cached()
    f.db["devices"][100]["custom_fields"]["mac_address"] = new
    f.db["devices"][100]["last_updated"] = f._stamp()
    res = eng.sync_devices([{"ip": "10.1.0.98", "mac": new}, {"ip": "10.1.0.99", "mac": old}],
                           tenant_slug="t1", defaults={"site": "lab"})
    assert res["status"] == "SUCCESS", res
    assert len(f.db["devices"]) == 2, sorted(f.db["devices"])
    other = [d for i, d in f.db["devices"].items() if i != 100][0]
    assert other["custom_fields"].get("mac_address") == old


def test_console_batch_matches_a_scanner_device_by_a_mac_added_in_netbox():
    # The cache keeps a scanner-owned row as it was, so the Console batch's
    # up-front lookup must index the rows it read, or a MAC someone added in
    # NetBox is missed and the console probe creates a duplicate.
    f, _ = _world()
    _add_device(f, 100, "SW9", "", "10.1.0.50", "sw9", {"discovered_from": "Network Devices"},
                ip_cf={})
    eng = make_engine(NetboxEngine, f)
    eng._all_devices_cached()
    mac = "aa:bb:cc:00:09:03"
    f.db["devices"][100]["custom_fields"]["mac_address"] = mac
    f.db["devices"][100]["last_updated"] = f._stamp()
    res = eng.sync_devices([{"ip": "10.1.0.99", "mac": mac}], tenant_slug="t1",
                           defaults={"site": "lab"}, source="Console")
    assert res["status"] == "SUCCESS", res
    assert set(f.db["devices"]) == {100}, sorted(f.db["devices"])


def test_nw_poll_matches_a_scanner_device_by_a_serial_added_in_netbox():
    # Same for a polled switch: its serial was set in NetBox after the cache
    # read the row; the poll (new name and IP) updates it instead of creating.
    f, _ = _world()
    _add_device(f, 100, "SW9", "", "10.1.0.50", "sw9", {"discovered_from": "Network Devices"},
                ip_cf={})
    eng = make_engine(NetboxEngine, f)
    eng._all_devices_cached()
    f.db["devices"][100]["serial"] = "SER9"
    f.db["devices"][100]["last_updated"] = f._stamp()
    res = eng.sync_nw_device(device={"id": "nw-9", "name": "core9", "address": "10.0.0.9",
                                     "serial": "SER9"},
                             interfaces=[], tenant_slug="t1",
                             defaults={"device_type": "discovered", "role": "discovered",
                                       "site": "lab"})
    assert res["errors"] == 0, res
    assert res["device_id"] == 100 and set(f.db["devices"]) == {100}
