"""Auto-rack: name grammar, slot resolution (move-out, offline holder, conflict, cycles) and apply."""
import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from netbox_autorack import parse_rack_name, plan  # noqa: E402
from netbox_engine import NetboxEngine  # noqa: E402

RACKS = [{"id": 1, "name": "N31", "u_height": 48, "site_id": 10, "tenant_id": None}]


def dev(i, name, rack=None, pos=None, online=True, h=1, face="front"):
    return {"id": i, "name": name, "site_id": 10, "tenant_id": None,
            "rack_id": rack, "position": pos, "face": face if rack else None,
            "online": online, "height": h, "full_depth": True}


def test_parse_name():
    p = parse_rack_name("MIPBE-SSPLM-N31-R45-VPNC1.mip.example.com")
    assert (p["site"], p["net"], p["tenant"], p["rack"], p["ru"], p["face"], p["device"]) == \
        ("MIP", "BE", "SSPLM", "N31", 45, "front", "VPNC1")
    assert parse_rack_name("mipbe-ssplm-n31-r45r-vpnc1")["face"] == "rear"
    assert parse_rack_name("MIPBE-SSPLM-N31-VPNC1") is None
    assert parse_rack_name("MIPBE-SSPLM-N31-R0-VPNC1") is None
    p = parse_rack_name("mipbe-ssplm-pxmx01-n31-r18-ilo.mip.example.com")
    assert (p["rack"], p["ru"], p["face"], p["device"]) == ("N31", 18, "front", "pxmx01-ilo")
    assert parse_rack_name("MIPBE-SSPLM-PXMX01-N31-R18R")["face"] == "rear"
    assert parse_rack_name("mipbe-ssplm-pxmx01-ilo") is None


def test_places_free_slot_and_noop_when_in_place():
    out = plan([dev(1, "MIPBE-SSPLM-N31-R45-A", h=2), dev(2, "MIPBE-SSPLM-N31-R10-B", 1, 10)], RACKS)
    assert [(a["op"], a["id"], a["to"]) for a in out["actions"]] == [("place", 1, (1, 45, "front"))]
    assert out["report"] == []


def test_reports_unknown_rack_and_overflow():
    out = plan([dev(1, "MIPBE-SSPLM-Z99-R5-A"), dev(2, "MIPBE-SSPLM-N31-R48-B", h=2)], RACKS)
    reasons = {r["id"]: r["reason"] for r in out["report"]}
    assert "not found" in reasons[1] and "does not fit" in reasons[2]
    assert out["actions"] == []


def test_offline_holder_is_unracked():
    out = plan([dev(1, "MIPBE-SSPLM-N31-R20-NEW"),
                dev(2, "old-box", 1, 20, online=False)], RACKS)
    assert [a["op"] for a in out["actions"]] == ["unrack", "place"]
    assert out["report"] == []


def test_holder_that_moved_goes_first():
    # A's slot holder B now names a different slot: B moves out, then A moves in.
    out = plan([dev(1, "MIPBE-SSPLM-N31-R20-A"),
                dev(2, "MIPBE-SSPLM-N31-R30-B", 1, 20)], RACKS)
    assert [(a["op"], a["id"]) for a in out["actions"]] == [("move", 2), ("place", 1)]
    assert out["report"] == []


def test_probe_renamed_holder_is_replaced_first():
    # NetBox still says the holder is "old"; the re-poll shows it was renamed.
    holder = dev(2, "MIPBE-SSPLM-N31-R20-OLD", 1, 20)
    out = plan([dev(1, "MIPBE-SSPLM-N31-R20-A"), holder], RACKS,
               probe=lambda d: {"name": "MIPBE-SSPLM-N31-R30-OLD"} if d["id"] == 2 else None)
    assert [(a["op"], a["id"]) for a in out["actions"]] == [("move", 2), ("place", 1)]


def test_online_holder_named_for_slot_is_conflict():
    out = plan([dev(1, "MIPBE-SSPLM-N31-R20-A"),
                dev(2, "MIPBE-SSPLM-N31-R20-B", 1, 20)], RACKS)
    assert out["actions"] == []
    assert {r["id"] for r in out["report"] if r["kind"] == "conflict"} == {1, 2}


NAME2 = "MIPBE-SSPLM-N31-R20R-CRSW2"


def twin(serial="SN12345", tenant=5, other_tenant=None):
    """A device and its duplicate record holding the slot (same name, serial, tenant)."""
    a = dict(dev(1, NAME2), serial=serial, tenant_id=tenant)
    b = dict(dev(2, NAME2.lower(), 1, 20, face="rear"), serial=serial.lower(),
             tenant_id=other_tenant if other_tenant is not None else tenant)
    return [a, b]


def confirm(x):
    """Probe that positively confirms the duplicate (id 2) is still in the slot."""
    return {"exists": True, "name": NAME2, "rack_id": 1, "position": 20, "face": "rear"} \
        if x["id"] == 2 else None


def test_confirmed_duplicate_holding_slot_is_settled_without_report():
    """A confirmed same-tenant duplicate must not conflict with itself."""
    out = plan(twin(), RACKS, probe=confirm)
    assert out["actions"] == [] and out["report"] == []


def test_unconfirmed_probe_keeps_the_conflict():
    """Probe failure or empty data is unknown: report the conflict as before."""
    def boom(x):
        raise RuntimeError("netbox down")
    for probe in (None, lambda x: None, boom):
        out = plan(twin(), RACKS, probe=probe)
        assert {r["id"] for r in out["report"] if r["kind"] == "conflict"} == {1, 2}


def test_probe_without_face_is_not_a_confirmation():
    """A live probe that reports no face cannot confirm the exact (front) slot."""
    name = "MIPBE-SSPLM-N31-R20-CRSW3"
    a = dict(dev(1, name), serial="SN9", tenant_id=5)
    b = dict(dev(2, name, 1, 20, face="front"), serial="SN9", tenant_id=5)
    live = {"exists": True, "name": name, "rack_id": 1, "position": 20, "face": None}
    out = plan([a, b], RACKS, probe=lambda x: live if x["id"] == 2 else None)
    assert {r["id"] for r in out["report"] if r["kind"] == "conflict"} == {1, 2}


def test_other_tenant_or_unknown_tenant_same_serial_still_conflicts():
    """A same-name/serial record in another (or unknown) tenant is not a duplicate."""
    for devs in (twin(tenant=5, other_tenant=6), twin(tenant=None)):
        out = plan(devs, RACKS, probe=confirm)
        assert {r["id"] for r in out["report"] if r["kind"] == "conflict"} == {1, 2}


def test_duplicate_deleted_at_probe_time_does_not_block_placement():
    """A duplicate deleted since the list was read frees its slot for the request."""
    out = plan(twin(), RACKS, probe=lambda x: {"exists": False} if x["id"] == 2 else None)
    assert [(a["op"], a["id"], a["to"]) for a in out["actions"]] == [("place", 1, (1, 20, "rear"))]
    assert out["report"] == []


def test_moved_or_renamed_duplicate_takes_the_normal_holder_path():
    """Not a positive 'still here': the duplicate is a normal holder, as before the fix."""
    moved = {"exists": True, "name": NAME2, "rack_id": 1, "position": 30, "face": "rear"}
    other_rack = dict(moved, rack_id=2, position=20)
    renamed = dict(moved, name="MIPBE-SSPLM-N31-R40-OTHER", position=20)
    for live in (moved, other_rack, renamed):
        out = plan(twin(), RACKS, probe=lambda x, v=live: v if x["id"] == 2 else None)
        assert [a["id"] for a in out["actions"] if a["op"] == "place"] == [1]
        assert out["report"] == []


def test_misplaced_or_overlapping_duplicate_is_moved_not_assumed_in_place():
    """A duplicate only settles the request at exactly the wanted rack/RU/face.

    One overlapping the slot (other face, taller) is a normal holder, so it is moved
    to the named slot; the request is never silently settled with nothing racked.
    """
    base = dict(dev(1, NAME2), serial="SN12345", tenant_id=5)
    racks = RACKS + [{"id": 2, "name": "N32", "u_height": 48, "site_id": 10, "tenant_id": None}]

    def dup(pos, face, rack=1, h=1):
        return dict(dev(2, NAME2, rack, pos, face=face, h=h), serial="SN12345", tenant_id=5)

    for other, want_actions in ((dup(20, "front"), [("move", 2)]),    # other face, same U
                                (dup(19, "rear", h=2), [("move", 2)]),  # taller, one U below
                                (dup(20, "rear", rack=2), [("place", 1)])):  # other rack: free slot
        live = {"exists": True, "name": NAME2, "rack_id": other["rack_id"],
                "position": other["position"], "face": other["face"]}
        for probe in (lambda x, v=live: v if x["id"] == 2 else None, None):
            out = plan([dict(base), other], racks, probe=probe)
            assert [(a["op"], a["id"]) for a in out["actions"]] == want_actions
            assert out["actions"][0]["to"] == (1, 20, "rear")
            assert out["report"] == []


def test_overlapping_duplicate_that_cannot_move_is_reported_not_assumed_in_place():
    """A confirmed duplicate on the other face that cannot move must not settle the request."""
    other = dict(dev(2, NAME2, 1, 20, face="front"), serial="SN12345", tenant_id=5,
                 controller="MIPBE-SSPLM-N31-R30-X")  # name/controller disagree: refused
    live = {"exists": True, "name": NAME2, "rack_id": 1, "position": 20, "face": "front"}
    out = plan([dict(dev(1, NAME2), serial="SN12345", tenant_id=5), other], RACKS,
               probe=lambda x: live if x["id"] == 2 else None)
    assert out["actions"] == []
    assert {r["id"] for r in out["report"]} == {1, 2}


def test_same_name_different_serial_still_conflicts():
    """A name alone is not identity: distinct same-name devices still conflict."""
    name = "MIPBE-SSPLM-N31-R20R-CRSW2"
    out = plan([dict(dev(1, name), serial="SN12345", tenant_id=5),
                dict(dev(2, name, 1, 20, face="rear"), serial="SN99999", tenant_id=5)], RACKS,
               probe=confirm)
    assert {r["id"] for r in out["report"] if r["kind"] == "conflict"} == {1, 2}


def test_duplicate_plus_real_holder_still_reports_real_conflict():
    """Excluding the duplicate must not hide a different holder in another cell."""
    name = "MIPBE-SSPLM-N31-R20-BIG"
    out = plan([dict(dev(1, name, h=2), serial="SN12345", tenant_id=5),
                dict(dev(2, name, 1, 20, h=1), serial="SN12345", tenant_id=5),
                dev(3, "MIPBE-SSPLM-N31-R21-OTHER", 1, 21)], RACKS,
               probe=lambda x: {"exists": True, "name": name, "rack_id": 1, "position": 20,
                                "face": "front"} if x["id"] == 2 else None)
    assert {r["id"] for r in out["report"] if r["kind"] == "conflict"} == {1, 3}


def test_different_device_named_for_held_slot_still_conflicts():
    """Genuinely different devices claiming one slot are still reported."""
    out = plan([dev(1, "MIPBE-SSPLM-N31-R20R-CRSW1"),
                dev(2, "MIPBE-SSPLM-N31-R20R-CRSW2", 1, 20, face="rear")], RACKS)
    assert {r["id"] for r in out["report"] if r["kind"] == "conflict"} == {1, 2}


def test_unnamed_online_holder_blocks_and_is_kept():
    out = plan([dev(1, "MIPBE-SSPLM-N31-R20-A"), dev(2, "manual-box", 1, 20)], RACKS)
    assert out["actions"] == []
    assert out["report"][0]["kind"] == "cannot" and out["report"][0]["holder"] == "manual-box"


def test_swap_cycle_terminates_with_report():
    out = plan([dev(1, "MIPBE-SSPLM-N31-R20-A", 1, 30),
                dev(2, "MIPBE-SSPLM-N31-R30-B", 1, 20)], RACKS)
    assert out["actions"] == []
    assert out["report"] and all(r["kind"] == "cannot" for r in out["report"])


def _engine(rows, types, racks):
    eng = NetboxEngine("http://localhost", "tok")
    eng.nb = MagicMock()
    eng._journal = MagicMock()
    eng._api_get_all = MagicMock(side_effect=lambda path, params=None: {
        "/api/dcim/devices/": rows, "/api/dcim/racks/": racks,
        "/api/dcim/device-types/": types}[path])
    return eng


def test_sweep_applies_placement_and_reports_dry_run():
    rows = [{"id": 7, "name": "MIPBE-SSPLM-N31-R45R-VPNC1", "site": {"id": 3},
             "device_type": {"id": 5}, "status": {"value": "active"}}]
    types = [{"id": 5, "u_height": 2, "is_full_depth": False}]
    racks = [{"id": 1, "name": "N31", "u_height": 48, "site": {"id": 10}}]
    eng = _engine(rows, types, racks)
    obj = MagicMock()
    eng.nb.dcim.devices.get.return_value = obj
    dry = eng.autorack_sweep(dry_run=True)
    assert dry["placed"] == 1 and obj.save.call_count == 0
    res = eng.autorack_sweep()
    assert res["placed"] == 1 and res["cannot"] == []
    assert (obj.site, obj.rack, obj.position, obj.face) == (10, 1, 45, "rear")
    obj.save.assert_called_once()


def test_report_entries_carry_tenant_and_slots():
    rows = [{"id": 1, "name": "MIPBE-SSPLM-N31-R20-A", "site": {"id": 10}, "tenant": {"id": 4, "slug": "ssplm"},
             "device_type": {"id": 5}, "status": {"value": "active"}},
            {"id": 2, "name": "MIPBE-SSPLM-N31-R20-B", "site": {"id": 10}, "tenant": {"id": 4, "slug": "ssplm"},
             "device_type": {"id": 5}, "status": {"value": "active"}, "rack": {"id": 1}, "position": 20,
             "face": {"value": "front"}}]
    eng = _engine(rows, [{"id": 5, "u_height": 1}], [{"id": 1, "name": "N31", "u_height": 48, "site": {"id": 10}}])
    res = eng.autorack_sweep(dry_run=True)
    c = {x["id"]: x for x in res["conflicts"]}
    assert c[1]["tenant"] == "ssplm" and c[1]["wanted"] == "N31 U20 front" and c[1]["current"] == "unracked"
    assert c[2]["current"] == "N31 U20 front" and not c[2]["mismatch"]
    assert res["named"] == 2 and res["racked"] == 1


def test_two_half_width_devices_share_one_u_on_opposite_faces():
    from netbox_autorack import plan
    racks = [{"id": 1, "name": "N31", "site_id": 1, "tenant_id": None, "u_height": 48}]
    base = {"site_id": 1, "tenant_id": None, "rack_id": None, "position": None, "face": None,
            "online": True, "height": 1, "full_depth": False, "half_width": True}
    devs = [dict(base, id=1, name="MIPBE-SSPLM-N31-R10-A"), dict(base, id=2, name="MIPBE-SSPLM-N31-R10-B")]
    res = plan(devs, racks)
    assert res["report"] == []
    faces = sorted(a["to"][2] for a in res["actions"])
    assert faces == ["front", "rear"]
    again = [dict(d, rack_id=1, position=10, face=a["to"][2]) for d, a in zip(devs, res["actions"])]
    assert plan(again, racks)["actions"] == []


def test_two_normal_devices_in_one_u_still_conflict():
    from netbox_autorack import plan
    racks = [{"id": 1, "name": "N31", "site_id": 1, "tenant_id": None, "u_height": 48}]
    base = {"site_id": 1, "tenant_id": None, "rack_id": None, "position": None, "face": None,
            "online": True, "height": 1, "full_depth": False}
    devs = [dict(base, id=1, name="MIPBE-SSPLM-N31-R10-A"), dict(base, id=2, name="MIPBE-SSPLM-N31-R10-B")]
    assert plan(devs, racks)["report"]


def _host(i, name, ctl, **kw):
    return dict(dev(i, name, **kw), controller=ctl)


def test_server_takes_slot_from_controller_name_when_its_own_has_none():
    out = plan([_host(1, "tnas", "MIPBE-SSPLM-N31-R44-ILO-TNAS", h=2)], RACKS)
    assert [(a["op"], a["to"]) for a in out["actions"]] == [("place", (1, 44, "front"))]


def test_server_own_name_wins_when_controller_agrees_or_has_none():
    out = plan([_host(1, "MIPBE-SSPLM-N31-R30-A", "MIPBE-SSPLM-N31-R30-ILO-A"),
                _host(2, "MIPBE-SSPLM-N31-R31-B", "ilo-b")], RACKS)
    assert sorted(a["to"][1] for a in out["actions"]) == [30, 31] and out["report"] == []


def test_server_and_controller_naming_different_slots_cannot_rack():
    out = plan([_host(1, "MIPBE-SSPLM-N31-R30-A", "MIPBE-SSPLM-N31-R44-ILO-A")], RACKS)
    assert out["actions"] == []
    r = out["report"][0]
    assert r["kind"] == "cannot" and "U30" in r["reason"] and "U44" in r["reason"]


def test_sweep_server_racks_from_ilo_and_ilo_gives_up_the_u():
    rows = [{"id": 1, "name": "mipbe-ssplm-n31-tnas", "site": {"id": 10}, "device_type": {"id": 5},
             "status": {"value": "active"}, "role": {"slug": "server"},
             "custom_fields": {"linked_device": "MIPBE-SSPLM-N31-R44-ILO-TNAS"}},
            {"id": 2, "name": "MIPBE-SSPLM-N31-R44-ILO-TNAS", "site": {"id": 10}, "device_type": {"id": 5},
             "status": {"value": "active"}, "role": {"slug": "bmc"}, "rack": {"id": 1}, "position": 44,
             "face": {"value": "front"},
             "custom_fields": {"linked_device": "mipbe-ssplm-n31-tnas.mip.example.com"}}]
    eng = _engine(rows, [{"id": 5, "u_height": 2}], [{"id": 1, "name": "N31", "u_height": 48, "site": {"id": 10}}])
    objs = {1: MagicMock(), 2: MagicMock()}
    eng.nb.dcim.devices.get.side_effect = lambda i: objs[i]
    res = eng.autorack_sweep()
    assert res["cannot"] == [] and res["conflicts"] == [] and res["named"] == 1
    assert (objs[1].rack, objs[1].position) == (1, 44)
    assert objs[2].position is None and objs[2].rack is not None  # stays in the rack


def test_sweep_ilo_without_back_link_yields_u_to_server_that_links_it():
    # Live case: server links to its iLO, the iLO has no linked_device back.
    rows = [{"id": 1, "name": "MIPBE-SSPLM-PXMX01", "site": {"id": 10}, "device_type": {"id": 5},
             "status": {"value": "active"}, "role": {"slug": "hypervisor"}, "rack": {"id": 1},
             "position": 18, "face": {"value": "front"},
             "custom_fields": {"linked_device": "MIPBE-SSPLM-PXMX01-N31-R18-ILO"}},
            {"id": 2, "name": "MIPBE-SSPLM-PXMX01-N31-R18-ILO", "site": {"id": 10}, "device_type": {"id": 5},
             "status": {"value": "active"}, "role": {"slug": "bmc"}, "custom_fields": {}}]
    eng = _engine(rows, [{"id": 5, "u_height": 1}], [{"id": 1, "name": "N31", "u_height": 48, "site": {"id": 10}}])
    eng.nb.dcim.devices.get.side_effect = lambda i: MagicMock()
    res = eng.autorack_sweep(dry_run=True)
    assert res["conflicts"] == [] and res["cannot"] == []


def test_sweep_ilo_whose_link_misses_server_name_yields_u_to_server_that_links_it():
    # netbox#266: the iLO's link holds the host's agent hostname, not its NetBox name.
    rows = [{"id": 1, "name": "MIPBE-SSPLM-PXMX01", "site": {"id": 10}, "device_type": {"id": 5},
             "status": {"value": "active"}, "role": {"slug": "hypervisor"}, "rack": {"id": 1},
             "position": 18, "face": {"value": "front"},
             "custom_fields": {"linked_device": "MIPBE-SSPLM-PXMX01-N31-R18-ILO"}},
            {"id": 2, "name": "MIPBE-SSPLM-PXMX01-N31-R18-ILO", "site": {"id": 10}, "device_type": {"id": 5},
             "status": {"value": "active"}, "role": {"slug": "bmc"},
             "custom_fields": {"linked_device": "pxmx01.lab.example"}}]
    eng = _engine(rows, [{"id": 5, "u_height": 1}], [{"id": 1, "name": "N31", "u_height": 48, "site": {"id": 10}}])
    eng.nb.dcim.devices.get.side_effect = lambda i: MagicMock()
    res = eng.autorack_sweep(dry_run=True)
    assert res["conflicts"] == [] and res["cannot"] == []


def test_half_name_flag_puts_lower_numbered_device_left_front_and_next_right_rear():
    from netbox_autorack import plan, parse_rack_name
    assert parse_rack_name("MIPBE-SSPLM-N31-R43H-GW01")["half"] is True
    assert parse_rack_name("MIPBE-SSPLM-N31-R43-GW01")["half"] is False
    racks = [{"id": 1, "name": "N31", "site_id": 1, "tenant_id": None, "u_height": 48}]
    base = {"site_id": 1, "tenant_id": None, "rack_id": None, "position": None, "face": None,
            "online": True, "height": 1, "full_depth": True, "half_width": False}
    devs = [dict(base, id=2, name="MIPBE-SSPLM-N31-R43H-GW02"),
            dict(base, id=1, name="MIPBE-SSPLM-N31-R43H-GW01")]
    to = {a["id"]: a["to"] for a in plan(devs, racks)["actions"]}
    assert to == {1: (1, 43, "front"), 2: (1, 43, "rear")}


def test_same_id_duplicate_racked_first_is_deterministic():
    """Racked copy before unracked copy: same-id dedup selects racked copy with 0 conflicts."""
    d_racked = dev(1, "MIPBE-SSPLM-N31-R36R-CRSW2", rack=1, pos=36, face="rear")
    d_unracked = dev(1, "MIPBE-SSPLM-N31-R36R-CRSW2", rack=None, pos=None)
    res_racked_first = plan([d_racked, d_unracked], RACKS)
    assert res_racked_first["report"] == []
    assert res_racked_first["actions"] == []


def test_same_id_duplicate_unracked_first_is_deterministic():
    """Unracked copy before racked copy: same-id dedup selects racked copy identically."""
    d_racked = dev(1, "MIPBE-SSPLM-N31-R36R-CRSW2", rack=1, pos=36, face="rear")
    d_unracked = dev(1, "MIPBE-SSPLM-N31-R36R-CRSW2", rack=None, pos=None)
    res_unracked_first = plan([d_unracked, d_racked], RACKS)
    res_racked_first = plan([d_racked, d_unracked], RACKS)
    assert res_unracked_first["report"] == []
    assert res_unracked_first["actions"] == []
    assert res_unracked_first == res_racked_first


def test_same_id_duplicate_complete_placement_beats_partial():
    """Score-3 record (rack+pos+face) beats score-2 (rack+pos only) regardless of order."""
    d_partial = dict(dev(1, "MIPBE-SSPLM-N31-R36R-CRSW2", rack=1, pos=36), face=None)
    d_complete = dev(1, "MIPBE-SSPLM-N31-R36R-CRSW2", rack=1, pos=36, face="rear")
    res_a = plan([d_partial, d_complete], RACKS)
    res_b = plan([d_complete, d_partial], RACKS)
    assert res_a == res_b
    assert res_a["report"] == []


def test_probe_re_queries_occupant_and_clears_slot_if_unracked_externally():
    """When probe reveals slot holder was deleted or unracked externally, slot is cleared."""
    # Initially NetBox snapshot says slot 20 is occupied by holder id=2
    holder = dev(2, "MIPBE-SSPLM-N31-R20-B", rack=1, pos=20, online=True)
    new_dev = dev(1, "MIPBE-SSPLM-N31-R20-A", rack=None, pos=None)

    # Probe reveals holder 2 was deleted in NetBox (exists=False)
    out = plan([new_dev, holder], RACKS, probe=lambda d: {"exists": False} if d["id"] == 2 else None)
    assert out["report"] == []
    assert any(a["op"] == "place" and a["id"] == 1 and a["to"] == (1, 20, "front") for a in out["actions"])

    # Probe reveals holder 2 was moved to RU 30 and renamed in NetBox
    out_moved = plan([new_dev, holder], RACKS, probe=lambda d: {
        "exists": True, "name": "MIPBE-SSPLM-N31-R30-B", "rack_id": 1, "position": 30, "face": "front", "online": True
    } if d["id"] == 2 else None)
    assert out_moved["report"] == []
    assert any(a["op"] == "place" and a["id"] == 1 and a["to"] == (1, 20, "front") for a in out_moved["actions"])
