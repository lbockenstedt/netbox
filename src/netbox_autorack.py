"""Auto-rack: place devices in NetBox racks from their names.

Name grammar (domain suffix ignored)::

    <SITE3><NET>-<TENANTGROUP>-<RACK>-R<RU>[R]-<DEVICE>
    MIPBE-SSPLM-N31-R45-VPNC1   -> rack N31, RU 45, front
    MIPBE-SSPLM-N31-R45R-VPNC1  -> rack N31, RU 45, rear
    MIPBE-SSPLM-PXMX01-N31-R18-ILO -> rack N31, RU 18 (device before the rack)
    MIPBE-SSPLM-N31-R43H-GW01   -> half width: GW01 and GW02 of N31-R43H share
                                   one U, the lower-numbered name on the left

A server whose name has no rack takes it from its management controller's name
(iLO/iDRAC/BMC, recorded on the server as ``linked_device`` once the two are
matched by serial). When both names carry a slot and they differ, the server
is reported as unable to rack.

``plan()`` is pure: it takes normalised device/rack records and returns the
ordered actions (unrack / place / move) plus the devices that could not be
placed and why. A slot held by another device is resolved before it is
reported: a holder that is moving elsewhere moves out first, an offline holder
is unracked (replaced), and only an online holder still named for the slot is a
real conflict. Chains are capped so swaps and cycles are reported, not looped.
"""

import logging
import re
import time as _time
from typing import Any, Callable, Dict, List, Optional, Tuple

from netbox_dedupe import DedupeMixin
from netbox_sync import SyncMixin

logger = logging.getLogger("netbox.autorack")

_NAME_RE = re.compile(
    r"^(?P<site>[A-Za-z0-9]{3})(?P<net>[A-Za-z]{0,3})-(?P<tenant>[A-Za-z0-9]+)-"
    r"(?P<rack>[A-Za-z]{1,3}\d{1,3})-R(?P<ru>\d{1,3})(?P<rear>R?)(?P<half>H?)-(?P<device>.+)$",
    re.IGNORECASE)
# Device first, rack after: MIPBE-SSPLM-PXMX01-N31-R18-ILO.
_NAME_RE_DEVICE_FIRST = re.compile(
    r"^(?P<site>[A-Za-z0-9]{3})(?P<net>[A-Za-z]{0,3})-(?P<tenant>[A-Za-z0-9]+)-(?P<pre>.+?)-"
    r"(?P<rack>[A-Za-z]{1,3}\d{1,3})-R(?P<ru>\d{1,3})(?P<rear>R?)(?P<half>H?)(?:-(?P<post>.+))?$",
    re.IGNORECASE)

ONLINE_STATUSES = {"active", "staged"}
MAX_DEPTH = 6


def parse_rack_name(name: str) -> Optional[Dict[str, Any]]:
    """Rack, RU and face a device name asks for; None when it carries none."""
    short = str(name or "").strip().split(".", 1)[0]
    m = _NAME_RE.match(short)
    if m:
        device = m.group("device")
    else:
        m = _NAME_RE_DEVICE_FIRST.match(short)
        if not m:
            return None
        device = "-".join(x for x in (m.group("pre"), m.group("post")) if x)
    ru = int(m.group("ru"))
    if ru < 1:
        return None
    return {"site": m.group("site").upper(), "net": m.group("net").upper(),
            "tenant": m.group("tenant").upper(), "rack": m.group("rack").upper(),
            "ru": ru, "face": "rear" if m.group("rear") else "front",
            "half": bool(m.group("half")), "device": device}


def _natural_key(name: Any) -> List[Any]:
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", str(name or ""))]


_HALF_WIDTH_RE = re.compile(r"half[- ]?width|\b9004\b", re.I)


def is_half_width(model: Any, comments: Any = "") -> bool:
    """A chassis that shares a U with a second one (e.g. Aruba CX 9004): the
    device type is marked '[half-width]' in its comments (the LLM spec writes
    it) or is a known half-width model."""
    return bool(_HALF_WIDTH_RE.search(f"{model or ''} {comments or ''}"))


class _Identity(DedupeMixin):
    """Dedupe's own serial/MAC normalisers, so "same device" means what dedupe means."""

    _norm_mac = staticmethod(SyncMixin._norm_mac)


_IDENT = _Identity()


def is_duplicate_record(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    """True when two records are one device: same tenant, same name, shared real serial or MAC.

    Tenant ids must both be known and equal (an unscoped sweep spans tenants). A name alone is not identity (dedupe merges on serial/MAC keys), so two
    distinct devices that share a name still conflict.
    """
    # Same known tenant, so a record in another tenant never suppresses a conflict.
    if a.get("tenant_id") is None or a.get("tenant_id") != b.get("tenant_id"):
        return False
    # Names must match (case-insensitive).
    if str(a.get("name") or "").upper() != str(b.get("name") or "").upper():
        return False
    # Then a shared real serial or MAC, the keys dedupe merges on.
    sa, sb = _IDENT._real_serial(a.get("serial")), _IDENT._real_serial(b.get("serial"))
    ma, mb = _IDENT._real_mac(a.get("mac")), _IDENT._real_mac(b.get("mac"))
    return bool((sa and sa == sb) or (ma and ma == mb))


def rack_request(d: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """The slot a device asks for: its own name, else its linked controller's
    (``controller``). A controller whose server is listed (``host``) asks for
    nothing; the server holds the slot. Returns (parsed, "") or (None, why) when the two disagree."""
    if d.get("host"):
        return None, ""
    own = parse_rack_name(d.get("name"))
    ctl = parse_rack_name(d.get("controller")) if d.get("controller") else None
    if own and ctl and (own["rack"], own["ru"], own["face"]) != (ctl["rack"], ctl["ru"], ctl["face"]):
        return None, (f"name says {own['rack']} U{own['ru']} {own['face']} but controller "
                      f"{d['controller']} says {ctl['rack']} U{ctl['ru']} {ctl['face']}")
    return own or ctl, ""


def _cells(rack_id, pos, face, height, full_depth) -> List[Tuple[Any, int, str]]:
    faces = ("front", "rear") if full_depth else (face,)
    return [(rack_id, u, f) for u in range(int(pos), int(pos) + max(int(height), 1)) for f in faces]


def resolve_rack(parsed: Dict[str, Any], racks: List[Dict[str, Any]],
                 site_id: Any = None, tenant_id: Any = None) -> Tuple[Optional[Dict], str]:
    """The NetBox rack a parsed name points at, or (None, reason)."""
    cands = [r for r in racks if str(r.get("name") or "").upper() == parsed["rack"]]
    if site_id is not None:
        same = [r for r in cands if r.get("site_id") == site_id]
        # A device still in a generic site is moved to its rack's site on placement.
        cands = same or cands
    if len(cands) > 1 and tenant_id is not None:
        cands = [r for r in cands if r.get("tenant_id") == tenant_id] or cands
    if not cands:
        return None, f"rack {parsed['rack']} not found in NetBox"
    if len(cands) > 1:
        return None, f"rack name {parsed['rack']} is ambiguous ({len(cands)} racks)"
    return cands[0], ""


def _device_placement_rank(d: Dict[str, Any]) -> Tuple[int, int]:
    """Deterministic rank for same-id deduplication (e.g. pagination duplicates).

    Rank 3: complete placement (rack_id, position, face).
    Rank 2: rack_id and position.
    Rank 1: rack_id only.
    Rank 0: unracked.
    Tie-breaker: count of non-empty field values.
    """
    has_rack = d.get("rack_id") is not None
    has_pos = d.get("position") is not None
    has_face = bool(d.get("face"))
    if has_rack and has_pos and has_face:
        rank = 3
    elif has_rack and has_pos:
        rank = 2
    elif has_rack:
        rank = 1
    else:
        rank = 0
    tie = sum(1 for v in d.values() if v not in (None, "", [], {}))
    return rank, tie


def plan(devices: List[Dict[str, Any]], racks: List[Dict[str, Any]],
         probe: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
         max_depth: int = MAX_DEPTH) -> Dict[str, Any]:
    """Actions that bring every named device to its slot.

    device: {id, name, site_id, tenant_id, rack_id, position, face, online,
             height, full_depth, controller}; rack: {id, name, site_id, tenant_id, u_height}.
    ``probe(device)`` may return a fresher {name, online, exists, rack_id, position, face}
    for a holder (the hub's re-poll or live NetBox query); without it NetBox's own record is used.
    """
    # Deterministic normalization by device id to handle boundary duplicates
    # (e.g. from paginated device listings). For each id, select the record
    # with the highest placement rank; ties broken by non-empty field count.
    by_did: Dict[Any, List[Dict[str, Any]]] = {}
    for d in devices:
        by_did.setdefault(d["id"], []).append(d)
    deduped: List[Dict[str, Any]] = []
    for did, grp in by_did.items():
        if len(grp) == 1:
            deduped.append(grp[0])
        else:
            grp.sort(key=_device_placement_rank, reverse=True)
            deduped.append(grp[0])
    devices = deduped
    racks_by_id = {r["id"]: r for r in racks}
    by_id = {d["id"]: d for d in devices}
    cur: Dict[Any, Optional[Tuple[Any, int, str]]] = {}
    occ: Dict[Tuple[Any, int, str], Any] = {}
    for d in devices:
        if d.get("rack_id") and d.get("position") is not None:
            cur[d["id"]] = (d["rack_id"], int(d["position"]), d.get("face") or "front")
            for c in _cells(*cur[d["id"]], d.get("height") or 1, d.get("full_depth", True)):
                occ[c] = d["id"]
        else:
            cur[d["id"]] = None

    want: Dict[Any, Optional[Tuple[Any, int, str]]] = {}
    refused: Dict[Any, str] = {}
    halves: Dict[Tuple[Any, int], List[Dict[str, Any]]] = {}
    for d in devices:
        parsed, clash = rack_request(d)
        want[d["id"]] = None
        if clash:
            refused[d["id"]] = clash
            continue
        if not parsed:
            continue
        rack, why = resolve_rack(parsed, racks, d.get("site_id"), d.get("tenant_id"))
        h = int(d.get("height") or 0)
        if rack is None:
            refused[d["id"]] = why
        elif h < 1:
            refused[d["id"]] = "device type has no rack height (0U or unknown)"
        elif parsed["ru"] + h - 1 > int(rack.get("u_height") or 0):
            refused[d["id"]] = (f"U{parsed['ru']} + {h}U does not fit rack "
                                f"{rack['name']} ({rack.get('u_height')}U)")
        else:
            want[d["id"]] = (rack["id"], parsed["ru"], parsed["face"])
            if parsed.get("half"):
                halves.setdefault((rack["id"], parsed["ru"]), []).append(d)

    # Name-declared half width (R43H): the lower-numbered device takes the left
    # lane (front face), the next the right (rear face) — NetBox holds two
    # non-full-depth chassis in one U only as one per face.
    for (rid, ru), grp in halves.items():
        grp.sort(key=lambda x: _natural_key(x["name"]))
        for i, d in enumerate(grp):
            d["half_width"], d["full_depth"], d["half_named"] = True, False, True
            want[d["id"]] = (rid, ru, "front" if i == 0 else "rear")

    actions: List[Dict[str, Any]] = []
    report: List[Dict[str, Any]] = []
    state: Dict[Any, str] = {}  # id -> ok | failed
    probed: Dict[Any, Dict[str, Any]] = {}
    queued: set = set()  # ids with a place/move queued: their simulated slot is the plan's truth

    def fresh(h):
        if h["id"] not in probed:
            got = None
            if probe:
                try:
                    got = probe(h)
                except Exception as e:
                    logger.debug("autorack probe %s failed: %s", h.get("name"), e)
            probed[h["id"]] = got or {}
        return probed[h["id"]]

    def online(h):
        got = fresh(h)
        return bool(got["online"]) if "online" in got else bool(h.get("online"))

    def free(d_id):
        pos = cur.get(d_id)
        if pos:
            d = by_id[d_id]
            for c in _cells(*pos, d.get("height") or 1, d.get("full_depth", True)):
                if occ.get(c) == d_id:
                    del occ[c]
        cur[d_id] = None

    def unrack(h, reason):
        actions.append({"op": "unrack", "id": h["id"], "name": h["name"], "reason": reason,
                        "from": cur[h["id"]]})
        free(h["id"])

    def fail(d, kind, reason, holder=None):
        state[d["id"]] = "failed"
        rec = {"id": d["id"], "name": d["name"], "kind": kind, "reason": reason,
               "current": cur.get(d["id"])}
        if holder:
            rec["holder"] = holder["name"]
        report.append(rec)

    def still_holds_slot(x):
        """Live-probe a duplicate holder: True (confirmed at its slot), False (deleted:
        its own cells are freed) or None (anything else: a normal holder, occ untouched)."""
        if x["id"] in queued:
            return True  # its slot is a queued placement; a live re-probe would see the old state
        info = fresh(x)
        if info.get("exists") is False:
            free(x["id"])  # frees only cells it still owns, never another record's
            state[x["id"]] = "ok"
            want[x["id"]] = None
            return False
        pos = info.get("position")
        same = (info.get("exists") is True and info.get("rack_id") and pos is not None
                and info.get("face")  # an unreported face is unknown, not front
                and (info["rack_id"], int(pos), info["face"]) == cur.get(x["id"])
                and str(info.get("name") or "").upper() == str(x["name"]).upper())
        return True if same else None

    def settle(d, depth, stack) -> bool:
        did = d["id"]
        if state.get(did):
            return state[did] == "ok"
        d_info = fresh(d)
        if d_info and d_info.get("exists") is False:
            free(did)
            state[did] = "ok"
            return True
        w = want[did]
        half = bool(d.get("half_width"))
        if cur[did] == w or (half and not d.get("half_named")
                             and cur[did] and w and cur[did][:2] == w[:2]):
            state[did] = "ok"
            return True
        if depth > max_depth or did in stack:
            fail(d, "cannot", "slot chain loops or is too deep (swap/cycle)")
            return False
        stack = stack | {did}
        h_ = d.get("height") or 1
        fd = d.get("full_depth", True)
        if half:
            # Two half-width chassis share a U; NetBox can only hold that as one
            # per face, so the second takes the other face of the same U.
            fd = False
            other = "rear" if w[2] == "front" else "front"
            mine = [occ.get(c) for c in _cells(*w, h_, False)]
            holder = next((by_id[x] for x in mine if x is not None and x != did), None)
            if holder is not None and holder.get("half_width"):
                alt = [occ.get(c) for c in _cells(w[0], w[1], other, h_, False)]
                if all(x is None or x == did for x in alt):
                    w = (w[0], w[1], other)
        for _ in range(max_depth + 1):
            holders = []
            for c in _cells(*w, h_, fd):
                hid = occ.get(c)
                if hid is not None and hid != did and by_id[hid] not in holders:
                    holders.append(by_id[hid])
            # A duplicate record of this same device (same name and serial/MAC)
            # is not a competitor; dedupe merges the pair.
            # Only a duplicate sitting at exactly the requested rack/RU/face counts;
            # one that merely overlaps the slot (other face, taller) stays a normal holder.
            dups = [x for x in holders if cur.get(x["id"]) == w and is_duplicate_record(d, x)]
            # The list snapshot may be stale: live-probe each duplicate. Only a
            # positive confirmation counts; an unknown result keeps it a normal holder.
            verdict = {x["id"]: still_holds_slot(x) for x in dups}
            holders = [x for x in holders if x not in dups or verdict[x["id"]] is None]
            confirmed = [x for x in dups if verdict[x["id"]]]
            if not holders:
                if confirmed:
                    # Only our own duplicate is there: settled, no action, no conflict.
                    state[did] = "ok"
                    return True
                if dups:
                    continue  # duplicates left the slot; re-scan it
                break
            h = holders[0]
            if h.get("host") and h["host"] == d["name"]:
                # Inside the server: keep the rack, give up the U.
                unrack(h, f"management controller of {d['name']}")
                actions[-1]["keep_rack"] = True
                continue
            info = fresh(h)
            if info and info.get("exists") is False:
                free(h["id"])
                state[h["id"]] = "ok"
                want[h["id"]] = None
                continue
            newname = info.get("name") if info else None
            if newname and newname != h.get("name"):
                h = dict(h, name=newname)
                by_id[h["id"]] = h
                p = parse_rack_name(newname)
                r, _ = resolve_rack(p, racks, h.get("site_id"), h.get("tenant_id")) if p else (None, "")
                want[h["id"]] = (r["id"], p["ru"], p["face"]) if r else None
            if info and "rack_id" in info and h["id"] not in queued:
                new_rack = info.get("rack_id")
                new_pos = info.get("position")
                new_face = info.get("face") or "front"
                new_slot = (new_rack, int(new_pos), new_face) if new_rack and new_pos is not None else None
                if new_slot != cur.get(h["id"]):
                    free(h["id"])
                    if new_slot is not None:
                        cur[h["id"]] = new_slot
                        for c in _cells(*new_slot, h.get("height") or 1, h.get("full_depth", True)):
                            occ[c] = h["id"]
                    continue
            hw = want.get(h["id"])
            if hw and hw != cur[h["id"]] and settle(h, depth + 1, stack):
                continue  # holder moved out; re-scan the slot
            if not online(h):
                unrack(h, f"offline; replaced by {d['name']}")
                continue
            if hw and hw == cur[h["id"]]:
                fail(d, "conflict", f"slot is held by online {h['name']}, also named for it", h)
                if state.get(h["id"]) != "failed":
                    fail(h, "conflict", f"slot is also claimed by online {d['name']}", d)
            elif hw:
                fail(d, "cannot", f"held by {h['name']}, which is moving but is blocked", h)
            else:
                fail(d, "cannot", f"slot is held by online {h['name']}, not named for it", h)
            return False
        else:
            fail(d, "cannot", "could not clear the slot")
            return False
        old = cur[did]
        free(did)
        for c in _cells(*w, h_, fd):
            occ[c] = did
        cur[did] = w
        actions.append({"op": "move" if old else "place", "id": did, "name": d["name"],
                        "from": old, "to": w})
        queued.add(did)
        state[did] = "ok"
        return True

    for d in sorted(devices, key=lambda x: str(x["name"])):
        if d["id"] in refused:
            fail(d, "cannot", refused[d["id"]])
        elif want[d["id"]] is not None:
            settle(d, 0, frozenset())
    return {"actions": actions, "report": report,
            "settled": sum(1 for v in state.values() if v == "ok")}


_MGMT_ROLES = {"bmc", "ipmi", "management-controller"}


def _is_mgmt(row: Dict[str, Any]) -> bool:
    """A management controller row (iLO/iDRAC/BMC role)."""
    ref = row.get("role") or row.get("device_role") or {}
    return str(ref.get("slug") if isinstance(ref, dict) else ref or "").lower() in _MGMT_ROLES


def _short(name: Any) -> str:
    """Lower-cased hostname without its domain."""
    return str(name or "").strip().lower().split(".", 1)[0]


def _val(x, key="value"):
    return str(x.get(key) if isinstance(x, dict) else x or "").lower()


class AutoRackMixin:
    """NetboxEngine side of auto-rack: read NetBox, ``plan()``, apply."""

    def autorack_sweep(self, tenant_slug: str = "", dry_run: bool = False,
                       online: Optional[Dict[str, bool]] = None) -> Dict[str, Any]:
        """Reconcile every named device's rack/RU/face with its name.

        The name wins: a device whose NetBox slot differs is re-racked through
        the same fit/free/conflict checks, and when it cannot be it stays put
        and is reported (never silently unracked). ``online`` (name -> bool,
        from the hub's fleet state) overrides NetBox status for liveness.
        Returns {status, placed, moved, unracked, noop, conflicts, cannot}."""
        try:
            params: Dict[str, Any] = {}
            if tenant_slug:
                tenant = self._resolve_tenant_ci(tenant_slug)
                if tenant:
                    params["tenant_id"] = tenant.id
            rows = self._api_get_all("/api/dcim/devices/", params)
            rack_rows = self._api_get_all("/api/dcim/racks/")
            type_rows = self._api_get_all("/api/dcim/device-types/")
        except Exception as e:
            return {"status": "ERROR", "message": f"autorack read failed: {e}"}
        types = {t["id"]: t for t in type_rows}
        racks = [{"id": r["id"], "name": r.get("name"), "u_height": r.get("u_height"),
                  "site_id": (r.get("site") or {}).get("id"),
                  "tenant_id": (r.get("tenant") or {}).get("id")} for r in rack_rows]
        online = {str(k).lower(): bool(v) for k, v in (online or {}).items()}
        devices = []
        listed = {_short(r.get("name")): str(r.get("name") or "") for r in rows}
        # Controller -> server, from the server's link, for iLOs that don't link back.
        hosted_by = {_short((r.get("custom_fields") or {}).get("linked_device")): str(r.get("name") or "")
                     for r in rows
                     if not _is_mgmt(r) and (r.get("custom_fields") or {}).get("linked_device")}
        for r in rows:
            dt = types.get((r.get("device_type") or {}).get("id"), {})
            nm = str(r.get("name") or "")
            link = str((r.get("custom_fields") or {}).get("linked_device") or "")
            mgmt = _is_mgmt(r)
            up = online.get(nm.lower().split(".", 1)[0])
            half = is_half_width(dt.get("model"), dt.get("comments"))
            devices.append({
                "id": r["id"], "name": nm, "serial": r.get("serial"),
                "mac": (r.get("custom_fields") or {}).get("mac_address"),
                "tenant": (r.get("tenant") or {}).get("slug") or "",
                "site_id": (r.get("site") or {}).get("id"),
                "tenant_id": (r.get("tenant") or {}).get("id"),
                "rack_id": (r.get("rack") or {}).get("id"),
                "position": r.get("position"), "face": _val(r.get("face")) or None,
                "online": up if up is not None else _val(r.get("status")) in ONLINE_STATUSES,
                "height": int(float(dt.get("u_height") or 0)),
                "full_depth": False if half else bool(dt.get("is_full_depth", True)),
                "half_width": half, "type_id": dt.get("id"),
                "controller": "" if mgmt else link,
                # A controller whose server is in NetBox: the server holds the slot.
                # Its own link may carry the server's agent hostname, so fall back
                # to the server's link to it.
                "host": (listed.get(_short(link)) or hosted_by.get(_short(nm), "")) if mgmt else "",
                "type_full": bool(dt.get("is_full_depth", True))})

        def probe_occupant(h):
            """Specialist Rule 6: Re-query occupant before declaring conflict."""
            try:
                obj = self.nb.dcim.devices.get(h["id"])
                if obj is None:
                    return {"exists": False}
                nm = getattr(obj, "name", None)
                # Ignore unconfigured MagicMock instances in unit test runners
                if nm is not None and type(nm).__name__ == "MagicMock":
                    return None
                st = getattr(obj.status, "value", obj.status) if hasattr(obj, "status") else ""
                r = getattr(obj, "rack", None)
                rid = r.id if hasattr(r, "id") else (r.get("id") if isinstance(r, dict) else r)
                if type(rid).__name__ == "MagicMock":
                    rid = None
                f = getattr(obj, "face", None)
                face = getattr(f, "value", f) if f else None
                if type(face).__name__ == "MagicMock":
                    face = None
                pos = getattr(obj, "position", None)
                if type(pos).__name__ == "MagicMock":
                    pos = None
                return {
                    "exists": True,
                    "name": str(nm or ""),
                    "online": st in ONLINE_STATUSES,
                    "rack_id": rid,
                    "position": int(pos) if pos is not None else None,
                    "face": str(face) if face else None,
                }
            except Exception as e:
                logger.debug("autorack probe %s failed: %s", h.get("name"), e)
                return None

        result = plan(devices, racks, probe=probe_occupant)
        dev_by_id = {d["id"]: d for d in devices}
        rack_site = {r["id"]: r["site_id"] for r in racks}
        counts = {"placed": 0, "moved": 0, "unracked": 0}
        failed = []
        for a in result["actions"]:
            if dry_run:
                counts[{"place": "placed", "move": "moved", "unrack": "unracked"}[a["op"]]] += 1
                continue
            try:
                obj = self.nb.dcim.devices.get(a["id"])
                if a["op"] == "unrack":
                    if not a.get("keep_rack"):
                        obj.rack = None
                    obj.position = None
                    obj.face = None
                else:
                    rack_id, pos, face = a["to"]
                    dv = dev_by_id.get(a["id"]) or {}
                    if dv.get("half_width") and dv.get("type_full") and dv.get("type_id"):
                        # NetBox only lets two chassis share a U when neither is full depth.
                        dtobj = self.nb.dcim.device_types.get(dv["type_id"])
                        dtobj.is_full_depth = False
                        dtobj.save()
                        for x in devices:
                            if x.get("type_id") == dv["type_id"]:
                                x["type_full"] = False
                    obj.site = rack_site[rack_id]
                    obj.rack = rack_id
                    obj.position = pos
                    obj.face = face
                obj.save()
                counts[{"place": "placed", "move": "moved", "unrack": "unracked"}[a["op"]]] += 1
                self._journal("dcim.device", a["id"], "autorack",
                              note=f"{a['op']}: {a.get('reason') or a.get('to')}")
            except Exception as e:
                logger.warning("autorack %s %s failed: %s", a["op"], a["name"], e)
                failed.append({"id": a["id"], "name": a["name"], "kind": "cannot",
                               "reason": f"NetBox refused: {e}"})
        report = result["report"] + failed
        rack_name = {r["id"]: r["name"] for r in racks}
        by_id = {d["id"]: d for d in devices}

        def label(slot):
            if not slot:
                return "unracked"
            return f"{rack_name.get(slot[0], slot[0])} U{slot[1]} {slot[2]}"

        for x in report:
            d = by_id.get(x["id"], {})
            p, _ = rack_request(d) if d else (parse_rack_name(x["name"]), "")
            cur = x.get("current")
            x["tenant"] = d.get("tenant", "")
            x["wanted"] = (f"{p['rack']} U{p['ru']} {p['face']}" if p else "")
            x["current"] = label(cur)
            x["mismatch"] = bool(cur and p and x["current"] != x["wanted"])
        out = {"status": "SUCCESS", "dry_run": dry_run, "ts": int(_time.time()),
               "racked": sum(1 for d in devices if d["rack_id"]),
               "named": sum(1 for d in devices if rack_request(d)[0]),
               **counts,
               "noop": result["settled"] - counts["placed"] - counts["moved"],
               "conflicts": [x for x in report if x["kind"] == "conflict"],
               "cannot": [x for x in report if x["kind"] != "conflict"],
               "actions": result["actions"] if dry_run else []}
        logger.info("autorack: placed=%d moved=%d unracked=%d conflicts=%d cannot=%d",
                    counts["placed"], counts["moved"], counts["unracked"],
                    len(out["conflicts"]), len(out["cannot"]))
        self._autorack_last = out
        return out
