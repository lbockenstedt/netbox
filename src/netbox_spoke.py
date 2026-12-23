"""NetBox IPAM and DCIM spoke implementation for Lab Manager.

Provides synchronization, allocation, and lifecycle management for IP prefixes,
IP addresses, devices, racks, sites, and multi-tenant assets in NetBox.
"""

# Standard library: logging, async, encoding, hashing, files and timing.
import logging
import asyncio
import base64
import contextvars
import functools
import hashlib
# Async HTTP client for Kea.
import httpx
import json
import os
import re
import ssl
import tempfile
import time
import uuid
import urllib.parse
# Type hints.
from typing import Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor
from dotenv import dotenv_values
# BaseSpoke lives at the top level when deployed, under core.src in the repo.
try:
    from base_spoke import BaseSpoke
except ImportError:
    from core.src.base_spoke import BaseSpoke
# NetBox API engine and the rack-workbook parser.
from netbox_engine import NetboxEngine, run_as_background
import netbox_static_reservations
from netbox_autorack import parse_rack_name
from netbox_nw_store import NwInventoryStore, device_key, signature
from netbox_xlsx import (load_workbook_from_bytes, detect_rack_sheets,
                         parse_one_rack_sheet, parse_summary_block_by_name)

# Logger for this spoke.
logger = logging.getLogger("NetboxSpoke")

# Threads for blocking NetBox calls (see NetboxSpoke._run_sync).
_NETBOX_POOL = ThreadPoolExecutor(max_workers=16, thread_name_prefix="netbox")
# True while a background feed command runs; its NetBox requests are paced.
_IN_BACKGROUND_COMMAND = contextvars.ContextVar("netbox_in_background_command", default=False)

# Hub-level system commands handled by BaseControlPlane.handle_system_command
# (shared /opt/lm/core). A spoke running a STALE core (older than the build that
# added one of these handlers — e.g. CLEAR_LOGS, added cf37058) returns None from
# handle_system_command for that command, so dispatch falls through to the
# module's handle_command. Rather than WARN + ERROR (which cascades to a FAILED
# mailbox ack → "unknown message ID" noise on the hub), degrade gracefully: the
# spoke clearly can't honour it until its core updates, so ack success and let
# the next SPOKE_UPDATE pull current core. Only system commands are muted here;
# genuinely-unknown MODULE commands still WARN + ERROR (so typos surface).
_SYSTEM_COMMANDS = frozenset({
    "HUB_PING", "RUN_COMMAND", "GET_AGENTS",
    "SPOKE_SET_LOG_LEVEL", "SET_LOG_LEVEL", "CLEAR_LOGS",
    "SPOKE_GET_STATUS", "SPOKE_UPDATE",
    "SPOKE_SET_HUB_SECRET", "SPOKE_UPDATE_SESSION_KEY", "SPOKE_SET_HOSTNAME",
})

# Sudoers-allowed cert-install helper (provisioned by netbox/install.sh). The
# spoke runs as unprivileged svc_lm and NetBox has no cert API, so LE cert
# distribution invokes this root helper, which swaps /etc/lm/netbox/tls/netbox
# .{crt,key} + reloads nginx. The spoke writes fullchain+privkey to 0600 temp
# files under /tmp and passes the two paths as args; the helper validates
# (openssl + key/cert pubkey match), installs atomically, nginx -t (restores
# on failure), reloads, and prints a one-line "OK <msg>" / "ERROR: <msg>".
# See netbox/install.sh + lm/core/src/hub_cert_distribution.py for the pattern.
_NETBOX_INSTALL_CERT_HELPER = "/usr/local/bin/lm-netbox-install-cert"


def _as_bool(val: Any, default: bool = True) -> bool:
    """Coerce env/config string to bool."""
    # Missing: use the default.
    if val is None:
        return default
    # Already a bool.
    if isinstance(val, bool):
        return val
    # Map common true/false strings.
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    # Anything else: the default.
    return default


class NetboxSpoke(BaseSpoke):
    """
    NetBox spoke: DCIM (rack/device) and IPAM (prefix/IP) management + KEA DHCP sync.
    """
    def __init__(self, spoke_id: str, config: Dict[str, Any],
                 control_plane: Any = None):
        """Initialize NetBox spoke with configuration, engine, and cert custodian."""
        super().__init__(spoke_id, config)
        # INSTALL_CERT uses the local agent host, never a direct hub-agent
        # bounce. A missing host keeps delivery DEFERRED, not successful.
        self.control_plane = control_plane
        # Cert custodian: hold the current NetBox-host cert, persist it Fernet-
        # encrypted (key derived from the spoke secret), and deploy it to the
        # hosted Agent(s) on receipt AND on new-agent connect. Loaded on startup
        # so a spoke restart still deploys to reconnecting agents.
        self._cert_material = None  # {"domain","fullchain","privkey"}
        # A hosted role does not load the standalone control plane's .env.
        # Read only our own saved non-secret association, without changing
        # process-wide environment shared with other roles.
        saved = dotenv_values(os.path.join(os.path.dirname(__file__), "..", ".env"))
        self.cert_agent_id = str(config.get("cert_agent_id",
            saved.get("NETBOX_CERT_AGENT_ID", os.getenv("NETBOX_CERT_AGENT_ID", ""))) or "").strip()
        self._cert_replay_tasks = {}
        self._cert_lock_obj: Optional[asyncio.Lock] = None
        self._cert_association_lock_obj: Optional[asyncio.Lock] = None
        self._cert_update_pending = False
        self._cert_store = os.getenv("LM_NETBOX_CERT_STORE",
                                     "/var/lib/lm/netbox/cert.enc")
        self._load_persisted_cert()
        self.engine = NetboxEngine(
            url=config.get("netbox_url", os.getenv("NETBOX_URL", "http://localhost:8000")),
            token=config.get("api_token", os.getenv("NETBOX_API_TOKEN", "")),
            # Verify the NetBox server's TLS cert by default; turn OFF for a
            # NetBox behind a self-signed cert (e.g. the Azure NetBox on a public
            # IP) via the WebUI toggle / NETBOX_VERIFY_SSL=0.
            verify_ssl=_as_bool(config.get("netbox_verify_ssl",
                                           os.getenv("NETBOX_VERIFY_SSL", "1")), default=True),
        )
        # KEA Control Agent URL. Default port 8760 matches install_kea.sh —
        # NOT 8000 (the LM hub owns 8000 on hub-colocated boxes; KEA CA on 8000
        # fails to bind and the sync loop POSTs the hub → 405 "rejected scope").
        self.kea_url = config.get("kea_ctrl_url", os.getenv("KEA_CTRL_URL", "http://localhost:8760"))
        self._sync_task = None
        self._nw_flush_task = None
        self._nw_store = NwInventoryStore(
            os.getenv("LM_NETBOX_NW_STORE", "/var/lib/lm/netbox/nw_inventory.json"),
            heal_hour=int(os.getenv("LM_NETBOX_NW_HEAL_HOUR_PT", "3")))
        # perf FIX B: prefix → gateway of every scope last SUCCESSFULLY pushed
        # to Kea. Each tick diffs the NetBox scope set against this map and
        # only add/removes the deltas — the old loop re-POSTed subnet4-add for
        # EVERY scope every 300s (Kea rejects an existing subnet, so that was a
        # guaranteed rejected POST per scope per tick). Cleared on task start,
        # on a Kea repoint (UPDATE_CONFIG), and on any connection error /
        # unexpected rejection so the next tick full-syncs (covers Kea
        # restarts that lost the runtime config).
        self._kea_synced: Dict[str, str] = {}
        # Short-TTL cache for read-only picklist commands that populate WebUI
        # dropdowns (sites/racks/tenants/device-form-options). These change
        # rarely but the UI re-fetches them on every form open / view switch,
        # so a 60s TTL cuts a round-trip per open without staling long enough
        # to hide a just-added site. Invalidated by _picklist_invalidate() on
        # any mutation (add/update/delete/claim/allocate/release/sync) and on
        # UPDATE_CONFIG (token/url change).
        self._picklist_cache: Dict[str, Any] = {}
        self._picklist_ttl = 60.0
        # Big list reads (devices/prefixes/IPs/racks) the hub polls constantly.
        # Served from memory for LM_NETBOX_LIST_TTL_S (default 5 min), identical
        # concurrent reads share one NetBox fetch, and only user-driven writes
        # drop it -- background syncs would otherwise clear it every few seconds.
        self._list_cache: Dict[str, Any] = {}
        self._list_inflight: Dict[str, Any] = {}
        self._list_ttl = float(os.getenv("LM_NETBOX_LIST_TTL_S", "300"))
        # The custom-field self-heal (_ensure_custom_fields) is intentionally NOT
        # run at construction. A role sub-spoke that has not yet received its
        # UPDATE_CONFIG builds the engine against the localhost:8000 default
        # (NETBOX_URL unset) — probing there "to self-heal" is a self-connection
        # the box can never satisfy (Connection refused), so it only ever logs
        # noise and, worse, implies the spoke is its own NetBox source. The heal
        # runs AFTER the hub repoints the engine to the real NetBox URL — in the
        # UPDATE_CONFIG handler (reconnect → _ensure_custom_fields), which fires
        # on every (re)connect push. Idempotent + best-effort either way: a
        # restricted token never breaks the spoke (failures DEBUG-logged).

    @property
    def _cert_lock(self) -> asyncio.Lock:
        """Serialize certificate custody and live NetBox delivery (lazy)."""
        # Instantiate lock within an active event loop when first accessed.
        if getattr(self, "_cert_lock_obj", None) is None:
            self._cert_lock_obj = asyncio.Lock()
        return self._cert_lock_obj

    @_cert_lock.setter
    def _cert_lock(self, val: Any) -> None:
        """Explicitly override the internal cert lock instance."""
        # 1. Store the supplied lock or mock object.
        self._cert_lock_obj = val

    @property
    def _cert_association_lock(self) -> asyncio.Lock:
        """Serialize host association and reconnect projections (lazy)."""
        # Instantiate lock within an active event loop when first accessed.
        if getattr(self, "_cert_association_lock_obj", None) is None:
            self._cert_association_lock_obj = asyncio.Lock()
        return self._cert_association_lock_obj

    @_cert_association_lock.setter
    def _cert_association_lock(self, val: Any) -> None:
        """Explicitly override the internal cert association lock instance."""
        # 1. Store the supplied lock or mock object.
        self._cert_association_lock_obj = val

    def _persist_env(self, key: str, value: str):
        """Update or insert key=value in local .env configuration file."""
        # Path to the .env file next to the source tree.
        env_path = os.path.join(os.path.dirname(__file__), "..", ".env")
        env_path = os.path.abspath(env_path)
        # Failures are logged, not raised.
        try:
            # Read the current lines.
            lines = open(env_path).readlines() if os.path.exists(env_path) else []
            found = False
            new_lines = []
            # Replace the key's line if present.
            for line in lines:
                if line.startswith(f"{key}="):
                    new_lines.append(f"{key}={value}\n")
                    found = True
                else:
                    new_lines.append(line)
            # Append it if missing.
            if not found:
                new_lines.append(f"{key}={value}\n")
            # Reconnect projections commonly repeat the same values.
            if new_lines == lines:
                return True
            # Preserve the old configuration on write failure; protect secrets
            # already present in .env before putting any content in the temp.
            with tempfile.NamedTemporaryFile("w", dir=os.path.dirname(env_path),
                                             delete=False) as f:
                tmp = f.name
                try:
                    f.writelines(new_lines)
                    f.flush()
                    os.replace(tmp, env_path)
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
            logger.info(f"Persisted {key} to .env")
            return True
        except Exception as e:
            # Could not write.
            logger.warning(f"Could not persist {key} to .env: {e}")
            return False

    # Default gateway used when a NetBox scope carries none — also the value
    # tracked in _kea_synced so a later gateway edit is detected as a delta.
    _KEA_DEFAULT_GATEWAY = "10.0.0.1"

    async def start_kea_sync(self):
        """Start the background Kea DHCP periodic scope synchronization task."""
        # Only start one task.
        if self._sync_task is None:
            # Fresh task → forget pushed state so the first tick pushes
            # everything (Kea may have restarted while the loop was down).
            self._kea_synced.clear()
            self._sync_task = asyncio.create_task(self._kea_sync_loop())

    async def start_nw_flush(self):
        """Start the scheduled NW inventory -> NetBox flush (idempotent)."""
        if not self._nw_flush_task:
            self._nw_flush_task = asyncio.create_task(self._nw_flush_loop())

    async def stop_nw_flush(self):
        """Cancel the NW flush task."""
        if self._nw_flush_task:
            self._nw_flush_task.cancel()
            self._nw_flush_task = None

    def stop_background_loops(self):
        """Cancel the Kea sync and NW flush loops; returns a future to await.

        The agent calls this when it unloads or reloads the role. Without it,
        every netbox update left the old loops running the old code next to the
        new ones, repeating NetBox writes and full device listings."""
        tasks = [t for t in (self._sync_task, self._nw_flush_task) if t]
        tasks.extend(getattr(self, "_cert_replay_tasks", {}).values())
        self._cert_replay_tasks = {}
        self._sync_task = None
        self._nw_flush_task = None
        for t in tasks:
            t.cancel()
        return asyncio.gather(*tasks, return_exceptions=True) if tasks else None

    async def _nw_apply(self, key: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Write one stored device to NetBox; mark it applied when it had no errors."""
        sig = signature(payload)
        res = await self._run_sync(
            self.engine.sync_nw_device,
            device=payload.get("device", {}),
            interfaces=payload.get("interfaces", []),
            tenant_slug=payload.get("tenant_slug", ""),
            defaults=payload.get("defaults", {}),
            source=payload.get("source", "Network Devices"),
        )
        if res.get("status") == "SUCCESS" and not res.get("errors"):
            self._nw_store.mark_applied(key, sig, {
                k: res[k] for k in ("site", "device_id") if k in res})
        return res

    async def _nw_flush_loop(self):
        """Every LM_NETBOX_NW_FLUSH_S seconds, write changed/stale devices to NetBox."""
        interval = float(os.getenv("LM_NETBOX_NW_FLUSH_S", "900"))
        while True:
            await asyncio.sleep(interval)
            try:
                due = self._nw_store.due()
                # Rack-named devices go first and are racked right after, so a
                # rename is not queued behind the rest of a long fleet flush.
                named = [(k, p) for k, p in due
                         if parse_rack_name((p.get("device") or {}).get("name"))]
                named_keys = {k for k, _ in named}
                rest = [(k, p) for k, p in due if k not in named_keys]
                due = named + rest
                for key, payload in named:
                    await self._nw_apply(key, payload)
                if named and os.getenv("LM_NETBOX_AUTORACK", "1") != "0":
                    await self._run_sync(self.engine.autorack_sweep)
                for key, payload in rest:
                    await self._nw_apply(key, payload)
                if due:
                    logger.info("nw flush: applied %d device(s) to NetBox", len(due))
                # Re-evaluate rack placement after devices changed (names/serials/links).
                if rest and os.getenv("LM_NETBOX_AUTORACK", "1") != "0":
                    await self._run_sync(self.engine.autorack_sweep)
            except Exception as e:
                logger.error("NW flush error: %s", e)
            # Daily device-cache reconcile: at most one due tenant per tick,
            # so the tenants are spread over the day.
            try:
                await self._run_sync(self.engine.reconcile_device_cache)
            except Exception as e:
                logger.error("device cache reconcile error: %s", e)

    async def stop_kea_sync(self):
        """Cancel and stop the background Kea DHCP synchronization task."""
        # Cancel the running task, if any.
        if self._sync_task:
            self._sync_task.cancel()
            self._sync_task = None

    async def _kea_sync_loop(self):
        """Periodically pull DHCP prefixes from NetBox and reconcile Kea subnets."""
        # Run forever, every 5 minutes.
        while True:
            # A failed tick is logged and the loop continues.
            try:
                # Fetch DHCP prefixes and push the changes to Kea.
                res = await self._run_sync(self.engine.get_dhcp_prefixes)
                if res.get("status") == "SUCCESS":
                    await self._kea_apply_scopes(res.get("scopes", []))
            except Exception as e:
                # Tick failed.
                logger.error(f"KEA sync error: {e}", exc_info=True)
            # Wait for the next tick.
            await asyncio.sleep(300)

    @classmethod
    def _kea_scope_diff(cls, desired: Dict[str, Dict[str, Any]],
                        synced: Dict[str, str]) -> tuple:
        """Pure diff: ``(to_add, to_remove)`` prefix lists given the desired
        NetBox scope set (prefix → scope dict) and the last-successfully-pushed
        map (prefix → gateway). A scope whose gateway changed appears in BOTH
        lists (delete then re-add). Order-stable for deterministic logs."""
        # Remove scopes that are gone or whose gateway changed.
        to_remove = [p for p, gw in synced.items()
                     if p not in desired
                     or (desired[p].get("gateway") or cls._KEA_DEFAULT_GATEWAY) != gw]
        # Add scopes that are new or were just removed for a gateway change.
        removed = set(to_remove)
        to_add = [p for p in desired if p not in synced or p in removed]
        return to_add, to_remove

    async def _kea_apply_scopes(self, scopes: list):
        """Diff-push the NetBox DHCP scope set to Kea (perf FIX B).

        Only deltas are sent: new/changed scopes → subnet4-add (a changed
        gateway is removed then re-added), scopes gone from NetBox →
        subnet4-del. On any Kea connection error or unexpected rejection the
        pushed-state map is cleared so the NEXT tick full-syncs — covering a
        Kea restart that lost its runtime config. The first tick after spoke
        start pushes everything (map starts empty — unchanged behavior)."""
        # Desired scopes keyed by prefix.
        desired: Dict[str, Dict[str, Any]] = {}
        for scope in (scopes or []):
            p = scope.get("prefix")
            if p:
                desired[p] = scope
        # Work out what to add and remove.
        to_add, to_remove = self._kea_scope_diff(desired, self._kea_synced)
        failed = False
        # Removals first so a changed-gateway scope is deleted before re-add.
        for prefix in to_remove:
            # Remove the scope and forget it.
            if await self._remove_scope_from_kea(prefix):
                self._kea_synced.pop(prefix, None)
            else:
                failed = True
        for prefix in to_add:
            # Add the scope.
            ok = await self._sync_scope_to_kea(desired[prefix])
            if ok is True:
                # Accepted: remember its gateway.
                self._kea_synced[prefix] = (desired[prefix].get("gateway")
                                            or self._KEA_DEFAULT_GATEWAY)
            elif ok is False:
                # Rejected or unreachable.
                failed = True
            # ok is None → locally-invalid scope (unparsable prefix): logged,
            # never pushable — neither tracked nor a reason to full-resync.
        # Any failure: clear state so the next tick resyncs everything.
        if failed:
            logger.warning("KEA sync: connection error / unexpected rejection — "
                           "clearing pushed-scope state; next tick full-syncs")
            self._kea_synced.clear()

    async def _sync_scope_to_kea(self, scope: Dict[str, Any]):
        """Push ONE scope via subnet4-add. Returns True when Kea accepted it
        (or already has it — the duplicate rejection is expected after a spoke
        restart and means the scope IS present), False on a connection error or
        unexpected rejection (→ caller full-resyncs next tick), None when the
        scope is locally invalid (unparsable prefix — never pushable)."""
        # Prefix and gateway (with a default).
        prefix = scope.get("prefix")
        gateway = scope.get("gateway") or self._KEA_DEFAULT_GATEWAY
        # No prefix: nothing to push.
        if not prefix:
            return None
        # Derive a pool from .100 to .200 of the subnet.
        try:
            import ipaddress
            net = ipaddress.ip_network(prefix, strict=False)
            pool_range = f"{net.network_address + 100}-{net.network_address + 200}"
        except Exception as e:
            # Unparseable prefix.
            logger.error(f"Cannot derive KEA pool range from {prefix!r}: {e}")
            return None
        # subnet4-add arguments.
        arguments = {"subnet4": [{"subnet": prefix,
                                  "pools": [{"pool": pool_range}],
                                  "option-data": [{"name": "routers", "data": gateway}]}]}
        # Send the command.
        try:
            result_obj = await self._kea_cmd("subnet4-add", arguments)
            # Accepted.
            if result_obj.get("result") == 0:
                logger.info(f"KEA synced scope {prefix}")
                return True
            # Rejection text.
            text = str(result_obj.get("text") or "")
            if "already" in text.lower() or "duplicate" in text.lower():
                # Scope already exists in Kea — but we must NOT assume its
                # gateway (option routers) matches what NetBox now wants. After a
                # spoke restart `_kea_synced` is empty, so we re-add every scope;
                # a subnet still holding an OLD gateway answers "already present"
                # and, if we returned True here, the diff would record the
                # DESIRED gateway as synced and never correct the stale one.
                # Force the desired state: delete the existing subnet, then
                # re-add it with our option-data.
                # Already present: delete it and re-add with the desired gateway.
                logger.debug(f"KEA scope {prefix} already present; forcing "
                             f"gateway to {gateway}: {text}")
                await self._remove_scope_from_kea(prefix)
                retry = await self._kea_cmd("subnet4-add", arguments)
                # Re-add accepted.
                if retry.get("result") == 0:
                    logger.info(f"KEA re-synced scope {prefix} "
                                f"(forced gateway {gateway})")
                    return True
                # Re-add failed.
                logger.warning(f"KEA re-add after forced del failed for "
                               f"{prefix}: {retry.get('text')}")
                return False
            # Any other rejection.
            logger.warning(f"KEA rejected scope {prefix}: {text}")
            return False
        except Exception as e:
            # Kea unreachable.
            logger.error(f"KEA HTTP error for {prefix}: {e}")
            return False

    async def _remove_scope_from_kea(self, prefix: str) -> bool:
        """Delete a scope we previously pushed (subnet4-list → id →
        subnet4-del). Scope removal was NOT handled before this fix — a prefix
        deleted from NetBox stayed in Kea forever. Returns True when the scope
        is gone (deleted or never there), False on any error (→ caller
        full-resyncs next tick)."""
        try:
            # List the subnets Kea has.
            listing = await self._kea_cmd("subnet4-list")
            # Listing failed.
            if listing.get("result") != 0:
                logger.warning(f"KEA subnet4-list failed: {listing.get('text')}")
                return False
            # Find the subnet id for this prefix.
            subnet_id = None
            for sub in (listing.get("arguments") or {}).get("subnets", []):
                if str(sub.get("subnet") or "") == prefix:
                    subnet_id = sub.get("id")
                    break
            # Not in Kea: nothing to delete.
            if subnet_id is None:
                return True   # already gone — the desired end state
            # Delete by id.
            result_obj = await self._kea_cmd("subnet4-del", {"id": subnet_id})
            # Deleted.
            if result_obj.get("result") == 0:
                logger.info(f"KEA removed scope {prefix} (id {subnet_id})")
                return True
            # Delete rejected.
            logger.warning(f"KEA subnet4-del {prefix} rejected: {result_obj.get('text')}")
            return False
        except Exception as e:
            # Kea unreachable.
            logger.error(f"KEA HTTP error removing {prefix}: {e}")
            return False

    async def _kea_cmd(self, command: str, arguments: Dict[str, Any] = None) -> Dict[str, Any]:
        """POST one command to the Kea Control Agent; returns the (first)
        result object. Raises on transport errors (callers map that to a
        full-resync)."""
        # Command payload for the dhcp4 service.
        payload: Dict[str, Any] = {"command": command, "service": ["dhcp4"]}
        if arguments is not None:
            payload["arguments"] = arguments
        # POST it and parse the reply.
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(f"{self.kea_url.rstrip('/')}/", json=payload)
            body = resp.json()
        # Kea replies with a list; return the first result.
        return body[0] if isinstance(body, list) and body else body

    async def _run_sync(self, fn, *args, **kwargs):
        """Run a synchronous (blocking) function in a thread pool so the event loop stays free."""
        # Own pool: NetBox calls queue on one HTTP slot, and must not take every
        # default-pool thread from the base spoke (exec, health, hub replies).
        loop = asyncio.get_running_loop()
        if _IN_BACKGROUND_COMMAND.get():
            fn = functools.partial(run_as_background, fn)
        return await loop.run_in_executor(_NETBOX_POOL, functools.partial(fn, *args, **kwargs))

    _MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB safety cap against memory exhaustion

    def _fetch_upload_bytes(self, download_url: str, token: str) -> bytes:
        """HTTP-GET a hub-relayed upload file (token-gated GET endpoint) and
        return its bytes. Used by the Excel rack-import detect/commit arms —
        the hub saves the .xlsx to a scratch dir and hands the spoke a one-time
        download_url + token (mirrors the template-refresh relay). Runs inside
        _run_sync, so a sync httpx client is fine. TLS verify is OFF to match
        the spoke→hub wss permissive model (self-signed hub cert during boot)."""
        # A download URL is required.
        if not download_url:
            raise RuntimeError("no download_url provided for relayed upload")
        # Validate scheme and destination origin
        parsed_dl = urllib.parse.urlsplit(download_url)
        if parsed_dl.scheme not in ("http", "https"):
            raise ValueError(f"Invalid upload URL scheme (must be http or https): {download_url}")

        dl_host = (parsed_dl.hostname or "").lower()
        if not dl_host:
            raise ValueError(f"Invalid upload URL host: {download_url}")

        hub_url = getattr(self.control_plane, "hub_url", "") or os.getenv("LM_HUB_URL", "")
        if not hub_url:
            raise ValueError(f"Cannot verify origin for download_url without configured hub_url: {download_url}")

        parsed_hub = urllib.parse.urlsplit(hub_url)
        hub_host = (parsed_hub.hostname or "").lower()
        if not hub_host:
            raise ValueError(f"Configured hub_url has invalid hostname: {hub_url}")

        if dl_host != hub_host:
            raise ValueError(f"Cross-origin upload download_url rejected: {download_url}")

        # Port validation to prevent port-hopping SSRF
        hub_port = parsed_hub.port or (443 if parsed_hub.scheme in ("https", "wss") else 80)
        dl_port = parsed_dl.port or (443 if parsed_dl.scheme in ("https", "wss") else 80)
        if dl_port != hub_port:
            raise ValueError(f"Cross-port upload download_url rejected: {download_url} (expected port {hub_port})")

        # Prevent HTTPS to HTTP downgrade
        hub_is_tls = parsed_hub.scheme in ("https", "wss")
        if hub_is_tls and parsed_dl.scheme == "http":
            raise ValueError(f"HTTPS to HTTP downgrade in upload download_url rejected: {download_url}")

        # Bearer token header and TLS verify setting.
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        verify = str(os.getenv("LM_HUB_TLS_VERIFY", "0")).lower() in ("1", "true")
        # Download with stream read to enforce maximum size cap without follow_redirects bypass
        with httpx.Client(timeout=180.0, verify=verify, follow_redirects=False) as c:
            with c.stream("GET", download_url, headers=headers) as resp:
                resp.raise_for_status()
                chunks = []
                total = 0
                for chunk in resp.iter_bytes(chunk_size=65536):
                    total += len(chunk)
                    if total > self._MAX_UPLOAD_BYTES:
                        raise ValueError(f"Relayed upload exceeds maximum allowable size of {self._MAX_UPLOAD_BYTES} bytes")
                    chunks.append(chunk)
                return b"".join(chunks)

    def _picklist_invalidate(self):
        """Drop all cached picklist data — call after any mutation that could
        change the dropdown contents (add/update/delete/claim/allocate/release/
        sync, or an UPDATE_CONFIG that repoints NetBox)."""
        # Clear the cache if it has anything.
        if self._picklist_cache:
            self._picklist_cache.clear()

    def _list_invalidate(self):
        """Drop every cached list read (after a user write or a config change)."""
        self.__dict__.setdefault("_list_cache", {}).clear()

    async def _run_list(self, key: str, fn, *args, **kwargs):
        """TTL-cached, single-flight read of a big NetBox list. Errors are
        never cached."""
        cache = self.__dict__.setdefault("_list_cache", {})
        inflight = self.__dict__.setdefault("_list_inflight", {})
        ttl = self.__dict__.get("_list_ttl", 300.0)
        entry = cache.get(key)
        if entry and (time.time() - entry["ts"]) < ttl:
            return entry["value"]
        pending = inflight.get(key)
        if pending is not None:
            return await asyncio.shield(pending)
        fut = asyncio.get_running_loop().create_future()
        inflight[key] = fut
        try:
            value = await self._run_sync(fn, *args, **kwargs)
            if not (isinstance(value, dict) and value.get("status") == "ERROR"):
                cache[key] = {"ts": time.time(), "value": value}
            fut.set_result(value)
            return value
        except BaseException as e:
            fut.set_exception(e)
            fut.exception()  # mark retrieved when nobody else awaited it
            raise
        finally:
            inflight.pop(key, None)

    async def _run_picklist(self, key: str, fn, *args, **kwargs):
        """TTL-gated read for picklist commands. ``key`` is a stable string
        encoding the command + its filter args so filtered reads (e.g.
        NETBOX_GET_RACKS?site=X) cache separately. Returns a deep-enough copy
        of the cached result (the engine returns plain dicts/lists, so a
        shallow copy is fine — callers don't mutate)."""
        # Return the cached value while it is fresh.
        import time as _time
        entry = self._picklist_cache.get(key)
        if entry and (_time.time() - entry["ts"]) < self._picklist_ttl:
            return entry["value"]
        # Otherwise fetch, cache and return it. Errors are not cached, so a
        # NetBox hiccup doesn't leave every picklist empty for the full TTL.
        value = await self._run_sync(fn, *args, **kwargs)
        if not (isinstance(value, dict) and value.get("status") == "ERROR"):
            self._picklist_cache[key] = {"ts": _time.time(), "value": value}
        return value

    # Commands that change NetBox state and so could stale a cached picklist.
    _PICKLIST_MUTATIONS = frozenset({
        "NETBOX_ADD_RACK", "NETBOX_UPDATE_RACK", "NETBOX_DELETE_RACK",
        "NETBOX_ADD_DEVICE", "NETBOX_CLAIM_DEVICE", "NETBOX_DELETE_DEVICE",
        "NETBOX_SET_DEVICE_TENANT",
        "NETBOX_UPDATE_DEVICE", "NETBOX_ALLOCATE_PREFIX", "NETBOX_CLAIM_PREFIX",
        "NETBOX_UPDATE_PREFIX", "NETBOX_DELETE_PREFIX", "NETBOX_ALLOCATE_IP",
        "NETBOX_RELEASE_IP", "NETBOX_UPDATE_IP", "NETBOX_UPDATE_IP_ADDR",
        "NETBOX_DOC_VM", "NETBOX_SYNC_DHCP", "NETBOX_SYNC_VMS",
        "NETBOX_SYNC_DEVICES", "NETBOX_SYNC_NW_DEVICE", "NETBOX_SYNC_NW_DEVICE_OWNED",
        "NETBOX_SYNC_ACCESS_TRACKER",
        "NETBOX_STALENESS_SWEEP", "NETBOX_PROVISION_CUSTOM_FIELDS",
        "NETBOX_DEDUPE_DEVICES", "NETBOX_AUTORACK_SWEEP", "NETBOX_MERGE_STUB",
        "NETBOX_MIGRATE_TENANT", "NETBOX_SEED_CATALOG",
        "NETBOX_IMPORT_RACK_DETECT", "NETBOX_IMPORT_RACK_COMMIT",
        "NETBOX_SYNC_CABLE", "NETBOX_SYNC_LLDP", "NETBOX_NORMALIZE_DEVICE_NAMES",
        "NETBOX_REPLACE_RESERVATION_MAC",
    })

    # Writes the hub/nw/cppm feeders make continuously; they must not flush the
    # list cache (user edits and config changes still do).
    _BACKGROUND_MUTATIONS = frozenset({
        "NETBOX_SYNC_DEVICES", "NETBOX_SYNC_NW_DEVICE", "NETBOX_SYNC_NW_DEVICE_OWNED",
        "NETBOX_SYNC_VMS",
        "NETBOX_SYNC_DHCP", "NETBOX_SYNC_ACCESS_TRACKER", "NETBOX_STALENESS_SWEEP",
        "NETBOX_AUTORACK_SWEEP", "NETBOX_SYNC_CABLE", "NETBOX_SYNC_LLDP",
        "NETBOX_NORMALIZE_DEVICE_NAMES", "NETBOX_RESERVE_STATIC_HOSTS",
    })
    # lm core caps these at half the spoke's command slots, so IPAM reads
    # (racks, prefixes, IPs) never queue behind a long sync or sweep.
    # SYNC_NW_DEVICE is left out: it only stores the device on disk and acks
    # at once (the flush loop writes NetBox), so queueing it behind slow
    # syncs just made the hub give up on it.
    BACKGROUND_COMMANDS = _BACKGROUND_MUTATIONS - {
        "NETBOX_SYNC_NW_DEVICE", "NETBOX_SYNC_NW_DEVICE_OWNED"}

    # ── Cert custodian ──────────────────────────────────────────────────────
    def _cert_fernet(self):
        """Fernet keyed off the spoke secret (stable per spoke). Encryption at
        rest for the cached private key; a secret rotation simply invalidates the
        cache (the spoke re-fetches/re-deploys), which is safe."""
        # Key derived from the spoke secret combined with spoke identity.
        from cryptography.fernet import Fernet
        secret = (
            getattr(self.control_plane, "secret", "")
            or getattr(self.control_plane, "hub_secret", "")
            or os.getenv("LM_SECRET", "")
            or os.getenv("SPOKE_SECRET", "")
        )
        if not secret:
            secret = f"{self.spoke_id}:{os.getenv('HOSTNAME', 'local')}"
        seed = f"{self.spoke_id}:{secret}".encode()
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(seed).digest()))

    def _persist_cert(self):
        """Persist encrypted TLS certificate material to disk storage."""
        try:
            # Encrypt the cert material.
            enc = self._cert_fernet().encrypt(json.dumps(self._cert_material).encode())
            # Make sure the directory exists.
            d = os.path.dirname(self._cert_store)
            if d and not os.path.exists(d):
                os.makedirs(d, mode=0o700, exist_ok=True)
            # Write to a temp file with 0600 and swap it in.
            tmp = self._cert_store + ".tmp"
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(enc)
            os.replace(tmp, self._cert_store)
            return True
        except Exception as e:  # noqa: BLE001 - best-effort persist
            # Persist failed.
            logger.warning("[cert] custodian persist failed: %s", e)
            return False

    def _load_persisted_cert(self):
        """Load and decrypt stored TLS certificate material from disk."""
        try:
            # Decrypt and load the stored cert, if any.
            if os.path.exists(self._cert_store):
                with open(self._cert_store, "rb") as f:
                    self._cert_material = json.loads(
                        self._cert_fernet().decrypt(f.read()).decode())
                logger.info("[cert] custodian: restored cached cert for %s",
                            (self._cert_material or {}).get("domain"))
        except Exception as e:  # noqa: BLE001 - corrupt/rotated key → cold
            # Missing or unreadable: start empty.
            logger.debug("[cert] custodian cache load skipped: %s", e)
            self._cert_material = None

    async def _deploy_cert_to_agent(self, agent_id, fullchain, privkey, domain):
        """Drive the dumb Agent to install a cert: WRITE_FILE crt + key to 0600
        temps, then RUN_COMMAND the role-provisioned helper (which swaps the live
        nginx cert + reloads). The Agent runs; the spoke holds the sequence."""
        # Only a control plane that hosts agents can deploy.
        cp = self.control_plane
        if cp is None or not hasattr(cp, "send_to_agent"):
            return {"status": "ERROR", "message": "spoke is not an agent host"}
        # An approved channel alone is not an instance/host association.
        if (self._cert_update_pending or agent_id != self.cert_agent_id
                or agent_id not in getattr(cp, "connected_agents", {})):
            return {"status": "ERROR", "message": "certificate agent is not associated and connected"}
        # Unique temp paths on the agent.
        ts = uuid.uuid4().hex
        crt_tmp, key_tmp = f"/tmp/lm-netbox-{ts}.crt.pem", f"/tmp/lm-netbox-{ts}.key.pem"
        try:
            # Write the cert and key, then run the install helper.
            for path, content in ((crt_tmp, fullchain), (key_tmp, privkey)):
                if self._cert_update_pending or agent_id != self.cert_agent_id:
                    return {"status": "ERROR", "message": "certificate association changed"}
                reply = await cp.send_to_agent(
                    "WRITE_FILE", {"path": path, "content": content, "mode": 0o600},
                    agent_id=agent_id, timeout=20.0)
                result = reply.get("result") if isinstance(reply, dict) else None
                if (not isinstance(reply, dict) or reply.get("status") != "SUCCESS"
                        or not isinstance(result, dict) or result.get("ok") is not True):
                    return {"status": "ERROR",
                            "message": "certificate WRITE_FILE was not acknowledged; check/update the device agent"}
            if self._cert_update_pending or agent_id != self.cert_agent_id:
                return {"status": "ERROR", "message": "certificate association changed"}
            cmd = f"sudo -n {_NETBOX_INSTALL_CERT_HELPER} {crt_tmp} {key_tmp}"
            res = await cp.send_to_agent("RUN_COMMAND", {"command": cmd, "allow_shell": True,
                                                         "timeout": 30}, agent_id=agent_id, timeout=40.0)
        except Exception as e:  # noqa: BLE001
            # Deploy failed.
            return {"status": "ERROR", "message": f"deploy to agent {agent_id}: {e}"}
        finally:
            # Always remove the temp files on the agent.
            try:
                await cp.send_to_agent("RUN_COMMAND",
                                       {"command": f"rm -f {crt_tmp} {key_tmp}",
                                        "allow_shell": True, "timeout": 10},
                                       agent_id=agent_id, timeout=15.0)
            except Exception:  # noqa: BLE001 - cleanup best-effort
                pass
        # Read the helper's result.
        res = res if isinstance(res, dict) else {}
        runner = res.get("result")
        if not isinstance(runner, dict):
            return {"status": "ERROR", "message": "invalid certificate helper reply; check/update the device agent"}
        out, err = runner.get("stdout") or "", runner.get("stderr") or ""
        if not isinstance(out, str) or not isinstance(err, str):
            return {"status": "ERROR", "message": "invalid certificate helper output"}
        out = out.strip()
        # Helper reported OK.
        if (res.get("status") == "SUCCESS" and runner.get("rc") == 0
                and (out == "OK" or out.startswith("OK "))):
            logger.info("[cert] %s → netbox agent %s: installed — %s",
                        domain, agent_id, out[2:].strip() or out)
            return {"status": "SUCCESS", "message": out[2:].strip() or "installed on netbox"}
        # Anything else is a failure.
        msg = (err or out or (res or {}).get("message")
               or "cert helper failed on agent")
        logger.warning("[cert] %s → netbox agent %s: FAILED — %s", domain, agent_id, msg)
        return {"status": "ERROR", "message": msg}

    async def deploy_cached_cert_to_agent(self, agent_id):
        """Deploy the currently-cached cert to a newly-connected agent (called from
        NetboxControlPlane._on_agent_registered)."""
        async with self._cert_lock:
            # Snapshot custody only after earlier installs finish.
            c = self._cert_material
            if not c:
                return {"status": "DEFERRED", "message": "no certificate cached"}
            logger.info("[cert] deploying cached cert (%s) to newly-connected agent %s",
                        c.get("domain"), agent_id)
            return await self._deploy_cert_to_agent(agent_id, c.get("fullchain", ""),
                                                   c.get("privkey", ""), c.get("domain", ""))

    def schedule_cached_cert_to_agent(self, agent_id):
        """Replay after registration returns so the listener can consume RPC replies."""
        # Never hand certificate material to an unrelated authenticated host.
        if self._cert_update_pending or agent_id != self.cert_agent_id:
            return
        tasks = self._cert_replay_tasks
        if agent_id not in tasks or tasks[agent_id].done():
            tasks[agent_id] = asyncio.create_task(self._replay_cached_cert(agent_id))

    async def _replay_cached_cert(self, agent_id):
        """Consume and log replay failures without dropping the approved connection."""
        try:
            result = await self.deploy_cached_cert_to_agent(agent_id)
        except Exception:  # Never include an RPC exception's potentially sensitive payload.
            logger.error("[cert] cached certificate replay failed for agent %s", agent_id)
            return {"status": "ERROR", "message": "cached certificate replay failed"}
        log = logger.info if result["status"] == "SUCCESS" else logger.warning
        log("[cert] cached replay agent %s: %s", agent_id, result["status"])
        return result

    async def _handle_install_cert(self, data):
        """Serialize custody and installation with replay and association changes."""
        async with self._cert_lock:
            return await self._handle_install_cert_locked(data)

    async def _handle_install_cert_locked(self, data):
        """Validate, persist, then deliver only to the explicitly associated host."""
        # Read the cert material.
        domain = data.get("domain", "") or ""
        fullchain = data.get("fullchain", "") or ""
        privkey = data.get("privkey", "") or ""
        # Both parts must be present and look like PEM.
        if not fullchain or not privkey:
            return {"status": "ERROR", "message": "missing cert material"}
        if "BEGIN CERTIFICATE" not in fullchain or "PRIVATE KEY" not in privkey:
            return {"status": "ERROR", "message": "fullchain/privkey not PEM"}
        # Validate the pair in-process (throwaway ssl ctx via 0600 temps) before
        # it can reach any live host — same guard the hub uses.
        # Temp files are always removed afterwards.
        crt_tmp = key_tmp = None
        try:
            # Write the cert and key to temp files.
            with tempfile.NamedTemporaryFile("w", suffix=".crt.pem", delete=False) as cf:
                cf.write(fullchain); crt_tmp = cf.name
            with tempfile.NamedTemporaryFile("w", suffix=".key.pem", delete=False) as kf:
                kf.write(privkey); key_tmp = kf.name
            os.chmod(crt_tmp, 0o600); os.chmod(key_tmp, 0o600)
            # Load them into a throwaway TLS context to check they match.
            try:
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(crt_tmp, key_tmp)
            except Exception as e:
                # Invalid pair.
                return {"status": "ERROR", "message": f"cert validation failed: {e}"}
        finally:
            # Remove the temp files.
            for p in (crt_tmp, key_tmp):
                if p:
                    try: os.unlink(p)
                    except OSError: pass

        # Custody: persist (encrypted) so a restart / late-connecting agent gets it.
        # Cache and persist the cert.
        previous = self._cert_material
        self._cert_material = {"domain": domain, "fullchain": fullchain, "privkey": privkey}
        # A cancelled coroutine must not release the custody lock while its
        # background filesystem write is still using the shared temp file.
        persist = asyncio.create_task(asyncio.to_thread(self._persist_cert))
        try:
            persisted = await asyncio.shield(persist)
        except asyncio.CancelledError:
            persisted = await persist
            if not persisted:
                self._cert_material = previous
            raise
        if not persisted:
            self._cert_material = previous
            return {"status": "ERROR", "message": "certificate cache could not be persisted"}

        # Connected agents.
        cp = self.control_plane
        agents = ([self.cert_agent_id] if cp and self.cert_agent_id
                  and self.cert_agent_id in getattr(cp, "connected_agents", {}) else [])
        # None connected: hold the cert for a later connect, but report DEFERRED,
        # not SUCCESS. A SUCCESS here let the hub ledger mark the target done
        # forever while the NetBox host kept serving the old cert until it
        # expired (Nov 2026). DEFERRED keeps the hub retrying and shows the
        # operator the cert is not installed yet.
        if not agents:
            logger.warning("[cert] %s → netbox: cached but NOT installed (no "
                           "NetBox-host agent connected to this spoke)", domain)
            return {"status": "DEFERRED",
                    "message": "cert cached but not installed: no NetBox-host agent "
                               "is associated and connected to this spoke. Set cert_agent_id, enable the spoke's agent "
                               "listener and point the NetBox host's agent at it "
                               "(see DEPLOY-AGENT-CERT.md)"}
        # Deliver to the single, explicitly associated agent.
        results = [await self._deploy_cert_to_agent(a, fullchain, privkey, domain)
                   for a in agents]
        # Report success only when that host installed it.
        ok = sum(1 for r in results if r.get("status") == "SUCCESS")
        if ok:
            return {"status": "SUCCESS",
                    "message": f"deployed to {ok}/{len(agents)} NetBox-host agent(s)"}
        # All failed: return the first error.
        return {"status": "ERROR",
                "message": (results[0].get("message") if results else "deploy failed")}

    # The hub re-sends commands after a timeout, so identical copies stack up
    # behind NetBox's one-request-at-a-time limit and fill the command queue.
    # An identical command already running is joined instead of run again.
    # Reads are also reused for a few seconds; syncs/sweeps only while running.
    _SHARED_READS = frozenset({
        "NETBOX_GET_PREFIXES", "NETBOX_GET_IPS", "NETBOX_GET_DEVICES",
        "NETBOX_GET_RACKS", "NETBOX_GET_TENANTS", "NETBOX_GET_TENANT_GROUPS",
        "NETBOX_LIST_STUBS", "NETBOX_COUNT"})
    _SHARED_RUNS = frozenset({
        "NETBOX_SYNC_DEVICES", "NETBOX_SYNC_NW_DEVICE", "NETBOX_AUTORACK_SWEEP",
        "NETBOX_STALENESS_SWEEP", "NETBOX_RESERVE_STATIC_HOSTS",
        "NETBOX_REPLACE_RESERVATION_MAC"})
    _READ_REUSE_S = 10.0

    async def handle_command(self, command_type: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Run a command, joining an identical one already running (see above)."""
        normalized = str(command_type or "").upper()
        if normalized == "NETBOX_GET_DEVICES" and data.get("include_tenant") is True:
            return await self._handle_command(command_type, data)
        cache = self.__dict__.setdefault("_shared", {})

        def forget_finished():
            for k in [k for k, (f, _) in cache.items() if f.done()]:
                cache.pop(k, None)
        writes = normalized not in self._SHARED_READS and not normalized.startswith(
            ("NETBOX_GET_", "NETBOX_LIST_", "GET_", "SPOKE_GET_"))
        if writes:
            # NetBox may change: drop reads that finished before or during it.
            forget_finished()
        if normalized not in self._SHARED_READS and normalized not in self._SHARED_RUNS:
            try:
                return await self._handle_command(command_type, data)
            finally:
                if writes:
                    forget_finished()
        key = (normalized, json.dumps(data or {}, sort_keys=True, default=str))
        hit = cache.get(key)
        if hit is not None:
            fut, at = hit
            if not fut.done() or time.monotonic() - at < self._READ_REUSE_S:
                logger.info("NetBox command: %s joined an identical request", normalized)
                return await asyncio.shield(fut)
        fut = asyncio.get_running_loop().create_future()
        cache[key] = (fut, time.monotonic())
        try:
            res = await self._handle_command(command_type, data)
        except BaseException as e:
            if (cache.get(key) or (None,))[0] is fut:
                cache.pop(key, None)
            if isinstance(e, asyncio.CancelledError):
                fut.cancel()
            else:
                fut.set_exception(e)
                fut.exception()  # mark retrieved
            raise
        fut.set_result(res)
        if writes:
            forget_finished()
        if (cache.get(key) or (None,))[0] is fut:
            ok = isinstance(res, dict) and str(res.get("status", "")).upper() == "SUCCESS"
            if ok and normalized in self._SHARED_READS:
                cache[key] = (fut, time.monotonic())
            else:
                cache.pop(key, None)
        return res

    async def _handle_command(self, command_type: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatch incoming NetBox DCIM/IPAM commands to corresponding engine methods."""
        # Normalise and log the command name.
        normalized = command_type.upper()
        logger.info(f"NetBox command: {normalized}")
        # Background feeds are paced so they can't overrun NetBox.
        _IN_BACKGROUND_COMMAND.set(normalized in self._BACKGROUND_MUTATIONS)

        # A mutation could change the dropdown contents a picklist feeds — drop
        # the cache up front so the next read sees fresh data. (UPDATE_CONFIG
        # invalidates itself below.)
        if normalized in self._PICKLIST_MUTATIONS:
            self._picklist_invalidate()
            if normalized not in self._BACKGROUND_MUTATIONS:
                self._list_invalidate()

        # Spoke version.
        if normalized == "GET_VERSION":
            return {"status": "SUCCESS", "version": self.get_version()}

        # Config push: repoint NetBox and/or Kea.
        if normalized == "UPDATE_CONFIG":
            # A blank value explicitly disables delivery; omitted values preserve it.
            if "cert_agent_id" in data:
                agent_id = str(data["cert_agent_id"] or "").strip()
                if agent_id and not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", agent_id):
                    return {"status": "ERROR", "message": "invalid cert_agent_id"}
                async with self._cert_association_lock:
                    changed = agent_id != self.cert_agent_id
                    if changed:
                        # Prevent fresh replay and interrupt the old replay before
                        # waiting for any concurrent install to leave custody.
                        self._cert_update_pending = True
                    try:
                        if changed:
                            tasks = [t for t in self._cert_replay_tasks.values() if not t.done()]
                            for task in tasks:
                                task.cancel()
                            if tasks:
                                await asyncio.gather(*tasks, return_exceptions=True)
                        async with self._cert_lock:
                            persist = asyncio.create_task(asyncio.to_thread(
                                self._persist_env, "NETBOX_CERT_AGENT_ID", agent_id))
                            try:
                                persisted = await asyncio.shield(persist)
                            except asyncio.CancelledError:
                                # Keep memory and disk consistent before unlocking.
                                if await persist:
                                    self.cert_agent_id = agent_id
                                raise
                            if not persisted:
                                return {"status": "ERROR", "message": "could not persist certificate agent association"}
                            self.cert_agent_id = agent_id
                    finally:
                        self._cert_update_pending = False
                    if agent_id in getattr(self.control_plane, "connected_agents", {}):
                        self.schedule_cached_cert_to_agent(agent_id)
            # New URL and token, if sent.
            url = data.get("netbox_url") or data.get("url")
            token = data.get("api_token")
            # TLS-verify toggle — reconnect when it (or url/token) changes so the
            # new http_session picks up verify on/off immediately.
            verify_ssl = None
            if "netbox_verify_ssl" in data:
                verify_ssl = _as_bool(data.get("netbox_verify_ssl"), default=self.engine.verify_ssl)
            # Reconnect when anything changed, then self-heal custom fields and persist.
            if url or token or verify_ssl is not None:
                self.engine.reconnect(
                    url or self.engine.url,
                    token or self.engine.token,
                    verify_ssl=verify_ssl,
                )
                # Offload to a thread: _ensure_custom_fields does sync pynetbox
                # I/O (list + per-field GET + save) that can block for seconds
                # when NetBox is slow/down. This spoke shares the lm-svcs agent's
                # event loop with the dns/dhcp sub-spokes; a blocking call here
                # stalls the whole shared loop and surfaces as simultaneous
                # Request Timeouts from lm-svcs/lm-svcs-dhcp/lm-svcs-dns (the
                # shared-loop stall). _run_sync runs it in the executor.
                await self._run_sync(self.engine._ensure_custom_fields)
                # Save the changed values to .env.
                if token:
                    self._persist_env("NETBOX_API_TOKEN", token)
                if url:
                    self._persist_env("NETBOX_URL", url)
                if verify_ssl is not None:
                    self._persist_env("NETBOX_VERIFY_SSL", "1" if verify_ssl else "0")
            # Repoint Kea.
            if data.get("kea_ctrl_url"):
                if data["kea_ctrl_url"] != self.kea_url:
                    # Repointed Kea — the pushed-scope state belongs to the old
                    # server; forget it so the next tick full-syncs the new one.
                    self._kea_synced.clear()
                self.kea_url = data["kea_ctrl_url"]
            # Merge the rest of the config.
            self.config.update(data)
            # Repointing NetBox (or KEA) makes any cached picklist data stale.
            self._picklist_invalidate()
            self._list_invalidate()
            return {"status": "SUCCESS", "message": "NetBox config updated"}

        # Self-update: git pull, then restart the service.
        if normalized == "SPOKE_UPDATE":
            # Any failure becomes an ERROR result.
            try:
                import subprocess
                result = subprocess.run(
                    ["git", "pull", "--rebase", "--autostash"],
                    capture_output=True, text=True, cwd=os.getcwd()
                )
                # Pulled: restart and report.
                if result.returncode == 0:
                    subprocess.Popen(["sudo", "systemctl", "restart", "lm-netbox"])
                    return {"status": "SUCCESS", "message": result.stdout.strip()}
                # Pull failed.
                return {"status": "ERROR", "message": result.stderr.strip()}
            except Exception as e:
                # Could not run git.
                return {"status": "ERROR", "message": str(e)}

        # NetBox health check.
        if normalized == "NETBOX_HEALTH":
            return await self._run_sync(self.engine.get_system_health)

        # Site picklist (cached).
        if normalized == "NETBOX_GET_SITES":
            return await self._run_picklist("GET_SITES", self.engine.get_sites)

        # Rack picklist (cached per filter).
        if normalized == "NETBOX_GET_RACKS":
            return await self._run_list(
                f"GET_RACKS|site={data.get('site')}|tenant={data.get('tenant')}"
                f"|tgroup={data.get('tenant_group')}",
                self.engine.get_racks,
                site=data.get("site"), tenant=data.get("tenant"),
                tenant_group=data.get("tenant_group"))

        # Add a rack.
        if normalized == "NETBOX_ADD_RACK":
            return await self._run_sync(
                self.engine.add_rack,
                name=data.get("name", ""),
                site_slug=data.get("site", ""),
                u_height=int(data.get("u_height", 42)),
                facility_id=data.get("facility_id"),
                tenant_slug=data.get("tenant"),
            )

        # Update a rack.
        if normalized == "NETBOX_UPDATE_RACK":
            return await self._run_sync(
                self.engine.update_rack,
                int(data.get("rack_id", 0)),
                name=data.get("name"),
                u_height=int(data["u_height"]) if data.get("u_height") not in (None, "") else None,
                facility_id=data.get("facility_id"),
                tenant_slug=data.get("tenant"),
            )

        # Delete a rack.
        if normalized == "NETBOX_DELETE_RACK":
            return await self._run_sync(self.engine.delete_rack, int(data.get("rack_id", 0)))

        # List devices.
        if normalized == "NETBOX_GET_DEVICES":
            include_tenant = data.get("include_tenant", False)
            if not isinstance(include_tenant, bool):
                return {"status": "ERROR", "message": "include_tenant must be a boolean"}
            if include_tenant:
                return await self._run_sync(
                    self.engine.get_devices, site=data.get("site"), rack=data.get("rack"),
                    tenant=data.get("tenant"), tenant_group=data.get("tenant_group"),
                    include_tenant=True)
            return await self._run_list(
                f"GET_DEVICES|{data.get('site')}|{data.get('rack')}|{data.get('tenant')}"
                f"|{data.get('tenant_group')}",
                self.engine.get_devices, site=data.get("site"),
                rack=data.get("rack"), tenant=data.get("tenant"),
                tenant_group=data.get("tenant_group"))

        if normalized == "NETBOX_SET_DEVICE_TENANT":
            if "expected_tenant_id" not in data:
                return {"status": "ERROR", "code": "invalid_input",
                        "message": "expected_tenant_id is required"}
            try:
                return await self._run_sync(
                    self.engine.set_device_tenant, data.get("device_id"),
                    data["expected_tenant_id"], data.get("target_tenant_id"),
                    data.get("mode"))
            finally:
                self._list_invalidate()

        # List cables.
        if normalized == "NETBOX_GET_CABLES":
            return await self._run_sync(self.engine.get_cables, site=data.get("site"))

        # Create or update one cable.
        if normalized == "NETBOX_SYNC_CABLE":
            return await self._run_sync(
                self.engine.sync_cable,
                a_device=data.get("a_device", ""),
                a_port=data.get("a_port", ""),
                b_device=data.get("b_device", ""),
                b_port=data.get("b_port", ""),
                status=data.get("status", "connected"),
            )

        # Sync LLDP links to cables, then normalise device names.
        if normalized == "NETBOX_SYNC_LLDP":
            # The hub's merged topology links (LLDP-confirmed, both ports
            # known) -> NetBox cables; unknown ends are created as discovered
            # devices. Then upper-case any legacy lower-case device names.
            res = await self._run_sync(
                self.engine.sync_lldp_links,
                links=list(data.get("links") or []),
                tenant_slug=data.get("tenant_slug", ""),
                create_missing=bool(data.get("create_missing", True)),
            )
            # Optionally upper-case device names afterwards.
            if data.get("normalize_names", True) and isinstance(res, dict):
                norm = await self._run_sync(self.engine.normalize_device_names)
                res["names"] = norm.get("message") if isinstance(norm, dict) else norm
            return res

        # Upper-case device names.
        if normalized == "NETBOX_NORMALIZE_DEVICE_NAMES":
            return await self._run_sync(
                self.engine.normalize_device_names,
                tenant_slug=data.get("tenant_slug", ""))

        # Add a device to a rack.
        if normalized == "NETBOX_ADD_DEVICE":
            return await self._run_sync(
                self.engine.add_device_to_rack,
                name=data.get("name", ""),
                device_type_slug=data.get("device_type", ""),
                role_slug=data.get("role", ""),
                site_slug=data.get("site", ""),
                rack_name=data.get("rack", ""),
                rack_unit=int(data.get("rack_unit", 1)),
                face=data.get("face", "front"),
                status=data.get("status", "active"),
            )

        # Device form options (cached).
        if normalized == "NETBOX_GET_DEVICE_FORM_OPTIONS":
            return await self._run_picklist("GET_DEVICE_FORM_OPTIONS", self.engine.get_device_form_options)

        # Rack elevation view.
        if normalized == "NETBOX_GET_RACK_ELEVATION":
            # WebUI "View" rack-elevation button (IPAM → Racks). Read-only
            # render model (front+rear unit lists + 0U tray) — NOT a picklist
            # mutation. _run_sync offloads the 3 NetBox GETs (rack + 2 faces
            # + device list) to a thread.
            return await self._run_sync(self.engine.get_rack_elevation,
                                        int(data.get("rack_id", 0)))

        # Claim a device for a tenant.
        if normalized == "NETBOX_CLAIM_DEVICE":
            return await self._run_sync(
                self.engine.claim_device,
                name=data.get("name", ""),
                device_type_slug=data.get("device_type", ""),
                role_slug=data.get("role", ""),
                site_slug=data.get("site", ""),
                tenant_slug=data.get("tenant", ""),
                status=data.get("status", "active"),
                description=data.get("description", ""),
                ip_address=data.get("ip", ""),
                mac=data.get("mac", ""),
                dns_name=data.get("dns_name", ""),
            )

        # Delete a device.
        if normalized == "NETBOX_DELETE_DEVICE":
            return await self._run_sync(self.engine.delete_device, int(data.get("device_id", 0)))

        # Update a device.
        if normalized == "NETBOX_UPDATE_DEVICE":
            return await self._run_sync(
                self.engine.update_device,
                int(data.get("device_id", 0)),
                name=data.get("name"),
                status=data.get("status"),
                rack_name=data.get("rack"),
                rack_unit=int(data["rack_unit"]) if data.get("rack_unit") not in (None, "") else None,
            )

        # List prefixes.
        if normalized == "NETBOX_GET_PREFIXES":
            return await self._run_list(
                f"GET_PREFIXES|{data.get('site')}|{data.get('tenant')}|{data.get('tenant_group')}",
                self.engine.get_prefixes, site=data.get("site"),
                tenant=data.get("tenant"),
                tenant_group=data.get("tenant_group"))

        # Allocate a child prefix.
        if normalized == "NETBOX_ALLOCATE_PREFIX":
            return await self._run_sync(
                self.engine.allocate_prefix,
                parent_prefix=data.get("parent_prefix", ""),
                prefix_length=int(data.get("prefix_length", 24)),
                description=data.get("description", ""),
                site_slug=data.get("site"),
                status=data.get("status", "active"),
                requested_prefix=data.get("requested_prefix"),
                tenant_slug=data.get("tenant"),
                custom_fields=data.get("custom_fields"),
            )

        # Find free subnets near a reference.
        if normalized == "NETBOX_FIND_AVAILABLE_PREFIXES":
            # Size may be given as a mask or as a host count (smallest mask that
            # fits). prefix_length wins when both are supplied.
            prefix_length = data.get("prefix_length")
            # No mask given: derive it from the host count.
            if prefix_length in (None, ""):
                hosts = int(data.get("hosts", 0) or 0)
                prefix_length = self.engine._mask_for_hosts(hosts) if hosts else 24
            # Search.
            return await self._run_sync(
                self.engine.find_available_prefixes,
                near=data.get("near", ""),
                prefix_length=int(prefix_length),
                count=int(data.get("count", 20)),
                exact=data.get("exact"),
                rfc1918=bool(data.get("rfc1918", True)),
                tenant_slug=data.get("tenant"),
            )

        # Claim a free subnet for a tenant.
        if normalized == "NETBOX_CLAIM_PREFIX":
            return await self._run_sync(
                self.engine.claim_prefix,
                prefix=data.get("prefix", ""),
                tenant_slug=data.get("tenant"),
                description=data.get("description", ""),
                site_slug=data.get("site"),
                status=data.get("status", "active"),
                custom_fields=data.get("custom_fields"),
            )

        # Update a prefix.
        if normalized == "NETBOX_UPDATE_PREFIX":
            return await self._run_sync(
                self.engine.update_prefix,
                int(data.get("prefix_id", 0)),
                description=data.get("description"),
                status=data.get("status"),
                site_slug=data.get("site"),
                custom_fields=data.get("custom_fields"),
            )

        # Delete a prefix.
        if normalized == "NETBOX_DELETE_PREFIX":
            return await self._run_sync(self.engine.delete_prefix, int(data.get("prefix_id", 0)))

        # List IP addresses.
        if normalized == "NETBOX_GET_IPS":
            return await self._run_list(
                f"GET_IPS|{data.get('prefix')}|{data.get('device')}|{data.get('tenant')}"
                f"|{data.get('tenant_group')}",
                self.engine.get_ip_addresses,
                prefix=data.get("prefix"),
                device=data.get("device"),
                tenant=data.get("tenant"),
                tenant_group=data.get("tenant_group"),
            )

        # Allocate an IP from a prefix.
        if normalized == "NETBOX_ALLOCATE_IP":
            return await self._run_sync(
                self.engine.allocate_ip,
                prefix=data.get("prefix", ""),
                description=data.get("description", ""),
                dns_name=data.get("dns_name", ""),
                status=data.get("status", "active"),
                address=data.get("address"),
                tenant_slug=data.get("tenant_slug") or data.get("tenant"),
            )

        # Release (delete) an IP.
        if normalized == "NETBOX_RELEASE_IP":
            return await self._run_sync(self.engine.release_ip, int(data.get("ip_id", 0)))

        # Update an IP's attributes.
        if normalized == "NETBOX_UPDATE_IP_ADDR":
            return await self._run_sync(
                self.engine.update_ip_address,
                int(data.get("ip_id", 0)),
                dns_name=data.get("dns_name"),
                description=data.get("description"),
                status=data.get("status"),
                custom_fields=data.get("custom_fields"),
            )

        # Reserve statically addressed hosts in DHCP, or roll a pass back
        # (see netbox_static_reservations).
        if normalized == "NETBOX_RESERVE_STATIC_HOSTS":
            if "rollback" in data:
                res = await self._run_sync(netbox_static_reservations.roll_back,
                                           self.engine, data.get("rollback") or [])
            else:
                res = await self._run_sync(
                    netbox_static_reservations.reserve_static_hosts, self.engine, data,
                    self.__dict__.setdefault("_static_res_failed", {}), time.time())
            # A background command keeps the list cache; drop it after any
            # write (including a pass whose rollback failed) so the hub's
            # next IP read (the DHCP sync) sees NetBox as it is.
            if res.get("changes") or res.get("replaced") or res.get("rolled_back") \
                    or res.get("rollback_kept") or res.get("rollback_failed"):
                self._list_invalidate()
            return res

        # The "Use new MAC" button: move one reservation (and its interface
        # MAC) to the device's new MAC now (see netbox_static_reservations).
        if normalized == "NETBOX_REPLACE_RESERVATION_MAC":
            res = await self._run_sync(
                netbox_static_reservations.replace_reservation_mac, self.engine, data,
                self.__dict__.setdefault("_static_res_failed", {}), time.time())
            if res.get("replaced") or res.get("rolled_back") or res.get("rollback_kept") \
                    or res.get("rollback_failed"):
                self._list_invalidate()
            return res

        # Update a device's primary IP.
        if normalized == "NETBOX_UPDATE_IP":
            return await self._run_sync(self.engine.update_device_ip,
                                        data.get("device", ""), data.get("ip", ""))

        # Document a VM as a placeholder device.
        if normalized == "NETBOX_DOC_VM":
            return await self._run_sync(
                self.engine.create_vm_entry,
                data.get("name", ""), data.get("cluster", ""),
                data.get("vcpus", 2), data.get("ram", 4096),
            )

        # Device, prefix and IP counts for a tenant (the admin overview).
        if normalized == "NETBOX_COUNT":
            return await self._run_list(
                f"COUNT|{data.get('tenant')}|{data.get('tenant_group')}",
                self.engine.count_tenant_objects,
                tenant=data.get("tenant"), tenant_group=data.get("tenant_group"))

        # Tenant picklist (cached).
        if normalized == "NETBOX_GET_TENANTS":
            return await self._run_picklist("GET_TENANTS", self.engine.get_tenants)

        if normalized == "NETBOX_RESOLVE_TENANT":
            return await self._run_sync(self.engine.resolve_tenant_slug, data.get("slug"))

        # Tenant group picklist (cached).
        if normalized == "NETBOX_GET_TENANT_GROUPS":
            return await self._run_picklist("GET_TENANT_GROUPS",
                                            self.engine.get_tenant_groups)

        # Move assets from one tenant to another.
        if normalized == "NETBOX_MIGRATE_TENANT":
            return await self._run_sync(
                self.engine.migrate_tenant,
                source=data.get("source"),
                target=data.get("target"),
                delete_source=_as_bool(data.get("delete_source"), default=True),
                create_target=_as_bool(data.get("create_target"), default=False),
            )

        # Start the Kea DHCP sync loop.
        if normalized == "NETBOX_SYNC_DHCP":
            await self.start_kea_sync()
            return {"status": "SUCCESS", "message": "DHCP sync triggered"}

        # Hypervisor VM sync.
        if normalized == "NETBOX_SYNC_VMS":
            # Hypervisor → NetBox VM sync. The hub relays a tenant's Proxmox VM
            # set (pulled from the pxmx spoke) here for an authoritative replace
            # into NetBox virtualization records. Blocking pynetbox calls run
            # off the event loop via _run_sync, like every other engine method.
            # ``source_of_truth``: "external" (Proxmox owns VMs → overwrite) or
            # "netbox" (NetBox owns VMs → only-add-missing). Hub default config is
            # proxmox/external; the WebUI Source-of-Truth selector sets it.
            return await self._run_sync(
                self.engine.sync_vms,
                vms=data.get("vms", []),
                tenant_slug=data.get("tenant_slug", ""),
                replace=bool(data.get("replace", False)),
                source_of_truth=data.get("source_of_truth", "external"),
            )

        # Discovered device sync.
        if normalized == "NETBOX_SYNC_DEVICES":
            # Discovery-source → NetBox device sync. The hub relays a tenant's
            # discovered devices (OPNsense DHCP leases + ARP for the firewall
            # sync, or switch/gateway ARP for the nw sync, attributed to the
            # tenant by prefix) for an authoritative replace into NetBox DCIM
            # devices + IP records. ``source`` is the ownership tag stamped on
            # created devices + the replace-delete scope key (opnsense/fw/
            # firewall → legacy "opnsense"; else verbatim, e.g. nw's
            # "Network Devices" so nw replace-delete never touches firewall
            # records). ``defaults`` carries the role/device_type/site slugs.
            # ``source_of_truth``: "external" (discovery feed owns the device →
            # overwrite IP mac/dns_name + rename) or "netbox" (NetBox owns the
            # device → only-add-missing: refresh last_seen only).
            return await self._run_sync(
                self.engine.sync_devices,
                devices=data.get("devices", []),
                tenant_slug=data.get("tenant_slug", ""),
                replace=bool(data.get("replace", False)),
                defaults=data.get("defaults", {}),
                source=data.get("source", "opnsense"),
                source_of_truth=data.get("source_of_truth", "external"),
            )

        # Auto-rack: place/re-rack devices from their names. ``report`` only
        # returns the last sweep's conflicts / cannot-auto-rack list.
        if normalized == "NETBOX_LIST_STUBS":
            return await self._run_sync(self.engine.list_stub_devices)
        if normalized == "NETBOX_MERGE_STUB":
            return await self._run_sync(
                self.engine.merge_stub_device, data.get("stub_id"),
                str(data.get("nw_device_id") or ""), str(data.get("serial") or ""))

        if normalized == "NETBOX_AUTORACK_SWEEP":
            if data.get("report"):
                last = getattr(self.engine, "_autorack_last", None)
                if last is None:
                    # Nothing yet: answer at once and build the first report in the background.
                    asyncio.ensure_future(self._run_sync(self.engine.autorack_sweep, dry_run=True))
                    return {"status": "SUCCESS", "pending": True, "ts": None,
                            "conflicts": [], "cannot": []}
                return dict(last)
            return await self._run_sync(
                self.engine.autorack_sweep,
                tenant_slug=data.get("tenant", ""),
                dry_run=bool(data.get("dry_run")),
                online=data.get("online") or None)

        if normalized == "NETBOX_SYNC_NW_DEVICE_OWNED":
            auto_tenant_id = data.get("auto_tenant_id")
            if type(auto_tenant_id) is not int or auto_tenant_id < 0:
                return {"status": "ERROR", "code": "invalid_input",
                        "message": "auto_tenant_id must be a non-negative integer"}
            return await self._run_sync(
                self.engine.sync_nw_device, device=data.get("device", {}),
                interfaces=data.get("interfaces", []), tenant_slug=data.get("tenant_slug", ""),
                defaults=data.get("defaults", {}), source=data.get("source", "Network Devices"),
                auto_tenant_id=auto_tenant_id)

        # Single polled network device sync.
        if normalized == "NETBOX_SYNC_NW_DEVICE":
            # Network Devices POLL NOW inventory sync. The hub relays a single
            # polled switch/gateway (SNMP/CLI/REST) here for an upsert into a
            # NetBox dcim.device + its dcim.interfaces + per-interface IPs — the
            # device itself becomes the NetBox record (distinct from the
            # ARP-neighbor→endpoint NETBOX_SYNC_DEVICES flow). ``defaults`` carry
            # the role/device_type/site slugs required to create the device.
            # The inventory is held on disk and written to NetBox by the
            # scheduled _nw_flush_loop (only what changed); the hub gets an
            # immediate ack carrying the last known site/device_id. A caller
            # that needs the write now sets ``immediate``.
            key = device_key(data)
            changed = self._nw_store.submit(data)
            # Agent-hosted spokes are built without control_plane.py, so the
            # flush loop is started here on the first stored push (idempotent).
            await self.start_nw_flush()
            if data.get("immediate"):
                return await self._nw_apply(key, data)
            res = dict(self._nw_store.last_result(key))
            res.update(status="SUCCESS", queued=True, changed=changed)
            return res

        # ClearPass session sync.
        if normalized == "NETBOX_SYNC_ACCESS_TRACKER":
            # Realtime NAC→IPAM reverse sync. The hub relays a tenant's recent
            # ClearPass Access Tracker / session records (CPPM_GET_RECENT_SESSIONS,
            # attributed to the tenant by IP prefix containment) for an
            # only-add-missing push into NetBox DCIM: a device per MAC not already
            # present, with a NIC interface (native MAC) + framed IP + a cable to
            # a switch device's port interface. NetBox stays source of truth →
            # replace is always False. See lm core/src/realtime_ipam_nac_sync.py.
            # ``source_of_truth`` is accepted for parity (always only-add-missing
            # here; an "external" owner that would overwrite isn't exposed in v1).
            return await self._run_sync(
                self.engine.sync_access_tracker,
                sessions=data.get("sessions", []),
                tenant_slug=data.get("tenant_slug", ""),
                defaults=data.get("defaults", {}),
                source_of_truth=data.get("source_of_truth", "netbox"),
            )

        # Staleness sweep, followed by an automatic dedupe.
        if normalized == "NETBOX_STALENESS_SWEEP":
            # Cluster-wide staleness sweep: devices/VMs/IPs not seen for
            # ``stale_days`` → offline + decommissioned_at; offline + aged past
            # ``delete_days`` → deleted (IPs free automatically). The hub runs
            # this on a schedule + on-demand (StalenessSweepMixin). See
            # lm core/src/staleness_sweep.py. Defaults mirror the hub config
            # defaults so a sweep without explicit thresholds is safe.
            res = await self._run_sync(
                self.engine.staleness_sweep,
                stale_days=int(data.get("stale_days", 7)),
                delete_days=int(data.get("delete_days", 30)),
            )
            # Merge duplicate devices on the same schedule, so NetBox heals
            # itself without an operator running the dedupe by hand.
            # Merge duplicates as well.
            dd = await self._run_sync(self.engine.dedupe_devices, apply=True)
            logger.info("auto-dedupe: %s", dd.get("message"))
            # Fold dedupe results into the sweep result.
            if isinstance(res, dict):
                res["dedupe_merged"] = dd.get("merged", 0)
                res["errors"] = int(res.get("errors") or 0) + int(dd.get("errors") or 0)
                res["ownership_pending"] = sorted(set(res.get("ownership_pending") or [])
                                                  | set(dd.get("ownership_pending") or []))
                if dd.get("status") != "SUCCESS" and res.get("status") == "SUCCESS":
                    res["status"] = "PARTIAL"
                res["message"] = f"{res.get('message') or 'sweep complete'}; dedupe: {dd.get('message')}"
            return res

        # Read-only changelog churn summary for the hub health check.
        if normalized == "NETBOX_CHURN_REPORT":
            return await self._run_sync(self.engine.churn_report,
                                        window_s=int(data.get("window_s") or 1800))

        # Find or merge duplicate devices.
        if normalized == "NETBOX_DEDUPE_DEVICES":
            # Find (and, when apply=True, merge) duplicate devices that share a
            # serial or MAC — the pre-existing duplicates the unified sync ladder
            # can't retroactively fix. apply=False (default) is a DRY RUN that
            # reports the groups it would merge. Scope to one tenant via
            # tenant_slug. See lm hub Setup → Sync "Merge duplicates" control.
            return await self._run_sync(
                self.engine.dedupe_devices,
                tenant_slug=data.get("tenant_slug", ""),
                apply=bool(data.get("apply", False)),
            )

        # Global search.
        if normalized == "NETBOX_SEARCH":
            return await self._run_sync(self.engine.search,
                                        query=data.get("q", ""),
                                        tenant=data.get("tenant"),
                                        is_admin=bool(data.get("is_admin")))

        # Tenant VMID range.
        if normalized == "NETBOX_TENANT_VMID_RANGE":
            # LM hub VMID auto-allocation knob: read a tenant's
            # vmid_start/vmid_end custom-field range + the proxmox_vmid values
            # already in use on that tenant's VMs (inside the range), so the
            # hub can pick the next free VMID. No range set → vmid_start/end
            # None (caller falls back to Proxmox nextid).
            return await self._run_sync(self.engine.get_tenant_vmid_range,
                                        tenant_slug=data.get("tenant_slug", ""))

        # Provision custom fields (forced).
        if normalized == "NETBOX_PROVISION_CUSTOM_FIELDS":
            # WebUI "Apply schema changes" button (Setup/IPAM → edit/add a
            # NetBox instance). force=True re-runs the full idempotent
            # verify/attach pass over CUSTOM_FIELDS_SPEC so an existing install
            # can pick up newly-added fields without a reinstall, and re-running
            # it never errors when the fields are already present. Returns the
            # engine's report dict (status/total/present/created/attached/...).
            return await self._run_sync(self.engine._ensure_custom_fields,
                                        force=True)

        # Seed the device-type catalog.
        if normalized == "NETBOX_SEED_CATALOG":
            # WebUI "Seed catalog" button (Setup → Module Management). Loads the
            # bundled Aruba/HPE/Juniper device-type catalog and idempotently
            # upserts manufacturers + device types + interface/console/power
            # templates (re-runs add missing templates, never delete/re-type).
            # Long-running (45+ device types × templates) → no per-call timeout
            # clamp; _run_sync offloads the blocking pynetbox calls to a thread.
            return await self._run_sync(self.engine.seed_catalog)

        # Rack import, step 1: detect sheets.
        if normalized == "NETBOX_IMPORT_RACK_DETECT":
            # WebUI "Import .xlsx" step 1: the hub saved the uploaded workbook
            # to a scratch dir and sent a token-gated download_url. Fetch it,
            # parse with openpyxl, and auto-detect rack sheets + guess column
            # maps (both one-rack-per-sheet and multi-rack summary shapes).
            # Pure parse — no NetBox writes — so this arm is NOT a picklist
            # mutation (the COMMIT arm below is). _run_sync offloads openpyxl.
            def _detect():
                """Download Excel workbook and detect rack layout sheets."""
                # Download and parse the workbook.
                raw = self._fetch_upload_bytes(
                    data.get("download_url", ""), data.get("token", ""))
                wb = load_workbook_from_bytes(raw)
                # Detected rack sheets.
                return {"status": "SUCCESS", "racks": detect_rack_sheets(wb)}
            # Run it off the event loop.
            return await self._run_sync(_detect)

        # Rack import, step 2: commit selected sheets.
        if normalized == "NETBOX_IMPORT_RACK_COMMIT":
            # Step 2: re-fetch the workbook, re-parse the SELECTED sheets with
            # the user's column maps (full device rows — the detect step only
            # returned previews), then create/update racks + devices + mgmt
            # iface/IP via engine.import_rack_layout. Idempotent; per-device
            # errors are isolated. ``sheets`` = [{sheet, rack_name, site_slug,
            # u_height, tenant_slug, shape, column_map, default_role_slug,
            # default_status}]; ``dry_run`` resolves but skips every create.
            # Selected sheets and dry-run flag.
            sheets = data.get("sheets") or []
            dry_run = bool(data.get("dry_run"))

            def _commit():
                """Parse mapped sheets and commit rack/device layouts to NetBox."""
                # Download and parse the workbook.
                raw = self._fetch_upload_bytes(
                    data.get("download_url", ""), data.get("token", ""))
                wb = load_workbook_from_bytes(raw)
                # Worksheets by title.
                ws_by_title = {ws.title: ws for ws in wb.worksheets}
                selected = []
                # Parse each selected sheet with its shape and column map.
                for s in sheets:
                    shape = s.get("shape", "one-rack")
                    # Multi-rack summary block.
                    if shape == "summary":
                        parsed = parse_summary_block_by_name(wb, s.get("rack_name", ""))
                    else:
                        # One rack per sheet.
                        ws = ws_by_title.get(s.get("sheet", ""))
                        parsed = parse_one_rack_sheet(ws, s.get("column_map") or {}) if ws else None
                    # Skip sheets that parsed to nothing.
                    if not parsed:
                        continue
                    # Add the rack with its overrides.
                    selected.append({
                        "sheet": s.get("sheet"),
                        "rack_name": s.get("rack_name") or parsed.get("rack_name"),
                        "site_slug": s.get("site_slug"),
                        "u_height": s.get("u_height") or parsed.get("u_height") or 42,
                        "tenant_slug": s.get("tenant_slug"),
                        "default_role_slug": s.get("default_role_slug"),
                        "default_status": s.get("default_status"),
                        "devices": parsed.get("devices") or [],
                    })
                # Create or update the racks and devices.
                return self.engine.import_rack_layout(selected, dry_run=dry_run)
            # Run it off the event loop.
            return await self._run_sync(_commit)

        # Install a TLS cert on the NetBox host.
        if normalized == "INSTALL_CERT":
            # Cert custodian (tiered Hub→Spoke→Agent): the SPOKE holds ALL the
            # logic — validate the pair, persist it (Fernet-encrypted), and deploy
            # it to the hosted NetBox-host Agent(s) via WRITE_FILE + RUN_COMMAND
            # (the role-provisioned helper). The Agent is a dumb executor; there is
            # no hub bounce and no local install. A device that connects later gets
            # the cached cert automatically (_on_agent_registered → deploy).
            return await self._handle_install_cert(data)

        # System command that a stale core did not handle: ack success.
        if command_type in _SYSTEM_COMMANDS:
            # Stale /opt/lm/core: this system command should have been
            # intercepted by handle_system_command but wasn't (core predates
            # its handler). Don't WARN+ERROR (FAILED ack cascade); the next
            # SPOKE_UPDATE pulls current core. See _SYSTEM_COMMANDS above.
            logger.info("Stale-core fallthrough for system command %s "
                        "(handle_system_command returned None); update spoke "
                        "to clear.", command_type)
            return {"status": "SUCCESS",
                    "message": f"{command_type} not applied — spoke core stale, update needed"}
        # Unknown command.
        logger.warning(f"Unknown NetBox command: {command_type}")
        return {"status": "ERROR", "message": f"Unknown command: {command_type}"}

    async def get_status(self) -> Dict[str, Any]:
        """Return spoke status and NetBox API reachability health."""
        # get_system_health() issues a pynetbox HTTP round-trip; run it in a
        # thread so the spoke's asyncio loop stays free to heartbeats / inbound
        # commands while NetBox (or its DB) is slow to answer.
        health = await self._run_sync(self.engine.get_system_health)
        # Status with API health and Kea loop state.
        return {
            "spoke_id": self.spoke_id,
            "module": "netbox",
            "api_health": health,
            "connection": "CONNECTED" if health.get("status") == "SUCCESS" else "DISCONNECTED",
            "kea_sync": "ACTIVE" if self._sync_task and not self._sync_task.done() else "INACTIVE",
        }

    def get_version(self) -> str:
        """Read and return version string from VERSION file."""
        try:
            # VERSION file next to the source tree.
            vp = os.path.join(os.path.dirname(__file__), "../VERSION")
            with open(vp) as f:
                return f.read().strip()
        except Exception:
            # Unreadable: unknown.
            return "unknown"
