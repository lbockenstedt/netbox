"""Single source of truth for the NetBox custom fields the Lab Manager syncs use.

This module is intentionally **pure data** — no heavy imports — so it can be
consumed by every provisioning path without dragging in pynetbox/Django:

  * ``netbox_engine._ensure_custom_fields`` imports ``CUSTOM_FIELDS_SPEC`` and
    provisions the fields over the NetBox REST API (spoke self-heal at startup
    + the on-demand "Apply schema changes" button in the WebUI IPAM screen).
  * ``install.sh`` reads this file two ways:
      - the Django ``manage.py shell`` block (full-app install on the NetBox
        host) ``exec``s it to get ``CUSTOM_FIELDS_SPEC``;
      - the REST-API block (spoke-only / external NetBox) imports it from the
        spoke venv.
    Both map the REST type string ("text"/"integer") to the right constant for
    their environment, so there is exactly ONE list driving fresh installs,
    updates, and the runtime button — no drift, no partial change.

Each entry is ``(name, type, label, content_type)`` where:

  * ``type``          — the NetBox REST custom-field type string ("text" or
                        "integer"); identical to the
                        ``extras.choices.CustomFieldTypeChoices`` value, so the
                        Django path maps "text"→TYPE_TEXT, "integer"→
                        TYPE_INTEGER.
  * ``content_type``  — ``"<app_label>.<model>"`` (e.g.
                        ``"virtualization.virtualmachine"``), resolvable both
                        via ``ContentType.objects.get(app_label=..., model=...)``
                        (Django) and as the REST ``content_types`` list entry.

A field name may appear on more than one content type (e.g. ``mac_address`` on
both ``ipam.ipaddress`` and ``dcim.device``) — each (name, content_type) pair
is its own provisioning row, so the same global field gets attached to every
object type it's needed on. Provisioning is idempotent (get-or-create + verify
the content_type is attached) and safe to re-run any number of times.
"""

# (name, type, label, content_type)
CUSTOM_FIELDS_SPEC = [
    # Proxmox/Hypervisor → IPAM VM sync (virtualization.virtualmachine)
    ("proxmox_unique_id", "text", "Proxmox unique id", "virtualization.virtualmachine"),
    ("proxmox_vmid", "text", "Proxmox VMID", "virtualization.virtualmachine"),
    ("proxmox_node", "text", "Proxmox node", "virtualization.virtualmachine"),
    ("proxmox_type", "text", "Proxmox type", "virtualization.virtualmachine"),
    ("proxmox_labels", "text", "Proxmox labels", "virtualization.virtualmachine"),
    # Firewall → IPAM device discovery sync (dcim.device)
    ("discovered_from", "text", "Discovered from", "dcim.device"),
    ("lm_auto_tenant_id", "integer", "LM automatic tenant id", "dcim.device"),
    # Free-form discovery attributes a feeder can attach to a device via the
    # per-record ``custom_fields`` map on NETBOX_SYNC_DEVICES (only names
    # provisioned here are written — see SyncMixin._device_cf_whitelist). Seeded
    # by TrueNAS discovery (product/version/health/pool-count); other modules
    # may populate the ones that apply. Add a row here to expose a new one.
    ("product", "text", "Product", "dcim.device"),
    ("version", "text", "Version", "dcim.device"),
    ("healthy", "text", "Healthy", "dcim.device"),
    ("pool_count", "text", "Pool count", "dcim.device"),
    # Network Devices (nw) POLL NOW inventory sync — links a NetBox dcim.device
    # to its nw fleet device id (match key for the polled switch/gateway upsert)
    # and marks dcim.interfaces the nw sync created (so replace-delete only ever
    # touches our interfaces, never manually-created ones).
    ("nw_device_id", "text", "NW device id", "dcim.device"),
    # Hardware-serial stitching: a server and its management controller (iLO/iDRAC)
    # are two records of one machine; each names the other here.
    ("linked_device", "text", "Linked device", "dcim.device"),
    ("nw_managed", "text", "NW managed", "dcim.interface"),
    # MAC-keyed matching shared by the NAC↔IPAM (ClearPass access tracker) and
    # firewall discovery syncs. Attached to both ipam.ipaddress and dcim.device.
    # NOTE: mac_address is identity data only (ARP/DHCP-lease/CPPM feeds fill
    # it on any device they see) — it must NOT be treated as "mint a Kea DHCP
    # reservation for this address". That is a separate, explicit opt-in: see
    # dhcp_reservation below. lm's dns_dhcp_sync.build_dhcp_payload keys off
    # dhcp_reservation, never off mac_address presence alone.
    ("mac_address", "text", "MAC address", "ipam.ipaddress"),
    ("mac_address", "text", "MAC address", "dcim.device"),
    # Explicit "make this a static Kea reservation" opt-in, separate from
    # mac_address (see note above) — a plain dynamic-lease device that nw/
    # firewall discovery stamps with mac_address for CPPM/DNS identity must
    # never silently turn into a DHCP reservation. Default false/unset.
    ("dhcp_reservation", "boolean", "DHCP reservation", "ipam.ipaddress"),
    # Per-device ClearPass role override (a ClearPass role named SSPLM-*),
    # picked in LM and pushed to the ClearPass endpoint as LM_Role. Empty = none.
    ("nac_role", "text", "NAC role override", "ipam.ipaddress"),
    # Access-tracker (NAC→IPAM reverse sync) + network-devices (nw) ARP/MAC-table
    # endpoint topology (dcim.device). switch_name is the source switch's name
    # (ClearPass nas_name / nw fleet device name); switch_ip its mgmt IP;
    # switch_port the port the endpoint MAC was last seen on. Together they
    # answer "where is this MAC?" — recorded on the endpoint device itself.
    ("switch_name", "text", "Switch name", "dcim.device"),
    ("switch_ip", "text", "Switch IP", "dcim.device"),
    ("switch_port", "text", "Switch port", "dcim.device"),
    # Staleness-sweep "last seen" clock on every sync-owned object type so the
    # sweep can age them uniformly (7d → offline, 30d → delete + free IPs).
    ("last_seen", "text", "Last seen", "dcim.device"),
    ("last_seen", "text", "Last seen", "virtualization.virtualmachine"),
    ("last_seen", "text", "Last seen", "ipam.ipaddress"),
    # Decommission clock: set when staleness_sweep flips an object offline.
    ("decommissioned_at", "text", "Decommissioned at", "dcim.device"),
    ("decommissioned_at", "text", "Decommissioned at", "virtualization.virtualmachine"),
    # Proxmox VMID auto-allocation range on tenancy.tenant (integer fields).
    ("vmid_start", "integer", "Proxmox VMID range start", "tenancy.tenant"),
    ("vmid_end", "integer", "Proxmox VMID range end", "tenancy.tenant"),
    # DHCP scope config on ipam.prefix (Lab Manager's DHCP/IPAM WebUI panel →
    # dns_dhcp_sync.build_dhcp_payload on the hub → kea_manager.build_subnet4
    # on the DHCP spoke, which turns these into Kea subnet4 option-data). This
    # is the missing half of a feature that was wired up end-to-end on the
    # hub/DHCP side without ever being added here — every prefix write that
    # touched these fields 400'd with "Custom field 'dhcp_enabled' does not
    # exist for this object type." until now.
    ("dhcp_enabled", "boolean", "DHCP enabled", "ipam.prefix"),
    ("gateway", "text", "Gateway", "ipam.prefix"),
    ("dns_servers", "text", "DNS servers (comma-separated)", "ipam.prefix"),
    ("search_domain", "text", "DNS search domain(s) (comma-separated)", "ipam.prefix"),
    ("domain_name", "text", "Domain name", "ipam.prefix"),
    ("ntp_servers", "text", "NTP servers (comma-separated)", "ipam.prefix"),
    ("tftp_server_name", "text", "TFTP server name", "ipam.prefix"),
    ("boot_file_name", "text", "Boot file name", "ipam.prefix"),
    ("netbios_name_servers", "text", "NetBIOS name servers (comma-separated)", "ipam.prefix"),
    ("broadcast_address", "text", "Broadcast address", "ipam.prefix"),
    ("lease_time", "integer", "DHCP lease time (seconds)", "ipam.prefix"),
    ("exclusion_ranges", "text", "DHCP exclusion ranges (comma-separated)", "ipam.prefix"),
]
# Site that holds devices no site-scoped prefix covers (no configured default
# site). A device whose management IP later falls in a prefix scoped to a site
# (Prefix → Scope → DCIM › Site, also editable in LM's Edit Subnet dialog) is
# moved out of it. Prefix site itself is NetBox's native scope (4.2+), so it
# needs no custom field.
FALLBACK_SITE_SLUG = "discovered"

# Reference objects LM expects to exist, provisioned by install.sh next to the
# custom fields (and created on demand at runtime as a safety net):
# (REST list path, lookup slug, POST body).
REFERENCE_OBJECTS_SPEC = [
    ("/api/dcim/sites/", FALLBACK_SITE_SLUG,
     {"name": "Discovered", "slug": FALLBACK_SITE_SLUG, "status": "active"}),
]
