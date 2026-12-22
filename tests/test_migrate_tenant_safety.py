"""Tenant migration must retain the source when its contents are unknown."""

from types import SimpleNamespace
from unittest.mock import Mock

from netbox_engine import NetboxEngine


def test_failed_device_listing_prevents_source_deletion():
    source = Mock(id=1, name="source")
    target = Mock(id=2, name="target")
    devices = Mock()
    devices.filter.side_effect = RuntimeError("listing unavailable")
    engine = NetboxEngine.__new__(NetboxEngine)
    engine.nb = SimpleNamespace(dcim=SimpleNamespace(devices=devices))
    engine._resolve_tenant = lambda ref: source if ref == "source" else target

    result = engine.migrate_tenant("source", "target")

    assert result["status"] == "PARTIAL"
    assert result["source_deleted"] is False
    assert "listing unavailable" in result["errors"]["dcim.devices"]
    source.delete.assert_not_called()
