"""Adapter discovery: built-in adapters plus the ``lynxgaze.adapters`` entry points."""

from __future__ import annotations

from importlib.metadata import entry_points

from lynxgaze.adapters.amass import AmassAdapter
from lynxgaze.adapters.base import Adapter
from lynxgaze.adapters.censys import CensysAdapter
from lynxgaze.adapters.dnsrecords import DnsRecordsAdapter
from lynxgaze.adapters.exiftool import ExifToolAdapter
from lynxgaze.adapters.holehe import HoleheAdapter
from lynxgaze.adapters.maigret import MaigretAdapter
from lynxgaze.adapters.phoneinfo import PhoneInfoAdapter
from lynxgaze.adapters.rdap import RdapAdapter
from lynxgaze.adapters.sherlock import SherlockAdapter
from lynxgaze.adapters.shodan import ShodanAdapter
from lynxgaze.adapters.theharvester import TheHarvesterAdapter
from lynxgaze.adapters.tineye import TinEyeAdapter
from lynxgaze.adapters.virustotal import VirusTotalAdapter
from lynxgaze.adapters.whatsmyname import WhatsMyNameAdapter
from lynxgaze.config import Settings
from lynxgaze.log import get_logger
from lynxgaze.sandbox import Sandbox

log = get_logger(__name__)

ENTRY_POINT_GROUP = "lynxgaze.adapters"
BUILTIN_ADAPTERS: tuple[type[Adapter], ...] = (
    SherlockAdapter,
    MaigretAdapter,
    WhatsMyNameAdapter,
    HoleheAdapter,
    PhoneInfoAdapter,
    AmassAdapter,
    TheHarvesterAdapter,
    DnsRecordsAdapter,
    RdapAdapter,
    ShodanAdapter,
    CensysAdapter,
    VirusTotalAdapter,
    TinEyeAdapter,
    ExifToolAdapter,
)


def discover_adapter_classes() -> dict[str, type[Adapter]]:
    classes: dict[str, type[Adapter]] = {cls.name: cls for cls in BUILTIN_ADAPTERS}
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        try:
            cls = ep.load()
        except Exception as exc:  # noqa: BLE001 - a broken plugin must not break the app
            log.warning("adapter.load_failed", entry_point=ep.name, error=str(exc))
            continue
        if not (isinstance(cls, type) and issubclass(cls, Adapter)):
            log.warning("adapter.not_an_adapter", entry_point=ep.name)
            continue
        if cls.name in classes and classes[cls.name] is not cls:
            log.warning("adapter.name_conflict", name=cls.name, entry_point=ep.name)
            continue
        classes[cls.name] = cls
    return classes


def load_adapters(settings: Settings, sandbox: Sandbox) -> dict[str, Adapter]:
    """Instantiate every known adapter with its settings (enabled or not)."""
    return {
        name: cls(settings.adapter(name), sandbox)
        for name, cls in sorted(discover_adapter_classes().items())
    }
