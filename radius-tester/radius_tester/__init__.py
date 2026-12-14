"""RADIUS Protocol Tester & AAA Simulator.

A dependency-light toolkit for exercising RADIUS servers (FreeRADIUS, Cisco ISE,
Windows NPS, Aruba ClearPass, Okta RADIUS Agent) across authentication,
accounting, dynamic authorization, and security/stress scenarios.
"""

from .dictionary import DEFAULT as default_dictionary, Dictionary, load_freeradius_dictionary
from .packet import Packet, Attribute, hexdump
from .client import RadiusClient, Exchange
from .mockserver import MockRadiusServer
from .pcap import PcapWriter
from . import auth, crypto, scenarios

__version__ = "1.0.0"

__all__ = [
    "Packet", "Attribute", "hexdump", "RadiusClient", "Exchange",
    "MockRadiusServer", "PcapWriter", "Dictionary", "default_dictionary",
    "load_freeradius_dictionary", "auth", "crypto", "scenarios", "__version__",
]
