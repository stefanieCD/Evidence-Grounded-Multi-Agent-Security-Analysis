"""Minimal cachetools 4.2.1 exports for Drain3; source classes are unchanged.

See LICENSE and third_party/drain3 for provenance.
"""
from .cache import Cache
from .lru import LRUCache

__version__ = "4.2.1"
__all__ = ("Cache", "LRUCache")
