"""Knowledge base for VulnMiner."""

from vulnminer.knowledge.sinks import Sink, SinkDatabase
from vulnminer.knowledge.sources import Source, SourceDatabase
from vulnminer.knowledge.vuln_db import VulnDatabase, VulnEntry

__all__ = [
    "Sink",
    "SinkDatabase",
    "Source",
    "SourceDatabase",
    "VulnDatabase",
    "VulnEntry",
]
