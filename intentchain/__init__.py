"""Android Intent Chain & Deep-Link Collision Auditor.

Author: Priyanshu Kumar Thakur
"""
from .core import (App, Component, DeepLink, Finding, analyse, analyse_app,
                   find_collisions, load_manifest, parse_manifest,
                   scan_source_dir, scan_source_text, summary)

__version__ = "1.0.0"
__all__ = ["App", "Component", "DeepLink", "Finding", "analyse", "analyse_app",
           "find_collisions", "load_manifest", "parse_manifest",
           "scan_source_dir", "scan_source_text", "summary", "__version__"]
