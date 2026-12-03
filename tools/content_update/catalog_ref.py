"""Compatibility name for the shared YKA BCFG parser."""

from pathlib import Path
import sys

library = str(Path(__file__).resolve().parent / "lib")
if library not in sys.path:
    sys.path.insert(0, library)

from yslzm_audit import catalog

sys.modules[__name__] = catalog
