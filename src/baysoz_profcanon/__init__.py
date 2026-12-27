"""Baysöz Labs <baysozlabs@proton.me> — offline pprof conformance and normalization oracle."""

from .cli import VERSION, main
from .model import ATTRIBUTION, PACKAGE_NAME

__version__ = VERSION
__all__ = ["ATTRIBUTION", "PACKAGE_NAME", "__version__", "main"]
