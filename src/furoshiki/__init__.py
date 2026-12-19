"""furoshiki: static packer / obfuscation detector for PE, ELF and APK files.

The tool only *reads* files. It never executes, loads or unpacks samples.
"""

from .analyzer import analyze_bytes, analyze_file
from .errors import UnsupportedFormatError
from .report import Finding, Region, Report

__all__ = ["analyze_bytes", "analyze_file", "Finding", "Region", "Report",
           "UnsupportedFormatError"]
__version__ = "0.1.0"
