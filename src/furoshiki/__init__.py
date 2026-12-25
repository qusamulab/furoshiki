"""furoshiki: static packer / obfuscation detector for PE, ELF, Mach-O, APK and IPA files.

The tool only *reads* files. It never executes samples.
"""

from .analyzer import analyze_bytes, analyze_file
from .errors import UnsupportedFormatError
from .report import Finding, Region, Report

__all__ = ["analyze_bytes", "analyze_file", "Finding", "Region", "Report",
           "UnsupportedFormatError"]
__version__ = "0.1.0"
