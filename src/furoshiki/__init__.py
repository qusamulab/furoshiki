"""furoshiki: static packer / obfuscation detector for PE, ELF and APK files.

The tool only *reads* files. It never executes, loads or unpacks samples.
"""

from .analyzer import analyze_bytes, analyze_file
from .model import Finding, PEInfo, Report, Section

__all__ = ["analyze_bytes", "analyze_file", "Finding", "PEInfo", "Report", "Section"]
__version__ = "0.1.0"
