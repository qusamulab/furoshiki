"""Build minimal, inert IPA-shaped ZIPs for tests."""

from __future__ import annotations

import io
import plistlib
import zipfile

APP = "Payload/Demo.app/"


def build_ipa(
    files: dict[str, bytes],
    *,
    executable: str | None = "Demo",
    plist: bytes | None = None,
    binary_plist: bool = True,
) -> bytes:
    """``files`` maps paths inside the bundle to content."""
    if plist is None:
        info = {"CFBundleIdentifier": "com.example.demo"}
        if executable:
            info["CFBundleExecutable"] = executable
        plist = plistlib.dumps(info, fmt=plistlib.FMT_BINARY if binary_plist else plistlib.FMT_XML)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in {"Info.plist": plist, **files}.items():
            zf.writestr(zipfile.ZipInfo(APP + name), data)
    return buf.getvalue()
