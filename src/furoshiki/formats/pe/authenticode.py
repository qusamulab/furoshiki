"""Inspect embedded WIN_CERTIFICATE records. No trust or signature verification."""

import struct

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization.pkcs7 import load_der_pkcs7_certificates


def inspect(data: bytes, offset: int, size: int) -> dict:
    if not offset and not size:
        return {"status": "absent"}
    end = offset + size
    if not offset or size < 8 or size > 8 * 1024 * 1024 or end > len(data):
        return {"status": "invalid"}
    certificates = []
    records = 0
    try:
        while offset < end:
            length, _, kind = struct.unpack_from("<IHH", data, offset)
            if length < 8 or offset + length > end or records >= 32:
                return {"status": "invalid"}
            if kind == 2:
                for cert in load_der_pkcs7_certificates(data[offset + 8 : offset + length]):
                    if len(certificates) >= 64:
                        return {"status": "too many certificates"}
                    certificates.append(
                        {
                            "subject": cert.subject.rfc4514_string(),
                            "issuer": cert.issuer.rfc4514_string(),
                            "serial": hex(cert.serial_number),
                            "expires": cert.not_valid_after_utc.isoformat(),
                        }
                    )
            records += 1
            offset += (length + 7) & ~7
    except (ValueError, OverflowError, struct.error, UnsupportedAlgorithm):
        return {"status": "invalid"}
    return {
        "status": "present (unverified)" if certificates else "no certificates",
        "certificates": certificates,
    }
