import struct
from datetime import datetime, timedelta, timezone

import pefile
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from furoshiki import analyze_bytes
from furoshiki.formats.pe.authenticode import inspect

from helpers import PE_FIXTURES


def test_certificate_metadata_in_pe():
    key = ed25519.Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test Publisher")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, None)
    )
    der = pkcs7.serialize_certificates([cert], Encoding.DER)
    record = struct.pack("<IHH", len(der) + 8, 0x200, 2) + der
    record += bytes(-len(record) % 8)
    data = bytearray((PE_FIXTURES / "cli-64.exe").read_bytes())
    assert analyze_bytes(bytes(data)).details["authenticode"]["status"] == "absent"
    pe = pefile.PE(data=bytes(data), fast_load=True)
    offset = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset()
    struct.pack_into("<II", data, offset, len(data), len(record))
    result = analyze_bytes(bytes(data) + record).details["authenticode"]
    assert result["status"] == "present (unverified)"
    assert result["certificates"][0]["subject"] == "CN=Test Publisher"


def test_bad_certificate_bounds():
    assert inspect(b"invalid", 100, 20)["status"] == "invalid"
    assert inspect(bytes(16), 8, 8)["status"] == "invalid"
