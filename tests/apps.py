"""Build tiny signed app files, so that no real app has to be stored here.

The signatures are not valid. droidcheck only reads which certificate a file carries.
"""

import io
import struct
import zipfile


def _packed(*items):
    return b"".join(struct.pack("<I", len(item)) + item for item in items)


def _der(tag, *content):
    body = b"".join(content)
    if len(body) < 128:
        return bytes([tag, len(body)]) + body
    return bytes([tag, 0x82]) + len(body).to_bytes(2, "big") + body


def certificate(name):
    """Something with the outer shape of a certificate."""
    return _der(0x30, name.encode() * 40)


def unsigned_app(extra=()):
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w") as archive:
        archive.writestr("classes.dex", b"x" * 5000)
        for name, data in extra:
            archive.writestr(name, data)
    return file.getvalue()


def app_v2(cert, scheme=0x7109871A):
    plain = unsigned_app()
    with zipfile.ZipFile(io.BytesIO(plain)) as archive:
        directory = archive.start_dir
    signed_data = _packed(b"digests", _packed(cert), b"")
    signer = _packed(signed_data, b"signatures", b"key")
    value = _packed(_packed(signer))
    pairs = b"".join(
        struct.pack("<QI", len(data) + 4, number) + data
        for number, data in ((0x42726577, b"padding"), (scheme, value))
    )
    size = struct.pack("<Q", len(pairs) + 24)
    block = size + pairs + size + b"APK Sig Block 42"
    end = bytearray(plain[directory:])
    at = end.rindex(b"PK\x05\x06") + 16
    end[at : at + 4] = struct.pack("<I", directory + len(block))
    return plain[:directory] + block + bytes(end)


def app_v1(cert):
    signed_data = _der(
        0x30, _der(2, b"\1"), _der(0x31), _der(0x30), _der(0xA0, cert), _der(0x31)
    )
    pkcs7 = _der(0x30, _der(6, b"\x2a"), _der(0xA0, signed_data))
    return unsigned_app([("META-INF/CERT.RSA", pkcs7)])
