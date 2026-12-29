"""Read who signed an app file (.apk).

Every Android app is signed by its maker. Spyware can change its name for free, but a new
signing certificate breaks its updates, so makers tend to keep the old one. That makes the
certificate a better clue than the name.

An .apk is a zip file. Newer signatures (v2, v3) sit in a block just before the zip's table
of contents. The oldest kind (v1) is a file inside META-INF. Only small parts of the file
are read, so this also works on a file that is still on the phone.
"""

import hashlib
import struct
import zipfile

BLOCK_MAGIC = b"APK Sig Block 42"
SCHEMES = {0x7109871A, 0xF05368C0, 0x1B93AD61}  # v2, v3, v3.1
MAX_BLOCK = 32 * 1024 * 1024


class ApkError(Exception):
    """The file is not a signed app that can be read."""


def certificate_sha1s(file):
    """Return the SHA-1 fingerprint of each signer's certificate, in lower case.

    This reads which certificate the file carries. It does not verify the signature,
    because Android already did that when the app was installed.
    """
    try:
        with zipfile.ZipFile(file) as archive:
            certificates = _from_block(file, archive.start_dir) or _from_meta_inf(archive)
    except (zipfile.BadZipFile, struct.error, IndexError, ValueError, NotImplementedError) as error:
        raise ApkError(f"unreadable app file: {error}") from error
    if not certificates:
        raise ApkError("no signing certificate found")
    return sorted({hashlib.sha1(certificate).hexdigest() for certificate in certificates})


def _from_block(file, directory_start):
    if directory_start < 32:
        return []
    file.seek(directory_start - 24)
    footer = file.read(24)
    if footer[8:] != BLOCK_MAGIC:
        return []
    size = struct.unpack("<Q", footer[:8])[0]
    if not 24 <= size <= min(MAX_BLOCK, directory_start - 8):
        raise ValueError("bad signing block size")
    file.seek(directory_start - size)
    block = file.read(size - 24)

    certificates = []
    position = 0
    while position < len(block):
        length, scheme = struct.unpack_from("<QI", block, position)
        if length < 4 or position + 8 + length > len(block):
            raise ValueError("bad entry in the signing block")
        if scheme in SCHEMES:
            value = block[position + 12 : position + 8 + length]
            for signer in _items(_items(value)[0]):
                signed_data = _items(signer, limit=1)[0]
                certificate_list = _items(signed_data, limit=2)[1]
                certificates.append(_items(certificate_list, limit=1)[0])
        position += 8 + length
    return certificates


def _items(data, limit=None):
    """Split a run of values that each start with their own length."""
    items, position = [], 0
    while position < len(data) and (limit is None or len(items) < limit):
        length = struct.unpack_from("<I", data, position)[0]
        end = position + 4 + length
        if end > len(data):
            raise ValueError("a value is longer than its container")
        items.append(data[position + 4 : end])
        position = end
    return items


def _from_meta_inf(archive):
    certificates = []
    for info in archive.infolist():
        folder, _, name = info.filename.upper().rpartition("/")
        if folder == "META-INF" and name.endswith((".RSA", ".DSA", ".EC")):
            if info.file_size > MAX_BLOCK:
                raise ValueError("signature file is too large")
            certificates += _from_pkcs7(archive.read(info))
    return certificates


def _from_pkcs7(data):
    """PKCS#7 is a set of nested boxes: ContentInfo > [0] > SignedData > [0] certificates."""
    content_info = _der(data)[0][1]
    signed_data = _der(_der(content_info)[1][1])[0][1]
    for tag, content, _ in _der(signed_data):
        if tag == 0xA0:
            return [certificate for _, _, certificate in _der(content)]
    return []


def _der(data):
    """Split DER data into (tag, content, tag + length + content)."""
    boxes, position = [], 0
    while position < len(data):
        start = position
        tag, length = data[position], data[position + 1]
        position += 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[position : position + count], "big")
            position += count
        end = position + length
        if end > len(data):
            raise ValueError("a DER value is longer than its container")
        boxes.append((tag, data[position:end], data[start:end]))
        position = end
    return boxes
