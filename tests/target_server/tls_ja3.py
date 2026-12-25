from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


@dataclass(frozen=True)
class ClientHelloInfo:
    tls_version: int
    ciphers: tuple[int, ...]
    extensions: tuple[int, ...]
    curves: tuple[int, ...]
    ec_point_formats: tuple[int, ...]
    alpn: tuple[str, ...]
    has_grease: bool
    ja3_string: str
    ja3_hash: str


def parse_client_hello(data: bytes) -> ClientHelloInfo | None:
    """Parse a raw TLS ClientHello record into JA3 fields and GREASE detection."""
    if len(data) < 5 or data[0] != 0x16:
        return None
    record_len = struct.unpack("!H", data[3:5])[0]
    if len(data) < 5 + record_len:
        return None
    body = data[5 : 5 + record_len]
    if len(body) < 4 or body[0] != 0x01:
        return None
    hs_len = int.from_bytes(body[1:4], "big")
    hs = body[4 : 4 + hs_len]
    if len(hs) < 38:
        return None

    pos = 0
    tls_version = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2 + 32  # version + random

    sess_len = hs[pos]
    pos += 1 + sess_len
    if pos + 2 > len(hs):
        return None

    cipher_len = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    raw_ciphers = [
        struct.unpack("!H", hs[i : i + 2])[0]
        for i in range(pos, min(pos + cipher_len, len(hs) - 1), 2)
    ]
    pos += cipher_len
    if pos >= len(hs):
        return None

    comp_len = hs[pos]
    pos += 1 + comp_len

    raw_extensions: list[int] = []
    raw_curves: list[int] = []
    ec_formats: list[int] = []
    alpn: list[str] = []

    if pos + 2 <= len(hs):
        ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 2
        ext_end = min(pos + ext_total, len(hs))
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", hs[pos : pos + 4])
            pos += 4
            ext_data = hs[pos : pos + ext_len]
            pos += ext_len
            raw_extensions.append(ext_type)

            if ext_type == 0x000A and len(ext_data) >= 2:  # supported_groups
                list_len = struct.unpack("!H", ext_data[:2])[0]
                for i in range(2, min(2 + list_len, len(ext_data) - 1), 2):
                    raw_curves.append(struct.unpack("!H", ext_data[i : i + 2])[0])
            elif ext_type == 0x000B and len(ext_data) >= 1:  # ec_point_formats
                fmt_len = ext_data[0]
                ec_formats.extend(ext_data[1 : 1 + fmt_len])
            elif ext_type == 0x0010 and len(ext_data) >= 2:  # ALPN
                list_len = struct.unpack("!H", ext_data[:2])[0]
                ap = 2
                while ap < min(2 + list_len, len(ext_data)):
                    plen = ext_data[ap]
                    ap += 1
                    alpn.append(ext_data[ap : ap + plen].decode("ascii", "replace"))
                    ap += plen

    has_grease = any(v in GREASE_VALUES for v in raw_ciphers) or any(
        v in GREASE_VALUES for v in raw_extensions
    )
    ciphers = tuple(c for c in raw_ciphers if c not in GREASE_VALUES)
    extensions = tuple(e for e in raw_extensions if e not in GREASE_VALUES)
    curves = tuple(c for c in raw_curves if c not in GREASE_VALUES)

    ja3_string = ",".join(
        [
            str(tls_version),
            "-".join(str(c) for c in ciphers),
            "-".join(str(e) for e in extensions),
            "-".join(str(c) for c in curves),
            "-".join(str(f) for f in ec_formats),
        ]
    )
    ja3_hash = hashlib.md5(ja3_string.encode("ascii")).hexdigest()
    return ClientHelloInfo(
        tls_version=tls_version,
        ciphers=ciphers,
        extensions=extensions,
        curves=curves,
        ec_point_formats=tuple(ec_formats),
        alpn=tuple(alpn),
        has_grease=has_grease,
        ja3_string=ja3_string,
        ja3_hash=ja3_hash,
    )


def looks_like_browser_tls(info: ClientHelloInfo | None) -> bool:
    """Distinguish Chrome/BoringSSL (GREASE + compress_cert/ALPS) from standard OpenSSL."""
    if info is None:
        return False
    # Chrome/BoringSSL (including curl_cffi impersonate=chrome) always sends GREASE
    # and typically includes compress_certificate (27) or application_settings (17513/17613).
    chrome_exts = {27, 17513, 17613}
    return info.has_grease and any(e in info.extensions for e in chrome_exts)
