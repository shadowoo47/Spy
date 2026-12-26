"""Pure byte parsers: exactly what an on-path observer can read."""
import re
from urllib.parse import unquote_plus, urlsplit

METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")
SECRETS = ("cookie", "authorization", "proxy-authorization")


# Simple signatures: a match is a hint to look closer, not proof of an attack.
ATTACKS = {"SQLi": r"union\s+select|'\s*or\s+['\d]", "XSS": r"<script|javascript:|onerror\s*=",
           "RCE": r"[;|`]\s*(cat|wget|curl|bash|sh)\b"}


def clean(text: str) -> str:
    """Strip control characters so network data cannot inject terminal codes."""
    return "".join(c if c.isprintable() else "?" for c in text)[:200]


def parse_sni(data: bytes) -> str | None:
    """Return the server name from a TLS ClientHello."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        i = 43
        i += 1 + data[i]                             # session id
        i += 2 + int.from_bytes(data[i:i + 2])       # cipher suites
        i += 1 + data[i]                             # compression
        end = i + 2 + int.from_bytes(data[i:i + 2])  # extensions
        i += 2
        while i + 4 <= min(end, len(data)):
            kind = int.from_bytes(data[i:i + 2])
            size = int.from_bytes(data[i + 2:i + 4])
            if kind == 0:
                length = int.from_bytes(data[i + 7:i + 9])
                return clean(data[i + 9:i + 9 + length].decode("ascii", "replace"))
            i += 4 + size
    except IndexError:
        pass
    return None


def parse_http(data: bytes) -> dict | None:
    """Parse a plaintext HTTP request. Secret values are never returned."""
    if not data.startswith(METHODS):
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    first, *rest = head.decode("latin-1").split("\r\n")
    parts = first.split(" ")
    headers = {k.strip().lower(): v.strip()
               for k, sep, v in (line.partition(":") for line in rest) if sep}
    raw = unquote_plus(parts[1] + " " + body.decode("latin-1"))
    return {
        "tags": [name for name, rule in ATTACKS.items() if re.search(rule, raw, re.I)],
        "folder": clean("/" + urlsplit(parts[1]).path.strip("/").split("/")[0])[:30],
        "method": parts[0],
        "host": clean(headers.get("host", "")),
        "path": clean(re.sub(r"=[^&#]*", "=***", parts[1])),
        "agent": clean(headers.get("user-agent", "unknown"))[:60],
        "secrets": [name for name in SECRETS if name in headers],
        "body": len(body),
    }
