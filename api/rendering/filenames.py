"""Content-Disposition headers for downloads (moved out of routers/documents.py for #29)."""

from __future__ import annotations

from urllib.parse import quote


def content_disposition(disposition: str, filename: str) -> str:
    """A Content-Disposition header that survives a non-English document title.

    Starlette encodes response headers as latin-1, so interpolating a title raw meant any
    character above U+00FF — Devanagari, Tamil, a stray curly quote — raised
    UnicodeEncodeError and 500'd the download. RFC 5987 gives the real name via filename*
    and keeps an ASCII filename= for older clients.
    """
    clean = "".join(ch for ch in filename if ch.isprintable() and ch not in '"\\/').strip()
    ascii_name = clean.encode("ascii", "replace").decode("ascii").replace("?", "_")
    return (f'{disposition}; filename="{ascii_name}"; '
            f"filename*=UTF-8''{quote(clean, safe='')}")


def attachment(filename: str) -> str:
    return content_disposition("attachment", filename)
