"""Scheme-restricted stdlib HTTP(S) opener for Sentinel Console."""

from __future__ import annotations

import urllib.parse
import urllib.request
from typing import Any, Optional, Union

ALLOWED_SCHEMES = frozenset({"http", "https"})


def _build_http_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def safe_urlopen(url_or_request: Union[str, urllib.request.Request], timeout: Optional[float] = None) -> Any:
    full_url = getattr(url_or_request, "full_url", url_or_request)
    scheme = urllib.parse.urlsplit(str(full_url)).scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Refusing non-HTTP(S) URL scheme: {scheme or '(none)'}")
    if timeout is None:
        return _build_http_opener().open(url_or_request)
    return _build_http_opener().open(url_or_request, timeout=timeout)
