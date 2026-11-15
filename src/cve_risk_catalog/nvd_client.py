"""Read paginated CVE responses from the NVD CVE API 2.0."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from http.client import IncompleteRead
from threading import Lock
from time import monotonic, sleep
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .config import SUPPORTED_VERSIONS
from .models import Dbms

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CPE_PRODUCTS = {
    Dbms.MONGODB: "mongodb:mongodb",
    Dbms.CASSANDRA: "apache:cassandra",
}
_RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}


class NvdClientError(RuntimeError):
    """NVD retrieval failed or returned an unusable page."""


class NvdClient:
    """Retrieve candidate CVEs for an exact supported comparison target."""

    def __init__(
        self,
        *,
        timeout: float | None = None,
        max_retries: int | None = None,
        page_size: int = 2000,
        request_interval: float | None = None,
    ) -> None:
        timeout = timeout if timeout is not None else _env_number("NVD_TIMEOUT_SECONDS", float, "15")
        max_retries = max_retries if max_retries is not None else _env_number("NVD_MAX_RETRIES", int, "3")
        if request_interval is None:
            request_interval = _env_number("NVD_REQUEST_INTERVAL_SECONDS", float, "6")
        api_key = os.environ.get("NVD_API_KEY", "").strip(" ")
        if any(not "!" <= char <= "~" for char in api_key):
            raise ValueError("NVD_API_KEY contains invalid header characters")
        if not 0 < timeout < float("inf"):
            raise ValueError("timeout must be finite and positive")
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError("max_retries must be a nonnegative integer")
        if not 0 <= request_interval < float("inf"):
            raise ValueError("request_interval must be finite and nonnegative")
        if type(page_size) is not int or not 1 <= page_size <= 2000:
            raise ValueError("page_size must be an integer from 1 to 2000")
        self._timeout = timeout
        self._max_retries = max_retries
        self._page_size = page_size
        self._api_key = api_key
        self._request_interval = request_interval
        self._next_request_at = 0.0
        self._request_lock = Lock()

    def iter_pages(self, dbms: Dbms, version: str) -> Iterator[dict[str, Any]]:
        """Yield raw NVD pages, including their retrieval metadata."""
        if version not in SUPPORTED_VERSIONS.get(dbms, ()):
            raise ValueError(f"Unsupported NVD target: {dbms} {version}")

        # The exact-version CPE narrows the search. Ingestion checks applicability before saving.
        cpe_name = f"cpe:2.3:a:{_CPE_PRODUCTS[dbms]}:{version}:*:*:*:*:*:*:*"
        start_index = 0
        while True:
            query = urlencode(
                {
                    "cpeName": cpe_name,
                    "startIndex": start_index,
                    "resultsPerPage": self._page_size,
                }
            )
            page = self._request_page(f"{NVD_CVE_URL}?{query}")
            next_index = self._next_index(page, start_index)
            yield page
            if next_index is None:
                return
            start_index = next_index

    def _request_page(self, url: str) -> dict[str, Any]:
        request = Request(url, headers={"Accept": "application/json"})
        if self._api_key:
            # urllib omits unredirected headers when it follows a redirect.
            request.add_unredirected_header("apiKey", self._api_key)
        delay = 1
        for attempt in range(self._max_retries + 1):
            self._pace_request()
            try:
                with urlopen(request, timeout=self._timeout) as response:
                    return json.load(response)
            except HTTPError as error:
                status = error.code
                error.close()
                if status not in _RETRYABLE_STATUS:
                    # Expose the status code without copying server headers or error text.
                    raise NvdClientError(f"NVD request failed (HTTP {status})") from None
                failure = f"HTTP {status}"
            except (URLError, TimeoutError, ConnectionError, IncompleteRead):
                failure = "network failure or timeout"
            except (ValueError, UnicodeError):
                raise NvdClientError("NVD returned invalid JSON") from None

            if attempt < self._max_retries:
                sleep(delay)
                delay = min(delay * 2, 30)

        raise NvdClientError(f"NVD request failed after {attempt + 1} attempts ({failure})")

    def _pace_request(self) -> None:
        with self._request_lock:
            remaining = self._next_request_at - monotonic()
            if remaining > 0:
                sleep(remaining)
            self._next_request_at = monotonic() + self._request_interval

    @staticmethod
    def _next_index(page: Any, start_index: int) -> int | None:
        if not isinstance(page, dict):
            raise NvdClientError("NVD returned an invalid page object")
        returned_index = page.get("startIndex")
        page_size = page.get("resultsPerPage")
        total = page.get("totalResults")
        records = page.get("vulnerabilities")
        if (
            type(returned_index) is not int
            or returned_index != start_index
            or type(page_size) is not int
            or type(total) is not int
            or total < 0
            or not isinstance(records, list)
            or page_size != len(records)
        ):
            raise NvdClientError(f"NVD returned invalid pagination at index {start_index}")

        # Advance by the number of records NVD returned so a short page cannot skip records.
        next_index = start_index + page_size
        if next_index >= total:
            return None
        if not records:
            raise NvdClientError(f"NVD returned an empty page before the end at index {start_index}")
        return next_index


def _env_number[T: (int, float)](name: str, convert: type[T], default: str) -> T:
    try:
        return convert(os.environ.get(name, default))
    except ValueError:
        raise ValueError(f"{name} must be a valid {convert.__name__}") from None
