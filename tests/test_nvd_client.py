import io
import json
import os
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from cve_risk_catalog.models import Dbms
from cve_risk_catalog.nvd_client import NvdClient, NvdClientError


def response(start, total, *cve_ids):
    return io.BytesIO(json.dumps({
        "startIndex": start,
        "resultsPerPage": len(cve_ids),
        "totalResults": total,
        "timestamp": "2026-10-26T00:00:00.000",
        "vulnerabilities": [{"cve": {"id": cve_id}} for cve_id in cve_ids],
    }).encode())


@patch("cve_risk_catalog.nvd_client.sleep")
@patch("cve_risk_catalog.nvd_client.urlopen")
class NvdClientTests(unittest.TestCase):
    def setUp(self):
        # Keep the developer's local key and settings out of the test requests.
        settings = patch.dict(os.environ, {
            "NVD_API_KEY": "",
            "NVD_TIMEOUT_SECONDS": "15",
            "NVD_MAX_RETRIES": "3",
            "NVD_REQUEST_INTERVAL_SECONDS": "0",
        })
        settings.start()
        self.addCleanup(settings.stop)

    def test_pagination_uses_returned_page_size_and_keeps_metadata(self, open_url, sleep):
        open_url.side_effect = [
            response(0, 2, "CVE-2026-1001"),
            response(1, 2, "CVE-2026-1002"),
        ]

        pages = list(NvdClient(timeout=5, page_size=10).iter_pages(Dbms.CASSANDRA, "4.1.0"))

        self.assertEqual([page["startIndex"] for page in pages], [0, 1])
        self.assertEqual(pages[1]["vulnerabilities"], [{"cve": {"id": "CVE-2026-1002"}}])
        self.assertEqual(pages[0]["timestamp"], "2026-10-26T00:00:00.000")
        for index, call in enumerate(open_url.call_args_list):
            url = urlsplit(call.args[0].full_url)
            self.assertEqual(url.netloc, "services.nvd.nist.gov")
            self.assertEqual(url.path, "/rest/json/cves/2.0")
            self.assertEqual(parse_qs(url.query), {
                "cpeName": ["cpe:2.3:a:apache:cassandra:4.1.0:*:*:*:*:*:*:*"],
                "startIndex": [str(index)],
                "resultsPerPage": ["10"],
            })
            self.assertEqual(call.kwargs["timeout"], 5)
        sleep.assert_not_called()

    def test_accepts_empty_result(self, open_url, sleep):
        open_url.return_value = response(0, 0)
        pages = list(NvdClient().iter_pages(Dbms.MONGODB, "7.0.0"))
        self.assertEqual(pages[0]["vulnerabilities"], [])
        open_url.assert_called_once()
        self.assertFalse(open_url.call_args.args[0].has_header("Apikey"))

    def test_retries_timeout_and_transient_http_error(self, open_url, sleep):
        open_url.side_effect = [
            TimeoutError(),
            HTTPError("", 503, "", None, None),
            response(0, 0),
        ]
        list(NvdClient().iter_pages(Dbms.MONGODB, "7.0.0"))
        self.assertEqual(open_url.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])

    def test_stops_when_retries_are_exhausted(self, open_url, sleep):
        open_url.side_effect = TimeoutError()
        with self.assertRaisesRegex(NvdClientError, "after 2 attempts"):
            list(NvdClient(max_retries=1).iter_pages(Dbms.MONGODB, "7.0.0"))
        self.assertEqual(open_url.call_count, 2)
        sleep.assert_called_once_with(1)

    def test_does_not_retry_permanent_http_failure(self, open_url, sleep):
        open_url.side_effect = HTTPError("", 400, "", None, None)
        with self.assertRaisesRegex(NvdClientError, "HTTP 400"):
            list(NvdClient().iter_pages(Dbms.MONGODB, "7.0.0"))
        open_url.assert_called_once()
        sleep.assert_not_called()

    def test_rejects_empty_page_when_more_records_are_reported(self, open_url, sleep):
        open_url.return_value = response(0, 1)
        with self.assertRaisesRegex(NvdClientError, "empty page before the end"):
            list(NvdClient().iter_pages(Dbms.MONGODB, "7.0.0"))
        open_url.assert_called_once()

    def test_rejects_unexpected_response_offset(self, open_url, sleep):
        open_url.return_value = response(1, 2, "CVE-2026-1002")
        with self.assertRaisesRegex(NvdClientError, "invalid pagination"):
            list(NvdClient().iter_pages(Dbms.MONGODB, "7.0.0"))
        open_url.assert_called_once()

    def test_rejects_invalid_json(self, open_url, sleep):
        open_url.return_value = io.BytesIO(b"<html>error</html>")
        with self.assertRaisesRegex(NvdClientError, "invalid JSON"):
            list(NvdClient().iter_pages(Dbms.MONGODB, "7.0.0"))
        sleep.assert_not_called()

    def test_rejects_unsupported_version_before_request(self, open_url, sleep):
        with self.assertRaisesRegex(ValueError, "Unsupported NVD target"):
            list(NvdClient().iter_pages(Dbms.CASSANDRA, "4.2.0"))
        open_url.assert_not_called()

    def test_reads_key_timeout_and_retry_limit_without_exposing_key(self, open_url, sleep):
        key = "test-secret"
        open_url.side_effect = HTTPError("", 429, key, {"message": key}, None)
        with patch.dict(os.environ, {
            "NVD_API_KEY": key, "NVD_TIMEOUT_SECONDS": "8", "NVD_MAX_RETRIES": "0",
        }):
            with self.assertRaisesRegex(NvdClientError, "HTTP 429") as caught:
                list(NvdClient().iter_pages(Dbms.MONGODB, "7.0.0"))

        open_url.assert_called_once()
        request = open_url.call_args.args[0]
        self.assertEqual(request.unredirected_hdrs["Apikey"], key)
        self.assertNotIn(key, request.full_url)
        self.assertNotIn(key, str(caught.exception))
        self.assertEqual(open_url.call_args.kwargs["timeout"], 8)
        sleep.assert_not_called()

    def test_rejects_invalid_settings_without_echoing_values(self, open_url, sleep):
        for name, value in (
            ("NVD_API_KEY", "test-secret\r\nBad: header"),
            ("NVD_TIMEOUT_SECONDS", "not-a-number"),
            ("NVD_MAX_RETRIES", "1.5"),
            ("NVD_REQUEST_INTERVAL_SECONDS", "-1"),
        ):
            with self.subTest(name=name), patch.dict(os.environ, {name: value}):
                with self.assertRaises(ValueError) as caught:
                    NvdClient()
                self.assertNotIn(value, str(caught.exception))
        open_url.assert_not_called()

    def test_paces_retries_pages_and_later_lookups(self, open_url, sleep):
        # Advance a simulated clock to verify request spacing without real delays.
        now = 10.0
        request_times = []
        responses = iter([TimeoutError(), response(0, 2, "CVE-2026-1001"),
                          response(1, 2, "CVE-2026-1002"), response(0, 0)])

        def advance(seconds):
            nonlocal now
            now += seconds

        def request(*args, **kwargs):
            request_times.append(now)
            item = next(responses)
            if isinstance(item, Exception):
                raise item
            return item

        sleep.side_effect = advance
        open_url.side_effect = request
        with patch.dict(os.environ, {"NVD_REQUEST_INTERVAL_SECONDS": "6"}), patch(
            "cve_risk_catalog.nvd_client.monotonic", side_effect=lambda: now
        ):
            client = NvdClient()
            list(client.iter_pages(Dbms.MONGODB, "7.0.0"))
            list(client.iter_pages(Dbms.CASSANDRA, "4.1.0"))
        self.assertEqual(request_times, [10, 16, 22, 28])
