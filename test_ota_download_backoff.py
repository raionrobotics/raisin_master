"""Exercise the package-specific overload policy without sleeping or installing."""
import unittest
from pathlib import Path
from unittest.mock import patch

from requests import Response
from requests.exceptions import ChunkedEncodingError
from raisin_ota import client


def refusal(status, hint=None):
    response = Response()
    response.status_code = status
    if hint is not None:
        response.headers["Retry-After"] = hint
    return client.requests.HTTPError(response=response)


class DownloadBackoffTests(unittest.TestCase):
    def download(self, sequence, robot=True):
        with patch.object(client, "_attempt_download", side_effect=sequence) as send, \
                patch.object(client.time, "sleep") as sleep, \
                patch.object(client, "get_ota_endpoint", return_value="http://127.0.0.1/api"):
            if robot:
                result = client._stream_robot_package_download(
                    "pkg", "sample", "archive", "1", "platform", Path("sample"),
                    {"X-Install-Session-Id": "one"},
                )
            else:
                result = client._download_to_path("http://127.0.0.1", Path("sample"))
            return result, send, [c.args[0] for c in sleep.call_args_list]

    def test_busy_budget_and_server_floor(self):
        result, send, waits = self.download([
            refusal(503, "6"), refusal(429, "60"), client._DownloadOutcome.COMPLETE,
        ])
        self.assertEqual(result, (True, None))
        self.assertTrue(6 <= waits[0] <= 6.9 and 60 <= waits[1] <= 69)
        self.assertEqual(send.call_args_list[0], send.call_args_list[-1])

    def test_busy_response_after_slow_reconnect_preserves_robot_policy(self):
        result, send, waits = self.download([
            client._DownloadOutcome.RECONNECT_SLOW_BODY,
            refusal(503, "12"),
            client._DownloadOutcome.COMPLETE,
        ])
        self.assertEqual(result, (True, None))
        self.assertTrue(all(c.kwargs["robot_package"] for c in send.call_args_list))
        self.assertEqual(
            [c.kwargs["retry_slow_body"] for c in send.call_args_list],
            [True, False, False],
        )
        self.assertGreaterEqual(waits[1], 12)

    def test_oversized_hint_does_not_get_shortened(self):
        for hints in [["121"], ["89", "40"]]:
            result, send, waits = self.download([refusal(503, h) for h in hints])
            self.assertFalse(result[0])
            self.assertEqual(send.call_count, len(hints))
            self.assertLessEqual(sum(waits), 120)

    def test_invalid_hints_use_bounded_backoff(self):
        errors = [refusal(503, s) for s in ("nan", "-1", "inf", "invalid", None, "0", "4")]
        result, send, waits = self.download(errors)
        self.assertFalse(result[0])
        self.assertTrue(5 <= send.call_count <= 7)
        self.assertLessEqual(sum(waits), 120)
        self.assertTrue(all(w >= 4 for w in waits))

    def test_http_date(self):
        with patch.object(client.time, "time", return_value=0):
            _, _, waits = self.download([
                refusal(503, "Thu, 01 Jan 1970 00:00:09 GMT"), client._DownloadOutcome.COMPLETE,
            ])
        self.assertTrue(9 <= waits[0] <= 10.35)

    def test_unrelated_failures_and_non_robot_scope(self):
        for status in (400, 401, 403, 404):
            self.assertEqual(self.download([refusal(status, "4")])[2], [])
        self.assertEqual(self.download([refusal(429, "4")], robot=False)[2], [])
        self.assertEqual(self.download([refusal(502)] * 4)[1].call_count, 4)

    def test_repeated_body_interruptions_use_the_network_budget(self):
        short = ChunkedEncodingError("short body")
        with patch("builtins.print") as log:
            result, send, waits = self.download([short] * 7)
        self.assertEqual(result, (False, "network"))
        self.assertEqual(send.call_count, 4)
        self.assertEqual(len(waits), 3)
        failures = [c.args[0] for c in log.call_args_list if "download failed" in c.args[0]]
        self.assertEqual(len(failures), 1)
        self.assertIn("short body", failures[0])

    def test_unclassified_request_failure_still_stops_immediately(self):
        result, send, waits = self.download([client.requests.RequestException()])
        self.assertEqual(result, (False, "unknown"))
        self.assertEqual(send.call_count, 1)
        self.assertEqual(waits, [])

    def test_short_body_policy_is_scoped_to_robot_packages(self):
        result, _, waits = self.download([ChunkedEncodingError("short body")], robot=False)
        self.assertEqual(result, (False, "unknown"))
        self.assertEqual(waits, [])

    def test_desired_state_preserves_busy_hint(self):
        with patch.object(client, "_robot_auth_headers", return_value={"X-Robot-Node": "primary"}), \
                patch.object(client, "get_ota_endpoint", return_value="http://127.0.0.1/api"), \
                patch.object(client.requests, "get") as get:
            for status in (429, 502, 503, 504):
                get.return_value = refusal(status, "6").response
                result = client.fetch_robot_desired_state()
                self.assertTrue(result.throttled)
                self.assertEqual((result.status, result.retry_after), (status, 6))
