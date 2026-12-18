"""Robot download progress and retry behavior without network access."""
import hashlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from raisin_ota import client


class SlowBodyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = Path(tmp.name) / "pkg"
        self.part = self.dest.with_name("pkg.part")
        self.data = bytes(range(256)) * 1024
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.offsets = []
        self.clock = 0

    def download(
        self, delays, *, robot=True, fallback=False, wrong_digest=False, attempts=7,
        no_ranges=False,
    ):
        case = self

        def get(url, *, headers, **kw):
            offset = case.part.stat().st_size if case.part.exists() else 0
            if offset:
                case.assertEqual(headers["Range"], f"bytes={offset}-")
                case.assertEqual(headers["If-Range"], f'"{case.digest}"')
                case.assertFalse(case.dest.exists())
            else:
                case.assertNotIn("Range", headers)
            case.offsets.append(offset)
            if fallback:
                offset = 0
            delay = delays[len(case.offsets)-1]

            class Response:
                status_code = 206 if offset else 200

                def __enter__(self):
                    self.headers = {
                        "Content-Length": str(len(case.data)-offset),
                        "X-Content-Hash": case.digest,
                    }
                    if no_ranges:
                        self.headers["Accept-Ranges"] = "none"
                    if offset:
                        self.headers["Content-Range"] = (
                            f"bytes {offset}-{len(case.data)-1}/{len(case.data)}"
                        )
                        if wrong_digest == "no-range":
                            self.headers.pop("Content-Range")
                        elif wrong_digest == "changed":
                            self.headers["X-Content-Hash"] = "0" * 64
                        elif wrong_digest:
                            self.headers.pop("X-Content-Hash")
                    return self

                def __exit__(self, *args):
                    pass

                def raise_for_status(self):
                    pass

                def iter_content(self, chunk_size):
                    for i in range(offset, len(case.data), chunk_size):
                        case.clock += delay(i) if callable(delay) else delay
                        yield case.data[i:i+chunk_size]

            return Response()

        with patch.object(client.requests, "get", get), patch.object(
            client, "time", wraps=time
        ) as clock:
            clock.monotonic.side_effect = lambda: self.clock
            clock.sleep.return_value = None
            result = client._download_to_path(
                "https://example.invalid/file", self.dest, robot_package=robot,
                max_attempts=attempts,
            )
        if result[0]:
            self.assertEqual(self.dest.read_bytes(), self.data)
            self.assertFalse(self.part.exists())
        return result

    def test_trickle_resumes_exact_prefix(self):
        self.assertEqual(self.download([4, 0]), (True, None))
        self.assertEqual(self.offsets, [0, 5 * 8192])

    def test_slow_tail_after_fast_window(self):
        self.assertEqual(self.download([lambda i: 2 if i < 81920 else 5, 0]), (True, None))
        self.assertEqual(self.offsets, [0, 14 * 8192])

    def test_consistently_slow_link_keeps_the_second_connection(self):
        with patch("builtins.print") as log:
            self.assertEqual(self.download([4, 4, 4, 4]), (True, None))
        self.assertEqual(self.offsets, [0, 40960])
        log.assert_called_once()
        self.assertIn("retrying", log.call_args.args[0])
        self.assertNotIn("download failed", log.call_args.args[0])

    def test_no_speculative_retry_on_last_attempt(self):
        self.assertEqual(self.download([4], attempts=1), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_slow_link_keeps_connection_when_backoff_exceeds_wait_budget(self):
        with patch.object(client, "_ROBOT_RETRY_WAIT_SECONDS", 0.5):
            self.assertEqual(self.download([4]), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_slow_link_can_reconnect_when_backoff_fits_exactly(self):
        with patch.object(client, "_ROBOT_RETRY_WAIT_SECONDS", 1.0):
            self.assertEqual(self.download([4, 0]), (True, None))
        self.assertEqual(self.offsets, [0, 40960])

    def test_one_read_of_jitter_near_the_floor_does_not_restart(self):
        self.assertEqual(self.download([2.001]), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_consistently_slow_origin_ignoring_ranges_can_finish(self):
        self.assertEqual(self.download([4, 4], fallback=True), (True, None))
        self.assertEqual(self.offsets, [0, 40960])

    def test_explicit_no_ranges_keeps_the_first_connection(self):
        self.assertEqual(self.download([4], no_ranges=True), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_real_interruption_after_slow_reconnect_can_resume(self):
        def interrupted(i):
            if i >= 6 * 8192:
                raise client.requests.ChunkedEncodingError("truncated")
            return 0

        self.assertEqual(self.download([4, interrupted, 0]), (True, None))
        self.assertEqual(self.offsets, [0, 5 * 8192, 6 * 8192])

    def test_unchanged_human_download(self):
        self.assertEqual(self.download([5], robot=False), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_floor_is_inclusive_and_last_chunk_can_complete(self):
        self.assertEqual(self.download([lambda i: 2 if i < 31 * 8192 else 25]), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_ignored_range_replaces_instead_of_appending(self):
        self.assertEqual(self.download([4, 0], fallback=True), (True, None))
        self.assertEqual(self.offsets, [0, 40960])

    def test_missing_hash_on_resumed_slice_cannot_bypass_validation(self):
        self.assertFalse(self.download([4, 0], wrong_digest=True)[0])
        self.assertFalse(self.dest.exists())
        self.assertFalse(self.part.exists())

    def test_just_above_floor_does_not_restart(self):
        self.assertEqual(self.download([1.95]), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_missing_length_does_not_trigger_a_progress_retry(self):
        with patch.object(client, "_announced_body_length", return_value=None):
            self.assertEqual(self.download([5]), (True, None))
        self.assertEqual(self.offsets, [0])

    def test_wrong_validator_cannot_be_spliced(self):
        self.assertEqual(self.download([4, 0, 0], wrong_digest="changed"), (True, None))
        self.assertEqual(self.offsets, [0, 40960, 0])

    def test_missing_range_on_partial_response_starts_over(self):
        self.assertEqual(self.download([4, 0, 0], wrong_digest="no-range"), (True, None))
        self.assertEqual(self.offsets, [0, 40960, 0])
