"""Read-only coordinator behavior with a simulated guest and evidence source."""
from copy import deepcopy
from io import BytesIO
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "access_transaction"))
import reconcile_service as service


class GuestFrames(unittest.TestCase):
    def test_pipe_rejects_ambiguous_partial_and_unterminated_frames(self):
        for data, eof, error in (
            (b'{"observation":"present","observation":"absent"}\n', False, ValueError),
            (b'{"observation":"present"}\n{}\n', False, ValueError),
            (b'{"observation":"absent"}', True, ValueError),
            (b'{"observation":', False, TimeoutError),
        ):
            read, write = os.pipe()
            with self.subTest(data=data), os.fdopen(read, "rb", buffering=0) as source, \
                    os.fdopen(write, "wb", buffering=0) as sink, patch.object(service, "GUEST_TIMEOUT", 0.1):
                guest = SimpleNamespace(stdin=BytesIO(), stdout=source)
                sink.write(data)
                if eof:
                    sink.close()
                with self.assertRaises(error):
                    service.rpc(guest, "observe_backup")


class ReconcileService(unittest.TestCase):
    def setUp(self):
        self.reader = service.Reader(Path("/unused"), object())
        self.channel = Mock()
        self.channel.receive.return_value = {"action": "observe", "nonce": "1" * 32}
        self.record = dict(plan=dict(client="left", id="a" * 32, context={}), terminal={},
                           identity={"inode": 3}, status="unknown", held=False, completed_at=7)
        self.snapshot = dict(head={"seq": 2}, revision=4, items=[self.record])
        self.guest = dict(digest="0" * 64)
        self.evidence = self.replace("read_evidence")
        self.evidence.return_value = self.snapshot
        self.rpc = self.replace("rpc")
        self.rpc.side_effect = [self.guest, {"observation": "absent"}, self.guest]

    def replace(self, name):
        patcher = patch.object(service, name)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def request(self):
        self.reader.handle("left", self.channel)
        self.channel.send.assert_called_once()
        return self.channel.send.call_args.args[0]

    def test_only_local_owners_minimal_rows_leave_the_service(self):
        self.assertEqual(self.request(), dict(owner="left", nonce="1" * 32, items=[
            dict(id="a" * 32, status="unknown", held=False, observation="absent")]))
        self.assertEqual([call.args[1] for call in self.rpc.call_args_list],
                         ["witness", "observe_backup", "witness"])
        self.assertEqual(self.evidence.call_count, 2)

    def test_rejects_foreign_row_even_if_catalog_filter_failed(self):
        self.record["plan"]["client"] = "right"
        self.assertEqual(self.request(), service.DENIED)
        self.assertEqual(self.rpc.call_count, 1)

    def test_hold_set_during_observation_discards_report(self):
        newer = deepcopy(self.snapshot)
        newer["items"][0]["held"] = True
        newer["revision"] += 1
        self.evidence.side_effect = [self.snapshot, newer]
        self.assertEqual(self.request(), service.DENIED)

    def test_guest_changed_during_observation_discards_report(self):
        self.rpc.side_effect = [self.guest, {"observation": "absent"}, dict(digest="b" * 64)]
        self.assertEqual(self.request(), service.DENIED)

    def test_malformed_observation_is_not_absence(self):
        self.rpc.side_effect = [self.guest, {"status": "blocked"}]
        self.assertEqual(self.request(), service.DENIED)

    def test_non_object_replies_block_both_guest_calls(self):
        for value in (None, 42, [[]]):
            for replies in ([value], [self.guest, value]):
                with self.subTest(replies=replies):
                    self.channel.reset_mock()
                    self.rpc.reset_mock()
                    self.rpc.side_effect = replies
                    self.assertEqual(self.request(), service.DENIED)
                    self.assertEqual(self.rpc.call_count, len(replies))

    def test_non_object_request_is_denied_before_read(self):
        self.channel.receive.return_value = [[]]
        self.assertEqual(self.request(), service.DENIED)
        self.evidence.assert_not_called()
        self.rpc.assert_not_called()

    def test_ambiguous_pipe_is_not_reused(self):
        self.rpc.side_effect = [self.guest, TimeoutError()]
        self.assertEqual(self.request(), service.DENIED)
        self.channel.reset_mock()
        self.assertEqual(self.request(), service.DENIED)
        self.assertEqual(self.rpc.call_count, 2)

    def test_untrusted_fields_never_reach_guest(self):
        self.channel.receive.return_value["owner"] = "right"
        self.assertEqual(self.request(), service.DENIED)
        self.evidence.assert_not_called()
        self.rpc.assert_not_called()
