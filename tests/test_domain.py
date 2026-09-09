from dataclasses import FrozenInstanceError
from datetime import datetime, timezone, tzinfo

import pytest

from wtx.domain import ConversationType, MessageRecord


class IndeterminateTimezone(tzinfo):
    def utcoffset(self, _dt):
        return None

    def dst(self, _dt):
        return None


def test_message_record_is_immutable_and_timezone_aware():
    row = MessageRecord(
        conversation_id="room@chatroom",
        conversation_name="测试群",
        conversation_type=ConversationType.GROUP,
        sender_id="wxid_alice",
        sender_name="Alice",
        sent_at=datetime(2026, 9, 9, 12, 30, tzinfo=timezone.utc),
        content="第一行\n第二行",
        message_id="10001",
    )
    assert row.sent_at.tzinfo is not None
    with pytest.raises(FrozenInstanceError):
        row.content = "changed"


def test_message_record_rejects_naive_datetime():
    with pytest.raises(ValueError, match="timezone-aware"):
        MessageRecord("c", "n", ConversationType.DIRECT, "s", "S", datetime(2026, 1, 1), "x", "1")


def test_message_record_rejects_timezone_with_indeterminate_offset():
    sent_at = datetime(2026, 1, 1, tzinfo=IndeterminateTimezone())

    with pytest.raises(ValueError, match="timezone-aware"):
        MessageRecord("c", "n", ConversationType.DIRECT, "s", "S", sent_at, "x", "1")
