from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class ConversationType(str, Enum):
    DIRECT = "direct"
    GROUP = "group"


@dataclass(frozen=True)
class MessageRecord:
    conversation_id: str
    conversation_name: str
    conversation_type: ConversationType
    sender_id: str
    sender_name: str
    sent_at: datetime
    content: str
    message_id: str

    def __post_init__(self):
        if self.sent_at.tzinfo is None or self.sent_at.utcoffset() is None:
            raise ValueError("sent_at must be timezone-aware")
