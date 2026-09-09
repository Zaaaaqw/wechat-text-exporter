import logging

import pytest

from wtx.privacy import PrivacyFilter, SecretBytes, configure_logging


def test_secret_bytes_is_available_only_inside_context_and_zeroized_on_exit():
    raw_secret = bytes(range(32))
    secret = SecretBytes(raw_secret)
    backing_store = secret._value

    assert repr(secret) == "SecretBytes(<redacted>)"
    with pytest.raises(RuntimeError, match="active context"):
        secret.reveal()

    with secret as active_secret:
        assert active_secret is secret
        assert secret.reveal() == raw_secret

    assert backing_store == bytearray(len(raw_secret))
    with pytest.raises(RuntimeError, match="secret has been cleared"):
        secret.reveal()


def test_secret_bytes_zeroizes_when_context_exits_with_an_exception():
    secret = SecretBytes(b"temporary-access-material")
    backing_store = secret._value

    with pytest.raises(LookupError, match="synthetic failure"):
        with secret:
            assert secret.reveal() == b"temporary-access-material"
            raise LookupError("synthetic failure")

    assert backing_store == bytearray(len(backing_store))


def test_privacy_filter_keeps_key_contact_and_message_out_of_log(tmp_path):
    fake_key = "a1" * 32
    contact_name = "测试联系人 Alice"
    message_body = "第一行机密正文\nsecond private line"
    logger = configure_logging(tmp_path)

    assert any(isinstance(item, PrivacyFilter) for item in logger.handlers[0].filters)
    logger.info(
        f"decode rejected key={fake_key}; contact=%s; body=%s",
        contact_name,
        message_body,
    )
    logger.handlers[0].flush()

    emitted = (tmp_path / "application.log").read_text(encoding="utf-8")
    assert fake_key not in emitted
    assert contact_name not in emitted
    assert message_body not in emitted
    assert "<redacted-key>" in emitted


def test_secret_repr_cannot_leak_through_standard_logging(caplog):
    secret_bytes = b"0123456789abcdef" * 2
    secret = SecretBytes(secret_bytes)
    logger = logging.getLogger("privacy-test.secret-repr")

    with caplog.at_level(logging.INFO, logger=logger.name):
        logger.info("material=%r", secret)

    assert secret_bytes.hex() not in caplog.text
    assert secret_bytes.decode("ascii") not in caplog.text
    assert "SecretBytes(<redacted>)" in caplog.text


def test_privacy_filter_redacts_exception_details_but_keeps_error_type(tmp_path):
    fake_key = "b2" * 32
    contact_name = "敏感联系人 Bob"
    message_body = "异常中夹带的聊天正文"
    logger = configure_logging(tmp_path)

    try:
        raise ValueError(
            f"key={fake_key}; contact={contact_name}; body={message_body}"
        )
    except ValueError:
        logger.exception("database decode failed")
    logger.handlers[0].flush()

    emitted = (tmp_path / "application.log").read_text(encoding="utf-8")
    assert fake_key not in emitted
    assert contact_name not in emitted
    assert message_body not in emitted
    assert "ValueError" in emitted
    assert "<redacted-exception>" in emitted


def test_privacy_filter_handles_exc_info_without_an_active_exception(tmp_path):
    logger = configure_logging(tmp_path)

    logger.error("database decode failed", exc_info=True)
    logger.handlers[0].flush()

    emitted = (tmp_path / "application.log").read_text(encoding="utf-8")
    assert "database decode failed" in emitted
    assert "exception=unknown" in emitted
    assert "<redacted-exception>" in emitted
    assert "NoneType: None" not in emitted
