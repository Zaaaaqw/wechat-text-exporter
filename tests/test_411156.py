"""Exact-version 4.1.15.6 candidate and independent gate tests."""

from dataclasses import replace
from threading import Event

import pytest

from fixture_factory import create_encrypted_fixture
from test_access import _discovery, _record, SyntheticReadableRegionSource
from test_export_job import _fixture
from test_messages import CONTACTS, _make_411365_shard
from wtx.access import provider_for, Wechat411156AccessProvider
from wtx.access_model import ACCESS_ADAPTER_VERSION_411156
from wtx.discovery_windows import SUPPORTED_WECHAT_VERSIONS
from wtx.export_job import ExportJob, ExportJobError
from wtx.messages import iter_text_messages
from wtx.schema import Wechat411156Adapter, Wechat411159Adapter
from wtx.sqlcipher import Wechat411156Adapter as Cipher156
from wtx.sqlcipher import Wechat411159Adapter as Cipher159


def test_156_is_exact_and_separate_from_159():
    assert "4.1.15.6" in SUPPORTED_WECHAT_VERSIONS
    assert provider_for("4.1.15.6", region_source=object(),
        page_verifier=lambda *_: False).__class__ is Wechat411156AccessProvider
    core156 = dict(Cipher156.parameters.__dict__)
    core159 = dict(Cipher159.parameters.__dict__)
    assert core156.pop("allow_nonfirst_auth_mismatch_with_integrity_check") is True
    assert core159.pop("allow_nonfirst_auth_mismatch_with_integrity_check") is False
    assert core156 == core159
    assert Cipher156.parameters is not Cipher159.parameters
    candidate = Wechat411156Adapter.candidate_profile()
    assert candidate.version == "4.1.15.6"
    assert not isinstance(candidate, Wechat411159Adapter)
    assert not candidate.real_database_verified
    assert not candidate.message_semantics_verified


def test_156_authenticates_cipher_fixture_and_labels_material(tmp_path):
    discovery = replace(_discovery(tmp_path), version="4.1.15.6")
    encrypted, keys = create_encrypted_fixture(tmp_path / "encrypted")
    target = discovery.db_storage / "message" / "message_0.db"
    target.write_bytes(encrypted.read_bytes())
    source = SyntheticReadableRegionSource([_record(target, keys[encrypted.name])])
    material = provider_for("4.1.15.6", region_source=source).collect(
        discovery, Event())
    assert material.adapter_version == ACCESS_ADAPTER_VERSION_411156
    assert material.outcome.value == "ready"
    material.clear()


def test_156_factory_is_pending_before_discovery_or_access(tmp_path):
    _, request, provider, _, _ = _fixture(tmp_path)
    job = ExportJob.for_wechat_411156(
        discover=lambda _request: pytest.fail("discovery must stay gated"),
        access_provider=provider,
    )
    with pytest.raises(ExportJobError, match="PROFILE_UNVALIDATED"):
        job.run(request, lambda _: None, Event())
    assert provider.materials == []


def test_156_parser_has_own_ids_and_keeps_sender_time(tmp_path):
    shard = tmp_path / "message_0.db"
    _make_411365_shard(shard, [(1, "alice"), (2, "room@chatroom")], {
        "room@chatroom": [(7, 1, 1, 1_700_000_000, "alice:\n正文", None)]})
    rows = list(iter_text_messages([shard], CONTACTS,
        Wechat411156Adapter.candidate_profile()).messages)
    assert len(rows) == 1
    assert rows[0].sender_id == "alice"
    assert rows[0].content == "正文"
    assert rows[0].message_id.startswith("w156:")
    assert rows[0].sent_at.utcoffset().total_seconds() == 28800
