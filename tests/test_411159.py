"""Independent 4.1.15.9 regression and acceptance-gate tests."""

from threading import Event

import pytest

from wtx.access import provider_for, Wechat411159AccessProvider
from wtx.access_model import ACCESS_ADAPTER_VERSION_411159
from wtx.discovery_windows import SUPPORTED_WECHAT_VERSIONS
from wtx.export_job import ExportJob, ExportJobError
from wtx.messages import iter_text_messages
from wtx.schema import Wechat411159Adapter, Wechat411365Adapter
from wtx.sqlcipher import Wechat411159Adapter as Cipher159
from wtx.sqlcipher import Wechat411365Adapter as Cipher365

from dataclasses import replace
from test_access import _discovery, _verify, _record, SyntheticReadableRegionSource
from fixture_factory import create_encrypted_fixture
from test_export_job import _fixture
from test_messages import CONTACTS, _make_411365_shard


def test_exact_version_is_recognized_not_a_wildcard():
    assert "4.1.15.9" in SUPPORTED_WECHAT_VERSIONS
    assert "4.1.15.10" not in SUPPORTED_WECHAT_VERSIONS


def test_new_provider_is_independent_and_rejects_old_discovery(tmp_path):
    class Source:
        def open_process(self, *_args):
            pytest.fail("mismatched version must be rejected before process access")

    provider = provider_for("4.1.15.9", region_source=Source(), page_verifier=_verify)
    assert type(provider) is Wechat411159AccessProvider
    assert provider.adapter_version == ACCESS_ADAPTER_VERSION_411159
    with pytest.raises(Exception) as error:
        provider.collect(_discovery(tmp_path), Event())
    assert getattr(error.value, "code", None) == "UNSUPPORTED_ACCESS_VERSION"


def test_new_cipher_parameters_are_separate_immutable_values():
    assert Cipher159.version == "4.1.15.9"
    assert Cipher159.parameters == Cipher365.parameters
    assert Cipher159.parameters is not Cipher365.parameters


def test_new_provider_authenticates_real_cipher_fixture_not_just_version(tmp_path):
    discovery = replace(_discovery(tmp_path), version="4.1.15.9")
    encrypted, keys = create_encrypted_fixture(tmp_path / "encrypted")
    target = discovery.db_storage / "message" / "message_0.db"
    target.write_bytes(encrypted.read_bytes())
    key = keys[encrypted.name]
    source = SyntheticReadableRegionSource([_record(target, key)])
    provider = provider_for("4.1.15.9", region_source=source)
    material = provider.collect(discovery, Event())
    assert material.adapter_version == ACCESS_ADAPTER_VERSION_411159
    assert material.outcome.value == "ready"
    assert tuple(material.by_relative_path) == ("db_storage/message/message_0.db",)
    material.clear()
    assert source.process.closed


def test_candidate_does_not_inherit_old_acceptance():
    candidate = Wechat411159Adapter.candidate_profile()
    assert candidate.version == "4.1.15.9"
    assert not isinstance(candidate, Wechat411365Adapter)
    assert not candidate.real_database_verified
    assert not candidate.message_semantics_verified
    with pytest.raises(TypeError):
        Wechat411159Adapter((), version="4.1.15.10")


def test_pending_factory_stops_before_discovery_or_memory_read(tmp_path):
    _, request, provider, _, _ = _fixture(tmp_path)
    def unexpected(_request):
        pytest.fail("pending profile must stop before discovery")
    job = ExportJob.for_wechat_411159(discover=unexpected, access_provider=provider)
    with pytest.raises(ExportJobError) as error:
        job.run(request, lambda _: None, Event())
    assert error.value.code == "PROFILE_UNVALIDATED"
    assert provider.materials == []


def test_old_pass_markers_do_not_validate_the_new_candidate(tmp_path):
    report = tmp_path / "old-evidence.md"
    report.write_text("\n".join(("- production_profile: verified", "- cipher: pass",
        "- schema: pass", "- messages: pass")), encoding="utf-8")
    job = ExportJob.for_wechat_411159(validation_report=report)
    with pytest.raises(ExportJobError, match="PROFILE_UNVALIDATED"):
        job._require_profile()


def test_159_parser_keeps_sender_time_and_separate_ids(tmp_path):
    shard = tmp_path / "message_0.db"
    _make_411365_shard(shard, [(1, "alice"), (2, "room@chatroom")], {
        "alice": [(1, 1, 1, 1_700_000_000, "title:\nbody", None)],
        "room@chatroom": [(1, 0x10001, 1, 1_700_000_001, "alice:\ngroup", None)],
    })
    result = iter_text_messages([shard], CONTACTS, Wechat411159Adapter.candidate_profile())
    records = list(result.messages)
    old = list(iter_text_messages([shard], CONTACTS,
        Wechat411365Adapter.observed_metadata_profile()).messages)
    assert len(records) == 2
    assert result.diagnostics == []
    assert {row.content for row in records} == {"title:\nbody", "group"}
    assert all(row.sender_id == "alice" and row.sent_at.utcoffset().total_seconds() == 28800
        for row in records)
    assert len({row.message_id for row in records}) == 2
    assert all(row.message_id.startswith("w159:") for row in records)
    assert {row.message_id for row in records}.isdisjoint(row.message_id for row in old)
