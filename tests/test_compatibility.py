from pathlib import Path

import pytest

from wtx.compatibility import (
    access_provider_for_version,
    cipher_parameters_for_version,
    profile_for_version,
    schema_adapter_for_version,
)
from wtx.discovery import DiscoveryResult
from wtx.messages import iter_text_messages
from wtx.sqlcipher import Wechat411156Adapter as Cipher411156
from test_messages import CONTACTS, _make_411365_shard


@pytest.mark.parametrize("version,reference", [
    ("4.1.13.66", "4.1.13.65"),
    ("4.1.15.10", "4.1.15.6"),
])
def test_patch_versions_use_capability_profile(version, reference):
    profile = profile_for_version(version)
    assert not profile.exact
    assert profile.schema_reference == reference
    assert schema_adapter_for_version(version).version == reference


@pytest.mark.parametrize("version", ["4.1.13.63", "4.1.15.10"])
def test_compatible_schema_reaches_real_message_parser(tmp_path, version):
    shard = tmp_path / "message_0.db"
    _make_411365_shard(shard, [(1, "alice")], {
        "alice": [(1, 1, 1, 1_700_000_000, "body", None)],
    })

    result = iter_text_messages(
        [shard], CONTACTS, schema_adapter_for_version(version))

    assert [row.content for row in result.messages] == ["body"]
    assert result.diagnostics == []


@pytest.mark.parametrize("version", ["", "4.1.16.1", "4.2.15.6", "4.1.15.x"])
def test_unknown_layout_family_is_rejected(version):
    with pytest.raises(ValueError, match="VERSION_FAMILY_UNSUPPORTED"):
        profile_for_version(version)


def test_family_access_provider_preserves_detected_version_gate(tmp_path):
    provider = access_provider_for_version(
        "4.1.15.10", region_source=object(), page_verifier=lambda *_: False)
    assert provider.version == "4.1.15.10"
    assert provider.adapter_version == "wechat-4.1.15.6-v1"

    account = tmp_path / "wxid_fixture"
    storage = account / "db_storage"
    storage.mkdir(parents=True)
    discovery = DiscoveryResult(Path("Weixin.exe"), "4.1.15.9", 1,
        account.name, account, storage)
    with pytest.raises(Exception) as raised:
        provider.collect(discovery, __import__("threading").Event())
    assert getattr(raised.value, "code", "") == "UNSUPPORTED_ACCESS_VERSION"


def test_41115_family_uses_validated_cipher_shape():
    assert cipher_parameters_for_version("4.1.15.10") == Cipher411156.parameters


def test_live_verified_4111513_is_an_exact_profile():
    profile = profile_for_version("4.1.15.13")

    assert profile.exact
    assert profile.access_reference == "4.1.15.6"
    assert profile.schema_reference == "4.1.15.6"
    assert profile.cipher_reference == "4.1.15.6"
