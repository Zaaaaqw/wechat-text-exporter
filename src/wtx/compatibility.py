"""Capability profiles shared by the universal 4.1.x exporter."""

from __future__ import annotations

from dataclasses import dataclass
import re

from .access import provider_for
from .schema import (
    Wechat411156Adapter as Schema411156,
    Wechat411159Adapter as Schema411159,
    Wechat411365Adapter as Schema411365,
)
from .sqlcipher import (
    CipherParameters,
    Wechat411156Adapter as Cipher411156,
    Wechat411159Adapter as Cipher411159,
    Wechat411363Adapter as Cipher411363,
    Wechat411365Adapter as Cipher411365,
)


_VERSION = re.compile(r"^4\.1\.(13|15)\.\d+$")


@dataclass(frozen=True)
class CompatibilityProfile:
    application_version: str
    access_reference: str
    schema_reference: str
    cipher_reference: str
    exact: bool

    @property
    def label(self) -> str:
        return "exact" if self.exact else "capability-probed"


def profile_for_version(version: str) -> CompatibilityProfile:
    """Select a known layout family; later gates authenticate data and schema."""

    exact = {
        "4.1.13.63": ("4.1.13.63", "4.1.13.65", "4.1.13.63"),
        "4.1.13.65": ("4.1.13.65", "4.1.13.65", "4.1.13.65"),
        "4.1.15.6": ("4.1.15.6", "4.1.15.6", "4.1.15.6"),
        "4.1.15.9": ("4.1.15.9", "4.1.15.9", "4.1.15.9"),
        "4.1.15.13": ("4.1.15.6", "4.1.15.6", "4.1.15.6"),
    }
    if version in exact:
        access, schema, cipher = exact[version]
        return CompatibilityProfile(version, access, schema, cipher, True)
    match = _VERSION.fullmatch(version)
    if match is None:
        raise ValueError("VERSION_FAMILY_UNSUPPORTED")
    reference = "4.1.13.65" if match.group(1) == "13" else "4.1.15.6"
    return CompatibilityProfile(version, reference, reference, reference, False)


def access_provider_for_version(version: str, **kwargs):
    """Reuse a family collector while preserving the detected app version gate."""

    profile = profile_for_version(version)
    provider = provider_for(profile.access_reference, **kwargs)
    provider.version = version
    return provider


def schema_adapter_for_version(version: str):
    profile = profile_for_version(version)
    if profile.schema_reference == "4.1.13.65":
        adapter = Schema411365.validated_profile()
    elif profile.schema_reference == "4.1.15.9":
        adapter = Schema411159.candidate_profile()
    else:
        adapter = Schema411156.candidate_profile()
    return adapter


def cipher_parameters_for_version(version: str) -> CipherParameters:
    reference = profile_for_version(version).cipher_reference
    return {
        "4.1.13.63": Cipher411363.parameters,
        "4.1.13.65": Cipher411365.parameters,
        "4.1.15.6": Cipher411156.parameters,
        "4.1.15.9": Cipher411159.parameters,
    }[reference]
