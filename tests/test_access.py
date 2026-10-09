import ctypes
import hashlib
import hmac
import json
import pickle
import struct
from ctypes import wintypes
from pathlib import Path
from threading import Event

import pytest

import wtx.access as access
import wtx.access_windows as access_windows
from wtx.access import (
    ALLOWED_PROCESS_ACCESS,
    PROCESS_TERMINATE,
    PROCESS_VM_OPERATION,
    PROCESS_VM_WRITE,
    AccessOutcome,
    ReadableRegion,
    UnsupportedVersionError,
    Wechat411363AccessProvider,
    provider_for,
)
from wtx.discovery import DiscoveryResult


def _page(secret: bytes, label: bytes) -> bytes:
    body = b"SYNTHETIC-DB-PAGE\0" + label.ljust(64, b".")
    return body + hmac.new(secret, body, hashlib.sha256).digest()


def _verify(page: bytes, secret: bytes) -> bool:
    body, signature = page[:-32], page[-32:]
    return hmac.compare_digest(
        signature,
        hmac.new(secret, body, hashlib.sha256).digest(),
    )


def _record(path: Path, candidate: bytes) -> bytes:
    encoded_path = str(path).encode("utf-8")
    return (
        access.CONFIG_CIPHER_MAGIC
        + struct.pack("<HH", len(encoded_path), len(candidate))
        + encoded_path
        + candidate
    )


def _discovery(tmp_path: Path) -> DiscoveryResult:
    root = (tmp_path / "wxid_synthetic").resolve()
    for role in ("message", "contact", "session"):
        (root / "db_storage" / role).mkdir(parents=True)
    return DiscoveryResult(
        executable=Path("Weixin.exe"),
        version="4.1.13.63",
        pid=41363,
        account_id="wxid_synthetic",
        account_root=root,
        db_storage=root / "db_storage",
    )


class SyntheticReadableProcess:
    def __init__(self, payloads, alive=None):
        self._payloads = [bytes(payload) for payload in payloads]
        self._alive = iter(alive) if alive is not None else None
        self.read_sizes = []
        self.closed = False

    def readable_regions(self):
        address = 0x10000
        regions = []
        for payload in self._payloads:
            regions.append(ReadableRegion(address, len(payload)))
            address += len(payload) + 0x1000
        return tuple(regions)

    def read(self, address, size):
        self.read_sizes.append(size)
        region_address = 0x10000
        for payload in self._payloads:
            end = region_address + len(payload)
            if region_address <= address < end:
                offset = address - region_address
                return payload[offset : offset + size]
            region_address = end + 0x1000
        return b""

    def is_alive(self):
        if self._alive is None:
            return True
        try:
            return next(self._alive)
        except StopIteration:
            return False

    def close(self):
        self.closed = True


class SyntheticReadableRegionSource:
    def __init__(self, payloads, alive=None):
        self.process = SyntheticReadableProcess(payloads, alive)
        self.open_calls = []

    def open_process(self, pid, access_mask):
        self.open_calls.append((pid, access_mask))
        return self.process


class FakeFunction:
    def __init__(self, callback):
        self.callback = callback
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.callback(*args)


class FakeAccessKernel32:
    def __init__(self, regions=None, *, handle=0x1_0000_0002, last_error=87):
        self.handle = handle
        self.last_error = last_error
        self.regions = regions or {}
        self.open_calls = []
        self.read_calls = []
        self.closed = []
        self.OpenProcess = FakeFunction(self._open_process)
        self.VirtualQueryEx = FakeFunction(self._virtual_query)
        self.ReadProcessMemory = FakeFunction(self._read_process_memory)
        self.GetExitCodeProcess = FakeFunction(self._get_exit_code)
        self.CloseHandle = FakeFunction(self._close)
        self.GetLastError = FakeFunction(lambda: self.last_error)

    def _open_process(self, access_mask, inherit, pid):
        self.open_calls.append((access_mask, inherit, pid))
        return self.handle

    def _virtual_query(self, _handle, address_pointer, information_pointer, _size):
        address = int(address_pointer.value or 0)
        values = self.regions.get(address)
        if values is None:
            return 0
        state, protection, size = values
        information = ctypes.cast(
            information_pointer,
            ctypes.POINTER(access_windows.MEMORY_BASIC_INFORMATION),
        ).contents
        information.BaseAddress = address
        information.RegionSize = size
        information.State = state
        information.Protect = protection
        return ctypes.sizeof(information)

    def _read_process_memory(
        self, _handle, address_pointer, buffer, size, count_pointer
    ):
        address = int(address_pointer.value or 0)
        self.read_calls.append((address, size))
        payload = b"synthetic-memory"[:size]
        ctypes.memmove(buffer, payload, len(payload))
        count_pointer._obj.value = len(payload)
        return True

    def _get_exit_code(self, _handle, exit_code_pointer):
        exit_code_pointer._obj.value = access_windows.STILL_ACTIVE
        return True

    def _close(self, handle):
        self.closed.append(handle)
        return True


def _provider(source, **kwargs):
    return Wechat411363AccessProvider(source, _verify, **kwargs)


def test_only_the_supported_version_selects_the_411363_provider():
    selected = provider_for(
        "4.1.13.63",
        region_source=SyntheticReadableRegionSource(()),
        page_verifier=_verify,
    )

    assert isinstance(selected, Wechat411363AccessProvider)
    for version in ("4.1.13.62", "4.1.14.1", "", "4.1.13.63 "):
        with pytest.raises(UnsupportedVersionError) as raised:
            provider_for(version)
        assert raised.value.code == "UNSUPPORTED_ACCESS_VERSION"


def test_411365_selects_distinct_access_profile_and_preserves_version_gate(tmp_path):
    from wtx.access import Wechat411365AccessProvider

    selected = provider_for(
        "4.1.13.65",
        region_source=SyntheticReadableRegionSource(()),
        page_verifier=_verify,
    )
    assert isinstance(selected, Wechat411365AccessProvider)
    assert selected.version == "4.1.13.65"
    assert selected.adapter_version == "wechat-4.1.13.65-v3"
    with pytest.raises(UnsupportedVersionError):
        selected.collect(_discovery(tmp_path), Event())


def test_411365_material_is_labeled_with_its_own_access_profile(tmp_path):
    from dataclasses import replace

    discovery = replace(_discovery(tmp_path), version="4.1.13.65")
    database = discovery.db_storage / "message" / "MSG0.db"
    secret = bytes(range(32))
    database.write_bytes(_page(secret, b"version-65"))
    source = SyntheticReadableRegionSource((_record(database, secret),))
    provider = provider_for(
        discovery.version, region_source=source, page_verifier=_verify,
    )

    material = provider.collect(discovery, Event())
    try:
        assert material.outcome is AccessOutcome.READY
        assert material.adapter_version == "wechat-4.1.13.65-v3"
        assert tuple(material.by_relative_path) == ("db_storage/message/MSG0.db",)
    finally:
        material.clear()


def test_verified_entries_use_canonical_relative_database_paths(tmp_path):
    discovery = _discovery(tmp_path)
    database_secrets = {
        discovery.db_storage / "message" / "MSG0.db": bytes(range(32)),
        discovery.db_storage / "contact" / "Contact.db": b"c" * 32,
        discovery.db_storage / "session" / "Session.db": b"s" * 32,
    }
    records = []
    verifier_calls = []
    for database, secret in database_secrets.items():
        database.write_bytes(_page(secret, database.name.encode("ascii")))
        records.append(_record(database, secret))

    def recording_verifier(page, secret):
        verifier_calls.append((page, bytes(secret)))
        return _verify(page, secret)

    source = SyntheticReadableRegionSource(
        (b"noise" + b"--".join(reversed(records)) + b"tail",)
    )
    material = Wechat411363AccessProvider(
        source,
        recording_verifier,
        chunk_size=17,
    ).collect(discovery, Event())

    assert material.outcome is AccessOutcome.READY
    assert tuple(material.by_relative_path) == (
        "db_storage/contact/Contact.db",
        "db_storage/message/MSG0.db",
        "db_storage/session/Session.db",
    )
    assert len(verifier_calls) == 3
    for page, candidate in verifier_calls:
        assert any(
            page == database.read_bytes() and candidate == secret
            for database, secret in database_secrets.items()
        )
    material.clear()


def test_unmatched_and_duplicate_candidates_have_sorted_stable_codes(tmp_path):
    discovery = _discovery(tmp_path)
    unmatched_db = discovery.db_storage / "message" / "unmatched.db"
    duplicate_db = discovery.db_storage / "message" / "duplicate.db"
    expected = b"e" * 32
    unmatched_db.write_bytes(_page(expected, b"unmatched"))
    duplicate_db.write_bytes(_page(expected, b"duplicate"))
    payload = b"".join(
        (
            _record(unmatched_db, b"x" * 32),
            _record(duplicate_db, expected),
            _record(duplicate_db, expected),
        )
    )

    material = _provider(SyntheticReadableRegionSource((payload,))).collect(
        discovery, Event()
    )

    assert tuple(material.by_relative_path) == (
        "db_storage/message/duplicate.db",
    )
    assert tuple((item.relative_path, item.code) for item in material.diagnostics) == (
        ("db_storage/message/duplicate.db", "DUPLICATE_CANDIDATE"),
        ("db_storage/message/unmatched.db", "CANDIDATE_UNMATCHED"),
    )
    with material.by_relative_path["db_storage/message/duplicate.db"] as secret:
        assert secret.reveal() == expected


def test_candidate_classification_is_independent_of_record_order(tmp_path):
    discovery = _discovery(tmp_path)
    mixed = discovery.db_storage / "message" / "mixed.db"
    unmatched = discovery.db_storage / "message" / "unmatched.db"
    expected = b"m" * 32
    mixed.write_bytes(_page(expected, b"mixed"))
    unmatched.write_bytes(_page(b"z" * 32, b"unmatched"))
    records = (
        _record(mixed, b"a" * 32),
        _record(mixed, expected),
        _record(mixed, expected),
        _record(unmatched, b"b" * 32),
        _record(unmatched, b"c" * 32),
    )

    def collect(ordered_records):
        verifier_calls = []

        def verifier(page, candidate):
            verifier_calls.append(bytes(candidate))
            return _verify(page, candidate)

        material = Wechat411363AccessProvider(
            SyntheticReadableRegionSource((b"".join(ordered_records),)),
            verifier,
        ).collect(discovery, Event())
        revealed = {}
        for path, value in material.by_relative_path.items():
            with value as secret:
                revealed[path] = secret.reveal()
        return material.outcome, material.diagnostics, revealed, verifier_calls

    forward = collect(records)
    reversed_order = collect(tuple(reversed(records)))

    assert forward == reversed_order
    assert forward[0] is AccessOutcome.READY
    assert forward[2] == {"db_storage/message/mixed.db": expected}
    assert tuple((item.relative_path, item.code) for item in forward[1]) == (
        ("db_storage/message/mixed.db", "CANDIDATE_UNMATCHED"),
        ("db_storage/message/mixed.db", "DUPLICATE_CANDIDATE"),
        ("db_storage/message/unmatched.db", "CANDIDATE_UNMATCHED"),
        ("db_storage/message/unmatched.db", "CANDIDATE_UNMATCHED"),
        ("db_storage/message/unmatched.db", "DUPLICATE_CANDIDATE"),
    )
    assert forward[3] == [b"a" * 32, expected, b"b" * 32, b"c" * 32]


def test_every_temporary_candidate_buffer_is_zeroized(tmp_path, monkeypatch):
    discovery = _discovery(tmp_path)
    database = discovery.db_storage / "message" / "messages.db"
    expected = b"v" * 32
    database.write_bytes(_page(expected, b"messages"))
    payload = _record(database, b"w" * 31) + _record(database, expected)
    zeroized = []
    real_zeroize = access._zeroize

    def recording_zeroize(value):
        real_zeroize(value)
        zeroized.append(value)

    monkeypatch.setattr(access, "_zeroize", recording_zeroize)
    material = _provider(SyntheticReadableRegionSource((payload,))).collect(
        discovery, Event()
    )

    candidate_buffers = [value for value in zeroized if len(value) in (31, 32)]
    assert len(candidate_buffers) == 2
    assert all(value == bytearray(len(value)) for value in candidate_buffers)
    assert [item.code for item in material.diagnostics] == [
        "DUPLICATE_CANDIDATE",
        "INVALID_CANDIDATE_LENGTH",
    ]
    material.clear()


def test_access_material_is_memory_only_and_its_display_is_redacted(tmp_path):
    discovery = _discovery(tmp_path)
    database = discovery.db_storage / "contact" / "Contact.db"
    secret = b"p" * 32
    assert len(secret) == 32
    database.write_bytes(_page(secret, b"contact"))
    material = _provider(
        SyntheticReadableRegionSource((_record(database, secret),))
    ).collect(discovery, Event())

    rendered = repr(material)
    assert "AccessMaterial(databases=1" in rendered
    assert secret.hex() not in rendered
    assert secret.decode("ascii") not in rendered
    assert str(database) not in rendered
    with pytest.raises(TypeError, match="memory-only"):
        pickle.dumps(material)
    with pytest.raises(TypeError):
        json.dumps(material)
    with pytest.raises(TypeError, match="memory-only"):
        material.to_json()

    backing = next(iter(material.by_relative_path.values()))._value
    material.clear()
    assert backing == bytearray(32)
    assert material.by_relative_path == {}


def test_verifier_retained_mutable_candidates_are_zeroized_after_classification(
    tmp_path
):
    discovery = _discovery(tmp_path)
    database = discovery.db_storage / "message" / "messages.db"
    expected = b"v" * 32
    database.write_bytes(_page(expected, b"messages"))
    retained = []
    observed = []

    def retaining_verifier(page, candidate):
        retained.append(candidate)
        observed.append(bytes(candidate))
        return _verify(page, candidate)

    material = Wechat411363AccessProvider(
        SyntheticReadableRegionSource(
            (_record(database, b"a" * 32) + _record(database, expected),)
        ),
        retaining_verifier,
    ).collect(discovery, Event())

    assert observed == [b"a" * 32, expected]
    assert all(isinstance(candidate, bytearray) for candidate in retained)
    assert all(candidate == bytearray(32) for candidate in retained)
    assert tuple(material.by_relative_path) == ("db_storage/message/messages.db",)
    with material.by_relative_path["db_storage/message/messages.db"] as secret:
        assert secret.reveal() == expected


def test_pre_cancelled_collection_is_recoverable_without_opening_process(tmp_path):
    cancel = Event()
    cancel.set()
    source = SyntheticReadableRegionSource(())

    material = _provider(source).collect(_discovery(tmp_path), cancel)

    assert material.outcome is AccessOutcome.CANCELLED
    assert material.recoverable is True
    assert source.open_calls == []
    assert [item.code for item in material.diagnostics] == ["COLLECTION_CANCELLED"]


def test_throwing_clock_after_open_still_closes_process(tmp_path):
    source = SyntheticReadableRegionSource((b"unused",))

    def throwing_clock():
        raise RuntimeError("synthetic clock failure")

    with pytest.raises(RuntimeError, match="clock failure"):
        _provider(source, clock=throwing_clock).collect(_discovery(tmp_path), Event())

    assert source.process.closed is True


def test_process_disappearance_clears_partial_material_and_is_recoverable(tmp_path):
    discovery = _discovery(tmp_path)
    database = discovery.db_storage / "contact" / "Contact.db"
    secret = b"z" * 32
    database.write_bytes(_page(secret, b"contact"))
    source = SyntheticReadableRegionSource(
        (_record(database, secret) + b"padding" * 20,),
        alive=(True, True, False),
    )

    material = _provider(source, chunk_size=len(_record(database, secret))).collect(
        discovery, Event()
    )

    assert material.outcome is AccessOutcome.PROCESS_DISAPPEARED
    assert material.recoverable is True
    assert material.by_relative_path == {}
    assert [item.code for item in material.diagnostics] == [
        "PROCESS_DISAPPEARED"
    ]
    assert source.process.closed is True


def test_cancellation_set_by_a_read_is_observed_before_returning_ready(tmp_path):
    discovery = _discovery(tmp_path)
    cancel = Event()
    source = SyntheticReadableRegionSource((b"one chunk",))
    original_read = source.process.read

    def cancelling_read(address, size):
        payload = original_read(address, size)
        cancel.set()
        return payload

    source.process.read = cancelling_read

    material = _provider(source).collect(discovery, cancel)

    assert material.outcome is AccessOutcome.CANCELLED
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == ["COLLECTION_CANCELLED"]
    assert source.process.closed is True


def test_verifier_cancellation_stops_before_next_candidate_and_zeroizes_batch(
    tmp_path, monkeypatch
):
    discovery = _discovery(tmp_path)
    cancel = Event()
    records = []
    expected_call = b"a" * 32
    fixtures = (("c.db", b"c" * 32), ("b.db", b"b" * 32), ("a.db", expected_call))
    for name, secret in fixtures:
        database = discovery.db_storage / "message" / name
        database.write_bytes(_page(secret, name.encode("ascii")))
        records.append(_record(database, secret))
    captured = []
    real_feed = access._CipherRecordScanner.feed

    def capturing_feed(scanner, payload):
        batch = real_feed(scanner, payload)
        captured.extend(candidate for _path, candidate in batch)
        return batch

    verifier_calls = []

    def cancelling_verifier(page, candidate):
        verifier_calls.append(bytes(candidate))
        cancel.set()
        return _verify(page, candidate)

    monkeypatch.setattr(access._CipherRecordScanner, "feed", capturing_feed)
    material = Wechat411363AccessProvider(
        SyntheticReadableRegionSource((b"".join(records),)),
        cancelling_verifier,
    ).collect(discovery, cancel)

    assert verifier_calls == [expected_call]
    assert material.outcome is AccessOutcome.CANCELLED
    assert material.by_relative_path == {}
    assert [item.code for item in material.diagnostics] == ["COLLECTION_CANCELLED"]
    assert len(captured) == 3
    assert all(candidate == bytearray(32) for candidate in captured)


def test_verifier_deadline_stops_before_next_candidate(tmp_path):
    discovery = _discovery(tmp_path)
    records = []
    expected_call = b"a" * 32
    for name, secret in (("b.db", b"b" * 32), ("a.db", expected_call)):
        database = discovery.db_storage / "message" / name
        database.write_bytes(_page(secret, name.encode("ascii")))
        records.append(_record(database, secret))
    now = [0.0]
    verifier_calls = []

    def slow_verifier(page, candidate):
        verifier_calls.append(bytes(candidate))
        now[0] = 2.0
        return _verify(page, candidate)

    material = Wechat411363AccessProvider(
        SyntheticReadableRegionSource((b"".join(records),)),
        slow_verifier,
        max_elapsed_seconds=1.0,
        clock=lambda: now[0],
    ).collect(discovery, Event())

    assert verifier_calls == [expected_call]
    assert material.outcome is AccessOutcome.SCAN_LIMIT_REACHED
    assert material.by_relative_path == {}
    assert [item.code for item in material.diagnostics] == [
        "SCAN_TIME_LIMIT_REACHED"
    ]


def test_unmatched_candidate_is_zeroized_before_next_database_verifier(
    tmp_path, monkeypatch
):
    discovery = _discovery(tmp_path)
    first = discovery.db_storage / "message" / "a.db"
    second = discovery.db_storage / "message" / "b.db"
    first.write_bytes(_page(b"a" * 32, b"first"))
    second.write_bytes(_page(b"b" * 32, b"second"))
    payload = _record(first, b"x" * 32) + _record(second, b"b" * 32)
    captured = []
    real_feed = access._CipherRecordScanner.feed

    def capturing_feed(scanner, chunk):
        batch = real_feed(scanner, chunk)
        captured.extend(candidate for _path, candidate in batch)
        return batch

    verifier_calls = []

    def verifier(page, candidate):
        if verifier_calls:
            assert captured[0] == bytearray(32)
        verifier_calls.append(bytes(candidate))
        return _verify(page, candidate)

    monkeypatch.setattr(access._CipherRecordScanner, "feed", capturing_feed)
    material = Wechat411363AccessProvider(
        SyntheticReadableRegionSource((payload,)),
        verifier,
    ).collect(discovery, Event())

    assert verifier_calls == [b"x" * 32, b"b" * 32]
    assert all(candidate == bytearray(32) for candidate in captured)
    assert tuple(material.by_relative_path) == ("db_storage/message/b.db",)
    with material.by_relative_path["db_storage/message/b.db"] as secret:
        assert secret.reveal() == b"b" * 32


def test_ambiguous_verified_candidates_are_zeroized_before_next_database(
    tmp_path, monkeypatch
):
    discovery = _discovery(tmp_path)
    first = discovery.db_storage / "message" / "a.db"
    second = discovery.db_storage / "message" / "b.db"
    first.write_bytes(_page(b"a" * 32, b"first"))
    second.write_bytes(_page(b"b" * 32, b"second"))
    payload = b"".join(
        (
            _record(first, b"a" * 32),
            _record(first, b"c" * 32),
            _record(second, b"b" * 32),
        )
    )
    captured = []
    real_feed = access._CipherRecordScanner.feed

    def capturing_feed(scanner, chunk):
        batch = real_feed(scanner, chunk)
        captured.extend(candidate for _path, candidate in batch)
        return batch

    verifier_calls = []

    def verifier(_page, candidate):
        if len(verifier_calls) == 2:
            assert captured[:2] == [bytearray(32), bytearray(32)]
        verifier_calls.append(bytes(candidate))
        return True

    monkeypatch.setattr(access._CipherRecordScanner, "feed", capturing_feed)
    material = Wechat411363AccessProvider(
        SyntheticReadableRegionSource((payload,)),
        verifier,
    ).collect(discovery, Event())

    assert verifier_calls == [b"a" * 32, b"c" * 32, b"b" * 32]
    assert all(candidate == bytearray(32) for candidate in captured)
    assert tuple(material.by_relative_path) == ("db_storage/message/b.db",)
    material.clear()


def test_process_disappearance_during_region_enumeration_is_recoverable(tmp_path):
    source = SyntheticReadableRegionSource(())

    def disappeared():
        raise ProcessLookupError("synthetic disappearance")
        yield

    source.process.readable_regions = disappeared

    material = _provider(source).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.PROCESS_DISAPPEARED
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == [
        "PROCESS_DISAPPEARED"
    ]
    assert source.process.closed is True


def test_process_lookup_error_during_read_is_recoverable(tmp_path):
    source = SyntheticReadableRegionSource((b"one chunk",))

    def disappeared(_address, _size):
        raise ProcessLookupError("synthetic disappearance")

    source.process.read = disappeared

    material = _provider(source).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.PROCESS_DISAPPEARED
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == [
        "PROCESS_DISAPPEARED"
    ]
    assert source.process.closed is True


def test_process_lookup_error_while_opening_is_recoverable(tmp_path):
    source = SyntheticReadableRegionSource(())

    def disappeared(_pid, _access_mask):
        raise ProcessLookupError("synthetic disappearance")

    source.open_process = disappeared

    material = _provider(source).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.PROCESS_DISAPPEARED
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == [
        "PROCESS_DISAPPEARED"
    ]


def test_process_is_opened_with_query_and_read_rights_only(tmp_path):
    source = SyntheticReadableRegionSource(())
    material = _provider(source).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.MATERIAL_NOT_FOUND
    assert source.open_calls == [(41363, ALLOWED_PROCESS_ACCESS)]
    assert ALLOWED_PROCESS_ACCESS & (
        PROCESS_TERMINATE | PROCESS_VM_OPERATION | PROCESS_VM_WRITE
    ) == 0
    assert source.process.closed is True


def test_windows_reader_enforces_rights_and_defines_win32_signatures():
    api = FakeAccessKernel32()
    source = access_windows.WindowsReadableRegionSource(api)

    with pytest.raises(ValueError, match="read/query"):
        source.open_process(41363, ALLOWED_PROCESS_ACCESS | PROCESS_VM_WRITE)
    process = source.open_process(41363, ALLOWED_PROCESS_ACCESS)

    assert api.open_calls == [(ALLOWED_PROCESS_ACCESS, False, 41363)]
    assert ALLOWED_PROCESS_ACCESS & 0x0400 == 0x0400
    assert ALLOWED_PROCESS_ACCESS & 0x1000 == 0
    assert api.GetLastError.argtypes == []
    assert api.GetLastError.restype is wintypes.DWORD
    assert api.OpenProcess.argtypes == [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    assert api.OpenProcess.restype is wintypes.HANDLE
    assert api.ReadProcessMemory.argtypes[0] is wintypes.HANDLE
    assert api.GetExitCodeProcess.argtypes == [wintypes.HANDLE, wintypes.LPDWORD]
    assert api.CloseHandle.argtypes == [wintypes.HANDLE]
    process.close()


@pytest.mark.parametrize(
    ("error_code", "outcome", "diagnostic"),
    (
        (5, "process_access_denied", "PROCESS_ACCESS_DENIED"),
        (87, "process_invalid", "PROCESS_INVALID"),
        (6, "process_disappeared", "PROCESS_DISAPPEARED"),
        (998, "process_query_failed", "PROCESS_QUERY_FAILED"),
    ),
)
def test_open_process_errors_preserve_and_map_win32_codes(
    tmp_path, error_code, outcome, diagnostic
):
    api = FakeAccessKernel32(handle=0, last_error=error_code)
    source = access_windows.WindowsReadableRegionSource(api)

    material = _provider(source).collect(_discovery(tmp_path), Event())

    assert material.outcome.value == outcome
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == [diagnostic]


def test_open_process_error_preserves_typed_win32_failure():
    source = access_windows.WindowsReadableRegionSource(
        FakeAccessKernel32(handle=0, last_error=5)
    )

    with pytest.raises(access_windows.Win32ProcessError) as raised:
        source.open_process(41363, ALLOWED_PROCESS_ACCESS)

    assert raised.value.operation == "OpenProcess"
    assert raised.value.error_code == 5


@pytest.mark.parametrize(
    ("error_code", "outcome", "diagnostic"),
    (
        (5, "process_access_denied", "PROCESS_ACCESS_DENIED"),
        (998, "process_query_failed", "PROCESS_QUERY_FAILED"),
    ),
)
def test_virtual_query_failure_is_not_reported_as_empty_success(
    tmp_path, error_code, outcome, diagnostic
):
    api = FakeAccessKernel32(last_error=error_code)
    source = access_windows.WindowsReadableRegionSource(api)

    material = _provider(source).collect(_discovery(tmp_path), Event())

    assert material.outcome.value == outcome
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == [diagnostic]


def test_virtual_query_error_preserves_typed_win32_failure():
    api = FakeAccessKernel32(last_error=5)
    process = access_windows.WindowsReadableRegionSource(api).open_process(
        41363, ALLOWED_PROCESS_ACCESS
    )

    with pytest.raises(access_windows.Win32ProcessError) as raised:
        tuple(process.readable_regions())

    assert raised.value.operation == "VirtualQueryEx"
    assert raised.value.error_code == 5
    process.close()


def test_first_virtual_query_invalid_parameter_is_not_normal_exhaustion(tmp_path):
    api = FakeAccessKernel32(last_error=87)
    source = access_windows.WindowsReadableRegionSource(api)

    material = _provider(source).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.PROCESS_INVALID
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == ["PROCESS_INVALID"]


def test_virtual_query_invalid_parameter_after_success_is_normal_exhaustion():
    page = 0x1000
    api = FakeAccessKernel32(
        {0: (access_windows.MEM_COMMIT, access_windows.PAGE_READONLY, page)},
        last_error=87,
    )
    process = access_windows.WindowsReadableRegionSource(api).open_process(
        41363, ALLOWED_PROCESS_ACCESS
    )

    assert tuple(process.readable_regions()) == (ReadableRegion(0, page),)
    process.close()


def test_windows_reader_yields_only_committed_readable_regions():
    page = 0x1000
    regions = {
        0: (access_windows.MEM_COMMIT, 0x02, page),
        page: (access_windows.MEM_COMMIT, 0x10, page),
        page * 2: (access_windows.MEM_COMMIT, 0x02 | access_windows.PAGE_GUARD, page),
        page * 3: (access_windows.MEM_COMMIT, access_windows.PAGE_NOACCESS, page),
        page * 4: (0x2000, 0x02, page),
        page * 5: (access_windows.MEM_COMMIT, 0x20, page),
    }
    process = access_windows.WindowsReadableRegionSource(
        FakeAccessKernel32(regions)
    ).open_process(41363, ALLOWED_PROCESS_ACCESS)

    assert tuple(process.readable_regions()) == (
        ReadableRegion(0, page),
        ReadableRegion(page * 5, page),
    )
    process.close()


def test_windows_reader_reads_checks_liveness_and_closes_once():
    api = FakeAccessKernel32()
    process = access_windows.WindowsReadableRegionSource(api).open_process(
        41363, ALLOWED_PROCESS_ACCESS
    )

    assert process.read(0x1234, 9) == b"synthetic"
    assert process.read(0x1234, 0) == b""
    assert api.read_calls == [(0x1234, 9)]
    assert process.is_alive() is True
    process.close()
    process.close()
    assert api.closed == [api.handle]


def test_windows_reader_reports_only_aggregate_telemetry():
    page = 0x1000
    api = FakeAccessKernel32(
        {0: (access_windows.MEM_COMMIT, access_windows.PAGE_READONLY, page)}
    )
    source = access_windows.WindowsReadableRegionSource(api)
    process = source.open_process(41363, ALLOWED_PROCESS_ACCESS)

    assert tuple(process.readable_regions()) == (ReadableRegion(0, page),)
    assert process.read(0, 9) == b"synthetic"
    process.close()

    assert source.telemetry() == {
        "candidate_processes": 0,
        "open_attempts": 1,
        "opened_processes": 1,
        "open_failures": 0,
        "readable_regions": 1,
        "virtual_query_failures": 0,
        "read_attempts": 1,
        "read_successes": 1,
        "read_failures": 0,
    }


def test_unreadable_region_is_skipped_and_later_region_is_verified(tmp_path):
    discovery = _discovery(tmp_path)
    database = discovery.db_storage / "message" / "message_0.db"
    secret = b"r" * 32
    database.write_bytes(_page(secret, b"message"))
    record = _record(database, secret)

    class PartlyUnreadableProcess(SyntheticReadableProcess):
        def readable_regions(self):
            return (
                ReadableRegion(0x10000, 64),
                ReadableRegion(0x20000, len(record)),
            )

        def read(self, address, size):
            if address < 0x20000:
                raise access_windows.Win32ProcessError("ReadProcessMemory", 998)
            offset = address - 0x20000
            return record[offset : offset + size]

    source = SyntheticReadableRegionSource(())
    source.process = PartlyUnreadableProcess(())

    material = _provider(source).collect(discovery, Event())

    assert material.outcome is AccessOutcome.READY
    assert tuple(material.by_relative_path) == (
        "db_storage/message/message_0.db",
    )
    assert "REGION_READ_FAILED" in {
        item.code for item in material.diagnostics
    }


def test_scans_are_chunked_and_stop_at_the_byte_budget(tmp_path):
    source = SyntheticReadableRegionSource((b"x" * 1000,))

    material = _provider(
        source,
        chunk_size=64,
        max_scan_bytes=130,
    ).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.SCAN_LIMIT_REACHED
    assert material.recoverable is True
    assert sum(source.process.read_sizes) == 130
    assert max(source.process.read_sizes) == 64
    assert [item.code for item in material.diagnostics] == [
        "SCAN_BYTE_LIMIT_REACHED"
    ]


def test_scans_stop_at_the_elapsed_time_budget(tmp_path):
    source = SyntheticReadableRegionSource((b"x" * 1000,))
    times = iter((0.0, 0.0, 0.0, 2.0))

    material = _provider(
        source,
        chunk_size=64,
        max_elapsed_seconds=1.0,
        clock=lambda: next(times),
    ).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.SCAN_LIMIT_REACHED
    assert material.recoverable is True
    assert len(source.process.read_sizes) == 2
    assert [item.code for item in material.diagnostics] == [
        "SCAN_TIME_LIMIT_REACHED"
    ]


def test_elapsed_time_budget_is_checked_after_the_final_read(tmp_path):
    source = SyntheticReadableRegionSource((b"one chunk",))
    times = iter((0.0, 0.0, 2.0))

    material = _provider(
        source,
        max_elapsed_seconds=1.0,
        clock=lambda: next(times),
    ).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.SCAN_LIMIT_REACHED
    assert material.recoverable is True
    assert [item.code for item in material.diagnostics] == [
        "SCAN_TIME_LIMIT_REACHED"
    ]


def test_outside_missing_and_non_32_byte_records_are_never_verified(tmp_path):
    discovery = _discovery(tmp_path)
    outside = tmp_path / "outside.db"
    missing = discovery.db_storage / "message" / "missing.db"
    short = discovery.db_storage / "message" / "short.db"
    outside.write_bytes(b"outside")
    short.write_bytes(b"short")
    calls = []
    source = SyntheticReadableRegionSource(
        (
            _record(outside, b"o" * 32)
            + _record(missing, b"m" * 32)
            + _record(short, b"s" * 31),
        )
    )

    material = Wechat411363AccessProvider(
        source,
        lambda page, candidate: calls.append((page, candidate)) or True,
    ).collect(discovery, Event())

    assert calls == []
    assert [item.code for item in material.diagnostics] == [
        "DATABASE_NOT_FOUND",
        "INVALID_CANDIDATE_LENGTH",
        "MATERIAL_NOT_FOUND",
        "PATH_OUTSIDE_ACCOUNT",
    ]
