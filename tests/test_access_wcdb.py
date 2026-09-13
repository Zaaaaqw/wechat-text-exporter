import hashlib
import hmac
import struct
from pathlib import Path
from threading import Event

import wtx.access as access
from wtx.access import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_MAX_ELAPSED_SECONDS,
    DEFAULT_MAX_SCAN_BYTES,
    MAX_REGION_BYTES,
    AccessOutcome,
    ReadableRegion,
    Wechat411363AccessProvider,
)
from wtx.access_model import AccessMaterial
from wtx.access_wcdb import (
    MAX_ENCODED_CIPHER_BYTES,
    WCDB_CIPHER_OBJECT_OFFSET,
    WCDB_CIPHER_XOR_MASK,
    WCDB_CONFIG_MARKER,
    WcdbObjectScanner,
    decode_cipher_literals,
    range_is_readable,
    unpack_cipher_value,
)
from wtx.discovery import DiscoveryResult


BASE = 0x10000


def _page(secret: bytes) -> bytes:
    body = b"fixture-page".ljust(96, b".")
    return body + hmac.new(secret, body, hashlib.sha256).digest()


def _verify(page: bytes, secret: bytearray) -> bool:
    body, signature = page[:-32], page[-32:]
    return hmac.compare_digest(signature, hmac.new(secret, body, hashlib.sha256).digest())


def _discovery(tmp_path: Path) -> DiscoveryResult:
    root = tmp_path / "fixture-account"
    storage = root / "db_storage"
    storage.mkdir(parents=True)
    return DiscoveryResult(Path("Weixin.exe"), "4.1.13.63", 101, root.name, root, storage)


def _encode(value: bytes) -> bytes:
    return bytes(
        byte ^ WCDB_CIPHER_XOR_MASK[index % len(WCDB_CIPHER_XOR_MASK)]
        for index, byte in enumerate(value)
    )


def _object_memory(secret: bytes) -> bytes:
    memory = bytearray(0x800)
    marker_address = BASE + 0x300
    node_address = BASE + 0x100
    config_address = BASE + 0x400
    data_address = BASE + 0x580
    salt = bytes(range(16))
    literal = (
        b"prefix:" + b"x'" + secret.hex().encode("ascii")
        + salt.hex().encode("ascii") + b"':suffix"
    )
    encoded = _encode(literal)
    memory[marker_address - BASE : marker_address - BASE + len(WCDB_CONFIG_MARKER)] = WCDB_CONFIG_MARKER
    struct.pack_into("<Q", memory, node_address - BASE + 0x10, marker_address)
    struct.pack_into("<Q", memory, node_address - BASE + 0x18, len(WCDB_CONFIG_MARKER))
    struct.pack_into("<Q", memory, node_address - BASE + 0x28, config_address)
    struct.pack_into("<Q", memory, config_address - BASE + WCDB_CIPHER_OBJECT_OFFSET + 0x08, data_address)
    struct.pack_into("<Q", memory, config_address - BASE + WCDB_CIPHER_OBJECT_OFFSET + 0x10, len(encoded))
    memory[data_address - BASE : data_address - BASE + len(encoded)] = encoded
    return bytes(memory)


class MemoryProcess:
    def __init__(self, payload: bytes):
        self.payload = payload
        self.closed = False
        self.reads = []

    def readable_regions(self):
        return (ReadableRegion(BASE, len(self.payload)),)

    def read(self, address: int, size: int) -> bytes:
        self.reads.append((address, size))
        offset = address - BASE
        if offset < 0 or offset >= len(self.payload):
            return b""
        return self.payload[offset : offset + size]

    def is_alive(self):
        return True

    def close(self):
        self.closed = True


class MultiProcessSource:
    def __init__(self, payloads):
        self.processes = {pid: MemoryProcess(payload) for pid, payload in payloads.items()}
        self.open_calls = []

    def candidate_pids(self, discovery):
        return tuple(self.processes)

    def open_process(self, pid, access_mask):
        self.open_calls.append((pid, access_mask))
        return self.processes[pid]


def test_profile_scanner_finds_split_marker_and_aligned_pointer_node():
    payload = _object_memory(b"k" * 32)
    scanner = WcdbObjectScanner()
    for offset in range(0, len(payload), 37):
        scanner.feed(BASE + offset, payload[offset : offset + 37])
    scanner.begin_node_scan()
    for offset in range(0, len(payload), 41):
        scanner.feed_nodes(BASE + offset, payload[offset : offset + 41])

    assert scanner.config_pointers() == (BASE + 0x400,)
    scanner.clear()
    assert scanner.config_pointers() == ()


def test_second_pass_obeys_byte_budget_and_cancellation(tmp_path):
    payload = _object_memory(b"b" * 32)
    process = MemoryProcess(payload)
    source = MultiProcessSource({101: payload})
    provider = Wechat411363AccessProvider(source, _verify, chunk_size=41)
    scanner = WcdbObjectScanner()
    scanner.feed(BASE, payload)
    regions = tuple(process.readable_regions())

    consumed, result = provider._scan_object_nodes(
        process, regions, scanner, Event(), provider._clock(), 0
    )
    assert consumed == 0
    assert result.outcome is AccessOutcome.SCAN_LIMIT_REACHED

    cancel = Event()
    cancel.set()
    consumed, result = provider._scan_object_nodes(
        process, regions, scanner, cancel, provider._clock(), len(payload)
    )
    assert consumed == 0
    assert result.outcome is AccessOutcome.CANCELLED

    process.read = lambda _address, _size: b""
    consumed, result = provider._scan_object_nodes(
        process, regions, scanner, Event(), provider._clock(), len(payload)
    )
    assert consumed == 0
    assert result is None

    def unreadable(_address, _size):
        raise OSError("fixture unreadable region")

    process.read = unreadable
    consumed, result = provider._scan_object_nodes(
        process, regions, scanner, Event(), provider._clock(), len(payload)
    )
    assert consumed == 0
    assert result is None


def test_profile_mask_and_literal_decoder_are_exact_and_mutable():
    assert WCDB_CIPHER_XOR_MASK.hex() == (
        "d2c7442458020000004889442450488b450048844c2448488944254048584c24"
    )
    secret = bytes(range(32))
    salt = bytes(range(16))
    encoded = bytearray(
        _encode(
            b"noise x'" + secret.hex().encode("ascii")
            + salt.hex().encode("ascii") + b"' tail"
        )
    )

    candidates = decode_cipher_literals(encoded)

    assert candidates == (bytearray(secret),)
    assert all(isinstance(candidate, bytearray) for candidate in candidates)


def test_pointer_and_object_bounds_are_conservative():
    regions = (ReadableRegion(BASE, 0x1000),)
    assert range_is_readable(BASE + 10, 20, regions)
    assert not range_is_readable(BASE - 1, 20, regions)
    assert not range_is_readable(BASE + 0xFF0, 32, regions)
    assert unpack_cipher_value(struct.pack("<QQ", BASE + 20, 75)) == (BASE + 20, 75)
    assert unpack_cipher_value(struct.pack("<QQ", 1, 75)) is None
    assert unpack_cipher_value(struct.pack("<QQ", BASE + 20, MAX_ENCODED_CIPHER_BYTES + 1)) is None


def test_real_object_layout_candidate_is_verified_against_each_database(tmp_path):
    discovery = _discovery(tmp_path)
    expected = b"v" * 32
    database = discovery.db_storage / "message" / "MSG0.db"
    database.parent.mkdir()
    database.write_bytes(_page(expected))
    source = MultiProcessSource({101: _object_memory(expected)})

    material = Wechat411363AccessProvider(source, _verify, chunk_size=37).collect(discovery, Event())

    assert material.outcome is AccessOutcome.READY
    assert tuple(material.by_relative_path) == ("db_storage/message/MSG0.db",)
    with material.by_relative_path["db_storage/message/MSG0.db"] as secret:
        assert secret.reveal() == expected


def test_all_candidate_processes_are_scanned_until_material_is_found(tmp_path):
    discovery = _discovery(tmp_path)
    expected = b"z" * 32
    database = discovery.db_storage / "Contact.db"
    database.write_bytes(_page(expected))
    source = MultiProcessSource(
        {101: b"no marker", 202: _object_memory(expected), 303: b"unused"}
    )

    material = Wechat411363AccessProvider(source, _verify, chunk_size=41).collect(discovery, Event())

    assert material.outcome is AccessOutcome.READY
    assert [pid for pid, _mask in source.open_calls] == [101, 202]
    assert source.processes[101].closed and source.processes[202].closed
    assert not source.processes[303].closed


def test_zero_verified_keys_is_typed_not_ready(tmp_path):
    material = Wechat411363AccessProvider(
        MultiProcessSource({101: b"no object"}), _verify
    ).collect(_discovery(tmp_path), Event())

    assert material.outcome is AccessOutcome.MATERIAL_NOT_FOUND
    assert material.recoverable is True
    assert material.by_relative_path == {}
    assert [item.code for item in material.diagnostics] == ["MATERIAL_NOT_FOUND"]


def test_empty_ready_material_is_normalized_to_typed_not_ready():
    material = AccessMaterial({})

    assert material.outcome is AccessOutcome.MATERIAL_NOT_FOUND
    assert [item.code for item in material.diagnostics] == ["MATERIAL_NOT_FOUND"]


def test_scan_limited_process_does_not_hide_later_process_material(tmp_path):
    discovery = _discovery(tmp_path)
    expected = b"q" * 32
    database = discovery.db_storage / "messages.db"
    database.write_bytes(_page(expected))
    source = MultiProcessSource({101: b"n" * 8192, 202: _object_memory(expected)})

    material = Wechat411363AccessProvider(
        source, _verify, chunk_size=256, max_scan_bytes=4096
    ).collect(discovery, Event())

    assert material.outcome is AccessOutcome.READY
    assert [pid for pid, _mask in source.open_calls] == [101, 202]
    material.clear()


def test_decoded_object_candidate_is_zeroized_when_cancellation_wins(
    tmp_path, monkeypatch
):
    discovery = _discovery(tmp_path)
    expected = b"r" * 32
    database = discovery.db_storage / "messages.db"
    database.write_bytes(_page(expected))
    cancel = Event()
    source = MultiProcessSource({101: _object_memory(expected)})
    process = source.processes[101]
    original_read = process.read
    captured = []
    real_zeroize = access._zeroize

    def cancelling_read(address, size):
        payload = original_read(address, size)
        if address == BASE + 0x580:
            cancel.set()
        return payload

    def recording_zeroize(value):
        real_zeroize(value)
        if len(value) == 32:
            captured.append(value)

    process.read = cancelling_read
    monkeypatch.setattr(access, "_zeroize", recording_zeroize)

    material = Wechat411363AccessProvider(source, _verify, chunk_size=53).collect(
        discovery, cancel
    )

    assert material.outcome is AccessOutcome.CANCELLED
    assert captured and all(value == bytearray(32) for value in captured)


def test_windows_source_candidate_pid_order_is_injected_and_path_bound():
    from wtx.access_windows import WindowsReadableRegionSource

    class Kernel:
        pass

    kernel = Kernel()
    for name in (
        "GetLastError", "OpenProcess", "VirtualQueryEx", "ReadProcessMemory",
        "GetExitCodeProcess", "CloseHandle"
    ):
        function = lambda *args: 0
        function.argtypes = None
        function.restype = None
        setattr(kernel, name, function)
    discovery = DiscoveryResult(
        Path(r"C:\Fixture\Weixin.exe"), "4.1.13.63", 30,
        "fixture", Path("fixture"), Path("fixture/db_storage")
    )
    source = WindowsReadableRegionSource(
        kernel,
        process_enumerator=lambda: iter(
            ((40, Path(r"C:\Fixture\Weixin.exe")),
             (20, Path(r"C:\Other\Weixin.exe")),
             (10, Path(r"C:\Fixture\Weixin.exe")))
        ),
        working_set_reader=lambda pid: {10: 200, 30: 100, 40: 300}[pid],
    )

    assert source.candidate_pids(discovery) == (40, 10, 30)


def test_production_scan_profile_covers_large_main_processes():
    assert DEFAULT_CHUNK_SIZE == 2 * 1024 * 1024
    assert DEFAULT_MAX_SCAN_BYTES >= 2 * 1024 * 1024 * 1024
    assert DEFAULT_MAX_ELAPSED_SECONDS >= 60
    assert MAX_REGION_BYTES == 500 * 1024 * 1024


def test_single_oversized_region_is_skipped_without_reading(tmp_path):
    class OversizedProcess(MemoryProcess):
        def readable_regions(self):
            return (ReadableRegion(BASE, MAX_REGION_BYTES + 1),)

        def read(self, address, size):
            raise AssertionError("oversized region must not be read")

    source = MultiProcessSource({101: b""})
    source.processes[101] = OversizedProcess(b"")

    material = Wechat411363AccessProvider(source, _verify).collect(
        _discovery(tmp_path), Event()
    )

    assert material.outcome is AccessOutcome.MATERIAL_NOT_FOUND
