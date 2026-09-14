# WeChat Text Exporter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task, with specification-compliance review followed by code-quality review for every task.

**Goal:** Build a portable Windows application that exports every text message from the current account in WeChat 4.1.13.63 to offline HTML, CSV, and JSON while leaving the source data unchanged.

**Architecture:** A five-step Tkinter wizard orchestrates independent discovery, access-material, snapshot, decoding, parsing, and export services. Every service accepts explicit inputs and returns immutable result objects. WeChat-version knowledge is isolated in one adapter. Production readers only touch a verified snapshot; tests use synthetic databases and synthetic process/configuration readers.

**Tech Stack:** Python 3.9+, Tkinter/ttk, sqlite3, PyCryptodome, zstandard, pytest, pytest-cov, PyInstaller.

**Approved specification:** `docs/superpowers/specs/2026-09-09-wechat-text-exporter-design.md`

---

## File map

| Path | Responsibility |
|---|---|
| `pyproject.toml` | Package metadata, dependencies, pytest configuration |
| `requirements-build.txt` | Reproducible build/test dependencies |
| `src/wtx/__init__.py` | Application version |
| `src/wtx/main.py` | GUI entry point and dependency wiring |
| `src/wtx/domain.py` | Immutable domain records and result types |
| `src/wtx/privacy.py` | Redacted logging and in-memory secret lifecycle |
| `src/wtx/discovery.py` | Windows process/version/account/data-path discovery |
| `src/wtx/access.py` | Access-material interface and 4.1.13.63 provider |
| `src/wtx/snapshot.py` | Exit check, capacity check, copy, hashes, snapshot state |
| `src/wtx/sqlcipher.py` | Snapshot-page verification and SQLCipher-compatible decoding |
| `src/wtx/schema.py` | Database role and schema probing |
| `src/wtx/contacts.py` | Contact and group-member parsing/name resolution |
| `src/wtx/messages.py` | Message-shard parsing and text decoding |
| `src/wtx/pipeline.py` | Job state machine, filtering, deduplication, sorting, recovery |
| `src/wtx/export_csv.py` | RFC 4180 CSV output |
| `src/wtx/export_json.py` | Structured JSON output |
| `src/wtx/export_html.py` | Single-file offline searchable HTML output |
| `src/wtx/manifest.py` | Counts, time range, hashes, and consistency checks |
| `src/wtx/gui.py` | Five-step Tkinter wizard |
| `src/wtx/resources/app.manifest` | Windows application manifest |
| `tests/fixture_factory.py` | Synthetic account/database/configuration fixtures |
| `tests/test_*.py` | Focused unit and integration tests |
| `scripts/check_no_network.py` | Static runtime-network dependency check |
| `scripts/build.ps1` | Clean test, package, checksum, and D-drive installation |
| `README.md` | Usage, privacy model, troubleshooting, and validation |
| `THIRD_PARTY_NOTICES.txt` | Dependency notices |
| `WeChatTextExporter.spec` | PyInstaller build definition |

No production file should exceed 400 lines. Split a file before adding behavior that would cross this limit.

---

## Task 1: Establish the tested package and immutable domain model

**Files:**
- Create: `pyproject.toml`
- Create: `requirements-build.txt`
- Create: `src/wtx/__init__.py`
- Create: `src/wtx/domain.py`
- Create: `tests/test_domain.py`

- [ ] **Step 1: Write the failing domain tests**

```python
# tests/test_domain.py
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone

import pytest

from wtx.domain import ConversationType, MessageRecord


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
```

- [ ] **Step 2: Run the test and verify RED**

Run: `python -m pytest tests/test_domain.py -q`  
Expected: collection fails with `ModuleNotFoundError: No module named 'wtx'`.

- [ ] **Step 3: Add package metadata and the minimal model**

`pyproject.toml` must declare `src` package layout, Python `>=3.9`, runtime dependencies `pycryptodome>=3.20,<4` and `zstandard>=0.22,<1`, plus pytest `pythonpath=["src"]` and `testpaths=["tests"]`.

```python
# src/wtx/domain.py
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
        if self.sent_at.tzinfo is None:
            raise ValueError("sent_at must be timezone-aware")
```

- [ ] **Step 4: Run GREEN and the initial coverage check**

Run: `python -m pytest tests/test_domain.py -q --cov=wtx --cov-report=term-missing`  
Expected: 2 passed.

- [ ] **Step 5: Commit**

```powershell
git add pyproject.toml requirements-build.txt src/wtx tests/test_domain.py
git commit -m "feat: establish exporter domain model"
```

---

## Task 2: Add redacted logging and secret lifetime guarantees

**Files:**
- Create: `src/wtx/privacy.py`
- Create: `tests/test_privacy.py`

- [ ] **Step 1: Write failing privacy tests**

Tests must prove that `SecretBytes` exposes bytes only inside a context manager, overwrites its backing `bytearray` on exit, raises after clearing, and renders as `SecretBytes(<redacted>)`. Add a log-filter test containing a fake 64-character hexadecimal key, contact name, and message body; the emitted line must contain none of them.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_privacy.py -q`  
Expected: import of `wtx.privacy` fails.

- [ ] **Step 3: Implement minimal privacy primitives**

Create:

```python
class SecretBytes:
    def __init__(self, value: bytes):
        self._value = bytearray(value)
        self._cleared = False

    def reveal(self) -> bytes:
        if self._cleared:
            raise RuntimeError("secret has been cleared")
        return bytes(self._value)

    def clear(self) -> None:
        for index in range(len(self._value)):
            self._value[index] = 0
        self._cleared = True

    def __enter__(self) -> "SecretBytes":
        return self

    def __exit__(self, *_exc) -> None:
        self.clear()

    def __repr__(self) -> str:
        return "SecretBytes(<redacted>)"

class PrivacyFilter(logging.Filter):
    KEY_PATTERN = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.KEY_PATTERN.sub("<redacted-key>", str(record.msg))
        record.args = ()
        return True

def configure_logging(log_dir: Path) -> logging.Logger:
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_dir / "application.log", encoding="utf-8")
    handler.addFilter(PrivacyFilter())
    logger = logging.getLogger("wtx")
    logger.handlers[:] = [handler]
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger
```

The filter must replace 64-hex sequences with `<redacted-key>`. Production call sites must log stable technical identifiers only; the logger API must not accept message text or display names as structured fields.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_privacy.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/privacy.py tests/test_privacy.py
git commit -m "feat: protect access material and logs"
```

---

## Task 3: Discover WeChat 4.1.13.63 and the current account directory

**Files:**
- Create: `src/wtx/discovery.py`
- Create: `tests/test_discovery.py`

- [ ] **Step 1: Write failing discovery tests**

Use injected `ProcessSource`, `ConfigSource`, and `RegistrySource` fakes. Cover:

1. `Weixin.exe` version `4.1.13.63` is accepted.
2. Another version returns `UNSUPPORTED_VERSION` without scanning message contents.
3. Config path wins over registry and default paths.
4. A candidate is valid only when it contains `db_storage/message`, `db_storage/contact`, and `db_storage/session`.
5. From multiple account directories, the provider selects the account identifier tied to the running process configuration.
6. Manual selection uses the same structure validation.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_discovery.py -q`  
Expected: import of `wtx.discovery` fails.

- [ ] **Step 3: Implement the discovery interfaces and result**

```python
SUPPORTED_WECHAT_VERSION = "4.1.13.63"

@dataclass(frozen=True)
class DiscoveryResult:
    executable: Path
    version: str
    pid: int
    account_id: str
    account_root: Path
    db_storage: Path

class ProcessSource(Protocol):
    def running_wechat(self) -> Sequence[ProcessInfo]:
        pass

class ConfigSource(Protocol):
    def candidate_roots(self) -> Sequence[Path]:
        pass

class RegistrySource(Protocol):
    def candidate_roots(self) -> Sequence[Path]:
        pass
```

Implement `validate_account_root(path: Path) -> bool` and `discover_current_account(processes: ProcessSource, configs: ConfigSource, registry: RegistrySource, manual_path: Optional[Path] = None) -> DiscoveryResult`. Use Windows version resources through `ctypes` for the real process source. Read only current-user configuration and registry values containing `path`, `dir`, or `save`. Bound recursive configuration scanning to depth 3 and 10 MiB total.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_discovery.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/discovery.py tests/test_discovery.py
git commit -m "feat: discover the current WeChat account"
```

---

## Task 4: Implement the version-gated access-material provider

**Files:**
- Create: `src/wtx/access.py`
- Create: `tests/test_access.py`

- [ ] **Step 1: Write failing contract tests with synthetic readers**

Build a `ReadableRegionSource` fake containing synthetic `Config.Cipher` records and three synthetic database headers. Tests must prove:

- only version `4.1.13.63` selects `Wechat411363AccessProvider`;
- returned entries are keyed by canonical relative database path;
- every candidate is verified against the corresponding synthetic database header before acceptance;
- unmatched or duplicate candidates produce deterministic diagnostic codes;
- the returned `AccessMaterial` cannot be pickled, converted to JSON, or represented with raw bytes;
- cancellation and process disappearance return recoverable results;
- the provider opens the process read-only and never requests write, debug, or terminate rights.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_access.py -q`  
Expected: import of `wtx.access` fails.

- [ ] **Step 3: Implement the narrow provider API**

```python
@dataclass
class AccessMaterial:
    by_relative_path: dict[str, SecretBytes]
    adapter_version: str = "wechat-4.1.13.63-v1"

    def clear(self) -> None:
        for secret in self.by_relative_path.values():
            secret.clear()
        self.by_relative_path.clear()

    def __getstate__(self):
        raise TypeError("AccessMaterial is memory-only")

class AccessMaterialProvider(Protocol):
    def collect(self, discovery: DiscoveryResult, cancel: Event) -> AccessMaterial:
        pass
```

Implement `provider_for(version: str) -> AccessMaterialProvider` so it returns `Wechat411363AccessProvider` only for `4.1.13.63` and raises `UnsupportedVersionError` otherwise. The concrete provider must use a bounded, chunked read-only reader; accept only records that contain a normalized path under the discovered account root; require exactly 32 bytes of candidate material; verify each candidate against that database's first page; cap total scanned bytes and elapsed time; and clear all rejected candidates immediately. Keep Win32 calls behind an injected reader so production behavior is fully contract-tested without real process access.

- [ ] **Step 4: Run GREEN and privacy tests together**

Run: `python -m pytest tests/test_access.py tests/test_privacy.py -q`  
Expected: all tests pass and no test output contains the synthetic secret.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/access.py tests/test_access.py
git commit -m "feat: collect verified database access material"
```

---

## Task 5: Create a source-preserving consistent snapshot

**Files:**
- Create: `src/wtx/snapshot.py`
- Create: `tests/test_snapshot.py`

- [ ] **Step 1: Write failing snapshot tests**

Cover database enumeration including `-wal` and `-shm`, required-space calculation with a 10% plus 64 MiB reserve, refusal while either `Weixin.exe` or `WeChat.exe` is alive, SHA-256 equality between source and copy, `incomplete` marker behavior, successful atomic transition to `complete`, and retry from an existing valid snapshot.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_snapshot.py -q`  
Expected: import of `wtx.snapshot` fails.

- [ ] **Step 3: Implement the snapshot service**

```python
@dataclass(frozen=True)
class SnapshotResult:
    root: Path
    files: Sequence[Path]
    source_hashes: dict[str, str]
```

Implement `SnapshotService.estimate_required_bytes(db_storage: Path) -> int`, `SnapshotService.create(discovery: DiscoveryResult, destination: Path, cancel: Event) -> SnapshotResult`, and `SnapshotService.verify_source_unchanged(result: SnapshotResult, source: Path) -> bool`. Open sources with `rb`, use `copyfileobj` with a 1 MiB buffer, hash while copying, fsync destination files, and write `snapshot.json` last. Never call unlink, rename, chmod, or a database write API on the source tree.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_snapshot.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/snapshot.py tests/test_snapshot.py
git commit -m "feat: create verified read-only snapshots"
```

---

## Task 6: Decode and validate synthetic SQLCipher-compatible database pages

**Files:**
- Create: `src/wtx/sqlcipher.py`
- Create: `tests/fixture_factory.py`
- Create: `tests/test_sqlcipher.py`

- [ ] **Step 1: Add a synthetic encrypted-page factory and failing tests**

The factory must create tiny SQLite databases with known contacts/messages, transform them into encrypted fixtures using the exact parameters declared by `Wechat411363Adapter`, and return the expected key map. Tests cover correct key, wrong key, truncated page, corrupted HMAC, multi-page input, cancellation, and output beginning with `SQLite format 3\x00`.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_sqlcipher.py -q`  
Expected: import of `wtx.sqlcipher` fails.

- [ ] **Step 3: Implement pure snapshot decoding**

Define one immutable parameter object:

```python
@dataclass(frozen=True)
class CipherParameters:
    page_size: int
    key_size: int
    salt_size: int
    iv_size: int
    hmac_size: int
    reserve_size: int
    hmac_kdf_iterations: int
    hmac_algorithm: str
    plaintext_header_size: int
    hmac_salt_mask: int
    page_number_byteorder: str

class Wechat411363Adapter:
    version = "4.1.13.63"
    parameters = CipherParameters(
        page_size=4096,
        key_size=32,
        salt_size=16,
        iv_size=16,
        hmac_size=64,
        reserve_size=80,
        hmac_kdf_iterations=2,
        hmac_algorithm="sha512",
        plaintext_header_size=16,
        hmac_salt_mask=0x3A,
        page_number_byteorder="little",
    )
```

Implement `verify_first_page(page: bytes, secret: bytes, params: CipherParameters) -> bool` and `decode_database(source: Path, target: Path, secret: bytes, params: CipherParameters, cancel: Event) -> None`. Confirm every declared constant against an actual 4.1.13.63 database header plus verified access material and record the evidence in `docs/validation/4.1.13.63-cipher-profile.md`. The document stores parameter names, numeric values, database file hashes, and verification outcomes; it excludes raw keys and message content. The same constants must drive both the fixture factory and production decoder. Write decoded bytes only beneath the snapshot working directory, validate with `PRAGMA integrity_check`, and delete a failed decoded copy.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_sqlcipher.py -q`  
Expected: all tests pass for correct, corrupt, and cancellation cases.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/sqlcipher.py tests/fixture_factory.py tests/test_sqlcipher.py docs/validation/4.1.13.63-cipher-profile.md
git commit -m "feat: decode validated WeChat database snapshots"
```

---

## Task 7: Probe schemas and parse contacts and group members

**Files:**
- Create: `src/wtx/schema.py`
- Create: `src/wtx/contacts.py`
- Create: `tests/test_schema.py`
- Create: `tests/test_contacts.py`

- [ ] **Step 1: Write failing schema/contact tests**

Synthetic fixtures must cover nickname, remark, alias, empty display values, deleted contact, group identifier ending in `@chatroom`, duplicate group member, and missing member. Assert the display-name priority `remark > nickname > alias > stable ID` and that schema probing selects by required columns rather than table-name guess alone.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_schema.py tests/test_contacts.py -q`  
Expected: imports fail.

- [ ] **Step 3: Implement read-only probing and name resolution**

Open every decoded database with URI `mode=ro&immutable=1`. Build `DatabaseRole`, `TableShape`, `Contact`, and `GroupMember` immutable records. Query `sqlite_master` and `PRAGMA table_info` only, match against the adapter's required column sets, then execute parameter-free fixed SELECT statements assembled exclusively from accepted identifiers. Quote identifiers with doubled double-quotes.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_schema.py tests/test_contacts.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/schema.py src/wtx/contacts.py tests/test_schema.py tests/test_contacts.py
git commit -m "feat: resolve contacts and group members"
```

---

## Task 8: Parse text messages across every shard

**Files:**
- Create: `src/wtx/messages.py`
- Create: `tests/test_messages.py`

- [ ] **Step 1: Write failing message-parser tests**

Create at least three message shards with multiple `Msg_<hash>` tables. Include direct messages, group sender prefixes, UTF-8 text, XML-wrapped text, zstd-compressed text, an emoji-only text message, non-text type rows, duplicate message IDs, millisecond and second timestamps, empty text, and a corrupted shard. Assert that only valid text records emerge and each corrupt shard returns a diagnostic while other shards continue.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_messages.py -q`  
Expected: import of `wtx.messages` fails.

- [ ] **Step 3: Implement bounded streaming parsing**

```python
@dataclass(frozen=True)
class ShardDiagnostic:
    relative_path: str
    code: str
    detail: str

class MessageParseResult(NamedTuple):
    messages: Iterator[MessageRecord]
    diagnostics: list[ShardDiagnostic]
```

Implement `iter_text_messages(shard_paths: Iterable[Path], contacts: ContactDirectory, adapter: Wechat411363Adapter) -> MessageParseResult`. Fetch rows in batches of 1,000. Limit a decompressed field to 16 MiB. Normalize CRLF to LF, preserve intentional leading/trailing text, parse timestamps with explicit Asia/Shanghai offset, and route all type/subtype decisions through the adapter.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_messages.py -q`  
Expected: all tests pass, including partial success with the corrupted shard.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/messages.py tests/test_messages.py
git commit -m "feat: parse text messages from all shards"
```

---

## Task 9: Deduplicate, sort, and persist a restartable normalized index

**Files:**
- Create: `src/wtx/pipeline.py`
- Create: `tests/test_pipeline.py`

- [ ] **Step 1: Write failing pipeline tests**

Assert stable ordering by `(sent_at, message_id, conversation_id)`, deduplication by nonempty message ID, fallback fingerprint deduplication for empty IDs, bounded-memory insertion into a temporary SQLite index, phase checkpoint creation, resume from `parsed`, and complete removal of partial final outputs after cancellation.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_pipeline.py -q`  
Expected: import of `wtx.pipeline` fails.

- [ ] **Step 3: Implement the state machine**

Use phases `DISCOVERED`, `ACCESS_READY`, `SNAPSHOT_READY`, `DECODED`, `PARSED`, `EXPORTED`, `VERIFIED`. The normalized index schema must use a unique message key and an index on `(sent_at, message_id, conversation_id)`. Use transactions of 5,000 records and write checkpoints as JSON via temporary-file replacement.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_pipeline.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/pipeline.py tests/test_pipeline.py
git commit -m "feat: normalize messages with resumable processing"
```

---

## Task 10: Export identical CSV and JSON datasets

**Files:**
- Create: `src/wtx/export_csv.py`
- Create: `src/wtx/export_json.py`
- Create: `tests/test_export_data.py`

- [ ] **Step 1: Write failing export tests**

Use records containing commas, quotes, CRLF, Chinese, emoji, HTML markup, and a formula-looking value beginning with `=`. Assert UTF-8 BOM for CSV, RFC 4180 quoting, formula neutralization by prefixing a single quote, non-ASCII JSON preservation, explicit `+08:00`, fixed field order, and equal message-ID sets after reading both outputs back.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_export_data.py -q`  
Expected: exporter imports fail.

- [ ] **Step 3: Implement streaming writers**

Write `messages.csv.partial` and `messages.json.partial`, fsync, then rename. JSON must have `metadata` followed by a streamed `messages` array. CSV columns exactly match the approved nine fields. Neither exporter may load the entire normalized index into memory.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_export_data.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/export_csv.py src/wtx/export_json.py tests/test_export_data.py
git commit -m "feat: export consistent CSV and JSON"
```

---

## Task 11: Export a single-file offline searchable HTML archive

**Files:**
- Create: `src/wtx/export_html.py`
- Create: `tests/test_export_html.py`

- [ ] **Step 1: Write failing HTML tests**

Assert HTML escaping of message text and names, absence of `http://`, `https://`, external `<script src>`, and external stylesheets, presence of conversation/keyword/date controls, safe embedding of `</script>` text, keyboard navigation, and exact message-ID parity with JSON.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_export_html.py -q`  
Expected: import of `wtx.export_html` fails.

- [ ] **Step 3: Implement the self-contained archive**

Generate semantic HTML with embedded CSS and vanilla JavaScript. Store records as escaped JSON in an `application/json` script element, replacing `<`, `>`, `&`, U+2028, and U+2029 with Unicode escapes. Render at most 500 visible messages per page and paginate client-side. Include a `<noscript>` summary.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_export_html.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/export_html.py tests/test_export_html.py
git commit -m "feat: export searchable offline HTML"
```

---

## Task 12: Generate and independently verify the manifest

**Files:**
- Create: `src/wtx/manifest.py`
- Create: `tests/test_manifest.py`

- [ ] **Step 1: Write failing manifest tests**

Assert SHA-256 for every source snapshot and output file, adapter/application versions, single/group conversation counts, total message count, earliest/latest time, parity verification across three formats, detection of a modified output byte, and absence of message content and access material.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_manifest.py -q`  
Expected: import of `wtx.manifest` fails.

- [ ] **Step 3: Implement manifest generation and verification**

Expose `build_manifest(snapshot: SnapshotResult, exports: ExportResult, summary: ExportSummary) -> dict`, `write_manifest_atomic(manifest: dict, destination: Path) -> Path`, and `verify_delivery(manifest_path: Path) -> VerificationResult`. Hash files in 1 MiB chunks. Sort all path keys for deterministic JSON. Verification failure must preserve outputs and return exact mismatched file names.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_manifest.py -q`  
Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/manifest.py tests/test_manifest.py
git commit -m "feat: verify export integrity and parity"
```

---

## Task 13: Wire the end-to-end export job and recovery behavior

**Files:**
- Modify: `src/wtx/pipeline.py`
- Create: `tests/test_export_job.py`

- [ ] **Step 1: Write failing end-to-end tests**

Using only synthetic fixtures, execute discovery through manifest verification. Assert all seven phases, three final exports, manifest success, unchanged source hashes, `AccessMaterial.clear()` after success and after exception, partial-shard diagnostics, cancellation cleanup, and successful resume from an existing complete snapshot.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_export_job.py -q`  
Expected: `ExportJob` is missing.

- [ ] **Step 3: Implement orchestration**

Add `ExportJob.run(request, progress, cancel) -> ExportSummary`. Wrap access material in `try/finally`, pass only snapshot paths beyond the snapshot phase, emit typed progress events, and create final outputs only after every exporter and verifier succeeds.

- [ ] **Step 4: Run GREEN and full suite**

Run: `python -m pytest -q --cov=wtx --cov-report=term-missing --cov-fail-under=85`  
Expected: all tests pass and total coverage is at least 85%.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/pipeline.py tests/test_export_job.py
git commit -m "feat: orchestrate the complete export job"
```

---

## Task 14: Build the five-step Tkinter wizard

**Files:**
- Create: `src/wtx/gui.py`
- Create: `src/wtx/main.py`
- Create: `tests/test_gui_state.py`

- [ ] **Step 1: Write failing GUI-state tests**

Test the view model without opening a real window. Cover step order, button enablement, manual directory selection, wait-for-WeChat-exit state, cancellation, progress rendering, retry from snapshot, successful summary, and diagnostic display. Assert the UI never displays raw access material.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_gui_state.py -q`  
Expected: GUI imports fail.

- [ ] **Step 3: Implement view model, worker, and widgets**

Use one background worker and a `queue.Queue` polled every 100 milliseconds through a named callback. The main thread owns all widget updates. The five views must match the approved specification. Closing the window during work sets the cancellation event and waits for the worker without force-killing it.

- [ ] **Step 4: Run GREEN and a manual synthetic smoke test**

Run: `python -m pytest tests/test_gui_state.py -q`  
Run: `python -m wtx.main --demo-fixture`  
Expected: the wizard completes against synthetic data and opens no network listener.

- [ ] **Step 5: Commit**

```powershell
git add src/wtx/gui.py src/wtx/main.py tests/test_gui_state.py
git commit -m "feat: add the desktop export wizard"
```

---

## Task 15: Enforce offline runtime and package for D drive

**Files:**
- Create: `scripts/check_no_network.py`
- Create: `scripts/build.ps1`
- Create: `src/wtx/resources/app.manifest`
- Create: `WeChatTextExporter.spec`
- Create: `README.md`
- Create: `THIRD_PARTY_NOTICES.txt`
- Create: `tests/test_no_network.py`

- [ ] **Step 1: Write failing offline and packaging checks**

`test_no_network.py` must fail if production AST imports `socket`, `urllib`, `http`, `requests`, `aiohttp`, `ftplib`, `smtplib`, or `webbrowser`; if a URL literal exists outside documentation constants; or if default runtime paths are not rooted at `D:\WeChatTextExporter`.

- [ ] **Step 2: Verify RED**

Run: `python -m pytest tests/test_no_network.py -q`  
Expected: check script or packaging constants are missing.

- [ ] **Step 3: Implement reproducible packaging**

`scripts/build.ps1` must:

1. create `.venv-build` with the available Python;
2. install `requirements-build.txt`;
3. run the full test suite with coverage threshold 85%;
4. run `scripts/check_no_network.py src/wtx`;
5. run PyInstaller with `--clean --noconfirm` using `WeChatTextExporter.spec`;
6. calculate `SHA256SUMS.txt`;
7. copy the release atomically to `D:\WeChatTextExporter` after resolving and checking that the destination drive is exactly `D:`;
8. verify the installed hashes against `SHA256SUMS.txt`.

The PyInstaller spec must use windowed mode, include Tk resources, embed the application manifest, and include no unrelated modules from the reference checkout.

- [ ] **Step 4: Run GREEN**

Run: `python -m pytest tests/test_no_network.py -q`  
Run: `python scripts/check_no_network.py src/wtx`  
Expected: both pass.

- [ ] **Step 5: Commit**

```powershell
git add scripts src/wtx/resources WeChatTextExporter.spec README.md THIRD_PARTY_NOTICES.txt tests/test_no_network.py
git commit -m "build: package offline exporter for D drive"
```

---

## Task 16: Validate against WeChat 4.1.13.63 and finish the branch

> **2026-09-14 执行修订：** 用户确认实际运行文件版本为 4.1.13.65，
> 并批准增加其独立验证与支持。因此本任务的实机阶段以 4.1.13.65
> 验收文档、适配器和发行入口完成；4.1.13.63 验收模板继续保持未认领。

**Files:**
- Create: `docs/validation/4.1.13.63-acceptance.md`
- Create in release output: `test-summary.txt`
- Create in release output: `checksums.sha256`

- [ ] **Step 1: Run metadata-only preflight**

Start WeChat 4.1.13.63 with the current account, run the application through discovery and access verification, and stop before parsing message rows. Record OS version, application version, database role counts, schema fingerprints, and pass/fail results. Do not record paths containing the account identifier, contact names, message bodies, or raw access material.

- [ ] **Step 2: Run full export acceptance**

Use the approved GUI flow: collect verified access material, manually exit WeChat, create snapshot, parse, export, and verify. Record single-chat count, group-chat count, text-message count, earliest/latest timestamp, successful/failed shard count, three-format parity, and source-hash equality.

- [ ] **Step 3: Run final automated verification**

```powershell
python -m pytest -q --cov=wtx --cov-report=term-missing --cov-fail-under=85
python scripts/check_no_network.py src/wtx
powershell -ExecutionPolicy Bypass -File scripts/build.ps1
```

Expected: tests and offline check pass; the build produces a hash-verified portable release and installs it beneath `D:\WeChatTextExporter`.

- [ ] **Step 4: Perform two-stage review**

First review every requirement in the approved design against the implementation and acceptance report. Fix any missing or extra behavior. Then review code quality, file boundaries, privacy guarantees, cleanup paths, and test quality. Re-run Step 3 after every fix.

- [ ] **Step 5: Commit validation evidence**

```powershell
git add docs/validation/4.1.13.63-acceptance.md
git commit -m "test: validate WeChat 4.1.13.63 export"
```

- [ ] **Step 6: Finish the development branch**

Verify `git status --short` is empty, retain the feature branch and worktree for user inspection, and report the final commit, installed EXE SHA-256, automated test count, coverage, and acceptance totals.

---

## Plan completion checklist

- [ ] Every approved requirement maps to at least one task.
- [ ] No media, multi-account, live-sync, OCR, cloud, analytics, or cleanup feature was added.
- [ ] All production data access occurs through explicit version-gated adapters.
- [ ] All database transformation occurs beneath a verified snapshot.
- [ ] Secrets and message content are excluded from logs and validation documents.
- [ ] HTML, CSV, JSON, and manifest parity is verified automatically.
- [ ] Runtime network dependencies are absent.
- [ ] Final artifacts are installed under `D:\WeChatTextExporter` and hash-verified.
