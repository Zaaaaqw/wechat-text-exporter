from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import wtx.discovery_sources as discovery_sources
import wtx.discovery_windows as discovery_windows

from wtx.discovery import (
    CONFIG_SCAN_MAX_BYTES,
    CONFIG_SCAN_MAX_DEPTH,
    CONFIG_SCAN_MAX_ENTRIES,
    SUPPORTED_WECHAT_VERSION,
    CurrentUserConfigSource,
    CurrentUserRegistrySource,
    DiscoveryError,
    ProcessInfo,
    WindowsProcessSource,
    discover_current_account,
    validate_account_root,
)


class FakeProcessSource:
    def __init__(self, *processes):
        self.processes = processes

    def running_wechat(self):
        return self.processes


class FakePathSource:
    def __init__(self, *roots):
        self.roots = roots
        self.calls = 0

    def candidate_roots(self):
        self.calls += 1
        return self.roots


def make_account(root: Path, account_id: str = "wxid_current") -> Path:
    account = root / account_id
    for role in ("message", "contact", "session"):
        (account / "db_storage" / role).mkdir(parents=True)
    return account


def supported_process(account_id=None, pid=41363):
    return ProcessInfo(
        pid=pid,
        executable=Path(r"C:\Program Files\Tencent\Weixin.exe"),
        version=SUPPORTED_WECHAT_VERSION,
        account_id=account_id,
    )


def test_accepts_supported_weixin_and_returns_immutable_discovery_result(tmp_path):
    account = make_account(tmp_path)

    result = discover_current_account(
        FakeProcessSource(supported_process()),
        FakePathSource(account),
        FakePathSource(),
        default_roots=(),
    )

    assert result.executable.name == "Weixin.exe"
    assert result.version == "4.1.13.63"
    assert result.pid == 41363
    assert result.account_id == "wxid_current"
    assert result.account_root == account.resolve()
    assert result.db_storage == account.resolve() / "db_storage"
    with pytest.raises(FrozenInstanceError):
        result.pid = 1


def test_accepts_separately_supported_411365_process(tmp_path):
    account = make_account(tmp_path)
    process = ProcessInfo(41365, Path("Weixin.exe"), "4.1.13.65", account.name)

    result = discover_current_account(
        FakeProcessSource(process), FakePathSource(account), FakePathSource(),
        default_roots=(),
    )

    assert result.version == "4.1.13.65"
    assert result.pid == 41365
    assert result.account_root == account.resolve()


def test_windows_process_source_resolves_account_hint_for_411365():
    executable = Path(r"C:\Tencent\Weixin.exe")
    calls = []
    source = WindowsProcessSource(
        process_enumerator=lambda: ((65, executable),),
        version_reader=lambda _path: "4.1.13.65",
        account_hint_resolver=lambda pid, path: calls.append((pid, path)) or "wxid_current",
    )

    assert source.running_wechat() == (
        ProcessInfo(65, executable, "4.1.13.65", "wxid_current"),
    )
    assert calls == [(65, executable)]


def test_rejects_unsupported_version_before_any_content_source_is_scanned():
    configs = FakePathSource()
    registry = FakePathSource()
    process = ProcessInfo(7, Path("Weixin.exe"), "4.1.12.1")

    with pytest.raises(DiscoveryError) as raised:
        discover_current_account(
            FakeProcessSource(process),
            configs,
            registry,
            default_roots=(),
        )

    assert raised.value.code == "UNSUPPORTED_VERSION"
    assert configs.calls == 0
    assert registry.calls == 0


def test_config_candidate_wins_over_registry_and_default_candidates(tmp_path):
    configured = make_account(tmp_path / "configured", "wxid_config")
    registered = make_account(tmp_path / "registered", "wxid_registry")
    default = make_account(tmp_path / "default", "wxid_default")
    registry = FakePathSource(registered)

    result = discover_current_account(
        FakeProcessSource(supported_process()),
        FakePathSource(configured),
        registry,
        default_roots=(default,),
    )

    assert result.account_root == configured.resolve()
    assert registry.calls == 0


@pytest.mark.parametrize("missing", ["message", "contact", "session"])
def test_account_requires_all_three_database_role_directories(tmp_path, missing):
    account = make_account(tmp_path)
    (account / "db_storage" / missing).rmdir()

    assert not validate_account_root(account)


def test_account_structure_requires_directories_not_same_named_files(tmp_path):
    account = make_account(tmp_path)
    role = account / "db_storage" / "message"
    role.rmdir()
    role.write_text("not a directory", encoding="utf-8")

    assert not validate_account_root(account)


def test_current_account_identifier_from_process_config_beats_other_accounts(tmp_path):
    accounts = tmp_path / "xwechat_files"
    make_account(accounts, "wxid_old")
    current = make_account(accounts, "wxid_current")

    result = discover_current_account(
        FakeProcessSource(supported_process(account_id="wxid_current")),
        FakePathSource(accounts),
        FakePathSource(),
        default_roots=(),
    )

    assert result.account_id == "wxid_current"
    assert result.account_root == current.resolve()


def test_known_account_identifier_skips_a_single_mismatched_candidate(tmp_path):
    stale = make_account(tmp_path / "configured", "wxid_stale")
    current = make_account(tmp_path / "registered", "wxid_current")

    result = discover_current_account(
        FakeProcessSource(supported_process(account_id="wxid_current")),
        FakePathSource(stale),
        FakePathSource(current),
        default_roots=(),
    )

    assert result.account_id == "wxid_current"
    assert result.account_root == current.resolve()


def test_supported_process_with_account_hint_beats_first_unhinted_process(tmp_path):
    accounts = tmp_path / "xwechat_files"
    make_account(accounts, "a_stale")
    current = make_account(accounts, "z_current")

    result = discover_current_account(
        FakeProcessSource(
            supported_process(account_id=None, pid=100),
            supported_process(account_id="z_current", pid=200),
        ),
        FakePathSource(accounts),
        FakePathSource(),
        default_roots=(),
    )

    assert result.pid == 200
    assert result.account_id == "z_current"
    assert result.account_root == current.resolve()


def test_disagreeing_supported_process_hints_are_ambiguous_before_path_scan():
    configs = FakePathSource()
    registry = FakePathSource()

    with pytest.raises(DiscoveryError) as raised:
        discover_current_account(
            FakeProcessSource(
                supported_process(account_id="wxid_first", pid=100),
                supported_process(account_id="wxid_second", pid=200),
            ),
            configs,
            registry,
            default_roots=(),
        )

    assert raised.value.code == "AMBIGUOUS_ACCOUNT"
    assert configs.calls == 0
    assert registry.calls == 0


def test_unhinted_supported_processes_use_stable_pid_order(tmp_path):
    account = make_account(tmp_path)

    result = discover_current_account(
        FakeProcessSource(
            supported_process(pid=200),
            supported_process(pid=100),
        ),
        FakePathSource(account),
        FakePathSource(),
        default_roots=(),
    )

    assert result.pid == 100


def test_manual_path_uses_the_same_structure_validation(tmp_path):
    invalid = tmp_path / "invalid"
    invalid.mkdir()

    with pytest.raises(DiscoveryError) as raised:
        discover_current_account(
            FakeProcessSource(supported_process()),
            FakePathSource(),
            FakePathSource(),
            manual_path=invalid,
            default_roots=(),
        )
    assert raised.value.code == "ACCOUNT_NOT_FOUND"

    valid = make_account(tmp_path, "selected")
    result = discover_current_account(
        FakeProcessSource(supported_process()),
        FakePathSource(),
        FakePathSource(),
        manual_path=valid,
        default_roots=(),
    )
    assert result.account_root == valid.resolve()


def test_manual_path_must_itself_be_the_account_root(tmp_path):
    container = tmp_path / "xwechat_files"
    make_account(container, "selected")

    with pytest.raises(DiscoveryError) as raised:
        discover_current_account(
            FakeProcessSource(supported_process()),
            FakePathSource(),
            FakePathSource(),
            manual_path=container,
            default_roots=(),
        )

    assert raised.value.code == "ACCOUNT_NOT_FOUND"


def test_manual_path_rejects_account_that_mismatches_known_hint(tmp_path):
    selected = make_account(tmp_path, "wxid_stale")

    with pytest.raises(DiscoveryError) as raised:
        discover_current_account(
            FakeProcessSource(supported_process(account_id="wxid_current")),
            FakePathSource(),
            FakePathSource(),
            manual_path=selected,
            default_roots=(),
        )

    assert raised.value.code == "ACCOUNT_MISMATCH"


def test_manual_path_matches_normalized_process_account_hint(tmp_path):
    selected = make_account(tmp_path, "wxid_current")

    result = discover_current_account(
        FakeProcessSource(supported_process(account_id="  WXID_CURRENT  ")),
        FakePathSource(),
        FakePathSource(),
        manual_path=selected,
        default_roots=(),
    )

    assert result.account_root == selected.resolve()


def test_config_scanner_is_limited_to_depth_three(tmp_path):
    shallow_account = make_account(tmp_path / "data", "shallow")
    deep_account = make_account(tmp_path / "data", "deep")
    config_root = tmp_path / "config"
    at_limit = config_root.joinpath(*("one",) * CONFIG_SCAN_MAX_DEPTH)
    too_deep = config_root.joinpath(*("two",) * (CONFIG_SCAN_MAX_DEPTH + 1))
    at_limit.mkdir(parents=True)
    too_deep.mkdir(parents=True)
    (at_limit / "settings.ini").write_text(
        f"save_path={shallow_account}\n", encoding="utf-8"
    )
    (too_deep / "settings.ini").write_text(
        f"save_path={deep_account}\n", encoding="utf-8"
    )

    candidates = CurrentUserConfigSource(roots=(config_root,)).candidate_roots()

    assert shallow_account in candidates
    assert deep_account not in candidates


def test_config_scanner_reads_at_most_ten_mib_in_total(tmp_path):
    account = make_account(tmp_path / "data")
    config_root = tmp_path / "config"
    config_root.mkdir()
    (config_root / "a-padding.dat").write_bytes(b"x" * CONFIG_SCAN_MAX_BYTES)
    (config_root / "z-settings.ini").write_text(
        f"save_path={account}\n", encoding="utf-8"
    )

    source = CurrentUserConfigSource(roots=(config_root,))

    assert source.candidate_roots() == ()
    assert source.bytes_read == CONFIG_SCAN_MAX_BYTES


def test_config_scanner_stops_after_deterministic_entry_cap(tmp_path):
    config_root = tmp_path / "config"
    config_root.mkdir()
    for index in range(100):
        (config_root / "empty-{:03d}.ini".format(index)).touch()

    source = CurrentUserConfigSource(roots=(config_root,), max_entries=32)

    assert source.candidate_roots() == ()
    assert source.entries_seen == 32
    assert source.max_entries == 32
    assert CONFIG_SCAN_MAX_ENTRIES >= source.max_entries


def test_config_scanner_clamps_entry_cap_to_safe_maximum(tmp_path):
    source = CurrentUserConfigSource(
        roots=(tmp_path,), max_entries=CONFIG_SCAN_MAX_ENTRIES + 1
    )

    assert source.max_entries == CONFIG_SCAN_MAX_ENTRIES


class OrderedScandir:
    def __init__(self, entries):
        self.entries = entries

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def __iter__(self):
        return iter(self.entries)


def test_config_candidate_order_is_independent_of_scandir_order(
    monkeypatch, tmp_path
):
    first_account = make_account(tmp_path / "data", "a_account")
    second_account = make_account(tmp_path / "data", "b_account")
    config_root = tmp_path / "config"
    config_root.mkdir()
    (config_root / "a.ini").write_text(
        "save_path={}".format(first_account), encoding="utf-8"
    )
    (config_root / "b.ini").write_text(
        "save_path={}".format(second_account), encoding="utf-8"
    )
    real_scandir = discovery_sources.os.scandir

    def scandir_in_order(reverse):
        def scan(directory):
            with real_scandir(directory) as entries:
                ordered = sorted(entries, key=lambda entry: entry.name, reverse=reverse)
            return OrderedScandir(ordered)

        return scan

    monkeypatch.setattr(discovery_sources.os, "scandir", scandir_in_order(False))
    forward = CurrentUserConfigSource(roots=(config_root,)).candidate_roots()
    monkeypatch.setattr(discovery_sources.os, "scandir", scandir_in_order(True))
    reverse = CurrentUserConfigSource(roots=(config_root,)).candidate_roots()

    assert forward == reverse == (first_account, second_account)


def test_over_limit_config_directory_is_rejected_in_both_scandir_orders(
    monkeypatch, tmp_path
):
    account = make_account(tmp_path / "data")
    config_root = tmp_path / "config"
    config_root.mkdir()
    hint_file = config_root / "a-hint.ini"
    hint_file.write_text("save_path={}".format(account), encoding="utf-8")

    class Entry:
        def __init__(self, path):
            self.name = path.name
            self.path = str(path)

        def is_symlink(self):
            return False

        def is_file(self, follow_symlinks=False):
            return True

        def is_dir(self, follow_symlinks=False):
            return False

    def scan_in_order(reverse, yielded):
        def entries():
            if not reverse:
                yielded.append("hint")
                yield Entry(hint_file)
            for index in range(CONFIG_SCAN_MAX_ENTRIES):
                yielded.append(index)
                yield Entry(config_root / "padding-{:05d}.ini".format(index))
            if reverse:
                yielded.append("hint")
                yield Entry(hint_file)

        return lambda _path: OrderedScandir(entries())

    forward_yielded = []
    monkeypatch.setattr(
        discovery_sources.os,
        "scandir",
        scan_in_order(False, forward_yielded),
    )
    forward_source = CurrentUserConfigSource(roots=(config_root,))
    forward = forward_source.candidate_roots()
    reverse_yielded = []
    monkeypatch.setattr(
        discovery_sources.os,
        "scandir",
        scan_in_order(True, reverse_yielded),
    )
    reverse_source = CurrentUserConfigSource(roots=(config_root,))
    reverse = reverse_source.candidate_roots()

    assert forward == reverse == ()
    assert forward_source.truncated is True
    assert reverse_source.truncated is True
    assert len(forward_yielded) == CONFIG_SCAN_MAX_ENTRIES + 1
    assert len(reverse_yielded) == CONFIG_SCAN_MAX_ENTRIES + 1


def test_over_limit_account_container_is_rejected_in_both_scandir_orders(
    monkeypatch, tmp_path
):
    container = tmp_path / "xwechat_files"
    current = make_account(container)

    class Entry:
        def __init__(self, path):
            self.name = path.name
            self.path = str(path)

        def is_dir(self, follow_symlinks=False):
            return True

    def scan_in_order(reverse, yielded):
        def entries():
            if not reverse:
                yielded.append("current")
                yield Entry(current)
            for index in range(CONFIG_SCAN_MAX_ENTRIES):
                yielded.append(index)
                yield Entry(container / "stale-{:05d}".format(index))
            if reverse:
                yielded.append("current")
                yield Entry(current)

        return lambda _path: OrderedScandir(entries())

    forward_yielded = []
    monkeypatch.setattr(
        discovery_sources.os,
        "scandir",
        scan_in_order(False, forward_yielded),
    )
    forward = tuple(discovery_sources._account_roots_from_candidate(container))
    reverse_yielded = []
    monkeypatch.setattr(
        discovery_sources.os,
        "scandir",
        scan_in_order(True, reverse_yielded),
    )
    reverse = tuple(discovery_sources._account_roots_from_candidate(container))

    assert forward == reverse == (container,)
    assert len(forward_yielded) == CONFIG_SCAN_MAX_ENTRIES + 1
    assert len(reverse_yielded) == CONFIG_SCAN_MAX_ENTRIES + 1


def test_config_entry_cap_is_shared_with_nested_directory_scan(monkeypatch, tmp_path):
    yielded = []
    config_root = tmp_path / "config"
    nested = config_root / "a-nested"

    class Entry:
        def __init__(self, path, is_directory=False):
            self.path = str(path)
            self.name = path.name
            self._is_directory = is_directory

        def is_symlink(self):
            return False

        def is_file(self, follow_symlinks=False):
            return not self._is_directory

        def is_dir(self, follow_symlinks=False):
            return self._is_directory

    def scan(directory):
        directory = Path(directory)

        def entries():
            if directory == config_root:
                yielded.append(("root", 0))
                yield Entry(nested, is_directory=True)
                for index in range(CONFIG_SCAN_MAX_ENTRIES - 1):
                    yielded.append(("root", index + 1))
                    yield Entry(config_root / "z-{:05d}.ini".format(index))
            else:
                for index in range(CONFIG_SCAN_MAX_ENTRIES):
                    yielded.append(("nested", index))
                    yield Entry(nested / "n-{:05d}.ini".format(index))

        return OrderedScandir(entries())

    monkeypatch.setattr(discovery_sources.os, "scandir", scan)
    source = CurrentUserConfigSource(roots=(config_root,))

    assert source.candidate_roots() == ()
    assert source.entries_seen == CONFIG_SCAN_MAX_ENTRIES
    assert len(yielded) == CONFIG_SCAN_MAX_ENTRIES


class FakeRegistryKey:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None


class FakeWinreg:
    HKEY_CURRENT_USER = object()
    HKEY_LOCAL_MACHINE = object()
    REG_SZ = 1
    REG_EXPAND_SZ = 2

    def __init__(self, path):
        self.path = str(path)
        self.opened_hives = []
        self.values = [
            ("InstallLocation", r"C:\Program Files\Tencent", self.REG_SZ),
            ("SavePath", self.path, self.REG_SZ),
        ]

    def OpenKey(self, hive, _path):
        self.opened_hives.append(hive)
        return FakeRegistryKey()

    def EnumValue(self, _key, index):
        if index >= len(self.values):
            raise OSError
        return self.values[index]


def test_registry_source_reads_only_current_user_path_like_values(tmp_path):
    account = make_account(tmp_path)
    registry_api = FakeWinreg(account)

    candidates = CurrentUserRegistrySource(
        key_paths=(r"Software\Tencent\Weixin",), registry_module=registry_api
    ).candidate_roots()

    assert candidates == (account,)
    assert registry_api.opened_hives == [registry_api.HKEY_CURRENT_USER]


def test_windows_process_source_uses_version_reader_for_real_executable():
    executable = Path(r"C:\Tencent\Weixin.exe")
    calls = []

    source = WindowsProcessSource(
        process_enumerator=lambda: ((99, executable),),
        version_reader=lambda path: calls.append(path) or "4.1.13.63",
        account_hint_resolver=lambda _pid, _path: None,
    )

    assert source.running_wechat() == (
        ProcessInfo(99, executable, "4.1.13.63"),
    )
    assert calls == [executable]


def test_windows_process_source_calls_and_uses_injected_account_hint_resolver():
    executable = Path(r"C:\Tencent\Weixin.exe")
    calls = []

    def resolve_account_hint(pid, path):
        calls.append((pid, path))
        return "wxid_current"

    source = WindowsProcessSource(
        process_enumerator=lambda: ((99, executable),),
        version_reader=lambda _path: SUPPORTED_WECHAT_VERSION,
        account_hint_resolver=resolve_account_hint,
    )

    assert source.running_wechat() == (
        ProcessInfo(99, executable, SUPPORTED_WECHAT_VERSION, "wxid_current"),
    )
    assert calls == [(99, executable)]


def test_windows_process_source_uses_production_account_hint_resolver(monkeypatch):
    executable = Path(r"C:\Tencent\Weixin.exe")
    calls = []

    def resolve_account_hint(pid, path):
        calls.append((pid, path))
        return "wxid_current"

    monkeypatch.setattr(
        discovery_windows, "resolve_current_account_hint", resolve_account_hint
    )
    source = WindowsProcessSource(
        process_enumerator=lambda: ((99, executable),),
        version_reader=lambda _path: SUPPORTED_WECHAT_VERSION,
    )

    assert source.running_wechat()[0].account_id == "wxid_current"
    assert calls == [(99, executable)]


def test_production_account_hint_resolver_reads_command_line_path_metadata(
    monkeypatch, tmp_path
):
    executable = Path(r"C:\Tencent\Weixin.exe")
    account = make_account(tmp_path)
    calls = []

    def read_command_line(pid):
        calls.append(pid)
        return '"{}" --user-data-dir "{}"'.format(executable, account)

    monkeypatch.setattr(
        discovery_windows, "_read_windows_process_command_line", read_command_line
    )

    assert discovery_windows.resolve_current_account_hint(99, executable) == account.name
    assert calls == [99]


def test_production_account_hint_resolver_has_deterministic_none_fallback(monkeypatch):
    executable = Path(r"C:\Tencent\Weixin.exe")
    monkeypatch.setattr(
        discovery_windows,
        "_read_windows_process_command_line",
        lambda _pid: '"{}" --mode normal'.format(executable),
    )

    assert discovery_windows.resolve_current_account_hint(99, executable) is None


def test_windows_process_source_uses_none_when_account_hint_is_unavailable():
    executable = Path(r"C:\Tencent\Weixin.exe")

    def unavailable(_pid, _path):
        raise OSError("metadata unavailable")

    source = WindowsProcessSource(
        process_enumerator=lambda: ((99, executable),),
        version_reader=lambda _path: SUPPORTED_WECHAT_VERSION,
        account_hint_resolver=unavailable,
    )

    assert source.running_wechat() == (
        ProcessInfo(99, executable, SUPPORTED_WECHAT_VERSION, None),
    )


def test_windows_process_source_does_not_resolve_account_for_unsupported_version():
    executable = Path(r"C:\Tencent\Weixin.exe")
    calls = []
    source = WindowsProcessSource(
        process_enumerator=lambda: ((99, executable),),
        version_reader=lambda _path: "4.1.12.1",
        account_hint_resolver=lambda pid, path: calls.append((pid, path)),
    )

    assert source.running_wechat() == (
        ProcessInfo(99, executable, "4.1.12.1", None),
    )
    assert calls == []
