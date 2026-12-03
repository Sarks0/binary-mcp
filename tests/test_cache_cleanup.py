"""
Tests for the cache cleanup story:

- ProjectCache._prune_legacy_duplicates auto-runs on __init__ and removes
  legacy ``<hash>.json`` duplicates when a ``<hash>.json.gz`` exists,
  without touching side-car files (.meta.json / .funcidx.json /
  .notes.json) that share the same stem.
- ProjectCache.invalidate(include_project=True) and
  ProjectCache.clear_all(include_projects=True) drop the matching
  ghidra_projects/ artifacts.
- The clean_cache MCP tool wires both together and reports freed bytes.
"""

from __future__ import annotations

import hashlib
import json
import sys
from unittest.mock import MagicMock

import pytest

# Stub MCP deps before importing src.server, mirroring the harness used
# by tests/test_notes_sidecar.py and tests/test_ghidra_perf.py.
sys.modules["mcp"] = MagicMock()
sys.modules["mcp.server"] = MagicMock()
sys.modules["mcp.types"] = MagicMock()
_identity_decorator = lambda fn: fn  # noqa: E731
_fastmcp_instance = MagicMock()
_fastmcp_instance.tool = MagicMock(return_value=_identity_decorator)
_fastmcp_stub = MagicMock()
_fastmcp_stub.FastMCP = MagicMock(return_value=_fastmcp_instance)
sys.modules["fastmcp"] = _fastmcp_stub


def _binary(tmp_path, name="bin"):
    binary = tmp_path / name
    binary.write_bytes(b"\x7fELF" + b"\x00" * 64)
    return binary


def _binary_hash(binary):
    return hashlib.sha256(binary.read_bytes()).hexdigest()


def _cache(cache_dir):
    from src.engines.static.ghidra.project_cache import ProjectCache

    return ProjectCache(cache_dir=str(cache_dir))


# Auto-prune legacy .json duplicates


def test_prune_removes_legacy_when_gz_exists(tmp_path):
    """Legacy <hash>.json is dropped when <hash>.json.gz is present."""
    h = "0" * 64
    (tmp_path / f"{h}.json").write_text("{}")
    (tmp_path / f"{h}.json.gz").write_bytes(b"\x1f\x8b")

    _cache(tmp_path)

    assert not (tmp_path / f"{h}.json").exists()
    assert (tmp_path / f"{h}.json.gz").exists()


def test_prune_preserves_legacy_when_no_gz(tmp_path):
    """Legacy <hash>.json is kept when no .gz counterpart exists."""
    h = "1" * 64
    (tmp_path / f"{h}.json").write_text("{}")

    _cache(tmp_path)

    assert (tmp_path / f"{h}.json").exists()


def test_prune_does_not_touch_sidecars(tmp_path):
    """.meta.json / .funcidx.json / .notes.json all survive even with .gz present."""
    h = "2" * 64
    (tmp_path / f"{h}.json.gz").write_bytes(b"\x1f\x8b")
    (tmp_path / f"{h}.meta.json").write_text('{"meta": true}')
    (tmp_path / f"{h}.funcidx.json").write_text('{"idx": 1}')
    (tmp_path / f"{h}.notes.json").write_text('{"notes": []}')

    _cache(tmp_path)

    assert (tmp_path / f"{h}.meta.json").exists()
    assert (tmp_path / f"{h}.funcidx.json").exists()
    assert (tmp_path / f"{h}.notes.json").exists()


def test_prune_is_idempotent(tmp_path):
    """Re-instantiating the cache after a prune is a no-op (no errors)."""
    h = "3" * 64
    (tmp_path / f"{h}.json").write_text("{}")
    (tmp_path / f"{h}.json.gz").write_bytes(b"\x1f\x8b")

    _cache(tmp_path)
    _cache(tmp_path)  # second init must not error

    assert not (tmp_path / f"{h}.json").exists()
    assert (tmp_path / f"{h}.json.gz").exists()


# invalidate(include_project=True)


def _make_project_artifacts(cache_dir, project_name):
    """Create the .gpr / .lock / .rep/ artifacts for a project_name."""
    project_dir = cache_dir / "ghidra_projects"
    project_dir.mkdir(parents=True, exist_ok=True)
    gpr = project_dir / f"{project_name}.gpr"
    lock = project_dir / f"{project_name}.lock"
    rep = project_dir / f"{project_name}.rep"
    gpr.write_text("")
    lock.write_text("")
    rep.mkdir()
    (rep / "data.txt").write_text("project state")
    return gpr, lock, rep


def test_invalidate_with_project_drops_ghidra_artifacts(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)

    cache = _cache(cache_dir)
    cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    gpr, lock, rep = _make_project_artifacts(cache_dir, binary.stem)

    cache.invalidate(str(binary), include_project=True)

    assert not gpr.exists()
    assert not lock.exists()
    assert not rep.exists()


def test_invalidate_default_keeps_ghidra_artifacts(tmp_path):
    """Without include_project, the .gpr/.rep/ are preserved."""
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)

    cache = _cache(cache_dir)
    cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    gpr, lock, rep = _make_project_artifacts(cache_dir, binary.stem)

    cache.invalidate(str(binary))  # default: include_project=False

    assert gpr.exists()
    assert lock.exists()
    assert rep.exists()


def test_clear_all_with_projects_wipes_directory(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)

    cache = _cache(cache_dir)
    cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    _make_project_artifacts(cache_dir, binary.stem)

    cache.clear_all(include_projects=True)

    assert not (cache_dir / "ghidra_projects").exists()


def test_clear_all_default_keeps_ghidra_projects_dir(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)

    cache = _cache(cache_dir)
    cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    _make_project_artifacts(cache_dir, binary.stem)

    cache.clear_all()  # default: include_projects=False

    assert (cache_dir / "ghidra_projects").exists()


def test_project_name_matches_runner_sanitization(tmp_path):
    """ProjectCache._get_project_name must mirror runner's sanitisation
    (non-alphanum -> _, leading - -> proj_)."""
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    cache = _cache(cache_dir)

    assert cache._get_project_name("/tmp/foo bar.dll") == "foo_bar"
    assert cache._get_project_name("/tmp/-leading.exe") == "proj_-leading"
    assert cache._get_project_name("/tmp/normal.elf") == "normal"


# list_projects / index


def test_list_projects_reports_owner_metadata(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)
    cache = _cache(cache_dir)
    name = "bin_deadbeef"
    _make_project_artifacts(cache_dir, name)
    assert cache.write_project_state(name, str(binary), binary.name, True)

    [entry] = cache.list_projects()

    assert entry["project_name"] == name
    assert entry["status"] == "ready"
    assert entry["binary_path"] == str(binary.resolve())
    assert entry["program_name"] == binary.name
    assert entry["analyzed"] is True
    assert entry["gpr_exists"] is True
    assert entry["rep_exists"] is True
    assert entry["size_bytes"] > 0
    assert entry["project_path"].endswith(f"{name}.gpr")
    # write_project_state refreshes the index for GUI users.
    index = json.loads((cache_dir / "ghidra_projects" / "index.json").read_text())
    assert [p["project_name"] for p in index["projects"]] == [name]


def test_list_projects_flags_unowned_and_incomplete(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    cache = _cache(cache_dir)
    _make_project_artifacts(cache_dir, "legacy")
    (cache_dir / "ghidra_projects" / "half.gpr").write_text("")

    by_name = {p["project_name"]: p for p in cache.list_projects()}

    assert by_name["legacy"]["status"] == "no-owner-record"
    assert by_name["legacy"]["binary_path"] is None
    assert by_name["half"]["status"] == "incomplete"


def test_list_projects_marks_imported_without_analysis(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)
    cache = _cache(cache_dir)
    name = "shallow_deadbeef"
    _make_project_artifacts(cache_dir, name)
    cache.write_project_state(name, str(binary), binary.name, analyzed=False)

    [entry] = cache.list_projects()

    assert entry["status"] == "imported-not-analyzed"


def test_invalidate_refreshes_project_index(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)
    cache = _cache(cache_dir)
    name = cache.project_name_for(str(binary))
    _make_project_artifacts(cache_dir, name)
    cache.write_project_state(name, str(binary), binary.name, True)
    index_path = cache_dir / "ghidra_projects" / "index.json"
    assert json.loads(index_path.read_text())["projects"]

    cache.invalidate(str(binary), include_project=True)

    assert json.loads(index_path.read_text())["projects"] == []


def test_list_projects_sorted_newest_import_first(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    cache = _cache(cache_dir)
    older = _binary(tmp_path, "older.bin")
    newer = _binary(tmp_path, "newer.bin")
    for name, binary, imported_at in (
        ("older_deadbeef", older, 100.0),
        ("newer_deadbeef", newer, 200.0),
    ):
        _make_project_artifacts(cache_dir, name)
        state_path = cache_dir / "ghidra_projects" / f"{name}.owner.json"
        state_path.write_text(json.dumps({
            "project_name": name,
            "binary_path": str(binary),
            "analyzed": True,
            "imported_at": imported_at,
        }))

    assert [p["project_name"] for p in cache.list_projects()] == [
        "newer_deadbeef", "older_deadbeef",
    ]


# clean_cache MCP tool


@pytest.fixture
def server_with_temp_cache(tmp_path, tmp_path_factory, monkeypatch):
    """Wire src.server.cache to a temp ProjectCache rooted in tmp_path.

    Stubs out the GhidraRunner detection that runs at server import
    time (the runner.py module-level instance demands a real Ghidra
    install or GHIDRA_HOME) so import succeeds in CI.
    """
    fake_ghidra = tmp_path_factory.mktemp("ghidra_home")
    (fake_ghidra / "support").mkdir()
    (fake_ghidra / "support" / "analyzeHeadless").touch()
    monkeypatch.setenv("GHIDRA_HOME", str(fake_ghidra))
    monkeypatch.setenv("BINARY_MCP_ALLOWED_DIRS", "")
    sys.modules.pop("src.server", None)
    import src.server as server_module
    from src.engines.static.ghidra.project_cache import ProjectCache

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    monkeypatch.setattr(server_module, "cache", ProjectCache(cache_dir=str(cache_dir)))
    return server_module, cache_dir


def test_clean_cache_per_binary_invalidates_and_reports(server_with_temp_cache, tmp_path):
    server_module, cache_dir = server_with_temp_cache
    binary = _binary(tmp_path)
    server_module.cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    h = _binary_hash(binary)
    assert (cache_dir / f"{h}.json.gz").exists()

    result = server_module.clean_cache(binary_path=str(binary))

    assert "Cache invalidated" in result
    assert "Notes side-car preserved" in result
    assert "Freed:" in result
    assert not (cache_dir / f"{h}.json.gz").exists()


def test_clean_cache_full_wipe_no_args(server_with_temp_cache, tmp_path):
    server_module, cache_dir = server_with_temp_cache
    b1 = _binary(tmp_path, "a.bin")
    b2 = _binary(tmp_path, "b.bin")
    server_module.cache.save_cached(str(b1), {"functions": [], "metadata": {}})
    server_module.cache.save_cached(str(b2), {"functions": [], "metadata": {}})

    result = server_module.clean_cache()

    assert "Cache fully wiped" in result
    assert "Top-level entries removed:" in result
    assert not list(cache_dir.glob("*.json.gz"))


def test_clean_cache_include_ghidra_projects_drops_dir(server_with_temp_cache, tmp_path):
    server_module, cache_dir = server_with_temp_cache
    binary = _binary(tmp_path)
    server_module.cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    _make_project_artifacts(cache_dir, binary.stem)

    result = server_module.clean_cache(binary_path=str(binary), include_ghidra_projects=True)

    assert "Ghidra project removed: yes" in result
    project_dir = cache_dir / "ghidra_projects"
    assert not (project_dir / f"{binary.stem}.gpr").exists()
    assert not (project_dir / f"{binary.stem}.rep").exists()


def test_clean_cache_missing_binary_returns_friendly_error(
    server_with_temp_cache, tmp_path
):
    """
    Friendly AND non-disclosing.

    Asserted on behaviour rather than the old literal "Binary not found":
    that message interpolated both the caller's path and ``cache_dir``, which
    is resolved from ``Path.home()`` or ``$BINARY_CACHE_DIR`` -- so the most
    ordinary mistake available, a typo, printed the operator's username. The
    reply now comes from safe_path_error, which names the category, and keeps
    the full-wipe advice that was the useful half.
    """
    server_module, cache_dir = server_with_temp_cache
    missing = tmp_path / "does-not-exist.dll"

    result = server_module.clean_cache(binary_path=str(missing))

    # Still says what went wrong, in the words the guidance mapping uses.
    assert "no file exists at the path supplied" in result
    # Still says what to do instead.
    assert "clean_cache() with no arguments" in result
    # And no longer hands back host layout to get there.
    assert str(cache_dir) not in result
    assert str(missing) not in result
    # The reference ID terminates the reply. Asserted because getting the
    # advice back in cost two attempts: concatenating it onto safe_path_error's
    # output left the ID mid-reply, and moving it into the operation argument
    # dropped it from the reply entirely (operation only reaches the log).
    assert result.strip().splitlines()[-1].startswith("Reference ID:"), result


def test_clean_cache_preserves_notes_sidecar(server_with_temp_cache, tmp_path):
    """Per-binary invalidate must NOT touch the notes side-car."""
    server_module, cache_dir = server_with_temp_cache
    binary = _binary(tmp_path)
    server_module.cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    h = _binary_hash(binary)
    notes = cache_dir / f"{h}.notes.json"
    notes.write_text('{"notes": [{"address": "0x1000", "text": "hi"}]}')

    server_module.clean_cache(binary_path=str(binary))

    assert notes.exists()
    assert "hi" in notes.read_text()


class TestTempOutputPath:
    """The Ghidra script's JSON output is run-scoped, not name-scoped.

    ``temp_analysis_<stem>.json`` was shared by every run on a binary of that
    name. The window between the Jython script writing it and the parent
    reading it back spans the whole JVM teardown, so two concurrent runs on
    same-named binaries could have one parent load the other's context and
    cache it under the wrong content hash -- and a diff of the two would then
    report them identical. An old and a new build of one DLL is the patch-diff
    case, so same-stem concurrency is the normal case here, not a corner.
    """

    def test_two_calls_never_collide(self, server_with_temp_cache, tmp_path):
        server_module, _ = server_with_temp_cache
        cache = server_module.cache

        first = cache.temp_output_path("/old/tquery.dll")
        second = cache.temp_output_path("/new/tquery.dll")
        again = cache.temp_output_path("/old/tquery.dll")

        assert first != second
        assert first != again
        assert len({first, second, again}) == 3

    def test_path_stays_in_the_cache_dir_and_keeps_the_stem(
        self, server_with_temp_cache
    ):
        server_module, cache_dir = server_with_temp_cache
        path = server_module.cache.temp_output_path("/samples/tquery.dll")

        assert path.parent == cache_dir
        # The stem stays for human legibility when one is left behind.
        assert path.name.startswith("temp_analysis_tquery_")
        assert path.suffix == ".json"

    def test_a_pathless_name_still_produces_a_usable_path(
        self, server_with_temp_cache
    ):
        server_module, cache_dir = server_with_temp_cache
        path = server_module.cache.temp_output_path("")

        assert path.parent == cache_dir
        assert path.name.startswith("temp_analysis_binary_")

    def test_clear_all_still_sweeps_a_leaked_temp_file(
        self, server_with_temp_cache
    ):
        """Unique names must not escape the wipe that used to catch the shared one."""
        server_module, cache_dir = server_with_temp_cache
        leaked = server_module.cache.temp_output_path("/samples/tquery.dll")
        leaked.write_text("{}")

        server_module.cache.clear_all()

        assert not leaked.exists()


# Regressions from the branch code review


def test_clear_all_takes_the_coverage_lock_files(tmp_path):
    """`.<sha>.coverage.lock` is never unlinked by its holder (that would
    race the next acquirer onto a new inode), so nothing else removed one
    either: the globs could not match a name ending in .lock, and every
    binary ever indexed left one behind a full wipe."""
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    binary = _binary(tmp_path)
    cache = _cache(cache_dir)
    cache.save_cached(str(binary), {"functions": [], "metadata": {}})
    lock = cache_dir / ".deadbeef.coverage.lock"
    lock.write_bytes(b"")

    cache.clear_all()

    assert not lock.exists()
    assert not list(cache_dir.glob("*.coverage.lock"))


def test_cache_size_counts_the_coverage_lock_files(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    cache = _cache(cache_dir)
    before = cache.get_cache_size()
    (cache_dir / ".deadbeef.coverage.lock").write_bytes(b"x" * 16)

    assert cache.get_cache_size() == before + 16


# list_ghidra_projects MCP tool


def _ready_project(server_module, cache_dir, binary):
    name = server_module.cache.project_name_for(str(binary))
    _make_project_artifacts(cache_dir, name)
    server_module.cache.write_project_state(name, str(binary), binary.name, True)
    return name


def test_list_ghidra_projects_prints_openable_gpr_path(
    server_with_temp_cache, tmp_path
):
    server_module, cache_dir = server_with_temp_cache
    binary = _binary(tmp_path)
    name = _ready_project(server_module, cache_dir, binary)

    result = server_module.list_ghidra_projects()

    assert "Ghidra projects (1)" in result
    assert f"`{name}`" in result
    assert f"`{cache_dir / 'ghidra_projects' / (name + '.gpr')}`" in result
    assert "ready" in result
    assert "File -> Open Project" in result


def test_list_ghidra_projects_filters_by_binary_name(
    server_with_temp_cache, tmp_path
):
    server_module, cache_dir = server_with_temp_cache
    binary = _binary(tmp_path, "needle.bin")
    _ready_project(server_module, cache_dir, binary)

    assert "needle" in server_module.list_ghidra_projects(name_filter="NEEDLE")
    assert "No Ghidra projects found" in server_module.list_ghidra_projects(
        name_filter="absent"
    )


def test_list_ghidra_projects_neutralises_the_program_name(
    server_with_temp_cache, tmp_path
):
    server_module, cache_dir = server_with_temp_cache
    binary = _binary(tmp_path)
    name = "evil_deadbeef"
    _make_project_artifacts(cache_dir, name)
    server_module.cache.write_project_state(
        name, str(binary), program_name="evil`name|with\nlines", analyzed=True
    )

    result = server_module.list_ghidra_projects()

    assert "evil'name" in result
    assert "evil`name" not in result
    # Control characters are dropped and the pipe is escaped for the table.
    assert "evil'name\\|withlines" in result


def test_list_ghidra_projects_reports_empty_cache(server_with_temp_cache):
    server_module, _ = server_with_temp_cache

    result = server_module.list_ghidra_projects()

    assert "No Ghidra projects found" in result
