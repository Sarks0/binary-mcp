"""
Project cache manager for Ghidra analysis results.
Handles persistent storage and retrieval of analysis data.

Caches are written as gzipped JSON (``.json.gz``). Legacy uncompressed
``.json`` caches are transparently read for backward compatibility; when a
legacy cache is loaded via :meth:`get_cached` it is *not* auto-migrated -- the
next :meth:`save_cached` call will produce a ``.json.gz`` file alongside it.

Alongside each cache a small ``.funcidx.json`` side-car is maintained mapping
function address -> index into the ``functions`` list, enabling O(1) lookups
without reading the full multi-megabyte cache.
"""

import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import time
import uuid
from pathlib import Path

from src.utils.config import get_cache_dir

logger = logging.getLogger(__name__)

# Longest project name we will hand Ghidra. GhidraRunner.analyze clamps to the
# same value, and project_name_for reserves the last 9 characters for its
# "_<hash8>" discriminator so the clamp can never remove it.
_PROJECT_NAME_MAX = 100


def sanitize_project_name(name: str) -> str:
    """Normalise a project name the way Ghidra's file layout requires.

    Ghidra writes ``<name>.gpr`` / ``<name>.rep`` / ``<name>.lock``, so a name
    has to survive being concatenated with those suffixes: characters outside
    ``[A-Za-z0-9_-]`` become ``_``, a leading ``-`` would be read as a flag by
    ``analyzeHeadless`` and is prefixed, and the result is clamped to leave
    room for the suffixes inside the filesystem's 255-byte component limit.
    The clamp is derived from the caller's request, so this is shared by the
    runner, ``project_name_for`` and the explicit override instead of being
    copied into each.
    """
    name = re.sub(r'[^a-zA-Z0-9_\-]', '_', name.strip())
    if name.startswith('-'):
        name = f"proj_{name}"
    return name[:_PROJECT_NAME_MAX]


# How long a memoized binary hash may be trusted. Short enough that a rebuild
# is never served a stale digest, long enough to collapse the many hashes a
# single analysis performs. See ProjectCache._get_binary_hash.
_HASH_MEMO_TTL_SECONDS = 5.0

# Side-car suffixes that share the <hash>.<suffix> stem with a cache file.
# When auto-pruning legacy <hash>.json duplicates we must NOT touch these.
_SIDECAR_SUFFIXES = (
    ".meta.json",
    ".funcidx.json",
    ".notes.json",
    ".coverage.json",
    ".fnhash.json",
    ".project.json",
)


class ProjectCache:
    """Manages caching of Ghidra analysis results."""

    def __init__(self, cache_dir: str | None = None):
        """
        Initialize project cache.

        Args:
            cache_dir: Directory for cache storage. When omitted, resolves via
                ``get_cache_dir()`` ($BINARY_CACHE_DIR, then ~/ghidra_mcp_cache)
                -- the same root sessions and error logs use, so runner.py's
                ghidra_projects/ subdir stays co-located with everything else.
        """
        if cache_dir is None:
            self.cache_dir = get_cache_dir()
        else:
            self.cache_dir = Path(cache_dir)

        # (path, mtime_ns, size) -> (sha256, monotonic_stamp). See
        # _get_binary_hash for why the stamp is load-bearing.
        self._hash_memo: dict[tuple[str, int, int], tuple[str, float]] = {}
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        pruned = self._prune_legacy_duplicates()
        if pruned:
            logger.info(
                f"Project cache initialized: {self.cache_dir} "
                f"(pruned {pruned} legacy .json duplicate(s))"
            )
        else:
            logger.info(f"Project cache initialized: {self.cache_dir}")

    def _prune_legacy_duplicates(self) -> int:
        """Delete legacy <hash>.json files that have a matching <hash>.json.gz.

        Pre-PR #113 caches were uncompressed JSON. After that PR every save
        writes ``.json.gz``; the legacy reader survives but no migration ever
        removes the now-redundant uncompressed copy. Over time these
        accumulate (every binary you've ever analyzed leaves an 11-130 KB
        file behind). On startup we drop any legacy .json that has a
        matching .json.gz -- the side-cars (.meta.json, .funcidx.json,
        .notes.json) are skipped because their stems include a sub-suffix.
        """
        pruned = 0
        for gz in self.cache_dir.glob("*.json.gz"):
            # gz.name == "<hash>.json.gz" -> stem of stem == "<hash>"
            binary_hash = Path(gz.stem).stem
            legacy = self.cache_dir / f"{binary_hash}.json"
            if not legacy.exists():
                continue
            # Defence in depth: never touch a side-car even if a hash
            # collision somehow produced one with this exact name.
            if any(legacy.name.endswith(s) for s in _SIDECAR_SUFFIXES):
                continue
            try:
                legacy.unlink()
                pruned += 1
            except OSError as e:
                logger.warning(f"Could not prune legacy cache {legacy}: {e}")
        return pruned

    def _get_binary_hash(self, binary_path: str) -> str:
        """SHA256 of a binary's contents, memoized on (path, mtime, size).

        THE CHOKEPOINT for path confinement in this class (audit F-8 ordering).

        Ten x64dbg tools in ``src/tools/dynamic_tools.py`` -- resolve_function,
        set_breakpoint_by_function, goto_function, list_function_mappings,
        search_function, bulk_resolve_functions, set_breakpoints_by_functions,
        refresh_function_cache, resolve_static_address and
        get_runtime_function_address -- accept a ``binary_path`` straight from
        the model and reach this method via ``_load_function_mappings`` /
        ``has_cached`` / ``get_cached`` WITHOUT ever calling
        ``sanitize_binary_path``. This method then did
        ``open(binary_path, "rb")`` and read the file to the end: an arbitrary
        host path, outside the allow-list governing every other read here, and
        with none of sanitize_binary_path's 500 MB cap, so a path naming an
        endless file (``/dev/zero``) span forever inside a tool call.

        It is fixed here rather than in the ten tools because that is the
        lesson this branch learned twice: ``execute_command`` validated while
        38 sibling methods did not, and one session-ID validator was fixed
        while its twin was missed. Every public method on this class routes
        through here, so a new one cannot reintroduce the gap by forgetting.

        The memo is the other half. This is the cache key for everything, so it
        is called many times per operation -- resolving the cache path, the
        project name, the reuse decision, the job key, then saving. Each call
        re-read the whole file: a single targeted decompile on a 500 MB binary
        made nine-plus full passes, seconds of pure I/O on the call whose
        entire purpose is to be fast.

        Keyed on mtime and size, and expired after a few seconds. Both parts
        matter. Filesystem timestamp granularity is coarse -- ~15.6 ms on
        Windows -- so a same-size rewrite inside that window is invisible to
        the fingerprint, and a stale digest here does not merely serve the
        wrong cache: with project reuse it opens the *previous build's* Ghidra
        project and decompiles the wrong code, silently. The TTL bounds that to
        a window far shorter than any edit-rebuild cycle while still collapsing
        the nine-plus hashes a single operation performs.

        Raises:
            PathTraversalError: If the path is outside the allow-list.
            FileSizeError: If the file exceeds the analysis size limit.
            FileNotFoundError: If the file does not exist.
        """
        # Local import: security.py is deliberately free of intra-package
        # imports, and importing it at module scope here would invert that.
        from src.utils.security import get_allowed_dirs, sanitize_binary_path

        # Confinement runs on EVERY call, BEFORE the memo is consulted. The
        # memo exists to skip re-reading 500 MB, not to skip the allow-list --
        # returning a cached digest above this line would make the chokepoint
        # conditional on cache state, which is the same "correct once, absent
        # the second time" shape this method was made a chokepoint to close.
        # The cost is a few stats; the expensive part it guards is the read,
        # and that is still memoized.
        safe_path = sanitize_binary_path(
            str(binary_path), allowed_dirs=get_allowed_dirs()
        )

        # Fingerprint the CONFINED path, so a memo entry can only ever have
        # been created for a path that passed the allow-list.
        try:
            stat = os.stat(safe_path)
            fingerprint = (str(Path(safe_path).resolve()), stat.st_mtime_ns, stat.st_size)
        except OSError:
            # Cannot stat it -- fall through and let the read raise the real
            # error rather than caching against an unusable key.
            fingerprint = None

        now = time.monotonic()
        if fingerprint is not None:
            entry = self._hash_memo.get(fingerprint)
            if entry is not None and now - entry[1] <= _HASH_MEMO_TTL_SECONDS:
                return entry[0]

        sha256 = hashlib.sha256()
        with open(safe_path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                sha256.update(chunk)
        digest = sha256.hexdigest()

        if fingerprint is not None:
            # Bounded: a long-lived server that walks a symbol tree should not
            # accumulate an entry per binary forever.
            if len(self._hash_memo) >= 256:
                self._hash_memo.clear()
            self._hash_memo[fingerprint] = (digest, now)
        return digest

    def _get_cache_path_gz(self, binary_hash: str) -> Path:
        """Path for the gzipped cache (current format)."""
        return self.cache_dir / f"{binary_hash}.json.gz"

    def _get_cache_path_legacy(self, binary_hash: str) -> Path:
        """Path for uncompressed cache (legacy format, read-only)."""
        return self.cache_dir / f"{binary_hash}.json"

    def _resolve_cache_path(self, binary_hash: str) -> Path | None:
        """Return the existing cache path (gz preferred, then legacy), or None."""
        gz = self._get_cache_path_gz(binary_hash)
        if gz.exists():
            return gz
        legacy = self._get_cache_path_legacy(binary_hash)
        if legacy.exists():
            return legacy
        return None

    def temp_output_path(self, binary_path: str) -> Path:
        """A run-scoped path for a Ghidra script's JSON output.

        Unique per call, deliberately. The previous
        ``temp_analysis_<stem>.json`` was shared by every run on a binary of
        that name, and the window between the Jython script writing it and the
        parent reading it back spans the whole JVM teardown -- seconds on a
        large binary. Two concurrent runs on same-named binaries could
        therefore have one parent load the other's context and ``save_cached``
        it under the wrong content hash, so a diff of the two would report
        them identical. Same-stem concurrency is not exotic here: an old and a
        new build of one DLL is the patch-diff case this server exists for.

        Callers must unlink the path they get back. ``clear_all``'s ``*.json``
        sweep still collects anything left behind by a crash.
        """
        stem = Path(binary_path).stem or "binary"
        return self.cache_dir / f"temp_analysis_{stem}_{uuid.uuid4().hex[:12]}.json"

    def _get_metadata_path(self, binary_hash: str) -> Path:
        return self.cache_dir / f"{binary_hash}.meta.json"

    def _get_funcidx_path(self, binary_hash: str) -> Path:
        return self.cache_dir / f"{binary_hash}.funcidx.json"

    def _get_notes_path(self, binary_hash: str) -> Path:
        """Path for the per-binary annotation side-car (Wave 1B).

        Survives :meth:`invalidate` so user-supplied notes are not lost
        when ``analyze_binary(force_reanalyze=True)`` or ``load_pdb``
        rebuilds the cache.
        """
        return self.cache_dir / f"{binary_hash}.notes.json"

    # A confinement refusal is NOT a cache miss.
    #
    # ``_get_binary_hash`` is the documented confinement chokepoint for this
    # class and raises PathTraversalError / HardLinkError / FileSizeError /
    # FileNotFoundError. The three lookups below used to wrap it in a blanket
    # ``except Exception -> return None/False``, which turned every one of
    # those refusals into "nothing cached" and let the caller carry on. In
    # ``decompile_functions`` that meant a refused path produced a cache miss,
    # a submitted analysis JOB, and then a leak: the job record stored the
    # refusal's text -- which interpolates the resolved allow-list -- and
    # ``_run_or_degrade`` returned it to the caller verbatim.
    #
    # Refusals therefore propagate from the two LOOKUPS -- get_cached and
    # get_cache_path -- whose None return is what a caller reads as "nothing
    # cached, go and analyse it". Every caller's path arm now sees the refusal
    # before any work is scheduled. Genuine cache faults (corrupt JSON, a
    # truncated gzip member, an unreadable cache file) keep their old
    # swallow-and-miss behaviour: re-analysing is the right answer to a bad
    # cache entry, and is not the right answer to a denied path.
    #
    # The split is by SCOPE, not by exception type, and the first attempt at
    # this got that wrong in both directions. It matched a type tuple over a
    # try block covering validation AND the cache read, which
    #
    #   * MISSED the directory case. sanitize_binary_path refuses a non-file
    #     with ValueError, which was not in the tuple, so a directory was
    #     still laundered into a cache miss -- submitting a Ghidra job for a
    #     directory and handing the caller the refusal's raw text through the
    #     job record. The leak this class was fixed for, still live.
    #   * Listed IsADirectoryError, which nothing in this project raises, so
    #     that entry was dead.
    #   * And would have MISREPORTED a real cache fault: FileNotFoundError
    #     from a cache file unlinked between _resolve_cache_path's exists()
    #     check and the open (a concurrent clean_cache, invalidate, or
    #     external GC) is indistinguishable by type from a missing binary, so
    #     the caller was told "no file exists at the path supplied" about a
    #     binary sitting on disk, and the analysis was abandoned instead of
    #     re-run.
    #
    # Adding ValueError to a type tuple would not have helped either: a
    # corrupt cache file raises json.JSONDecodeError, which IS a ValueError,
    # so the tuple would have turned the commonest genuine cache fault into a
    # hard refusal. Validation and I/O are now in separate try blocks, which
    # is what the distinction actually is -- everything the validator raises
    # propagates, everything the read raises degrades to a miss.
    #
    # has_cached deliberately does NOT propagate; see its own docstring.

    def has_cached(self, binary_path: str) -> bool:
        """Check if analysis results are cached for a binary.

        Unlike :meth:`get_cached` this still answers False for a refused path
        rather than raising. It is a boolean predicate: its nine callers turn
        a False into a fixed sentence and stop, so nothing leaks and no work is
        scheduled on the refused path, which is the property that mattered.

        It is NOT a good answer, though, and the limitation is worth stating
        rather than dressing up. Six of those callers (``src/tools/
        dynamic_tools.py``) say "No Ghidra analysis cache found for 'x'" --
        a false statement about a binary that was refused for its link count
        or its directory, and one that sends the caller off to analyse
        something that will be refused again. Making this propagate means
        giving nine x64dbg/malware handlers a path arm they do not have; that
        is a change to those tools, not to this method, and it is not in the
        change that wrote this docstring.
        """
        try:
            binary_hash = self._get_binary_hash(binary_path)
            return self._resolve_cache_path(binary_hash) is not None
        except Exception as e:
            logger.error(f"Error checking cache: {e}")
            return False

    def get_cached(self, binary_path: str) -> dict | None:
        """Retrieve cached analysis results (gz or legacy).

        Raises:
            Whatever :func:`sanitize_binary_path` raises for a refused path --
            PathTraversalError (including HardLinkError), FileSizeError,
            FileNotFoundError or ValueError. See the note above.
        """
        # Validation: everything propagates. Deliberately OUTSIDE the try
        # below, so the split is by scope rather than by exception type.
        binary_hash = self._get_binary_hash(binary_path)

        # Cache I/O: everything degrades to a miss.
        try:
            cache_path = self._resolve_cache_path(binary_hash)

            if cache_path is None:
                logger.debug(f"No cache found for {binary_path}")
                return None

            if cache_path.suffix == ".gz":
                with gzip.open(cache_path, "rt", encoding="utf-8") as f:
                    data = json.load(f)
            else:
                with open(cache_path, encoding="utf-8") as f:
                    data = json.load(f)

            logger.info(
                f"Cache hit for {binary_path} "
                f"(hash: {binary_hash[:8]}..., fmt: {cache_path.suffix})"
            )
            return data

        except Exception as e:
            logger.error(f"Error reading cache: {e}")
            return None

    def get_cache_path(self, binary_path: str) -> Path | None:
        """
        Return the on-disk path for a binary's cache, or None if not cached.

        Callers (e.g. resumable analysis) need the path to hand to Ghidra
        without paying the cost of loading the JSON.
        """
        # Same split as get_cached: validation propagates, resolution degrades.
        binary_hash = self._get_binary_hash(binary_path)
        try:
            return self._resolve_cache_path(binary_hash)
        except Exception as e:
            logger.error(f"Error resolving cache path: {e}")
            return None

    def _build_function_index(self, data: dict) -> dict:
        """Build {address: index} map from cached context's functions list."""
        return {
            func.get("address"): idx
            for idx, func in enumerate(data.get("functions", []))
            if func.get("address")
        }

    def save_cached(self, binary_path: str, data: dict) -> bool:
        """Save analysis results to cache (gzipped) and write function index."""
        try:
            binary_hash = self._get_binary_hash(binary_path)
            cache_path = self._get_cache_path_gz(binary_hash)
            metadata_path = self._get_metadata_path(binary_hash)
            funcidx_path = self._get_funcidx_path(binary_hash)
            legacy_path = self._get_cache_path_legacy(binary_hash)

            # Save gzipped analysis data
            with gzip.open(cache_path, "wt", encoding="utf-8") as f:
                json.dump(data, f)

            # Drop legacy uncompressed cache if present (we now have a fresh .gz)
            if legacy_path.exists():
                try:
                    legacy_path.unlink()
                    logger.debug(f"Removed legacy uncompressed cache: {legacy_path}")
                except OSError as e:
                    logger.warning(f"Could not remove legacy cache: {e}")

            # Build and persist function address index for O(1) lookups
            func_index = self._build_function_index(data)
            with open(funcidx_path, "w", encoding="utf-8") as f:
                json.dump(func_index, f)

            # Save metadata
            metadata = {
                "binary_path": str(Path(binary_path).resolve()),
                "binary_name": Path(binary_path).name,
                "binary_hash": binary_hash,
                "cached_at": time.time(),
                "cache_version": "2.0",
                "cache_format": "gzip",
                "function_count": len(func_index),
            }

            with open(metadata_path, "w", encoding="utf-8") as f:
                json.dump(metadata, f, indent=2)

            logger.info(
                f"Saved cache for {binary_path} "
                f"(hash: {binary_hash[:8]}..., {len(func_index)} functions indexed)"
            )
            return True

        except Exception as e:
            logger.error(f"Error saving cache: {e}")
            return False

    def get_function_by_address(
        self, binary_path: str, address: str
    ) -> dict | None:
        """
        Fast lookup of a single function by address using the side-car index.

        Falls back to scanning the full cache if the index is missing (e.g. a
        legacy cache that was never re-saved under the v2.0 format).
        """
        try:
            binary_hash = self._get_binary_hash(binary_path)
            funcidx_path = self._get_funcidx_path(binary_hash)

            if funcidx_path.exists():
                with open(funcidx_path, encoding="utf-8") as f:
                    index = json.load(f)
                idx = index.get(address)
                if idx is None:
                    return None
                # We still need the full cache to get the function body -- but
                # we now know it exists without scanning.
                data = self.get_cached(binary_path)
                if data is None:
                    return None
                functions = data.get("functions", [])
                if 0 <= idx < len(functions):
                    return functions[idx]
                return None

            # No index -- legacy fallback: linear scan
            data = self.get_cached(binary_path)
            if data is None:
                return None
            for func in data.get("functions", []):
                if func.get("address") == address:
                    return func
            return None

        except Exception as e:
            logger.error(f"Error looking up function by address: {e}")
            return None

    def _get_project_name(self, binary_path: str) -> str:
        """Mirror runner.py's project_name derivation from a binary path.

        This is the *legacy* (pre-project-reuse) name: derived from the file
        stem alone. It is still the lock key -- two binaries sharing a stem are
        exactly the pair a same-named old/new build produces, and serialising
        them costs a queue rather than a corrupted run -- and it is still
        cleaned up, because installs upgraded from an older version have
        projects under this name.

        New projects are created under :meth:`project_name_for`, which appends
        a content-hash discriminator.
        """
        stem = Path(binary_path).stem
        # Flatten dots as well as the illegal set -- MUST match the identical
        # sanitiser in GhidraRunner.analyze so cache cleanup targets the same
        # ghidra_projects entries the runner actually created. See the comment
        # there for why a dotted project name orphans the .lock file.
        name = re.sub(r'[^a-zA-Z0-9_\-]', '_', stem)
        if name.startswith('-'):
            name = f"proj_{name}"
        # Ghidra writes <name>.gpr / <name>.rep / <name>.lock, so the name has
        # to leave room for those suffixes inside the filesystem's 255-byte
        # component limit. Long stems are real (versioned symbol-server paths).
        return name[:_PROJECT_NAME_MAX]

    def project_name_for(self, binary_path: str) -> str:
        """Ghidra project name for a binary: ``<stem>_<hash8>``.

        The hash discriminator is what makes project *reuse* safe. A project
        holds one imported, fully-analyzed program; reusing it instead of
        re-importing is the difference between a 30-second targeted decompile
        and a 7-minute one. But the old stem-only name collides for an old and
        a new build of the same DLL -- the patch-diff case this server exists
        for -- and reusing a project across that collision would silently
        decompile the wrong build. Keying on content means each build gets its
        own project and each is reusable, so the alternating workflow stops
        paying for a re-import every time it switches sides.

        Falls back to the legacy stem-only name if the file cannot be hashed;
        the caller then gets today's behaviour rather than an exception.
        """
        base = self._get_project_name(binary_path)
        try:
            digest = self._get_binary_hash(binary_path)[:8]
        except OSError as e:
            logger.warning(f"Could not hash {binary_path} for project name: {e}")
            return base
        # Reserve room for "_<hash8>" inside the same 100-char budget the
        # runner clamps to. Appending first and letting the runner truncate
        # afterwards silently removes the discriminator: Ghidra creates
        # `<stem-prefix>_43e6` while project_exists looks for
        # `<stem>_43e6bd75`, so reuse never engages and the .rep leaks under a
        # name no cleanup path knows about.
        return f"{base[:_PROJECT_NAME_MAX - 9]}_{digest}"

    def _project_name_path(self, binary_path: str) -> Path:
        """Side-car recording the project name a binary actually used.

        Separate from ``<hash>.meta.json`` because that file is rewritten by
        every ``save_cached`` (rename_function and friends) and removed by
        ``invalidate``; the mapping has to outlive both so a targeted
        decompile after a re-analysis still finds a project created under an
        explicit name.
        """
        return self.cache_dir / f"{self._get_binary_hash(binary_path)}.project.json"

    def read_project_name(self, binary_path: str) -> str | None:
        """The project name previously used for ``binary_path``, if any."""
        try:
            payload = json.loads(
                self._project_name_path(binary_path).read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            return None
        name = payload.get("project_name") if isinstance(payload, dict) else None
        if not isinstance(name, str) or not name.strip():
            return None
        return sanitize_project_name(name)

    def remember_project_name(self, binary_path: str, project_name: str) -> bool:
        """Persist the project name chosen for a binary. Best-effort."""
        try:
            name = sanitize_project_name(project_name)
            payload = {
                "version": 1,
                "project_name": name,
                "binary_hash": self._get_binary_hash(binary_path),
                "binary_path": str(Path(binary_path).resolve()),
                "updated_at": time.time(),
            }
            path = self._project_name_path(binary_path)
            # No leading dot: a dotfile whose name ends `.tmp` matched none of
            # the cache-dir globs, so a crash between the open and the replace
            # leaked a file that nothing ever removed and nothing even counted.
            # The uuid stays -- two writers must not share a temp.
            tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            tmp.replace(path)
            return True
        except Exception as e:
            logger.warning(f"Could not persist project name for {binary_path}: {e}")
            return False

    def resolve_project_name(
        self, binary_path: str, override: str | None = None
    ) -> str:
        """Name of the Ghidra project this binary should use.

        Resolution order: an explicit ``override`` (sanitised, refused when it
        carries no letter or digit), the name persisted by an earlier run, then
        the content-keyed default. Persisting the explicit choice is what lets
        a later targeted decompile reuse the project without being handed the
        name again.

        Raises:
            ValueError: ``override`` sanitises to something with no
                alphanumeric character (e.g. ``"///"``).
        """
        if override is not None:
            name = sanitize_project_name(str(override))
            if not any(ch.isalnum() for ch in name):
                raise ValueError(
                    "project_name must contain at least one letter or digit"
                )
            return name
        stored = self.read_project_name(binary_path)
        if stored:
            return stored
        return self.project_name_for(binary_path)

    def _ghidra_project_paths(self, project_name: str) -> list[Path]:
        """Return the .gpr / .lock / .rep / .owner.json paths for a project."""
        project_dir = self.cache_dir / "ghidra_projects"
        return [
            project_dir / f"{project_name}.gpr",
            project_dir / f"{project_name}.lock",
            project_dir / f"{project_name}.rep",
            self._project_state_path(project_name),
        ]

    def _project_state_path(self, project_name: str) -> Path:
        """Side-car recording which binary a Ghidra project actually holds."""
        return self.cache_dir / "ghidra_projects" / f"{project_name}.owner.json"

    def project_exists(self, project_name: str) -> bool:
        """True iff the on-disk Ghidra project looks importable-into.

        Both the ``.gpr`` and the ``.rep`` directory must be present: a ``.gpr``
        on its own is a half-deleted project that ``-process`` cannot open.
        """
        project_dir = self.cache_dir / "ghidra_projects"
        return (
            (project_dir / f"{project_name}.gpr").exists()
            and (project_dir / f"{project_name}.rep").is_dir()
        )

    def read_project_state(self, project_name: str) -> dict | None:
        """Load the project's owner record, or None when absent/unreadable.

        The record is what licenses reuse: it names the binary hash the project
        was imported from, the program name inside it, and whether Ghidra's
        auto-analysis actually ran. Treat a missing record as "do not reuse" --
        the cost is one re-import, whereas trusting an unverified project risks
        decompiling a different binary entirely.
        """
        try:
            path = self._project_state_path(project_name)
            if not path.exists():
                return None
            with open(path, encoding="utf-8") as f:
                state = json.load(f)
            return state if isinstance(state, dict) else None
        except Exception as e:
            logger.warning(f"Could not read project state for {project_name}: {e}")
            return None

    def write_project_state(
        self,
        project_name: str,
        binary_path: str,
        program_name: str | None,
        analyzed: bool,
        pdb_applied: bool = False,
    ) -> bool:
        """Record what a freshly-imported Ghidra project contains.

        Written only after an import run succeeded, so the presence of this
        file means "the project on disk holds this binary, imported and (if
        ``analyzed``) auto-analyzed".
        """
        try:
            state_path = self._project_state_path(project_name)
            state_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": 1,
                "project_name": project_name,
                "binary_hash": self._get_binary_hash(binary_path),
                "binary_path": str(Path(binary_path).resolve()),
                "program_name": program_name,
                "analyzed": bool(analyzed),
                "pdb_applied": bool(pdb_applied),
                "imported_at": time.time(),
            }
            # Unique, and removed on the way out of a failure. The shared
            # `<name>.owner.json.tmp` let two writers on one project tread on
            # each other, and nothing swept what a failed replace left in
            # `ghidra_projects/` -- the cache-dir globs do not reach in there.
            tmp = state_path.with_name(
                f"{state_path.name}.{uuid.uuid4().hex}.tmp"
            )
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2)
                tmp.replace(state_path)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
            # Remember the name for later targeted runs, which are not handed
            # the explicit override. Both helpers swallow their own failures.
            self.remember_project_name(binary_path, project_name)
            # Keep ghidra_projects/index.json current for anyone opening the
            # project in the Ghidra GUI.
            self.refresh_project_index()
            return True
        except Exception as e:
            logger.warning(f"Could not write project state for {project_name}: {e}")
            return False

    def clear_project_state(self, project_name: str) -> None:
        """Drop the owner record so the next run re-imports.

        Called when a reuse attempt failed: whatever is on disk did not answer
        ``-process``, and the record claiming it would is worse than no record.
        """
        try:
            self._project_state_path(project_name).unlink(missing_ok=True)
        except OSError as e:
            logger.debug(f"Could not clear project state for {project_name}: {e}")

    def list_projects(self, include_sizes: bool = True) -> list[dict]:
        """Describe every Ghidra project on disk, newest import first.

        Built from the project directory and the ``.owner.json`` side-cars,
        never from the binaries themselves: hashing each binary would touch
        paths the caller may no longer have, and the owner record already
        carries what a listing needs.

        ``include_sizes=False`` leaves every ``size_bytes`` as ``None`` and
        skips the only expensive part of this: sizing a project means walking
        and ``stat()``-ing its whole ``.rep`` tree, which for a multi-MB binary
        holds tens of thousands of files. A human-facing listing is worth that
        and asks for it; ``refresh_project_index`` runs at the tail of every
        import and every project drop, and an index that exists so someone can
        find a ``.gpr`` is not.

        Status is one of:

        - ``ready``: ``.gpr`` and ``.rep`` present, owner record says analyzed.
        - ``imported-not-analyzed``: imported with ``-noanalysis``.
        - ``no-owner-record``: legacy or half-created project; reuse will
          decline it and import again.
        - ``incomplete``: missing the ``.gpr`` or the ``.rep`` directory.
        """
        project_dir = self.cache_dir / "ghidra_projects"
        if not project_dir.is_dir():
            return []

        names: set[str] = set()
        try:
            names.update(path.stem for path in project_dir.glob("*.gpr"))
            names.update(
                child.name[:-4] for child in project_dir.iterdir()
                if child.is_dir() and child.name.endswith(".rep")
            )
        except OSError as e:
            logger.warning(f"Could not enumerate Ghidra projects in {project_dir}: {e}")
            return []

        projects = []
        for name in names:
            gpr = project_dir / f"{name}.gpr"
            rep = project_dir / f"{name}.rep"
            gpr_exists = gpr.is_file()
            rep_exists = rep.is_dir()
            owner = self.read_project_state(name) or {}

            if not gpr_exists or not rep_exists:
                status = "incomplete"
            elif not owner:
                status = "no-owner-record"
            elif not owner.get("analyzed"):
                status = "imported-not-analyzed"
            else:
                status = "ready"

            size_bytes = None
            if include_sizes:
                size_bytes = 0
                if gpr_exists:
                    try:
                        size_bytes += gpr.stat().st_size
                    except OSError:
                        pass
                if rep_exists:
                    size_bytes += self._dir_size_bytes(rep)

            projects.append({
                "project_name": name,
                "project_path": str(gpr),
                "status": status,
                "binary_path": owner.get("binary_path"),
                "binary_hash": owner.get("binary_hash"),
                "program_name": owner.get("program_name"),
                "analyzed": owner.get("analyzed"),
                "pdb_applied": owner.get("pdb_applied", False),
                "imported_at": owner.get("imported_at"),
                "gpr_exists": gpr_exists,
                "rep_exists": rep_exists,
                "size_bytes": size_bytes,
            })

        projects.sort(
            key=lambda p: (
                p["imported_at"] is None,
                -(p["imported_at"] or 0.0),
                p["project_name"],
            )
        )
        return projects

    @staticmethod
    def _dir_size_bytes(path: Path) -> int:
        """Stat-only size of everything under ``path``; 0 when unreadable."""
        total = 0
        try:
            for entry in path.rglob("*"):
                try:
                    if entry.is_file():
                        total += entry.stat().st_size
                except OSError:
                    continue
        except OSError:
            return total
        return total

    def refresh_project_index(self) -> dict | None:
        """Rewrite ``ghidra_projects/index.json`` from the on-disk state.

        Best-effort by design: the index exists so a human can find the
        ``.gpr`` to open in the Ghidra GUI, never as an input to reuse. A
        write failure is logged and returns ``None`` rather than failing the
        import that triggered it.

        Entries carry ``size_bytes: null``; ``list_ghidra_projects`` measures
        sizes when it is asked for a listing instead.
        """
        try:
            project_dir = self.cache_dir / "ghidra_projects"
            project_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": 1,
                "generated_at": time.time(),
                "project_dir": str(project_dir),
                # Sizes omitted on purpose: see list_projects. This runs at
                # the tail of every import, and a size recorded then is stale
                # as soon as anything touches the project anyway.
                "projects": self.list_projects(include_sizes=False),
            }
            path = project_dir / "index.json"
            # Same two reasons as the owner record above: no leading dot, and
            # removed on the way out of a failure.
            tmp = project_dir / f"index.json.{uuid.uuid4().hex}.tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2)
                tmp.replace(path)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
            return payload
        except Exception as e:
            logger.warning(f"Could not refresh Ghidra project index: {e}")
            return None

    def _drop_ghidra_project(self, project_name: str) -> int:
        """Remove a binary's Ghidra project artifacts.

        Returns the number of paths removed (0-4).
        """
        removed = 0
        for p in self._ghidra_project_paths(project_name):
            if not p.exists():
                continue
            try:
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=False)
                else:
                    p.unlink()
                removed += 1
            except OSError as e:
                logger.warning(f"Could not remove project artifact {p}: {e}")
        return removed

    def drop_project(self, project_name: str) -> int:
        """Remove one Ghidra project by name. Returns paths removed (0-4).

        The by-name counterpart to ``invalidate(include_project=True)``, which
        can only reach projects through the *binary*: it looks every candidate
        name up through the binary's current content hash, so it cannot remove
        a project whose owning binary was rebuilt, moved or deleted. That is
        exactly the project an explicit-name collision refuses over, so
        without this there is no way out of that refusal short of wiping every
        project in the cache.

        The ``<hash>.project.json`` records are deliberately left alone: a
        binary keeps the name it was given, and reuse declines a name with no
        project on disk and imports under it again.
        """
        name = sanitize_project_name(str(project_name))
        if not any(ch.isalnum() for ch in name):
            raise ValueError(
                "project_name must contain at least one letter or digit"
            )
        removed = self._drop_ghidra_project(name)
        self.refresh_project_index()
        return removed

    def invalidate(self, binary_path: str, include_project: bool = False) -> bool:
        """Invalidate cached results for a binary (all formats + sidecars).

        The notes side-car (``<hash>.notes.json``) is intentionally
        preserved so that user-supplied annotations survive a
        ``force_reanalyze`` or ``load_pdb`` rebuild. Use :meth:`clear_all`
        for an explicit full wipe.

        The project-name side-car (``<hash>.project.json``) is preserved for
        the same reason: a rebuild must land in the same Ghidra project,
        explicit name included. ``include_project=True`` drops it too.

        The opcode-hash side-car (``<hash>.fnhash.json``) is preserved too,
        and safely: it is keyed on this same content hash, so the bytes it
        hashed cannot have changed, and each entry carries a guard over its
        function's basic-block extents so a re-analysis that redraws them
        misses the cache instead of serving a stale hash. Re-running a diff
        after ``force_reanalyze`` is exactly when it earns its keep.

        Args:
            binary_path: Path to the binary whose cache should be dropped.
            include_project: Also remove the matching
                ``ghidra_projects/<name>.{gpr,lock,rep}`` artifacts. Use
                this only when you genuinely want to discard the Ghidra
                project state -- the next analyze on this binary will pay
                the full auto-analysis cost again (~10-15 min for big
                binaries).
        """
        try:
            binary_hash = self._get_binary_hash(binary_path)
            stored_name = self.read_project_name(binary_path)
            paths = [
                self._get_cache_path_gz(binary_hash),
                self._get_cache_path_legacy(binary_hash),
                self._get_metadata_path(binary_hash),
                self._get_funcidx_path(binary_hash),
            ]

            for p in paths:
                if p.exists():
                    p.unlink()

            if include_project:
                # Drop the content-keyed project, any legacy stem-only one
                # left by an install that predates project reuse, and the
                # explicit name remembered for this binary -- otherwise
                # "discard the Ghidra project state" silently leaves half of
                # it behind.
                names = {
                    self.project_name_for(binary_path),
                    self._get_project_name(binary_path),
                }
                if stored_name:
                    names.add(stored_name)
                for name in names:
                    self._drop_ghidra_project(name)
                self._project_name_path(binary_path).unlink(missing_ok=True)
                self.refresh_project_index()

            logger.info(f"Invalidated cache for {binary_path}")
            return True

        except Exception as e:
            logger.error(f"Error invalidating cache: {e}")
            return False

    def get_metadata(self, binary_path: str) -> dict | None:
        """Get cache metadata for a binary."""
        try:
            binary_hash = self._get_binary_hash(binary_path)
            metadata_path = self._get_metadata_path(binary_hash)

            if not metadata_path.exists():
                return None

            with open(metadata_path, encoding="utf-8") as f:
                return json.load(f)

        except Exception as e:
            logger.error(f"Error reading metadata: {e}")
            return None

    def list_cached(self) -> list[dict]:
        """List all cached binaries."""
        cached_binaries = []

        for meta_file in self.cache_dir.glob("*.meta.json"):
            try:
                with open(meta_file, encoding="utf-8") as f:
                    metadata = json.load(f)
                cached_binaries.append(metadata)
            except Exception as e:
                logger.error(f"Error reading {meta_file}: {e}")

        return sorted(cached_binaries, key=lambda x: x.get("cached_at", 0), reverse=True)

    def clear_all(self, include_projects: bool = False) -> int:
        """Clear all cached data (gz, legacy json, meta, funcidx, notes).

        Unlike :meth:`invalidate`, this is a destructive full wipe and
        also drops user-supplied annotation side-cars.

        Args:
            include_projects: Also remove the entire ``ghidra_projects/``
                directory, and with it the ``<hash>.project.json`` records
                naming the projects. The next analyze on any binary will pay
                the full auto-analysis cost again. Off by default because
                Ghidra project state is the most expensive thing to
                rebuild -- and when it is off those name records are kept, so
                the surviving projects stay reusable.

        Returns:
            Number of files removed at the cache-dir top level. The
            ``ghidra_projects/`` directory removal (when requested) is
            counted as a single entry regardless of its size.
        """
        count = 0

        # `.diff.txt` is the untruncated cross-binary diff report a bounded
        # `diff_binaries` call persists. It is derived output like everything
        # else here, so a full wipe must take it -- otherwise it is the one
        # thing `clear_all` leaves behind, and it is the largest.
        # `.<sha>.coverage.lock` is the per-binary coverage lock. Its holder
        # never unlinks it (that would race the next acquirer onto a new
        # inode), so nothing else ever removes one and every binary ever
        # indexed left one behind -- unmatched by the globs above, which
        # cannot see a name ending in .lock. A full wipe is the one place it
        # is safe to take: it already deletes the records those locks
        # protect, so a concurrent writer has lost its data either way.
        # `*.tmp` catches the write-then-replace temporaries -- the
        # project-name side-car's and the resume manifest's both land here.
        # Nothing else owns them, so a crash or a full disk between the open
        # and the replace leaked one permanently. Taking one from a writer
        # mid-replace only fails that write, which is logged, and a full wipe
        # is deleting the record it was writing anyway.
        # `<hash>.project.json` is the exception, and only while the projects
        # themselves are being kept. It is the sole record of the explicit name
        # a project was created under: taking it while the project stays on
        # disk strands it -- `resolve_project_name` falls back to
        # `<stem>_<hash8>` and re-imports from scratch (the 10-15 min this
        # option exists to avoid), and the old project is then reachable by
        # neither reuse nor `clean_cache(binary_path=...)`, which looks it up
        # through this same side-car. `invalidate` preserves it for the same
        # reason. With `include_projects` the projects go too, so the record
        # has nothing left to point at and goes with them.
        for pattern in (
            "*.json.gz", "*.json", "*.diff.txt", "*.coverage.lock", "*.tmp",
        ):
            for cache_file in self.cache_dir.glob(pattern):
                if not include_projects and cache_file.name.endswith(
                    ".project.json"
                ):
                    continue
                try:
                    cache_file.unlink()
                    count += 1
                except Exception as e:
                    logger.error(f"Error deleting {cache_file}: {e}")

        # The project directory's own write-then-replace temporaries (the
        # owner records' and index.json's) are out of reach of the globs
        # above, which never descend. The writers unlink their own on a failed
        # replace, so this is the backstop for a hard crash -- and it runs even
        # when the projects are being kept, because otherwise nothing but a
        # full `include_projects` wipe ever collected one.
        project_dir = self.cache_dir / "ghidra_projects"
        if not include_projects and project_dir.is_dir():
            for stale in project_dir.glob("*.tmp"):
                try:
                    stale.unlink()
                    count += 1
                except OSError as e:
                    logger.error(f"Error deleting {stale}: {e}")

        if include_projects:
            if project_dir.exists():
                try:
                    shutil.rmtree(project_dir)
                    count += 1
                except Exception as e:
                    logger.error(f"Error deleting {project_dir}: {e}")

        logger.info(f"Cleared {count} cache entries")
        return count

    # Annotation side-car (Wave 1B)

    def read_notes(self, binary_path: str) -> list[dict]:
        """Load the annotation side-car for a binary.

        Returns the ``notes`` list (possibly empty). Missing or
        malformed side-cars are logged and treated as "no notes".
        """
        try:
            binary_hash = self._get_binary_hash(binary_path)
            notes_path = self._get_notes_path(binary_hash)
            if not notes_path.exists():
                return []
            with open(notes_path, encoding="utf-8") as f:
                payload = json.load(f)
            notes = payload.get("notes")
            if not isinstance(notes, list):
                logger.warning(
                    f"Notes side-car for {binary_path} has no 'notes' list; "
                    "treating as empty"
                )
                return []
            return notes
        except Exception as e:
            logger.error(f"Error reading notes side-car: {e}")
            return []

    def write_notes(self, binary_path: str, notes: list[dict]) -> bool:
        """Persist the annotation side-car for a binary.

        Writes ``{"version": 1, "notes": [...]}`` to
        ``<hash>.notes.json``. Returns ``True`` on success.
        """
        try:
            binary_hash = self._get_binary_hash(binary_path)
            notes_path = self._get_notes_path(binary_hash)
            payload = {"version": 1, "notes": notes}
            with open(notes_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            logger.error(f"Error writing notes side-car: {e}")
            return False

    @staticmethod
    def _function_key_for(func: dict, image_base_int: int | None) -> list[str]:
        """Return the candidate keys a function should match against.

        The first key is the symbolic name when the function carries a
        non-default name source. The RVA-based key
        (``"rva:0xHEX"``) is always included as a fallback so a single
        side-car entry can match either way -- e.g. when an analysis
        rerun upgrades a default name to a symbolic one (PDB load).
        """
        keys: list[str] = []
        name_source = func.get("name_source") or ""
        name = func.get("name") or ""
        if name and name_source and name_source != "DEFAULT":
            keys.append(name)
        if image_base_int is not None:
            try:
                addr_str = func.get("address") or ""
                addr_int = int(str(addr_str).lower().replace("0x", ""), 16)
                rva = addr_int - image_base_int
                if rva >= 0:
                    keys.append(f"rva:0x{rva:x}")
            except (ValueError, TypeError):
                pass
        return keys

    @staticmethod
    def _parse_image_base(metadata: dict) -> int | None:
        try:
            raw = metadata.get("image_base") or ""
            if not raw:
                return None
            return int(str(raw).lower().replace("0x", ""), 16)
        except (ValueError, TypeError):
            return None

    def apply_notes_overlay(self, binary_path: str, data: dict) -> dict:
        """Overlay user-supplied notes onto a freshly-built cache.

        Mutates ``data`` in place: each function entry whose name or
        RVA matches a side-car ``function_key`` gets a ``notes`` block
        attached with three sub-fields (``plate``, ``pre``, ``post``).
        ``plate`` is a flat string; ``pre`` / ``post`` are ``addr -> text``
        dicts. Ghidra-supplied ``plate_comment`` is left untouched
        because user notes live under the separate ``notes`` key --
        this guarantees a fresh Ghidra plate is never clobbered by an
        empty side-car entry.
        """
        try:
            notes = self.read_notes(binary_path)
            if not notes:
                return data
            functions = data.get("functions") or []
            if not functions:
                return data

            metadata = data.get("metadata") or {}
            image_base_int = self._parse_image_base(metadata)

            # Build a single-pass index from every key form a function
            # answers to (symbolic name plus RVA fallback) so each note
            # is delivered in O(1).
            key_to_func: dict[str, dict] = {}
            for func in functions:
                for key in self._function_key_for(func, image_base_int):
                    key_to_func.setdefault(key, func)

            for note in notes:
                if not isinstance(note, dict):
                    continue
                func_key = note.get("function_key")
                kind = note.get("kind")
                text = note.get("text")
                addr = note.get("addr")
                if not func_key or not kind or not text:
                    continue
                target = key_to_func.get(func_key)
                if target is None:
                    continue
                bucket = target.setdefault(
                    "notes", {"plate": "", "pre": {}, "post": {}}
                )
                # Defensive backfill in case a prior overlay produced a
                # legacy partial shape.
                bucket.setdefault("plate", "")
                bucket.setdefault("pre", {})
                bucket.setdefault("post", {})
                if kind == "plate":
                    bucket["plate"] = text
                elif kind in ("pre", "post") and addr:
                    bucket[kind][str(addr)] = text

            return data
        except Exception as e:
            # Overlay failures must never break analysis -- log and move
            # on with the unannotated cache.
            logger.error(f"Error applying notes overlay: {e}")
            return data

    def get_cache_size(self) -> int:
        """Get total size of cache in bytes (all cache + sidecar files)."""
        total_size = 0

        for pattern in (
            "*.json.gz", "*.json", "*.diff.txt", "*.coverage.lock", "*.tmp",
        ):
            for cache_file in self.cache_dir.glob(pattern):
                try:
                    total_size += cache_file.stat().st_size
                except Exception as e:
                    logger.error(f"Error getting size of {cache_file}: {e}")

        return total_size
