"""Explicit single-pass listings and local, immutable, versioned file observations."""

import csv
import glob
import gzip
import hashlib
import io
import json
import os
import sqlite3
import stat
import tempfile
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from .policy import check_output, from_dict, literal, mount_view

COLUMNS = ("path", "size_bytes", "name", "extension", "mtime_ns", "allocated_bytes")
SCHEMA = {
    "metadata": "CREATE TABLE metadata (document TEXT NOT NULL)",
    "directories": "CREATE TABLE directories (id INTEGER PRIMARY KEY, path BLOB UNIQUE NOT NULL)",
    "checkpoints": "CREATE TABLE checkpoints (branch BLOB PRIMARY KEY, sealed_at TEXT NOT NULL) WITHOUT ROWID",
    "files": "CREATE TABLE files (parent INTEGER NOT NULL, name BLOB NOT NULL, size INTEGER NOT NULL, mtime_ns INTEGER, allocated INTEGER, PRIMARY KEY(parent,name)) WITHOUT ROWID",
}
APP_ID = 1145655881


def _authorize(policy):
    if not policy.inventory or not policy.identifiers:
        raise ValueError("Identifiable file inventory and listing require explicit policy permission")


def _local_destination(path):
    if os.path.exists("/proc/self/mountinfo"):
        (mount,), _ = mount_view([path])
        local = {
            "ext2",
            "ext3",
            "ext4",
            "tmpfs",
            "btrfs",
            "xfs",
            "zfs",
            "vfat",
            "exfat",
            "ntfs",
            "ntfs3",
            "overlay",
            "f2fs",
            "ramfs",
        }
        if not mount or mount[2] not in local:
            raise ValueError("Local file-level output destination could not be verified")


def _formats(options):
    if options.keys() - {
        "listing",
        "inventory",
        "columns",
        "delimiter",
        "bom",
        "absolute_paths",
        "basic",
        "extended",
        "exact_csv",
        "budget_bytes",
        "retain_partial",
        "resume_from",
    }:
        raise ValueError("Unsupported listing option")
    if any(
        type(options.get(k, False)) is not bool
        for k in ("absolute_paths", "bom", "retain_partial", "basic", "extended", "exact_csv")
    ):
        raise ValueError("Invalid listing flag")
    if type(options.get("budget_bytes", 1)) is not int or options.get("budget_bytes", 1) < 1:
        raise ValueError("Invalid output byte limit")
    columns = options.get("columns", ["path", "size_bytes"])
    if (
        not isinstance(columns, (tuple, list))
        or not columns
        or set(columns) - set(COLUMNS)
        or len(set(columns)) != len(columns)
    ):
        raise ValueError("Invalid listing columns")
    delimiter = options.get("delimiter", ",")
    from .settings import valid_delimiter

    if not valid_delimiter(delimiter):
        raise ValueError("Invalid listing delimiter")
    if options.get("resume_from") and ("inventory" not in options or "listing" in options):
        raise ValueError("Resume requires a single new inventory destination")
    name = str(options.get("listing", "")).lower()
    fmt = next((s for s in (".csv.gz", ".tsv.gz", ".csv", ".tsv", ".jsonl") if name.endswith(s)), None)
    if options.get("listing") and not fmt:
        raise ValueError("File listing formats are CSV, TSV, CSV.gz and JSONL")
    return fmt


def prepare_sink(request):
    request.policy.authorize_sink(request.sink)
    options = dict(request.sink)
    fmt = _formats(options)
    if not (options.get("listing") or options.get("inventory")):
        raise ValueError("Specify a listing or inventory destination")
    handle = []
    try:
        final_paths = set()
        stage_ids = {}
        for field in ("listing", "inventory"):
            if field not in options:
                continue
            final = check_output(
                options[field],
                [request.root, *getattr(request, "source_scopes", ())],
                artifact_policy=request.policy,
            )
            request.policy.destination(final)
            if field == "inventory":
                _local_destination(final)
            if final in final_paths or final.exists():
                raise ValueError("Choose a separate, new output filename for each artifact")
            final_paths.add(final)
            if os.name == "posix":
                directory_mode = final.parent.stat().st_mode
                if directory_mode & stat.S_IWOTH and not directory_mode & stat.S_ISVTX:
                    raise ValueError("Select a trusted local output directory")
            fd, name = tempfile.mkstemp(prefix=".diranalyser-", suffix=".partial", dir=final.parent)
            try:
                st = os.fstat(fd)
            finally:
                os.close(fd)
            handle.append(
                (field, str(final), name, st.st_dev, st.st_ino, options.get("retain_partial", False))
            )
            options[field] = name
            stage_ids[field] = (st.st_dev, st.st_ino)
        options["_stage_ids"] = stage_ids
        options["_format"] = fmt
        options["_staged"] = True
        return options, handle
    except BaseException:
        finish_sink(handle, None, False)
        raise


def finish_sink(handle, result, publish):
    if not handle:
        return []
    published = []
    retained = []
    receipt = None
    try:
        counts = (result or {}).get("extensions", {}).get("sink", {})
        row_count = counts.get("rows")
        expected = (result or {}).get("summary", {}).get("files")
        sealed = type(row_count) is int and (expected is None or expected == row_count)
        if publish and not sealed:
            raise ValueError("File output row count differs from scan")
        for field, target, staged, dev, ino, retain in handle:
            if not (publish or (retain and sealed)):
                continue
            stat = os.stat(staged, follow_symlinks=False)
            if (stat.st_dev, stat.st_ino) != (dev, ino):
                raise ValueError("Staged output identity changed")
            if field == "inventory":
                with closing(sqlite3.connect(staged)) as db, db:
                    current = json.loads(db.execute("SELECT document FROM metadata").fetchone()[0])
                    current.update(
                        coverage=result.get("coverage", "unknown") if publish else "partial",
                        result_id=result.get("result_id"),
                        revision=result.get("revision"),
                        artifact_path=target if publish else staged,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    )
                    db.execute("UPDATE metadata SET document=?", (json.dumps(current),))
            if publish:
                if field == "listing" and result is not None:
                    with open(staged, "rb") as src:
                        digest = hashlib.file_digest(src, "sha256").hexdigest()
                    receipt = dict(
                        path=target,
                        sha256=digest,
                        result_id=result.get("result_id"),
                        revision=result.get("revision"),
                        rows=row_count,
                    )
                from .output import publish_file

                publish_file(staged, target)
                published.append((target, dev, ino))
            else:
                retained.append(staged)
        if result and publish:
            for field, target, _, dev, ino, _ in handle:
                if field == "inventory":
                    identity = os.stat(target, follow_symlinks=False)
                    result["inventory_receipt"] = dict(
                        path=target,
                        result_id=result["result_id"],
                        revision=result["revision"],
                        identity=[dev, ino, identity.st_size, identity.st_mtime_ns],
                    )
        if receipt is not None:
            result["listing_receipt"] = receipt
        return [item[0] for item in published] + retained
    except BaseException:
        for target, dev, ino in published:
            _unlink_owned(target, dev, ino)
        retained = []
        raise
    finally:
        for field, target, staged, dev, ino, retain in handle:
            if staged not in retained:
                _unlink_owned(staged, dev, ino)


def _unlink_owned(path, dev, ino):
    try:
        st = os.stat(path, follow_symlinks=False)
        if (st.st_dev, st.st_ino) == (dev, ino):
            os.unlink(path)
    except FileNotFoundError:
        pass


def _encode(value):
    return value.encode("utf-8", "surrogatepass")


def _decode(value):
    return bytes(value).decode("utf-8", "surrogatepass")


def spreadsheet_string(name):
    # Backslashes distinguish actual escape characters from our visible escapes.
    value = literal(name.replace("\\", "\\\\"))
    if value.startswith("'") or value.lstrip().startswith(("=", "+", "-", "@")):
        value = "'" + value
    return value


def safe_csv_path(path):
    # csv.writer quotes embedded newlines and delimiters. Keep native separators.
    if path.startswith("'") or path.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + path
    return path


class Listing:
    def __init__(self, stack, path, fmt, options):
        self.extended = options.get("extended", False)
        self.basic = options.get("basic", False)
        self.exact = options.get("exact_csv", False)
        self.columns = options.get("columns", ["path", "size_bytes"])
        raw = stack.enter_context(
            open(
                path,
                "wb",
                opener=lambda p, flags: os.open(p, flags | getattr(os, "O_NOFOLLOW", 0), 0o600),
            )
        )
        data = (
            stack.enter_context(gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0))
            if fmt.endswith(".gz")
            else raw
        )
        self.text = stack.enter_context(
            io.TextIOWrapper(
                data,
                newline="",
                encoding=("utf-8-sig" if options.get("bom") and fmt != ".jsonl" else "utf-8"),
            )
        )
        self.jsonl = fmt == ".jsonl"
        if not self.jsonl:
            self.writer = csv.writer(
                self.text, delimiter="\t" if fmt.startswith(".tsv") else options.get("delimiter", ",")
            )
            self.writer.writerow(
                (("File", "Size", "Modified", "Extension") if self.extended else ("File", "Size"))
                if self.basic
                else self.columns
            )

    def write(self, path, size, mtime, allocated):
        if self.basic and not self.jsonl:
            # An absolute path cannot start with this marker. Preserve native non-UTF-8
            # POSIX names reversibly without emitting invalid UTF-8 in the CSV stream.
            ext = os.path.splitext(path)[1].lstrip(".")
            if any(0xDC80 <= ord(c) <= 0xDCFF for c in path):
                path = "fsbytes:" + os.fsencode(path).hex()
            fields = [path if self.exact else safe_csv_path(path), size]
            if self.extended:
                stamp = (
                    (
                        datetime.fromtimestamp(mtime // 10**9, timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%S"
                        )
                        + f".{mtime % 10**9:09d}Z"
                    )
                    if mtime is not None
                    else ""
                )
                fields += [
                    stamp,
                    (ext if self.exact else safe_csv_path(ext))
                    if not path.startswith("fsbytes:")
                    else literal(ext),
                ]
            self.writer.writerow(fields)
            return
        name = os.path.basename(path)
        row = dict(
            path=path,
            size_bytes=size,
            name=name,
            extension=os.path.splitext(name)[1],
            mtime_ns=mtime,
            allocated_bytes=allocated,
        )
        if self.jsonl:
            self.text.write(json.dumps({k: row[k] for k in self.columns}, ensure_ascii=True) + "\n")
        else:
            self.writer.writerow(
                (row[k] if self.exact else spreadsheet_string(row[k]))
                if isinstance(row[k], str)
                else row[k]
                if row[k] is not None
                else "N/A"
                for k in self.columns
            )


class InventoryWriter:
    def __init__(self, request):
        options = request.sink
        request.policy.authorize_sink(request.sink)
        if options.get("_staged") is not True:
            raise ValueError("An inventory must be staged by the supervisor")
        for field in ("listing", "inventory"):
            if field not in options:
                continue
            staged = check_output(
                options[field],
                [request.root, *getattr(request, "source_scopes", ())],
                artifact_policy=request.policy,
            )
            st = os.lstat(staged)
            if (
                not staged.name.startswith(".diranalyser-")
                or not staged.name.endswith(".partial")
                or not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_size != 0
                or tuple(options.get("_stage_ids", {}).get(field, ())) != (st.st_dev, st.st_ino)
            ):
                raise ValueError("Output staging identity does not match the authorized job")
        self.options = options
        self.root = request.root
        self.rows = 0
        self.reused = 0
        self.stack = ExitStack()
        self.db = self.listing = None
        self.lastdir = self.lastid = None
        try:
            if "listing" in options:
                self.listing = Listing(self.stack, options["listing"], options["_format"], options)
            if "inventory" in options:
                self.db = self.stack.enter_context(closing(sqlite3.connect(options["inventory"])))
                self.db.execute("PRAGMA journal_mode=MEMORY")
                self.db.execute("PRAGMA temp_store=MEMORY")
                self.db.execute("PRAGMA synchronous=FULL")
                self.db.execute("PRAGMA cache_size=-1024")
                self.db.execute(f"PRAGMA application_id={APP_ID}")
                self.db.execute("PRAGMA user_version=1")
                for sql in SCHEMA.values():
                    self.db.execute(sql)
                meta = {
                    "schema_version": 1,
                    "policy": request.policy.as_dict(),
                    "root": request.root,
                    "traversal_depth": request.traversal_depth,
                    "excludes": list(request.excludes),
                    "source_scopes": list(getattr(request, "source_scopes", ()) or [request.root]),
                    "filesystem_policy": "no-follow:same-device:regular-paths-v1",
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "coverage": "incomplete",
                }
                self.db.execute("INSERT INTO metadata VALUES (?)", (json.dumps(meta),))
                self.db.commit()
                if options.get("resume_from"):
                    self._restore(options["resume_from"], request)
        except BaseException:
            self.stack.close()
            raise

    def _restore(self, source, request):
        with _open_inventory(source, request.policy) as (old, meta):
            branches = _resume_branches(old, meta, request.root)
            if not request.policy.history or not meta["policy"].get("history"):
                raise ValueError("Checkpoint reuse requires history permission")
            if list(request.excludes) != list(meta["excludes"]) + [
                glob.escape(name) for name in branches
            ]:
                raise ValueError("Resume scope disagrees with committed checkpoints")
            self.db.execute(
                "UPDATE metadata SET document=?",
                (
                    json.dumps(
                        {
                            **meta,
                            "coverage": "incomplete",
                            "result_id": None,
                            "artifact_path": None,
                            "resumed_from": meta["result_id"],
                            "mixed_intervals": True,
                            "resume_started_at": datetime.now(timezone.utc).isoformat(),
                            "policy": request.policy.intersect(from_dict(meta["policy"])).as_dict(),
                        }
                    ),
                ),
            )
            wanted = set(branches)
            for (parent, name), (size, mtime, allocated) in _rows(old):
                if _decode(parent).split("/")[0] in wanted:
                    self.store_file(parent, name, size, mtime, allocated)
                    self.reused += 1
                    if self.reused % 512 == 0:
                        self.db.commit()
                        self.budget()
            self.db.executemany(
                "INSERT INTO checkpoints VALUES(?,?)",
                old.execute("SELECT branch,sealed_at FROM checkpoints"),
            )
            self.db.commit()

    def store_file(self, parent, name, size, mtime, allocated):
        if parent != self.lastdir:
            self.db.execute("INSERT OR IGNORE INTO directories(path) VALUES(?)", (parent,))
            self.lastid = self.db.execute(
                "SELECT id FROM directories WHERE path=?", (parent,)
            ).fetchone()[0]
            self.lastdir = parent
        self.db.execute(
            "INSERT INTO files VALUES(?,?,?,?,?)", (self.lastid, name, size, mtime, allocated)
        )

    def checkpoint(self, rel, complete):
        if self.db and complete and rel not in ("", ".") and "/" not in rel:
            self.db.execute(
                "INSERT OR REPLACE INTO checkpoints VALUES(?,?)",
                (_encode(rel), datetime.now(timezone.utc).isoformat()),
            )
            self.db.commit()

    def observe(self, rel, absolute, st):
        allocated = st.st_blocks * 512 if hasattr(st, "st_blocks") else None
        if self.listing:
            self.listing.write(
                absolute if self.options.get("absolute_paths") else rel,
                st.st_size,
                st.st_mtime_ns,
                allocated,
            )
        if self.db:
            parent, _, name = rel.rpartition("/")
            self.store_file(_encode(parent), _encode(name), st.st_size, st.st_mtime_ns, allocated)
        self.rows += 1
        if self.rows % 512 == 0:
            if self.db:
                self.db.commit()
            if self.listing:
                self.listing.text.flush()
            self.budget()

    def budget(self):
        total = sum(
            os.path.getsize(self.options[k]) for k in ("listing", "inventory") if k in self.options
        )
        if total > self.options.get("budget_bytes", 2**63):
            raise ValueError("Output byte budget exceeded")
        return total

    def finish(self):
        if self.db:
            self.db.commit()
        self.stack.close()
        return {
            "rows": self.rows,
            "reused_rows": self.reused,
            "inventory_rows": self.rows + self.reused,
            "bytes": self.budget(),
        }


@contextmanager
def _open_inventory(path, policy):
    try:
        with _inventory_connection(path, policy) as value:
            yield value
    except (sqlite3.Error, UnicodeError, TypeError, KeyError, IndexError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid or unreadable inventory") from exc


@contextmanager
def _inventory_connection(path, policy):
    _authorize(policy)
    with closing(
        sqlite3.connect(Path(path).resolve(strict=True).as_uri() + "?mode=ro&immutable=1", uri=True)
    ) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1 << 20)
        schema = dict(db.execute("SELECT name, sql FROM sqlite_schema WHERE type='table' LIMIT 5"))
        if (
            db.execute("PRAGMA application_id").fetchone()[0] != APP_ID
            or db.execute("PRAGMA user_version").fetchone()[0] != 1
            or schema != SCHEMA
        ):
            raise ValueError("Unsupported or invalid inventory schema")
        raw = db.execute("SELECT document FROM metadata LIMIT 2").fetchall()
        if len(raw) != 1 or len(raw[0][0]) > 65536:
            raise ValueError("Invalid inventory metadata")
        meta = json.loads(raw[0][0])
        if (
            not isinstance(meta, dict)
            or meta.get("schema_version") != 1
            or not isinstance(meta.get("policy"), dict)
            or not isinstance(meta.get("source_scopes"), list)
            or not 1 <= len(meta["source_scopes"]) <= 128
            or any(
                type(r) is not str or len(r) > 32767 or not os.path.isabs(r)
                for r in meta["source_scopes"]
            )
            or not isinstance(meta.get("excludes"), list)
            or len(meta["excludes"]) > 128
            or any(type(e) is not str or len(e) > 4096 for e in meta["excludes"])
        ):
            raise ValueError("Invalid inventory scope metadata")
        _authorize(policy.intersect(from_dict(meta["policy"])))
        if (
            type(meta.get("root")) is not str
            or not os.path.isabs(meta["root"])
            or not meta.get("result_id")
        ):
            raise ValueError("A sealed inventory is required")
        yield db, meta


def _rows(db):
    # Indexed prefix order and primary-key order. No global temp sort on a large inventory.
    for parent_id, parent in db.execute("SELECT id,path FROM directories ORDER BY path"):
        if type(parent) is not bytes or len(parent) > 131072:
            raise ValueError("Invalid stored directory path")
        for name, size, mtime, allocated in db.execute(
            "SELECT name,size,mtime_ns,allocated FROM files WHERE parent=? ORDER BY name", (parent_id,)
        ):
            if (
                type(name) is not bytes
                or not 1 <= len(name) <= 32767
                or b"/" in name
                or type(size) is not int
                or size < 0
                or mtime is not None
                and type(mtime) is not int
                or allocated is not None
                and (type(allocated) is not int or allocated < 0)
            ):
                raise ValueError("Invalid stored file observation")
            yield (parent, name), (size, mtime, allocated)


def inspection_rows(result, policy):
    """Stream authorized file rows from this observation's completed inventory."""
    receipt = result["inventory_receipt"]
    path = Path(receipt["path"])

    def check_file():
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns] != receipt["identity"]
        ):
            raise ValueError("Retained inventory changed")

    check_file()
    with _open_inventory(path, policy) as (db, meta):
        check_file()
        if (
            not _complete(meta)
            or any(meta[k] != result[k] or receipt[k] != result[k] for k in ("result_id", "revision"))
            or meta["root"] != result["root"]
        ):
            raise ValueError("Inventory provenance mismatch")
        from .fileview import stamp

        for (parent, name), (n, mtime, _) in _rows(db):
            relative = Path(_decode(parent), _decode(name))
            if relative.is_absolute() or ".." in relative.parts or relative.drive:
                raise ValueError("Invalid inventory path")
            absolute = str(Path(meta["root"], relative))
            yield absolute, n, stamp(mtime), os.path.splitext(absolute)[1].lower()
        check_file()


def complete_file_rows(result):
    """A bounded top-file sample can supply a complete list only with exact coverage."""
    return bool(
        result
        and result["status"] == "completed"
        and result["coverage"] == "complete"
        and len(result["largest_files"]) == result["summary"]["files"]
    )


def list_observation(result, destination, policy, options):
    from types import SimpleNamespace

    if not complete_file_rows(result):
        raise ValueError("File rows were not retained for the complete scope")
    effective = policy.intersect(from_dict(result["policy"]))
    request = SimpleNamespace(
        root=result["root"],
        source_scopes=result.get("source_scopes", ()),
        policy=effective,
        sink={**options, "listing": str(destination)},
    )
    staged, handle = prepare_sink(request)
    try:
        with ExitStack() as stack:
            listing = Listing(stack, staged["listing"], staged["_format"], staged)
            for row in result["largest_files"]:
                listing.write(
                    os.path.join(result["root"], row["path"].replace("/", os.sep)),
                    row["logical_bytes"],
                    row.get("mtime_ns"),
                    None,
                )
        finish_sink(handle, {"extensions": {"sink": {"rows": len(result["largest_files"])}}}, True)
        return Path(destination)
    except BaseException:
        finish_sink(handle, None, False)
        raise


def list_inventory(path, destination, policy, options=None):
    with _open_inventory(path, policy) as (db, meta):
        from types import SimpleNamespace

        if not _complete(meta):
            raise ValueError("Deferred listing requires a complete inventory")
        request = SimpleNamespace(
            policy=policy.intersect(from_dict(meta["policy"])),
            root=meta["root"],
            source_scopes=meta["source_scopes"],
            sink={**(options or {}), "listing": str(destination)},
        )
        from_dict(meta["policy"]).authorize_sink(request.sink)
        from_dict(meta["policy"]).destination(destination)
        options, handle = prepare_sink(request)
        rows = 0
        try:
            with ExitStack() as stack:
                writer = Listing(stack, options["listing"], options["_format"], options)
                for (parent, name), (size, mtime, allocated) in _rows(db):
                    name = os.path.join(_decode(parent), _decode(name))
                    if options.get("absolute_paths"):
                        name = os.path.join(meta["root"], name)
                    writer.write(name, size, mtime, allocated)
                    rows += 1
            return finish_sink(handle, {"extensions": {"sink": {"rows": rows}}}, True)
        except BaseException:
            finish_sink(handle, None, False)
            raise


def compare_inventories(left, right, policy):
    _authorize(policy)
    if not policy.history:
        raise ValueError("History disabled by policy")
    with _open_inventory(left, policy) as (a, old), _open_inventory(right, policy) as (b, new):
        if not all(meta["policy"].get("history") for meta in (old, new)):
            raise ValueError("Source policy prohibits inventory comparison")
        if any(
            old.get(k) != new.get(k)
            for k in ("root", "traversal_depth", "excludes", "filesystem_policy")
        ):
            raise ValueError("Incompatible observation scopes")
        first, second = iter(_rows(a)), iter(_rows(b))
        prior, current = next(first, None), next(second, None)
        counts = dict(
            added_observations=0,
            removed_observations=0,
            missing_unknown=0,
            new_unknown=0,
            changed_metadata=0,
            unchanged_metadata=0,
        )
        while prior is not None or current is not None:
            if current is None or prior is not None and prior[0] < current[0]:
                counts[
                    "removed_observations"
                    if _complete(new)
                    and not old.get("mixed_intervals")
                    and not new.get("mixed_intervals")
                    else "missing_unknown"
                ] += 1
                prior = next(first, None)
            elif prior is None or current[0] < prior[0]:
                counts[
                    "added_observations"
                    if _complete(old)
                    and not old.get("mixed_intervals")
                    and not new.get("mixed_intervals")
                    else "new_unknown"
                ] += 1
                current = next(second, None)
            else:
                counts["unchanged_metadata" if prior[1] == current[1] else "changed_metadata"] += 1
                prior, current = next(first, None), next(second, None)
        return {
            "schema_version": 1,
            **counts,
            "semantics": "Changes in observations. Rename and physical deletion are unverified.",
            "before": old.get("result_id"),
            "after": new.get("result_id"),
            "before_interval": [old["started_at"], old.get("completed_at")],
            "after_interval": [new["started_at"], new.get("completed_at")],
            "mixed_intervals": bool(old.get("mixed_intervals") or new.get("mixed_intervals")),
        }


def _complete(meta):
    return str(meta.get("coverage", "")).lower() in {"complete", "complete_within_scope"}


def inventory_info(path, policy):
    with _open_inventory(path, policy) as (db, meta):
        return {
            k: meta.get(k)
            for k in (
                "schema_version",
                "result_id",
                "coverage",
                "started_at",
                "completed_at",
                "mixed_intervals",
                "resumed_from",
            )
        }


def _resume_branches(db, meta, scope):
    if meta["root"] != os.path.abspath(scope) or _complete(meta):
        raise ValueError("Select a partial inventory matching the declared source root")
    branches = [
        _decode(row[0]) for row in db.execute("SELECT branch FROM checkpoints ORDER BY branch LIMIT 129")
    ]
    if len(branches) + len(meta["excludes"]) > 128 or any(
        not name or len(name) > 1024 or "/" in name or name in (".", "..") for name in branches
    ):
        raise ValueError("Checkpoint selection exceeds this scan's scope budget")
    return branches


def resume_inventory(partial_path, destination, policy, scope):
    import time

    from .model import ScanRequest
    from .supervisor import ScanJob

    with _open_inventory(partial_path, policy) as (db, meta):
        branches = _resume_branches(db, meta, scope)
        if not policy.history or not meta["policy"].get("history"):
            raise ValueError("Checkpoint reuse requires history permission")
        req = ScanRequest(
            root=scope,
            policy=policy.intersect(from_dict(meta["policy"])),
            excludes=tuple(meta["excludes"] + [glob.escape(name) for name in branches]),
            traversal_depth=meta["traversal_depth"],
            source_scopes=tuple(meta["source_scopes"]),
            sink=dict(inventory=str(destination), resume_from=str(partial_path), retain_partial=True),
        )
    job = ScanJob(req).start()
    try:
        while job.poll() is None:
            time.sleep(0.05)
    except KeyboardInterrupt:
        job.cancel()
        while job.poll() is None:
            time.sleep(0.05)
    result = job.poll()
    return {
        "status": result["status"],
        "coverage": result["coverage"],
        "outputs": result.get("outputs", []),
        "reasons": result.get("reasons"),
        "sink": result["extensions"].get("sink", {}),
        "intervals": "Committed first-level branches retain their original intervals; other branches were re-enumerated.",
    }


def remove_inventory(path, scope, result_id, policy):
    if not policy.history:
        raise ValueError("Inventory management disabled by policy")
    target = check_output(path, [scope])
    st = os.stat(target, follow_symlinks=False)
    with _open_inventory(target, policy) as (db, meta):
        check_output(target, meta["source_scopes"])
        if (
            not meta["policy"].get("history")
            or meta.get("result_id") != str(UUID(result_id))
            or meta["root"] != os.path.abspath(scope)
            or str(target) != meta.get("artifact_path")
        ):
            raise ValueError("Stored scope, registered output and confirmed result ID must match")
    _unlink_owned(target, st.st_dev, st.st_ino)
    if os.path.lexists(target):
        raise ValueError("Managed inventory identity changed")
