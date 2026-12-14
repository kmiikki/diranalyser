"""Bounded ephemeral observation storage and Search projections."""

import errno
import json
import os
import sqlite3
import tempfile
import threading
import time
from contextlib import closing
from dataclasses import replace
from pathlib import Path, PureWindowsPath

from .search_criteria import TIMESTAMPS, Evaluator

_MIB = 1 << 20
_STATES = {"available": "a", "unknown": "u", "unsupported": "s", "invalid": "i"}
_STATUS = {value: key for key, value in _STATES.items()}


def _key(value):
    return value.encode("utf-8", "surrogatepass")


def _text(value):
    return value.decode("utf-8", "surrogatepass")


def _parent(path):
    return path.rpartition("/")[0] or "."


_SCHEMA = """
CREATE TABLE object (
 id INTEGER PRIMARY KEY, path BLOB NOT NULL UNIQUE, parent BLOB NOT NULL, branch BLOB NOT NULL,
 name BLOB NOT NULL, kind TEXT NOT NULL, depth INTEGER NOT NULL, size INTEGER, observed_size INTEGER,
 modified INTEGER, created INTEGER, accessed INTEGER, changed INTEGER, states TEXT NOT NULL,
 coverage TEXT NOT NULL, direct_complete INTEGER, empty INTEGER, errors INTEGER, excluded INTEGER,
 metadata TEXT NOT NULL, extra TEXT, q INTEGER, selected INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX object_parent ON object(parent);
CREATE INDEX object_selected ON object(selected);
CREATE INDEX object_depth ON object(depth);
CREATE INDEX object_tree ON object(tree_key(path));
CREATE TABLE diagnostic (
 path BLOB NOT NULL, kind TEXT NOT NULL, operation TEXT NOT NULL, errno INTEGER, winerror INTEGER,
 classification TEXT NOT NULL, attempt INTEGER NOT NULL, outcome TEXT NOT NULL, observed TEXT NOT NULL,
 replaced INTEGER NOT NULL
);
CREATE INDEX diagnostic_path ON diagnostic(path);
CREATE TABLE finding (
 object_id INTEGER NOT NULL, anomaly TEXT NOT NULL, severity TEXT NOT NULL, details TEXT,
 errno INTEGER, winerror INTEGER, operation TEXT, outcome TEXT, observed TEXT, attempt INTEGER
);
CREATE INDEX finding_object ON finding(object_id);
CREATE TABLE summary (
 path BLOB PRIMARY KEY, parent BLOB NOT NULL, depth INTEGER NOT NULL, files INTEGER NOT NULL,
 directories INTEGER NOT NULL, matching_files INTEGER NOT NULL, matching_directories INTEGER NOT NULL,
 match_count INTEGER NOT NULL, non_matching INTEGER NOT NULL, unknown INTEGER NOT NULL,
 logical_bytes INTEGER NOT NULL, matching_bytes INTEGER NOT NULL, unknown_sizes INTEGER NOT NULL,
 population_files INTEGER NOT NULL, population_bytes INTEGER NOT NULL, population_unknown_sizes INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX summary_depth ON summary(depth);
"""

_SUMS = ("files", "directories", "matching_files", "matching_directories", "match_count", "non_matching", "unknown",
         "logical_bytes", "matching_bytes", "unknown_sizes", "population_files", "population_bytes", "population_unknown_sizes")
_SUBTREE = """CASE
 WHEN s.match_count > 0 AND s.non_matching > 0 THEN 'partial match'
 WHEN o.coverage <> 'complete' OR s.unknown > 0 OR :limited THEN 'indeterminate'
 WHEN s.match_count > 0 THEN 'full match'
 WHEN s.non_matching > 0 THEN 'no match'
 ELSE 'empty' END"""
_INCLUSION = """CASE WHEN o.selected THEN 'match'
 WHEN :mode = 'strict' OR o.depth = 0 THEN 'path context'
 WHEN o.depth = 1 AND o.kind = 'directory' AND b.match_count = 0 THEN
 CASE WHEN o.coverage <> 'complete' OR :limited THEN 'incomplete'
      WHEN b.unknown > 0 THEN 'unknown' ELSE 'no match' END
 ELSE 'included' END"""
_BASE = """object o LEFT JOIN summary s ON s.path = o.path
 LEFT JOIN summary b ON b.path = o.branch"""


class SearchStore:
    def __init__(self, request, criteria, reference, observation_id):
        self.observation_id, self.policy_id = observation_id, request.policy.id
        self.source_name = Path(request.root).name or request.root
        self.criteria, self.reference = criteria, reference
        self.evaluator = Evaluator(criteria, reference)
        self.limited, self.closed = False, False
        self.workspace_bytes, self.observed_rows, self.omitted_rows = 0, 0, 0
        self.coverage, self.timings = "unknown", {}
        self.unsupported = {}
        self._lock, self._temp = threading.RLock(), None
        self.path = None
        self.max_bytes = request.options.get("search_max_bytes", 256 * _MIB)
        directory = request.options.get("search_disk_directory")
        self.db = None
        try:
            if directory:
                self._temp = tempfile.TemporaryDirectory(prefix="diranalyser-search-", dir=self.disk_location(request))
                self.path = Path(self._temp.name) / "workspace.sqlite"
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            self.db = sqlite3.connect(str(self.path) if self.path else ":memory:", check_same_thread=False)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA journal_mode = OFF")
            self.db.execute("PRAGMA temp_store = MEMORY")
            self.db.execute("PRAGMA cache_size = -8192")
            self.db.execute(f"PRAGMA max_page_count = {self.max_bytes // 4096}")
            self.db.create_function("tree_key", 1, lambda path: b"" if path == b"." else path.replace(b"/", b"\0"), deterministic=True)
            self.db.executescript(_SCHEMA)
            self._next_size_check = 0
        except BaseException:
            self.close()
            raise

    @staticmethod
    def disk_location(request):
        from .output import publication_risk, validate_directory
        from .policy import check_output

        path = request.options["search_disk_directory"]
        if not request.policy.inventory:
            raise PermissionError("A disk Search workspace requires explicit inventory permission")
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError("Select an absolute local Search workspace directory")
        roots = (request.root, *request.source_scopes)
        restricted = replace(request.policy, in_scope_output=False, network_output=False)
        location = validate_directory(path, roots, restricted)
        check_output(location / ".diranalyser-search-workspace", roots, artifact_policy=restricted)
        if publication_risk(location):
            raise ValueError("Search workspace must be outside application, repository, and sync locations")
        return location

    @staticmethod
    def authorize(request):
        disk = request.options.get("search_disk_directory")
        maximum = request.options.get("search_max_bytes", 256 * _MIB)
        if type(maximum) is not int or not _MIB <= maximum <= (1024 if disk else 256) * _MIB:
            raise ValueError("Search workspace limits are 1–256 MiB in RAM and 1–1024 MiB on authorized disk")
        if disk:
            SearchStore.disk_location(request)

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closed = True
            if self.db is not None:
                self.db.close()
            if self._temp is not None:
                self._temp.cleanup()

    def _space(self):
        return self.db.execute("PRAGMA page_count").fetchone()[0] * 4096

    def ingest(self, events):
        if self.limited:
            self.omitted_rows += sum(kind == "object" for kind, _ in events)
            return
        objects, diagnostics = [], []
        c = self.criteria
        for kind, row in events:
            if kind == "diagnostic":
                diagnostics.append((_key(row[0]), *row[1:]))
                continue
            path = row["path"]
            depth = 0 if path == "." else path.count("/") + 1
            name = self.source_name if not depth else path.rpartition("/")[2]
            stamps = [row["stamps"][key] for key in TIMESTAMPS]
            q = None
            if not c.anomalies:
                criteria_row = dict(row, depth=depth, name=name, **dict(zip(TIMESTAMPS, (x[0] for x in stamps))))
                q = self.evaluator.test(criteria_row, {})
            extra = {key: row.get(key) for key in ("owner", "group", "permissions", "unresolved", "target", "link")
                     if row.get(key) is not None and row.get(key) != "not checked"}
            objects.append((
                _key(path), _key("") if not depth else _key(_parent(path)), _key(path.partition("/")[0]),
                _key(name), row["kind"], depth, row["size"], row.get("observed_size", row["size"]),
                *(value for value, _ in stamps), "".join(_STATES[state] for _, state in stamps),
                row.get("coverage", "complete" if row["metadata"] == "available" else "unknown"),
                row.get("direct_complete"), row.get("empty"), row.get("errors", 0), row.get("excluded", 0),
                row["metadata"], json.dumps(extra, ensure_ascii=True) if extra else None, q,
                int(q is True and not (c.condition in ("newest", "oldest") and c.top is not None)),
            ))
        self.db.executemany("INSERT INTO object VALUES (NULL, " + ",".join("?" * 22) + ")", objects)
        self.db.executemany("INSERT INTO diagnostic VALUES (?,?,?,?,?,?,?,?,?,?)", diagnostics)
        self.observed_rows += len(objects)
        if self.observed_rows >= self._next_size_check or diagnostics:
            self.workspace_bytes = self._space()
            self._next_size_check = self.observed_rows + 128
            self.limited = self.workspace_bytes >= self.max_bytes * .65

    def _link_state(self, row, helpers):
        extra, link_parent = helpers
        status, target = extra.get("link"), extra.get("target")
        if status != "observed":
            return status or "unknown"
        seen = {row["path"]}
        # Only consult the observed directory graph. Path substitution with '..'
        # through a link is deliberately not collapsed or probed on the host.
        for _ in range(40):
            if os.name == "nt":
                if PureWindowsPath(target).anchor:
                    return "policy excluded"
                target = target.replace("\\", "/")
            parts = target.split("/")
            if target.startswith("/") or ".." in parts:
                return "policy excluded"
            parent = link_parent
            for index, part in enumerate(parts):
                if not part or part == ".":
                    continue
                path = part if parent == "." else parent + "/" + part
                child = self.db.execute("SELECT path, kind, extra FROM object WHERE path=?", (_key(path),)).fetchone()
                if child is None:
                    directory = self.db.execute("SELECT direct_complete FROM object WHERE path=?", (_key(parent),)).fetchone()
                    return "missing" if not self.limited and directory and directory[0] and os.name != "nt" else "unknown"
                if child["kind"] == "link":
                    if path in seen:
                        return "loop"
                    seen.add(path)
                    link = json.loads(child["extra"] or "{}")
                    if link.get("link") != "observed":
                        return link.get("link", "unknown")
                    target = "/".join([link["target"], *parts[index + 1:]])
                    link_parent = parent
                    break
                if index + 1 < len(parts) and child["kind"] != "directory":
                    return "missing" if child["kind"] == "file" else "unknown"
                parent = path
            else:
                return "available"
        return "unknown"

    def _findings(self, row, events):
        c, evaluator = self.criteria, self.evaluator
        findings, states = [], {}
        extra = json.loads(row["extra"] or "{}")
        values = {key: row[key] for key in TIMESTAMPS}
        availability = row["availability"]

        def note(code, value, severity="warning", details=None, event=None):
            if code not in c.anomalies:
                return
            if code not in states or value is True or states[code] is False and value is None:
                states[code] = value
            if value is True:
                native = [event[k] for k in ("errno", "winerror", "operation", "outcome", "observed", "attempt")] if event else [None] * 6
                findings.append((row["id"], code, severity, details, *native))

        for stamp, label in zip(TIMESTAMPS, ("modification", "creation", "access", "metadata_change")):
            status, value = availability[stamp], values[stamp]
            note(f"missing_{label}_time", status in ("unknown", "unsupported"),
                 "unsupported" if status == "unsupported" else "unknown", status)
            if value is not None:
                note(f"future_{label}_time", value > evaluator.reference + c.future_tolerance * 10**9, details=stamp)
                note("suspicious_timestamp", value <= 0, details=stamp)
                out = (evaluator.expected_lower is not None and value < evaluator.expected_lower or
                       evaluator.expected_upper is not None and value >= evaluator.expected_upper)
                note("timestamp_outside_expected_range", out, details=stamp)
            elif status != "unsupported":
                for code in (f"future_{label}_time", "suspicious_timestamp", "timestamp_outside_expected_range"):
                    if code in c.anomalies and states.get(code) is not True:
                        states[code] = None
            if status == "invalid":
                note("invalid_timestamp", True, details=stamp)
        for label in ("modification", "access"):
            stamp = values["modified" if label == "modification" else "accessed"]
            birth = values["created"]
            note(f"{label}_before_creation", stamp < birth if stamp is not None and birth is not None else None)
        kind = row["kind"]
        note("zero_byte_files", row["size"] == 0 if kind == "file" and row["size"] is not None else None if kind in ("file", "entry") else False, "information")
        note("empty_directories", row["empty"] if kind == "directory" else None if kind == "entry" else False, "information")
        note("unavailable_file_size", kind == "file" and row["size"] is None, "unknown")
        note("invalid_filename_encoding", any(0xD800 <= ord(char) <= 0xDFFF for char in row["name"]))
        note("unsupported_object_type", kind == "special", "unsupported")
        if kind == "link" and extra.get("link"):
            link = self._link_state(row, (extra, _parent(row["path"])))
            note("broken_symbolic_links", True if link == "missing" else False if link in ("available", "loop") else None)
            note("link_loop", True if link == "loop" else False if link in ("available", "missing") else None)
            note("unavailable_link_target", link not in ("available", "missing", "loop"),
                 "unsupported" if link == "unsupported" else "unknown", link)
        if kind in ("file", "directory"):
            note("unknown_owner", extra.get("owner") is None, "unknown")
            note("unresolved_user_or_group", extra.get("unresolved"), "unknown")
            note("missing_permission_information", extra.get("permissions") != "available", "unknown")
        for event in events:
            status, operation = event["classification"], event["operation"]
            if operation in ("entry stat/lstat", "root lstat", "output identity validation"):
                note("metadata_read_failure", True, "error", event=event)
            elif operation in ("directory enumeration", "directory open"):
                if event["errno"] not in (errno.EMFILE, errno.ENFILE):
                    note("directory_enumeration_failure", True, "error", event=event)
            classifications = {
                "access_denied": status == "ACCESS_DENIED",
                "changed_during_scan": bool(event["replaced"]),
                "disappeared_during_scan": status == "DISAPPEARED" and operation != "readlink",
                "io_error": event["errno"] == errno.EIO or event["winerror"] in (23, 1117),
                "stale_file_handle": event["errno"] == getattr(errno, "ESTALE", -1) and not event["replaced"],
            }
            for code, found in classifications.items():
                if found:
                    note(code, True, "error" if code in ("io_error", "stale_file_handle") else "warning", event=event)
        return states, findings

    def _evaluate_diagnostics(self, checkpoint):
        ranked = self.criteria.condition in ("newest", "oldest") and self.criteria.top is not None
        with closing(self.db.execute("SELECT * FROM object ORDER BY id")) as cursor:
            while records := cursor.fetchmany(128):
                checkpoint()
                updates, findings = [], []
                for raw in records:
                    row = self._row(raw)
                    events = self.db.execute("SELECT * FROM diagnostic WHERE path=?", (raw["path"],))
                    state, object_findings = self._findings(row, events)
                    q = self.evaluator.test(row, state)
                    updates.append((q, int(q is True and not ranked), row["id"]))
                    findings.extend(object_findings)
                self.db.executemany("UPDATE object SET q=?, selected=? WHERE id=?", updates)
                self.db.executemany("INSERT INTO finding VALUES (?,?,?,?,?,?,?,?,?,?)", findings)

    def seal(self, observation, checkpoint=lambda: None):
        root = self.db.execute("SELECT coverage FROM object WHERE path=X'2E'").fetchone()
        self.coverage = "partial" if self.limited or root and root[0] == "partial" else observation["coverage"]
        self._next_size_check = 0
        start = time.monotonic()
        if self.criteria.anomalies:
            self._evaluate_diagnostics(checkpoint)
        self.timings["diagnostic_evaluation_seconds"] = time.monotonic() - start
        start = time.monotonic()
        condition, top, stamp = self.criteria.condition, self.criteria.top, self.criteria.timestamp
        self.unsupported = {stamp: self.db.execute("SELECT count(*) FROM object WHERE substr(states,?,1)='s'", (index,)).fetchone()[0]
                            for index, stamp in enumerate(TIMESTAMPS, 1)}
        if condition in ("newest", "oldest") and top is not None:
            order = "DESC" if condition == "newest" else "ASC"
            self.db.execute(f"UPDATE object SET selected=1 WHERE id IN (SELECT id FROM object WHERE q=1 ORDER BY {stamp} {order},path LIMIT ?)", (top,))
        self.timings["ranking_seconds"] = time.monotonic() - start
        start = time.monotonic()
        names = ",".join(_SUMS)
        # Each directory contributes its own object and the direct entries. Child
        # directories are reduced into parents bottom-up, exactly once per edge.
        file, directory = "(kind='file')", "(kind='directory')"
        population = "(q IS NULL OR q<>-2)"
        select = ",".join(f"sum({value})" for value in (
            file, directory, f"{file}*selected", f"{directory}*selected", "selected",
            "q IS NOT NULL AND q<>-2 AND selected=0", "q IS NULL", f"{file}*coalesce(size,0)",
            f"{file}*coalesce(size,0)*selected", f"{file}*(size IS NULL)",
            f"{file}*{population}", f"{file}*{population}*coalesce(size,0)", f"{file}*{population}*(size IS NULL)",
        ))
        zeroes = ",".join("0" for _ in _SUMS)
        self.db.execute(f"INSERT INTO summary SELECT path,parent,depth,{zeroes} FROM object WHERE kind='directory'")
        # Do not place an integer total larger than SQLite's signed storage range
        # into the workspace. The scanner separately retains Python aggregate bytes.
        self.db.execute(f"""INSERT INTO summary SELECT parent, X'', -1, {select}
            FROM object WHERE kind<>'directory' GROUP BY parent
            ON CONFLICT(path) DO UPDATE SET {','.join(f'{name}=excluded.{name}' for name in _SUMS)}""")
        directories = self.db.execute("SELECT * FROM object WHERE kind='directory'")
        with closing(directories):
            while rows := directories.fetchmany(128):
                checkpoint()
                self.db.executemany("""UPDATE summary SET directories=directories+1,
                    matching_directories=matching_directories+?, match_count=match_count+?,
                    non_matching=non_matching+?, unknown=unknown+? WHERE path=?""", (
                    (row["selected"], row["selected"], int(row["q"] not in (None, -2) and not row["selected"]),
                     int(row["q"] is None), row["path"]) for row in rows
                ))
        maximum = self.db.execute("SELECT max(depth) FROM summary").fetchone()[0] or 0
        addition = ",".join(f"{key}=summary.{key}+excluded.{key}" for key in _SUMS)
        reduced = ",".join(f"sum({key})" for key in _SUMS)
        for depth in range(maximum, 0, -1):
            checkpoint()
            self.db.execute(f"""INSERT INTO summary SELECT parent, X'', -1, {reduced}
                FROM summary WHERE depth=? GROUP BY parent ON CONFLICT(path) DO UPDATE SET {addition}""", (depth,))
        self.db.commit()
        self.timings["directory_reduction_seconds"] = time.monotonic() - start
        self.workspace_bytes = self._space()

    @staticmethod
    def _row(raw):
        row = dict(raw)
        for key in ("path", "name", "parent", "branch"):
            if key in row:
                row[key] = _text(row[key])
        if "states" in row:
            row["availability"] = dict(zip(TIMESTAMPS, (_STATUS[char] for char in row.pop("states"))))
        if "q" in row:
            row["match"] = "unknown" if row["q"] is None else "true" if row["q"] == 1 else "false"
        if "empty" in row and row["empty"] is not None:
            row["empty"] = bool(row["empty"])
        return row

    def _query(self, mode, view, filter):
        if mode not in ("normal", "strict") or view not in ("flat", "tree", "summary", "anomalies"):
            raise ValueError("Invalid Search projection")
        limited = int(self.limited)
        params = dict(mode=mode, limited=limited)
        source = _BASE
        clauses = []
        included = "(o.selected=1 OR o.depth=1 OR (o.depth>1 AND b.match_count>0))"
        exceptions = filter == "exceptions" or isinstance(filter, dict) and filter.get("exceptions")
        if exceptions:
            clauses.append("(o.coverage<>'complete' OR :limited OR o.q IS NULL)")
        elif view == "summary":
            clauses.append("o.kind='directory'")
        elif mode == "strict":
            clauses.append("(o.selected=1 OR (o.kind='directory' AND s.match_count>0))" if view == "tree" else "o.selected=1")
        else:
            clauses.append(f"({included} OR o.depth=0)" if view == "tree" else included)
        if view == "anomalies":
            source += " JOIN finding f ON f.object_id=o.id"
        if isinstance(filter, dict) and "finding_ids" in filter:
            values = tuple(dict.fromkeys(filter["finding_ids"]))
            if view != "anomalies" or len(values) > 1000 or any(type(value) is not int or value < 1 for value in values):
                raise ValueError("Select at most 1,000 retained Search findings")
            placeholders = []
            for index, value in enumerate(values):
                params[f"finding{index}"] = value
                placeholders.append(f":finding{index}")
            clauses.append(f"f.rowid IN ({','.join(placeholders)})" if values else "0")
        elif isinstance(filter, dict) and "paths" in filter:
            values = tuple(dict.fromkeys(filter["paths"]))
            if len(values) > 1000 or any(not isinstance(path, str) for path in values):
                raise ValueError("Select at most 1,000 Search paths")
            placeholders = []
            for index, path in enumerate(values):
                params[f"path{index}"] = _key(path)
                placeholders.append(f":path{index}")
            clauses.append(f"o.path IN ({','.join(placeholders)})" if values else "0")
        elif filter not in (None, "all") and not exceptions:
            filters = {
                "matching": "o.selected=1", "included": f"({_INCLUSION})='included'", "unknown": "o.q IS NULL",
                "incomplete": "o.coverage<>'complete' OR :limited", "exceptions": "o.coverage<>'complete' OR :limited OR o.q IS NULL",
                "full": f"({_SUBTREE})='full match'", "partial": f"({_SUBTREE})='partial match'",
                "no_match": f"({_SUBTREE})='no match'", "any_match": "s.match_count>0",
                "indeterminate": f"({_SUBTREE})='indeterminate'",
            }
            if type(filter) in (float, int) and 0 <= filter <= 100:
                params["percent"] = filter
                clauses.append("s.population_files>0 AND s.matching_files*100.0/s.population_files>=:percent")
            elif filter in filters:
                clauses.append(f"({filters[filter]})")
            else:
                raise ValueError("Unknown Search result filter")
        return f"FROM {source} WHERE {' AND '.join(clauses)}", params

    def _projection(self, view):
        select = f"o.*, ({_INCLUSION}) AS inclusion, CASE WHEN s.path IS NOT NULL THEN ({_SUBTREE}) END AS subtree"
        summary = """s.files, s.directories, s.matching_files, s.matching_directories, s.match_count,
                 s.non_matching, s.unknown, s.logical_bytes, s.matching_bytes, s.unknown_sizes,
                 CASE WHEN s.population_files>0 THEN s.matching_files*100.0/s.population_files END AS file_percentage,
                 CASE WHEN s.population_bytes>0 THEN s.matching_bytes*100.0/s.population_bytes END AS byte_percentage"""
        if view == "summary":
            select += "," + summary
        if view == "anomalies":
            select += (", f.rowid AS finding_id, f.anomaly, f.severity, f.details, f.errno, f.winerror, "
                       "f.operation, f.outcome, f.observed, f.attempt")
        return select

    def rows(self, mode="normal", view="flat", sort="path", descending=False, offset=0, limit=None, filter=None):
        source, params = self._query(mode, view, filter)
        fields = {field: f"o.{field}" for field in ("path", "name", "kind", "size", "coverage", "depth", *TIMESTAMPS)}
        fields.update(age=f"o.{self.criteria.timestamp}", match="o.q", inclusion="inclusion", subtree="subtree")
        if view == "summary":
            fields.update({key: f"s.{key}" for key in _SUMS})
            fields.update(file_percentage="file_percentage", byte_percentage="byte_percentage", errors="o.errors", excluded="o.excluded")
        if view == "anomalies":
            fields.update({key: f"f.{key}" for key in ("anomaly", "severity", "details", "observed", "operation", "errno", "winerror", "outcome", "attempt")})
        if sort not in fields:
            raise ValueError("Unknown Search sort column")
        key = fields[sort]
        if sort == "age":
            descending = not descending
        direction = "DESC" if descending else "ASC"
        order = f"({key} IS NULL), {key} {direction}, o.path"
        index = None
        if sort == "path":
            order, index = f"o.path {direction}", "sqlite_autoindex_object_1"
            if view == "tree" and not descending:
                # Traversable hierarchy has stable lexical path order.
                order, index = "tree_key(o.path)", "object_tree"
        if view == "anomalies":
            order += ", f.anomaly, f.rowid"
        if type(offset) is not int or offset < 0 or limit is not None and (type(limit) is not int or limit < 0):
            raise ValueError("Invalid Search page")
        params.update(limit=-1 if limit is None else limit, offset=offset)
        if index is not None and limit is None:
            source = source.replace("object o", f"object o INDEXED BY {index}", 1)
        if index is None and limit is None:
            raw_rows = self._ordered_rows(source, params, order, view)
        else:
            raw_rows = self._direct_rows(source, params, order, view)
        with self._lock, closing(raw_rows):
            for raw in raw_rows:
                row = self._row(raw)
                stamp = row[self.criteria.timestamp]
                row["age"] = self.evaluator.reference - stamp if stamp is not None else None
                if row["depth"] == 0 and not row["selected"] and view == "tree":
                    row["inclusion"] = "path context"
                if row["kind"] == "directory" and self.limited:
                    row.update(coverage="partial", size=None)
                extra = json.loads(row.pop("extra", None) or "{}")
                extra.pop("target", None)
                yield row | extra

    def _direct_rows(self, source, params, order, view):
        sql = f"SELECT {self._projection(view)} {source} ORDER BY {order} LIMIT :limit OFFSET :offset"
        with closing(self.db.execute(sql, params)) as cursor:
            yield from cursor

    def _ordered_rows(self, source, params, order, view):
        # Sort only keys and row IDs for an unbounded non-indexed export.
        # Project the full rows in small batches to avoid a second full sort.
        findings = view == "anomalies"
        alias, id_column = ("f", "rowid") if findings else ("o", "id")
        key = f"{alias}.{id_column}"
        special = ""
        if view == "summary":
            special = """, CASE WHEN s.population_files>0 THEN s.matching_files*100.0/s.population_files END AS file_percentage,
                           CASE WHEN s.population_bytes>0 THEN s.matching_bytes*100.0/s.population_bytes END AS byte_percentage"""
        sql = f"""SELECT {key}, ({_INCLUSION}) AS inclusion, ({_SUBTREE}) AS subtree {special}
                  {source} ORDER BY {order} LIMIT :limit OFFSET :offset"""
        base = _BASE + (" JOIN finding f ON f.object_id=o.id" if findings else "")
        with closing(self.db.execute(sql, params)) as ids:
            while batch := ids.fetchmany(128):
                by_id = {f"id{index}": row[0] for index, row in enumerate(batch)}
                slots = ",".join(":" + name for name in by_id)
                data = self.db.execute(
                    f"SELECT {key} AS lookup, {self._projection(view)} FROM {base} WHERE {key} IN ({slots})",
                    params | by_id,
                )
                indexed = {row["lookup"]: row for row in data}
                yield from (indexed[row_id] for row_id in by_id.values())

    def count(self, mode="normal", view="flat", filter=None):
        source, params = self._query(mode, view, filter)
        with self._lock:
            return self.db.execute(f"SELECT count(*) {source}", params).fetchone()[0]

    def totals(self, mode="normal"):
        source, params = self._query(mode, "flat", None)
        stamp = self.criteria.timestamp
        with self._lock:
            totals = dict(self.db.execute(f"""SELECT count(*) AS listed_count,
                coalesce(sum(CASE WHEN o.kind='file' THEN o.size END),0) AS listed_bytes,
                coalesce(sum(o.kind='file' AND o.size IS NULL),0) AS listed_unknown_sizes {source}""", params).fetchone())
            totals.update(dict(self.db.execute(f"""SELECT count(*) AS match_count,
                coalesce(sum(kind='file'),0) AS matching_files, coalesce(sum(kind='directory'),0) AS matching_directories,
                coalesce(sum(CASE WHEN kind='file' THEN size END),0) AS matching_bytes,
                coalesce(sum(kind='file' AND size IS NULL),0) AS matching_unknown_sizes,
                min({stamp}) AS oldest, max({stamp}) AS newest FROM object WHERE selected=1""").fetchone()))
            totals["unknown_count"] = self.db.execute("SELECT count(*) FROM object WHERE q IS NULL").fetchone()[0]
            totals["directory_states"] = dict(self.db.execute(f"SELECT ({_SUBTREE}),count(*) FROM {_BASE} WHERE o.kind='directory' AND o.depth=1 GROUP BY 1", params))
            source, params = self._query(mode, "anomalies", None)
            totals["anomaly_types"] = dict(self.db.execute(f"SELECT f.anomaly,count(*) {source} GROUP BY f.anomaly", params))
            totals["anomaly_severities"] = dict(self.db.execute(f"SELECT f.severity,count(*) {source} GROUP BY f.severity", params))
            totals["anomaly_count"] = sum(totals["anomaly_types"].values())
            totals["anomaly_objects"] = self.db.execute(f"SELECT count(DISTINCT o.id) {source}", params).fetchone()[0] if totals["anomaly_count"] else 0
        return totals | dict(coverage=self.coverage, limited=self.limited, retained=self.observed_rows,
                             omitted=self.omitted_rows, unsupported=self.unsupported)
