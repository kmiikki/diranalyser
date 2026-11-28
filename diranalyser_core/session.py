"""Bounded navigation across immutable, independently dated observations."""

from collections import OrderedDict
from dataclasses import replace
from pathlib import Path, PurePosixPath
from uuid import uuid4


def inside(path, scope):
    return scope == "." or path == scope or path.startswith(scope + "/")


class Session:
    def __init__(self, request):
        self.base = request
        self.generation = request.generation
        self.expected = (request.job_id, request.generation, ".")
        self._cache = OrderedDict()
        self.previous = None
        self._stale = set()
        self._updated_counts = {}

    def request_for(self, relative_path=".", **changes):
        rel = str(PurePosixPath(relative_path))
        path = Path(rel)
        if path.is_absolute() or path.drive or ".." in path.parts or ".." in PurePosixPath(rel).parts:
            raise ValueError("Scope must stay within the initial root")
        if rel != "." and self.node(rel) is None:
            raise ValueError("Open an observed directory or start a new scope")
        if set(changes) & {"root", "generation", "job_id", "policy", "source_scopes"}:
            raise ValueError("Start a new session to change root or policy")
        self.generation += 1
        request = replace(
            self.base,
            root=str(Path(self.base.root, rel)),
            generation=self.generation,
            job_id=str(uuid4()),
            source_scopes=(self.base.root,),
            **{"sink": None, **changes},
        )
        self.expected = (request.job_id, request.generation, rel)
        return request

    def accepts(self, result):
        job, generation, rel = self.expected
        return (job, generation, self.base.policy.id, Path(self.base.root, rel)) == (
            result["job_id"],
            result["generation"],
            result["policy_id"],
            Path(result["root"]),
        )

    @staticmethod
    def usable(result):
        if result["status"] != "completed" or result["coverage"] == "unknown":
            return False
        return (
            result["coverage"] == "complete"
            or not result.get("reasons")
            or any(result["summary"].get(k) for k in ("files", "directories"))
        )

    def integrate(self, result):
        rel = self.expected[2]
        if not self.accepts(result) or not self.usable(result):
            return False
        if rel in self._cache and self._cache[rel]["result_id"] == result["result_id"]:
            return False
        self._replace_counts(rel, result)
        self.previous = self._cache.get(rel) if result["coverage"] != "complete" else None
        for key in list(self._cache):
            if inside(key, rel):
                del self._cache[key]
        self._cache[rel] = result
        self._stale = {p for p in self._stale if not inside(p, rel)}
        if rel != ".":
            self._stale.update(str(p) for p in PurePosixPath(rel).parents)
        # Retain root and up to three independent drill-down scopes.
        while len(self._cache) > 4:
            victim = next(k for k in self._cache if k != ".")
            del self._cache[victim]
            # Its old branch contribution is no longer available for later subtraction.
            self._stale.add(victim)
        # Repeated drill-down must also bound freshness bookkeeping. Once overflowed,
        # conservatively mark every older observation potentially stale.
        if len(self._stale) > 256:
            self._stale = {"*"}
            self._updated_counts.clear()
        return True

    def _replace_counts(self, scope, result):
        old = self.node(scope)
        fresh = result["summary"]
        compatible = (
            old is not None
            and old.get("coverage") == fresh.get("coverage") == "complete"
            and result["status"] == "completed"
            and old.get("object_key")
            and tuple(old["object_key"]) == tuple(fresh.get("object_key") or ())
            and not self.base.excludes
            and not result["scope"]["excludes"]
            and self.base.traversal_depth is None
            and result["scope"]["traversal_depth"] is None
            and (not old["stale"] or scope in self._updated_counts)
        )
        for key in list(self._updated_counts):
            if inside(key, scope):
                del self._updated_counts[key]
        for ancestor in PurePosixPath(scope).parents:
            key = str(ancestor)
            row = self.node(key)
            if (
                compatible
                and row is not None
                and row["coverage"] == "complete"
                and (not row["stale"] or key in self._updated_counts)
            ):
                self._updated_counts[key] = {
                    field: row[field] + fresh[field] - old[field]
                    for field in ("logical_bytes", "files", "directories")
                }
            else:
                self._updated_counts.pop(key, None)

    def latest(self, relative_path="."):
        scopes = [k for k in self._cache if inside(relative_path, k)]
        scope = max(scopes, key=lambda k: len(PurePosixPath(k).parts), default=None)
        return self._cache.get(scope)

    def _rows(self, relative_path):
        result = self.latest(relative_path)
        if result:
            prefix = Path(result["root"]).relative_to(self.base.root).as_posix()
            for node in result["nodes"]:
                path = str(PurePosixPath(prefix, node["path"]))
                stale = path in self._stale or "*" in self._stale
                counts = self._updated_counts.get(path, {})
                yield {
                    **node,
                    **counts,
                    "path": path,
                    "stale": stale,
                    "mixed_counts": bool(counts),
                    "freshness": "stale ancestor; separate newer branch observation"
                    if stale
                    else result["freshness"],
                }

    def node(self, relative_path="."):
        return next((row for row in self._rows(relative_path) if row["path"] == relative_path), None)

    def children(self, relative_path="."):
        parent = self.node(relative_path)
        if parent is None:
            return None
        path = PurePosixPath(relative_path)
        rows = []
        for row in self._rows(relative_path):
            key = row["path"]
            if key != relative_path and PurePosixPath(key).parent == path:
                if key in self._cache:
                    row = self.node(key)
                rows.append(row)
        if not rows and parent["direct_directories"]:
            return None
        return rows

    def report_result(self, relative_path="."):
        result = self.latest(relative_path)
        if result is None:
            return None
        if Path(result["root"]) != Path(self.base.root, relative_path):
            return None
        if relative_path in self._stale or "*" in self._stale:
            return {
                **result,
                "freshness": "stale ancestor; a newer branch observation exists",
                "finality": "prior sealed assessment; refresh requested scope for current review",
            }
        return result

    def clear(self):
        self._cache.clear()
        self.previous = None
        self._stale.clear()
        self._updated_counts.clear()
        self.expected = (None, -1, ".")
