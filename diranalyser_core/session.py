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
        self._navigation = OrderedDict()
        self._visited = OrderedDict()
        self._collecting_navigation = False
        self.previous = None
        self._stale = set()
        self._updated_counts = {}

    def request_for(self, relative_path=".", **changes):
        return self._request(relative_path, False, **changes)

    def navigation_request(self, relative_path, current):
        return self._request(
            relative_path,
            True,
            current=current,
            largest_files=0,
            inactive=None,
            departure=None,
            compatibility=None,
            projected_root=None,
            acl=False,
            identity=False,
            directory_service=False,
            distribution=False,
            quota_bytes=None,
            options={},
        )

    def _request(self, relative_path, navigation, current=None, **changes):
        rel = str(PurePosixPath(relative_path))
        path = Path(rel)
        if path.is_absolute() or path.drive or ".." in path.parts or ".." in PurePosixPath(rel).parts:
            raise ValueError("Scope must stay within the initial root")
        node = self.node(rel)
        if (
            rel != "."
            and node is None
            and not (navigation and (rel in self._visited or inside(current, rel)))
        ):
            raise ValueError("Open an observed directory or start a new scope")
        if set(changes) & {
            "root",
            "generation",
            "job_id",
            "policy",
            "source_scopes",
            "navigation_anchor",
        }:
            raise ValueError("Start a new session to change root or policy")
        self.generation += 1
        request = replace(
            self.base,
            root=str(Path(self.base.root, rel)),
            generation=self.generation,
            job_id=str(uuid4()),
            source_scopes=(self.base.root,),
            navigation_anchor=(
                self.base.root,
                self._cache["."]["summary"]["object_key"],
                node["object_key"] if node else self._visited.get(rel),
            )
            if navigation
            else None,
            **{"sink": None, **changes},
        )
        self.expected = (request.job_id, request.generation, rel)
        self._collecting_navigation = navigation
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
        if self._collecting_navigation:
            previous = self._navigation.get(rel)
            if previous and previous["result_id"] == result["result_id"]:
                return False
            self._navigation[rel] = result
            self._navigation.move_to_end(rel)
            if len(self._navigation) > 3:
                self._navigation.popitem(last=False)
            return True
        if rel in self._cache and self._cache[rel]["result_id"] == result["result_id"]:
            return False
        self._replace_counts(rel, result)
        for key in list(self._navigation):
            if inside(key, rel):
                del self._navigation[key]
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
        old = self.view(scope, include_navigation=False)[1]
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
            row = self.view(key, include_navigation=False)[1]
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

    def view(self, relative_path=".", *, include_navigation=True):
        """Pick one cached directory population, preferring complete immediate detail."""
        candidates = [
            (scope, navigation, cache[scope])
            for navigation, cache in ((False, self._cache), (True, self._navigation))
            for scope in cache
            if (include_navigation or not navigation) and inside(relative_path, scope)
        ]
        candidates.sort(key=lambda item: (-len(PurePosixPath(item[0]).parts), item[1]))
        best = (None, None, [])
        for scope, navigation, result in candidates:
            local_path = (
                "."
                if scope == relative_path
                else (relative_path if scope == "." else relative_path[len(scope) + 1 :])
            )
            parent = None
            children = []
            for row in result["nodes"]:
                local = row["path"]
                is_parent = local == local_path
                if not is_parent and (local.rpartition("/")[0] or ".") != local_path:
                    continue
                name = local if scope == "." else scope if local == "." else f"{scope}/{local}"
                stale = not navigation and (name in self._stale or "*" in self._stale)
                counts = self._updated_counts.get(name, {}) if not navigation else {}
                node = {
                    **row,
                    **counts,
                    "path": name,
                    "stale": stale,
                    "mixed_counts": bool(counts),
                    "freshness": "stale ancestor; separate newer branch observation"
                    if stale
                    else result["freshness"],
                }
                if is_parent:
                    parent = node
                else:
                    # Explicit refreshes retain their existing stale/mixed presentation.
                    newer = self._cache.get(name) if not navigation else None
                    if newer:
                        node = {
                            **newer["summary"],
                            "path": name,
                            "stale": False,
                            "freshness": newer["freshness"],
                            "mixed_counts": False,
                        }
                    children.append(node)
            if parent is None:
                continue
            item = result, parent, children
            if best[1] is None:
                best = item
            if self._has_detail(parent, children):
                return item
        return best

    @staticmethod
    def _has_detail(parent, children):
        return (
            parent.get("direct_complete", parent["coverage"] == "complete")
            and len(children) == parent["direct_directories"]
        )

    def node(self, relative_path="."):
        return self.view(relative_path)[1]

    def children(self, relative_path="."):
        _, parent, rows = self.view(relative_path)
        if parent is None or not rows and parent["direct_directories"]:
            return None
        return rows

    def needs_navigation(self, relative_path):
        result, parent, rows = self.view(relative_path)
        # An exact-scope observation already used the same bounded collection.
        # Repeating it automatically would loop on wide or inaccessible directories.
        return parent is None or (
            Path(result["root"]) != Path(self.base.root, relative_path)
            and not self._has_detail(parent, rows)
        )

    def visit(self, relative_path):
        result, node, _ = self.view(relative_path)
        if node:
            self._visited[relative_path] = node["object_key"]
            self._visited.move_to_end(relative_path)
            if len(self._visited) > 256:
                self._visited.popitem(last=False)
            scope = Path(result["root"]).relative_to(self.base.root).as_posix()
            if scope in self._navigation and self._navigation[scope] is result:
                self._navigation.move_to_end(scope)

    def report_result(self, relative_path="."):
        result = self._cache.get(relative_path)
        if result is None:
            return self._navigation.get(relative_path)
        if relative_path in self._stale or "*" in self._stale:
            return {
                **result,
                "freshness": "stale ancestor; a newer branch observation exists",
                "finality": "prior sealed assessment; refresh requested scope for current review",
            }
        return result

    def clear(self):
        self._cache.clear()
        self._navigation.clear()
        self._visited.clear()
        self._collecting_navigation = False
        self.previous = None
        self._stale.clear()
        self._updated_counts.clear()
        self.expected = (None, -1, ".")
