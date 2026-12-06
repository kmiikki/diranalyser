"""Bounded, session-only duplicate and subtree comparison."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from fractions import Fraction
from itertools import combinations
import json
from pathlib import PurePosixPath

from .engine import Cancelled, ns
from .model import utc_now

TITLE = "Duplicates & Similarity"
INDICATORS = {
    "name": "File name", "size": "Logical size", "modified": "Modified",
    "created": "Created", "path": "Relative path", "sha256": "SHA-256",
}
MAX_RECORDS = 32_000
MAX_RECORD_BYTES = 4 << 20
MAX_WORK = 1_000_000
MAX_FINDINGS = 16_000
MAX_FINDING_BYTES = 6 << 20
MAX_INDEX_BYTES = 24 << 20
MAX_SELECTION = 32


def within(path, root):
    return root == "." or path == root or path.startswith(root + "/")


@dataclass(frozen=True)
class Criteria:
    kind: str = "files"
    scope: str = "normal"
    indicators: tuple = ("name", "size")
    strict: bool = False
    minimum: int | None = 90
    maximum: int | None = None
    basis: str = "count"
    minimum_files: int = 1
    empty: bool = False
    branches: tuple = ()

    @classmethod
    def parse(cls, values):
        if not isinstance(values, dict) or values.keys() - cls.__dataclass_fields__.keys():
            raise ValueError("Invalid comparison settings")
        data = dict(values)
        for key in ("indicators", "branches"):
            if key in data:
                if not isinstance(data[key], (list, tuple)):
                    raise ValueError("Invalid comparison settings")
                data[key] = tuple(data[key])
        if data.get("kind") == "directories" and "indicators" not in data:
            data["indicators"] = ("size", "path")
        criteria = cls(**data)
        if (
            criteria.kind not in ("files", "directories")
            or criteria.scope not in ("normal", "first-level", "selected")
            or criteria.basis not in ("count", "bytes")
            or not 1 <= len(criteria.indicators) <= len(INDICATORS)
            or any(not isinstance(key, str) or key not in INDICATORS for key in criteria.indicators)
            or len(set(criteria.indicators)) != len(criteria.indicators)
            or type(criteria.strict) is not bool
            or type(criteria.empty) is not bool
            or type(criteria.minimum_files) is not int
            or not 1 <= criteria.minimum_files <= MAX_RECORDS
        ):
            raise ValueError("Invalid comparison settings")
        for value, lower, upper in ((criteria.minimum, 1, 100), (criteria.maximum, 0, MAX_RECORDS)):
            if value is not None and (type(value) is not int or not lower <= value <= upper):
                raise ValueError("Invalid comparison threshold")
        branches = criteria.branches
        if (
            len(branches) > MAX_SELECTION
            or (criteria.scope == "selected") != bool(branches)
            or any(
                not isinstance(path, str) or not path or len(path) > 32768
                or path in (".", "..") or "\0" in path or PurePosixPath(path).is_absolute()
                or any(part in ("", ".", "..") for part in path.split("/"))
                for path in branches
            )
            or any(within(a, b) or within(b, a) for a, b in combinations(branches, 2))
        ):
            raise ValueError("Select distinct, non-overlapping observed branches")
        return criteria

    @property
    def hash(self):
        return "sha256" in self.indicators

    def authorize(self, policy):
        if not (policy.aggregates and policy.identifiers and policy.file_findings):
            raise PermissionError("File comparison evidence is restricted by policy")
        if self.hash and not policy.content_reads:
            raise PermissionError("SHA-256 content reads are restricted by policy")

    def description(self):
        values = [self.kind.title(), self.scope.title(), ", ".join(INDICATORS[k] for k in self.indicators)]
        if self.kind == "directories":
            values.extend((
                f"Minimum files {self.minimum_files}",
                "Empty directories included" if self.empty else "Empty directories excluded",
            ))
            if not self.strict:
                values.extend((
                    f"Minimum similarity {self.minimum}% ({self.basis})" if self.minimum is not None
                    else f"Similarity threshold off ({self.basis})",
                    f"Maximum differing files {self.maximum}" if self.maximum is not None
                    else "Difference limit off",
                ))
        if self.strict:
            values.append("Strict")
        return " · ".join(values)


class Collector:
    """Copy the existing stat stream into a capped transportable evidence set."""

    def __init__(self):
        self.files = []
        self.directories = {}
        self.used = 0
        self.limited = False

    def observe(self, path, st, kind):
        if kind not in ("file", "directory"):
            return
        if self.limited:
            return
        if kind == "file":
            row = [path, st.st_size, ns(st, "st_mtime_ns"), ns(st, "st_birthtime_ns"),
                   getattr(st, "st_dev", 0), getattr(st, "st_ino", 0), ns(st, "st_ctime_ns")]
        else:
            row = [path, False, getattr(st, "st_dev", 0), getattr(st, "st_ino", 0)]
        cost = len(json.dumps(row, ensure_ascii=True)) + 8
        if len(self.files) + len(self.directories) >= MAX_RECORDS or self.used + cost > MAX_RECORD_BYTES:
            self.limited = True
            return
        self.used += cost
        if kind == "file":
            self.files.append(row)
        else:
            self.directories[path] = row

    def leave(self, path, complete, count):
        row = self.directories.get(path)
        if row is not None:
            row[1] = complete and not self.limited and count is not None

    def seal(self, coverage, access, boundaries):
        return dict(
            files=sorted(self.files), directories=sorted(self.directories.values()),
            coverage=coverage, limited=self.limited, access=access,
            boundaries=boundaries, digests={},
        )


def span(paths, root):
    if root == ".":
        return 0, len(paths)
    return bisect_left(paths, root + "/"), bisect_left(paths, root + "0")


def relative(path, root):
    return path if root == "." else path[len(root) + 1:]


def alpha(path):
    return path.casefold(), path


def file_values(row, rel):
    return dict(name=rel.rsplit("/", 1)[-1], size=row[1], modified=row[2], created=row[3], path=rel)


def token(row, rel, criteria, digest=None, *, omit_path=False):
    values = file_values(row, rel)
    if criteria.hash:
        values["sha256"] = (row[1], digest) if digest is not None else None
    return tuple(values[k] for k in criteria.indicators if not (omit_path and k == "path"))


class LimitReached(Exception):
    pass


class Work:
    def __init__(self, checkpoint, progress):
        self.units = 0
        self.checkpoint = checkpoint
        self.progress = progress

    def step(self, units=1):
        previous = self.units
        self.units += units
        if self.units > MAX_WORK:
            raise LimitReached
        if previous // 128 != self.units // 128:
            self.checkpoint()
            if previous // 4096 != self.units // 4096:
                self.progress({"comparison_phase": "Comparing", "comparison_work": self.units})


@dataclass(slots=True)
class Branch:
    path: str
    members: dict
    layout: tuple
    total: int
    signature: int = -1


def pair_files(left, right, path_sensitive, work=None):
    """Match paths, then occurrence keys, then classify remaining differences."""
    if work is not None:
        work.step(len(left) + len(right) + 1)
    left, right = dict(left), dict(right)
    matched = byte_weight = differences = 0
    changes = []

    def match(a, b):
        nonlocal matched, byte_weight
        matched += 1
        byte_weight += left.pop(a)[1] + right.pop(b)[1]
        if a != b and work is None:
            changes.append(("Matched at different path", a, b))

    def difference(kind, a=None, b=None):
        nonlocal differences
        differences += 1
        if work is None:
            changes.append((kind, a, b))
        if a is not None:
            left.pop(a)
        if b is not None:
            right.pop(b)

    def pair_keys(index, callback):
        pools = []
        for members in (left, right):
            grouped = defaultdict(list)
            for path, record in members.items():
                key = record[index]
                if key:
                    grouped[key].append(path)
            pools.append(grouped)
        for key in pools[0].keys() & pools[1].keys():
            a = sorted(pools[0][key], key=lambda path: (-left[path][1], alpha(path)))
            b = sorted(pools[1][key], key=lambda path: (-right[path][1], alpha(path)))
            for first, second in zip(a, b):
                callback(first, second)

    for path in sorted(left.keys() & right.keys()):
        if left[path][0] == right[path][0]:
            match(path, path)
    if not path_sensitive:
        pair_keys(0, match)
    for path in sorted(left.keys() & right.keys()):
        difference("Modified", path, path)
    if path_sensitive:
        def rename(a, b):
            difference("Renamed/moved" if left[a][3] and right[b][3] else "Possible rename/move", a, b)

        pair_keys(2, rename)
    differences += len(left) + len(right)
    if work is None:
        changes.extend(("Missing", path, None) for path in left)
        changes.extend(("Additional", None, path) for path in right)
    return matched, byte_weight, differences, sorted(changes, key=lambda row: (alpha(row[1] or row[2]), row[0]))


def eligible_paths(criteria, directories):
    if criteria.scope == "selected":
        return list(criteria.branches)
    return [
        row[0] for row in directories if row[0] != "."
        and (criteria.scope != "first-level" or "/" not in row[0])
    ]


def file_indexes(criteria, paths, roots):
    if criteria.scope == "normal" and criteria.kind == "files":
        return range(len(paths))
    # Descendant ranges are nested in Normal mode. Use their union once.
    if criteria.scope == "normal":
        roots = (path for path in roots if "/" not in path)
    return sorted({i for root in roots for i in range(*span(paths, root))})


def hash_candidates(criteria, files, indexes, directories, roots, paths):
    eligible = set()
    if criteria.kind == "directories":
        for root in roots:
            if root in directories and directories[root][1]:
                start, end = span(paths, root)
                if end - start >= criteria.minimum_files:
                    eligible.add(root)

    def branch(path):
        parent = path.rpartition("/")[0]
        while parent and parent not in eligible:
            parent = parent.rpartition("/")[0]
        return parent

    def disjoint_roots(members):
        names = {root for _, root in members}
        ordered = sorted(names)
        disjoint = set()
        for root in ordered:
            start, end = span(ordered, root)
            comparable = 1 + end - start
            ancestor = root.rpartition("/")[0]
            while ancestor:
                comparable += ancestor in names
                ancestor = ancestor.rpartition("/")[0]
            if comparable < len(names):
                disjoint.add(root)
        return disjoint

    buckets = defaultdict(list)
    for index in indexes:
        row = files[index]
        root = branch(row[0]) if criteria.kind == "directories" else ""
        if criteria.kind == "directories" and not root:
            continue
        key = (row[1],) + tuple(
            file_values(row, row[0])[k] for k in criteria.indicators
            if k != "sha256" and (k != "path" or criteria.kind == "files")
        )
        if None not in key:
            buckets[key].append((index, root))
    candidates = set()
    for members in buckets.values():
        if len(members) < 2:
            continue
        if criteria.kind == "files":
            candidates.update(i for i, _ in members)
        else:
            disjoint = disjoint_roots(members)
            candidates.update(i for i, root in members if root in disjoint)
    return candidates


def analyze(evidence, criteria, *, hasher=None, verify_members=None, checkpoint=lambda: None,
            progress=lambda _: None):
    """Work from one immutable metadata observation and optional validated digests."""
    files, directories = evidence["files"], evidence["directories"]
    paths = [row[0] for row in files]
    roots = eligible_paths(criteria, directories)
    if verify_members is not None:
        roots = list(verify_members) if criteria.kind == "directories" else roots
    indexes = file_indexes(criteria, paths, roots)
    if verify_members is not None:
        if criteria.kind == "files":
            wanted = set(verify_members)
            indexes = [i for i in indexes if paths[i] in wanted]
        elif criteria.scope == "normal":
            indexes = sorted({i for root in roots for i in range(*span(paths, root))})
    findings, similar, conflicts = [], [], []
    work = Work(checkpoint, progress)
    info = dict(
        eligible=0, analysed=0, unknown=0, comparisons=0, hash_candidates=0,
        verified=0, hash_unavailable=0, work=0, comparison_limited=False, cancelled=False,
    )
    verified = {}
    unknown_hashes = set()
    started = None
    digest_keys = {}
    by_path = {row[0]: row for row in directories}
    result_bytes = 0

    def append(target, item):
        nonlocal result_bytes
        result_bytes += len(json.dumps(item, ensure_ascii=True)) + 256
        if (len(findings) + len(similar) + len(conflicts) >= MAX_FINDINGS
                or result_bytes > MAX_FINDING_BYTES):
            raise LimitReached
        target.append(item)

    def exact(members, has_files=True):
        append(findings, dict(
            type="exact", members=sorted(members, key=alpha),
            verification=("No regular files to verify" if not has_files else
                          "Checksum-verified match" if criteria.hash else "Metadata match"),
        ))

    def digest(index):
        if not criteria.hash:
            return None
        # A file with no possible equal-length peer cannot contribute a content match.
        return digest_keys.get(index, f"unique:{index}")

    def compare_files():
        groups, metadata = defaultdict(list), defaultdict(list)
        meta_criteria = Criteria(indicators=tuple(k for k in criteria.indicators if k != "sha256"))
        for index in indexes:
            work.step()
            row = files[index]
            info["eligible"] += 1
            key = token(row, row[0], criteria, digest(index))
            if criteria.hash and not criteria.strict and meta_criteria.indicators:
                baseline = token(row, row[0], meta_criteria)
                if None not in baseline:
                    metadata[baseline].append(index)
            if None in key or index in unknown_hashes:
                info["unknown"] += 1
                continue
            info["analysed"] += 1
            groups[key].append(index)
        for members in groups.values():
            if len(members) >= 2:
                exact(paths[i] for i in members)
                facts = [file_values(files[i], paths[i]) for i in members]
                findings[-1]["variants"] = [key for key in INDICATORS if key in facts[0]
                                            and len({fact[key] for fact in facts}) > 1]
                native = getattr(hasher, "identity", {})
                identity = [native.get(str(i), (files[i][4], files[i][5])) for i in members
                            if str(i) in native or files[i][5]]
                findings[-1]["known_aliases"] = len(identity) - len(set(identity))
        for members in metadata.values():
            sizes = {files[i][1] for i in members}
            hashes = {verified[i] for i in members if i in verified}
            if len(sizes) > 1 or len(hashes) > 1:
                append(conflicts, dict(
                    type="conflict", members=sorted((paths[i] for i in members), key=alpha),
                    verification="Same metadata, different content",
                ))

    def compare_directories():
        directory_paths = sorted(by_path)
        branches = []
        signatures = defaultdict(list)
        index_bytes = 0
        for root in sorted(roots):
            work.step()
            info["eligible"] += 1
            start, end = span(paths, root)
            count = end - start
            if root not in by_path or not by_path[root][1]:
                info["unknown"] += 1
                continue
            if count == 0 and not criteria.empty or 0 < count < criteria.minimum_files:
                info["eligible"] -= 1
                continue
            work.step(count)
            members = {}
            total = 0
            for i in range(start, end):
                row = files[i]
                rel = relative(row[0], root)
                index_bytes += 512 + 4 * len(rel)
                if index_bytes > MAX_INDEX_BYTES:
                    raise LimitReached
                key = token(row, rel, criteria, digest(i))
                if None in key or i in unknown_hashes:
                    break
                members[rel] = (key, row[1], token(row, rel, criteria, digest(i), omit_path=True),
                                i in verified)
                total += row[1]
            if len(members) != count:
                info["unknown"] += 1
                continue
            layout = ()
            if "path" in criteria.indicators:
                a, b = span(directory_paths, root)
                work.step(b - a)
                layout = tuple(relative(path, root) for path in directory_paths[a:b])
                index_bytes += sum(64 + 4 * len(path) for path in layout)
                if index_bytes > MAX_INDEX_BYTES:
                    raise LimitReached
            key = (tuple(sorted(Counter(row[0] for row in members.values()).items())), layout)
            bucket = signatures[key]
            signature = branches[bucket[0]].signature if bucket else len(signatures)
            bucket.append(len(branches))
            branches.append(Branch(root, members, layout, total, signature))
            info["analysed"] += 1
        for bucket in signatures.values():
            if len(bucket) < 2:
                continue
            layers = defaultdict(list)
            ancestors = []
            for index in sorted(bucket, key=lambda member: branches[member].path.split("/")):
                path = branches[index].path
                while ancestors and not within(path, ancestors[-1]):
                    ancestors.pop()
                layers[len(ancestors)].append(index)
                ancestors.append(path)
            for layer in layers.values():
                if len(layer) > 1:
                    exact((branches[i].path for i in layer), bool(branches[layer[0]].members))
            # A signature can span nested and independent branches when paths are ignored.
            for left, right in combinations(layers.values(), 2):
                for i in left:
                    for j in right:
                        work.step()
                        a, b = branches[i].path, branches[j].path
                        if not within(a, b) and not within(b, a):
                            exact((branches[i].path, branches[j].path), bool(branches[i].members))
        if criteria.strict or len(signatures) < 2:
            return

        for i, j in candidate_pairs(branches, criteria, work):
            a, b = branches[i], branches[j]
            if within(b.path, a.path) or within(a.path, b.path):
                continue
            if alpha(a.path) > alpha(b.path):
                a, b = b, a
            lcount, rcount = len(a.members), len(b.members)
            count_max, byte_sum = max(lcount, rcount), a.total + b.total
            if criteria.maximum is not None and abs(lcount - rcount) > criteria.maximum:
                continue
            if criteria.minimum is not None:
                if criteria.basis == "count" or not byte_sum:
                    if count_max and 100 * min(lcount, rcount) < criteria.minimum * count_max:
                        continue
                elif "size" in criteria.indicators or criteria.hash:
                    if 200 * min(a.total, b.total) < criteria.minimum * byte_sum:
                        continue
            info["comparisons"] += 1
            matched, bytes_matched, differences, _ = pair_files(
                a.members, b.members, "path" in criteria.indicators, work
            )
            count = (matched, count_max) if count_max else (1, 1)
            weight = (bytes_matched, byte_sum) if byte_sum else count
            score = weight if criteria.basis == "bytes" else count
            if criteria.minimum is not None and 100 * score[0] < criteria.minimum * score[1]:
                continue
            if criteria.maximum is not None and differences > criteria.maximum:
                continue
            append(similar, dict(
                type="similar", members=[a.path, b.path], verification=(
                    "No regular files to verify" if not count_max else
                    "Content-based directory similarity" if criteria.hash else "Metadata-based similarity"
                ), count=count, bytes=weight, differences=differences,
            ))

    try:
        checkpoint()
        if criteria.hash:
            started = utc_now().isoformat()
            candidates = hash_candidates(criteria, files, indexes, by_path, roots, paths)
            info["hash_candidates"] = len(candidates)
            unknown_hashes.update(candidates)
            if hasattr(hasher, "prepare"):
                hasher.prepare(candidates, files)
            for index in sorted(candidates):
                work.step()
                checksum = hasher(index, files[index]) if hasher is not None else None
                if checksum is None:
                    continue
                unknown_hashes.discard(index)
                verified[index] = checksum
                digest_keys[index] = checksum
            info["verified"] = len(verified)
            info["hash_unavailable"] = len(unknown_hashes)
        if criteria.kind == "files":
            compare_files()
        else:
            compare_directories()
        checkpoint()
    except LimitReached:
        info["comparison_limited"] = True
    except Cancelled:
        info["cancelled"] = True

    info["verified"] = len(verified)
    info["hash_unavailable"] = len(unknown_hashes)

    findings.sort(key=lambda item: (len(item["members"]), tuple(map(alpha, item["members"]))))
    similar.sort(key=lambda item: (
        -Fraction(*item[criteria.basis]), item["differences"], tuple(map(alpha, item["members"])),
    ))
    conflicts.sort(key=lambda item: tuple(map(alpha, item["members"])))
    info["work"] = work.units
    info["complete"] = (
        evidence["coverage"] == "complete" and not evidence["limited"] and not info["unknown"]
        and not info["comparison_limited"] and not info["cancelled"] and not info["hash_unavailable"]
    )
    result = dict(
        method=1, criteria=asdict(criteria), matches=findings + similar + conflicts, coverage=info,
        evidence=evidence, selected_verification=verify_members is not None,
        verification_interval=[started, utc_now().isoformat()] if started else None,
        digests={str(i): value for i, value in verified.items()},
        unique_scope="selected" if verify_members is not None else criteria.scope,
    )
    return result


def candidate_pairs(branches, criteria, work):
    """Enumerate possible pairs with bounded postings and no quadratic pair set."""
    if criteria.minimum is None:
        order = sorted(range(len(branches)), key=lambda i: (len(branches[i].members), i))
        counts = [len(branches[i].members) for i in order]
        for offset, i in enumerate(order):
            end = (len(order) if criteria.maximum is None else
                   bisect_right(counts, counts[offset] + criteria.maximum))
            for position in range(offset + 1, end):
                work.step()
                j = order[position]
                if branches[i].signature != branches[j].signature:
                    yield i, j
        return

    postings = defaultdict(dict)
    for j, branch in enumerate(branches):
        keys = {row[0] for row in branch.members.values()} or {()}
        others = set()
        for key in keys:
            prior = postings[key]
            for signature, entries in prior.items():
                if signature == branch.signature:
                    continue
                for i in entries:
                    work.step()
                    others.add(i)
            prior.setdefault(branch.signature, []).append(j)
        for i in sorted(others):
            yield i, j


def difference_rows(result, item):
    """Rebuild one displayed pair from sealed evidence without filesystem access."""
    criteria = Criteria.parse(result["criteria"])
    if criteria.kind != "directories" or len(item["members"]) < 2:
        return []
    evidence = result["evidence"]
    paths = [row[0] for row in evidence["files"]]
    directories = [row[0] for row in evidence["directories"]]
    sides, layouts = [], []
    for root in item["members"][:2]:
        start, end = span(paths, root)
        members = {}
        for i in range(start, end):
            row = evidence["files"][i]
            rel = relative(row[0], root)
            checksum = result["digests"].get(str(i))
            digest = checksum or f"unique:{i}"
            members[rel] = (token(row, rel, criteria, digest), row[1],
                            token(row, rel, criteria, digest, omit_path=True), bool(checksum))
        sides.append(members)
        a, b = span(directories, root)
        layouts.append({relative(path, root) for path in directories[a:b]})
    _, _, _, changes = pair_files(*sides, "path" in criteria.indicators)
    for kind, a, b in changes:
        fields = []
        if a is not None and b is not None:
            fields = [
                INDICATORS[key] for key, x, y in zip(criteria.indicators, sides[0][a][0], sides[1][b][0])
                if x != y
            ]
        yield kind, a, b, ", ".join(fields)
    if "path" in criteria.indicators:
        for path in sorted(layouts[0] - layouts[1], key=alpha):
            yield "Missing directory", path, None, ""
        for path in sorted(layouts[1] - layouts[0], key=alpha):
            yield "Additional directory", None, path, ""


def analyze_request(request, evidence, checkpoint, progress, selection=None):
    criteria = Criteria.parse(request.options["comparison"])
    criteria.authorize(request.policy)
    hasher = None
    if criteria.hash:
        from .comparison_hash import Verifier

        hasher = Verifier(request, evidence, checkpoint, progress)
    result = analyze(evidence, criteria, hasher=hasher, verify_members=selection,
                     checkpoint=checkpoint, progress=progress)
    result["hash_supported"] = hasher.available if hasher is not None else None
    if hasher is not None:
        from .comparison_hash import CACHE_LIMIT

        result["hash_provider"] = hasher.provider
        result["hash_limitation"] = hasher.unavailable
        result["hash_statuses"] = hasher.statuses
        result["coverage"]["verification_outcomes"] = dict(hasher.errors)
        result["coverage"]["verification_pending"] = result["coverage"]["hash_candidates"] - hasher.files
        retained = {key: value for key, value in evidence["digests"].items() if key not in hasher.statuses}
        retained.update(hasher.cache_entries)
        result["evidence"] = dict(evidence, digests=dict(list(retained.items())[-CACHE_LIMIT:]))
    return result


def replay_observation(request, observation, result_id, checkpoint, progress, selection):
    if (observation["root"] != request.root or observation["policy_id"] != request.policy.id
            or request.sink or observation["status"] != "completed"):
        raise ValueError("Comparison evidence does not match the authorized observation")
    previous = observation["extensions"]["comparison"]
    if selection is not None and not any(item["members"] == selection for item in previous["matches"]):
        raise ValueError("The selected comparison is no longer available")
    comparison = analyze_request(request, previous["evidence"], checkpoint, progress, selection)
    observation["extensions"]["comparison"] = comparison
    comparison["revision"] = previous.get("revision", 1) + 1
    observation.update(job_id=request.job_id, generation=request.generation, result_id=result_id,
                       comparison_replay=True)
    return observation
