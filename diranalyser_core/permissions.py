"""Read-only access-control observations. Name resolution is a separate capability."""

import errno
import hashlib
import heapq
import json
import os
import stat
import struct
import sys
from collections import Counter
from datetime import datetime, timezone

from .engine import Bounded, Ranked
from .permission_selection import COUNTS, LIMITS, acl_evidence, object_matches
from .windows_security import account_name, smb_server, unix_identity


def _posix_acl(path, attribute):
    if not sys.platform.startswith("linux") or not hasattr(os, "getxattr"):
        return "UNSUPPORTED", []
    try:
        raw = os.getxattr(path, "system.posix_acl_" + attribute, follow_symlinks=False)
    except OSError as exc:
        if exc.errno == errno.ENODATA:
            return "NO_EXTENDED_ACL", []
        if exc.errno in (errno.ENOTSUP, errno.ENOSYS):
            return "UNSUPPORTED", []
        raise
    if raw[:4] != b"\x02\0\0\0" or len(raw) % 8 != 4:
        return "UNSUPPORTED_ENCODING", []
    entries = []
    tags = {1: "owner", 2: "user", 4: "group_owner", 8: "group", 16: "mask", 32: "other"}
    for tag, perm, identifier in struct.iter_unpack("<HHI", raw[4:]):
        entries.append(
            dict(
                tag=tags.get(tag, f"tag-{tag}"),
                rwx=perm,
                id=None if identifier == 0xFFFFFFFF else identifier,
            )
        )
    return "AVAILABLE", entries


def native_descriptor(path, st, kind):
    if kind not in ("file", "directory"):
        return {"status": "NOT_CHECKED", "reason": "Link or special object"}
    if os.name == "nt":
        from .windows_security import security_descriptor

        return security_descriptor(path)
    failures = []

    def read(attribute):
        try:
            return _posix_acl(path, attribute)
        except OSError as exc:
            failures.append((attribute, exc))
            return ("ACCESS_DENIED" if exc.errno in (errno.EPERM, errno.EACCES) else "FAILED"), []

    status, access = read("access")
    default_status, default = read("default") if kind == "directory" else ("NOT_APPLICABLE", [])
    return {
        "provider": "posix",
        "status": status,
        "owner": st.st_uid,
        "group": st.st_gid,
        "mode": stat.S_IMODE(st.st_mode),
        "access_acl": access,
        "default_acl": default,
        "default_status": default_status,
        **({"_failures": failures} if failures else {}),
    }


def resolve_identifier(kind, identifier):
    if os.name == "nt":
        from .windows_security import account_name

        return account_name(identifier)
    if kind == "user":
        import pwd

        return pwd.getpwuid(identifier).pw_name
    import grp

    return grp.getgrgid(identifier).gr_name


class PermissionRank(Bounded):
    """Keep a prefix of the true ranking even when a descriptor cannot be stored."""

    def __init__(self, count, budget):
        super().__init__(count, budget)
        self.cutoff = None

    def add(self, row, rank, cost, path):
        if not self.count:
            return
        item = Ranked(rank, row if row is not None else {"path": path}, cost)
        if self.cutoff is not None and not self.cutoff < item:
            return
        if len(self.heap) == self.count:
            if not self.heap[0] < item:
                return
            self.used -= heapq.heappop(self.heap).size
        heapq.heappush(self.heap, item)
        self.used += cost
        while self.used > self.budget:
            removed = heapq.heappop(self.heap)
            self.used -= removed.size
            self.cutoff = Ranked(removed.rank, {"path": removed.row["path"]}, 0)


class Permissions:
    def __init__(self, request, provider=None):
        self.resolve = request.identity
        self.server = smb_server(request.root) if os.name == "nt" else None
        self.diagnostic = None
        self.enrich = request.directory_service
        if (self.resolve or self.enrich) and not request.policy.identity:
            raise ValueError("Identity lookup disabled by policy")
        self.with_acl = request.acl
        self.identifiers = request.policy.identifiers
        self.file_findings = request.policy.file_findings
        self.scope = request.options.get("acl_scope", "directories")
        self.filters = request.options.get("permission_filters", {})
        self.limit = request.options.get("permission_limit", LIMITS["permission_limit"][0])
        self.byte_limit = request.options.get(
            "permission_detail_bytes", LIMITS["permission_detail_bytes"][0]
        )
        root_budget = min(256 << 10, self.byte_limit // 8) if self.scope != "files" else 0
        row_budget = self.byte_limit - root_budget
        file_limit = (
            0
            if self.scope == "directories"
            else self.limit
            if self.scope == "files"
            else self.limit // 2
        )
        file_budget = (
            0
            if self.scope == "directories"
            else row_budget
            if self.scope == "files"
            else row_budget // 2
        )
        self.ranks = {
            "root": PermissionRank(int(self.scope != "files"), root_budget),
            "directory": PermissionRank(self.limit - file_limit, row_budget - file_budget),
            "file": PermissionRank(file_limit, file_budget),
        }
        self.selection = {k: dict.fromkeys(COUNTS, 0) for k in self.ranks}
        self.pending = {}
        self.pending_bytes = 0
        self.provider = provider
        if self.enrich and self.provider is None and request.options.get("ldap_host"):
            from .identity import ActiveDirectory

            self.provider = ActiveDirectory(request.options)
        self.query_budget = min(512, max(0, int(request.options.get("identity_budget", 128))))
        self.current_groups = None
        self.lookups = 0
        self.checked = 0
        self.status = Counter()
        self.default_status = Counter()
        self.states = Counter()
        self.groups = {}
        self.cache = {}
        self.capped = 0
        self.owners = Counter()
        self.owners_capped = 0
        self.ownership = {"owner": {}, "group": {}}
        self.unattributed = Counter()
        self.impacts = {}
        self.lookup_states = {"resolution": Counter(), "enrichment": Counter()}
        self.cache_hits = 0

    @staticmethod
    def cache_key(kind, identifier):
        # The provider and UNC server are immutable for this observation.
        return ("sid" if isinstance(identifier, str) else kind, identifier)

    def lookup(self, kind, identifier, rel, object_type):
        try:
            return {"name": resolve_identifier(kind, identifier)[:1024], "resolution": "RESOLVED"}
        except (KeyError, ValueError, OverflowError, OSError, ImportError, RuntimeError) as exc:
            if self.diagnostic:
                self.diagnostic(rel, object_type, "OS name resolution", exc)
            failure = exc
        if self.server and isinstance(identifier, str):
            try:
                name = account_name(identifier, self.server)
                return {"name": name[:1024], "resolution": "RESOLVED", "name_source": "SMB server"}
            except (OSError, ValueError, RuntimeError) as exc:
                if self.diagnostic:
                    self.diagnostic(rel, object_type, "SMB server SID resolution", exc)
                failure = exc
        unavailable = (
            isinstance(failure, (OSError, ImportError, RuntimeError))
            and getattr(failure, "winerror", None) != 1332
        )
        return {"resolution": "PROVIDER_UNAVAILABLE" if unavailable else "UNRESOLVED"}

    def principal(self, kind, identifier, rel=".", object_type="directory"):
        key = self.cache_key(kind, identifier)
        if key in self.cache:
            self.cache_hits += 1
            return self.cache[key]
        item = {"resolution": "NOT_CHECKED", "enrichment": "NOT_CHECKED", **unix_identity(identifier)}
        if self.resolve or self.enrich:
            if self.lookups >= self.query_budget:
                return {
                    **item,
                    "resolution": "BUDGET_LIMIT" if self.resolve else "NOT_CHECKED",
                    "enrichment": "BUDGET_LIMIT" if self.enrich else "NOT_CHECKED",
                }
            self.lookups += 1
            item["time"] = datetime.now(timezone.utc).isoformat()
        if kind == "group" and os.name == "posix" and self.resolve and type(identifier) is int:
            if self.current_groups is None:
                try:
                    self.current_groups = set(os.getgroups()) | {os.getegid()}
                except OSError as exc:
                    self.current_groups = False
                    if self.diagnostic:
                        self.diagnostic(rel, object_type, "Local group membership", exc)
            if self.current_groups is not False:
                item["current_process_group_member"] = identifier in self.current_groups
        if self.resolve:
            item.update(self.lookup(kind, identifier, rel, object_type))
        if self.enrich:
            if self.provider is None:
                item["enrichment"] = "PROVIDER_UNAVAILABLE"
            else:
                try:
                    record = self.provider.lookup(kind, identifier)
                    item.update(account=record, enrichment=record["status"])
                except Exception as exc:
                    if self.diagnostic:
                        self.diagnostic(rel, object_type, "Directory service lookup", exc)
                    item["enrichment"] = "PROVIDER_UNAVAILABLE"
        if self.resolve or self.enrich:
            self.cache[key] = item
        return item

    def observe(self, rel, path, st, kind):
        if kind not in ("directory", "file") or (
            self.scope != "all" and kind != ("directory" if self.scope == "directories" else "file")
        ):
            return
        self.checked += 1
        bucket = self.selection["root" if rel == "." else kind]
        bucket["checked"] += 1
        # Windows owner/group are part of the native descriptor. ACL acquisition is separately gated.
        if self.with_acl:
            try:
                descriptor = native_descriptor(path, st, kind)
            except (OSError, ValueError) as exc:
                descriptor = {
                    **getattr(exc, "partial_descriptor", {}),
                    "status": "ACCESS_DENIED" if isinstance(exc, PermissionError) else "FAILED",
                }
                if self.diagnostic:
                    self.diagnostic(rel, kind, "Permission descriptor retrieval", exc)
        elif os.name == "nt" and kind in ("directory", "file"):
            from .windows_security import security_descriptor

            try:
                descriptor = security_descriptor(path, include_dacl=False)
            except (OSError, ValueError) as exc:
                descriptor = {"status": "FAILED"}
                if self.diagnostic:
                    self.diagnostic(rel, kind, "Ownership descriptor retrieval", exc)
        elif os.name == "posix":
            descriptor = {"status": "NOT_REQUESTED", "owner": st.st_uid, "group": st.st_gid}
        else:
            descriptor = {"status": "UNSUPPORTED"}
        for attribute, exc in descriptor.pop("_failures", ()):
            if self.diagnostic:
                self.diagnostic(rel, kind, "Permission descriptor retrieval (" + attribute + ")", exc)
        self.status[descriptor["status"]] += 1
        if descriptor.get("default_status") and kind == "directory":
            self.default_status[descriptor["default_status"]] += 1
        principals = {("user", descriptor["owner"])} if descriptor.get("owner") is not None else set()
        if descriptor.get("group") is not None:
            principals.add(("group", descriptor["group"]))
        references = set()
        for row in descriptor.get("access_acl", []) + descriptor.get("default_acl", []):
            if row["tag"] in ("user", "group") and row["id"] is not None:
                references.add((row["tag"], row["id"]))
        for ace in descriptor.get("aces", []):
            if ace.get("sid"):
                references.add(("sid", ace["sid"]))
        principals.update(references)
        observations = {}
        for principal in sorted(principals):
            if principal in self.owners or len(self.owners) < 256:
                self.owners[principal] += 1
            else:
                self.owners_capped += 1
            observation = self.principal(*principal, rel, kind)
            self.states[observation["resolution"]] += 1
            if self.enrich:
                self.states[observation["enrichment"]] += 1
            for channel, counts in self.lookup_states.items():
                counts[observation[channel]] += 1
            observations[principal] = observation
        amount = st.st_size if kind == "file" else 0
        if kind in ("directory", "file"):
            for role, table in self.ownership.items():
                identifier = descriptor.get(role)
                if identifier is None or (identifier not in table and len(table) >= 256):
                    self.unattributed[role] += 1
                    continue
                totals = table.setdefault(identifier, {"directories": 0, "files": 0, "logical_bytes": 0})
                totals["directories" if kind == "directory" else "files"] += 1
                totals["logical_bytes"] += amount
            owner = descriptor.get("owner")
            info = self.cache.get(self.cache_key("user", owner), {})
            account = info.get("account", {})
            for state, applies in (
                ("disabled", account.get("disabled") is True),
                ("expired", account.get("expired") is True),
                (
                    "unresolved",
                    info.get("resolution") == "UNRESOLVED"
                    or info.get("enrichment") in ("UNRESOLVED", "NOT_FOUND_IN_SCOPE"),
                ),
            ):
                if applies and account.get("account_type") != "group":
                    impact = self.impacts.setdefault(state, {"objects": 0, "logical_bytes": 0})
                    impact["objects"] += 1
                    impact["logical_bytes"] += amount
        raw = json.dumps(descriptor, sort_keys=True).encode()
        key = hashlib.sha256(raw).hexdigest()
        if key in self.groups:
            self.groups[key] += 1
        elif len(self.groups) < 256:
            self.groups[key] = 1
        else:
            self.capped += 1
        acquired = acl_evidence(descriptor)
        bucket["acl_unavailable"] += not acquired
        matches = object_matches(self.filters, descriptor, references, observations, acquired)
        can_retain = self.identifiers and (kind == "directory" or self.file_findings)
        row = None
        cost = 0
        if matches is True and can_retain:
            row = dict(
                path=rel,
                kind=kind,
                logical_bytes=amount,
                descriptor=descriptor,
                identities=[
                    {"type": key[0], "id": key[1], **value} for key, value in observations.items()
                ],
            )
            cost = len(json.dumps(row, ensure_ascii=True))
        if kind == "directory":
            # Directory size arrives when the existing traversal closes its frame.
            if row is not None and self.pending_bytes + cost > self.byte_limit:
                row, cost = None, 0
            self.pending[rel] = (matches, can_retain, row, cost)
            self.pending_bytes += cost
        else:
            self.select(kind, rel, amount, matches, can_retain, row, cost, True)
        if self.identifiers and kind == "directory":
            return {
                key: descriptor[key] for key in ("owner", "group") if descriptor.get(key) is not None
            }

    def leave(self, path, amount, complete):
        pending = self.pending.pop(path, None)
        if pending is None:
            return
        matches, can_retain, row, cost = pending
        self.pending_bytes -= cost
        if row is not None:
            row["logical_bytes"] = amount
            row["size_complete"] = complete
            cost = len(json.dumps(row, ensure_ascii=True))
        self.select(
            "root" if path == "." else "directory",
            path,
            amount,
            matches,
            can_retain,
            row,
            cost,
            complete,
        )

    def select(self, kind, path, amount, matches, can_retain, row, cost, complete):
        minimum = self.filters.get("minimum_bytes", 0)
        stats = self.selection[kind]
        stats["partial_sizes"] += not complete
        if matches is False:
            return
        if minimum and (amount is None or amount < minimum):
            if not complete:
                stats["unknown"] += 1
            return
        if matches is None:
            stats["unknown"] += 1
            return
        stats["matching"] += 1
        if amount is not None:
            stats["largest_bytes"] = max(stats["largest_bytes"] or 0, amount)
        elif stats["matching"] == 1:
            stats["largest_bytes"] = None
        if not can_retain:
            stats["omitted_policy"] += 1
            return
        rank = self.ranks[kind]
        rank.add(
            row, -1 if amount is None else amount, cost if row is not None else rank.budget + 1, path
        )

    def result(self):
        # A Windows SID can occur both in the owner field and in an ACE.
        affected = {state: set() for state in ("disabled", "expired", "unresolved")}
        for (kind, identifier), facts in self.cache.items():
            principal_key = ("sid" if isinstance(identifier, str) else kind, identifier)
            account = facts.get("account", {})
            if facts["resolution"] == "UNRESOLVED" or facts["enrichment"] in (
                "UNRESOLVED",
                "NOT_FOUND_IN_SCOPE",
            ):
                affected["unresolved"].add(principal_key)
            if kind != "group" and account.get("account_type") != "group":
                for state in ("disabled", "expired"):
                    if account.get(state) is True:
                        affected[state].add(principal_key)
        uncached = {
            "resolution": "BUDGET_LIMIT" if self.resolve else "NOT_CHECKED",
            "enrichment": "BUDGET_LIMIT" if self.enrich else "NOT_CHECKED",
        }
        details = []
        selection = {}
        for kind, rank in self.ranks.items():
            rows = rank.rows()
            stats = dict(
                self.selection[kind], retained=len(rows), limit=rank.count, byte_limit=rank.budget
            )
            eligible = stats["matching"] - stats["omitted_policy"]
            stats["omitted_limit"] = max(0, eligible - rank.count)
            stats["omitted_bytes"] = min(eligible, rank.count) - len(rows)
            selection[kind] = stats
            details.extend(rows)
        return {
            "selection": {"order": "Largest first", "filters": self.filters, "objects": selection},
            "lookup_status_counts": {key: dict(value) for key, value in self.lookup_states.items()},
            "unique_principals": {
                state: len(keys)
                for state, keys in affected.items()
                if self.enrich or state == "unresolved" and self.resolve
            },
            "objects_checked": self.checked,
            "ownership": {
                role: [
                    dict(
                        id=identifier,
                        **totals,
                        identity=self.cache.get(
                            self.cache_key("user" if role == "owner" else "group", identifier), uncached
                        ),
                    )
                    for identifier, totals in table.items()
                ]
                if self.identifiers
                else []
                for role, table in self.ownership.items()
            },
            "owner_count_retained": len(self.ownership["owner"]),
            "group_count_retained": len(self.ownership["group"]),
            "unattributed_objects": dict(self.unattributed),
            "owner_impacts": self.impacts,
            "lookup_budget": self.query_budget,
            "lookup_cache_hits": self.cache_hits,
            "lookup_failures": sum(
                1
                for item in self.cache.values()
                if item.get("resolution") == "PROVIDER_UNAVAILABLE"
                or item.get("enrichment") == "PROVIDER_UNAVAILABLE"
            ),
            "os_resolution_requested": self.resolve,
            "directory_service_requested": self.enrich,
            "accounts": [
                dict(type=k[0], id=k[1], **self.cache.get(self.cache_key(*k), uncached))
                for k in dict.fromkeys((*self.owners, *self.cache))
            ]
            if self.identifiers
            else [],
            "detail_limit": self.limit,
            "detail_bytes_limit": self.byte_limit,
            "detail_count": len(details),
            "provider": getattr(self.provider, "label", "scoped LDAPS")
            if self.enrich and self.provider is not None
            else "unavailable"
            if self.enrich
            else "not requested",
            "scope": self.scope,
            "acl_status_counts": dict(self.status),
            "default_acl_status_counts": dict(self.default_status),
            "identity_status_counts": dict(self.states),
            "descriptor_groups_retained": len(self.groups),
            "descriptor_groups_capped": self.capped,
            "descriptors": self.groups if self.identifiers else {},
            "principal_observation_counts": [[*k, n] for k, n in self.owners.items()]
            if self.identifiers
            else [],
            "principal_details_omitted": self.owners_capped,
            "additional_principal_lookups": self.lookups,
            "effective_access": "UNKNOWN",
            "enrichment": ("PROVIDER_UNAVAILABLE" if self.provider is None else "REQUESTED")
            if self.enrich
            else "NOT_CHECKED",
            "details": details,
            "limitations": [
                "Parent traversal, share ACLs, group membership and token privileges may be unknown.",
                "The mounted client may expose only a translated permission view.",
                "A Windows descriptor observed over SMB may represent translated UNIX permissions.",
            ],
        }
