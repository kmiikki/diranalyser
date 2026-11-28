"""Read-only access-control observations. Name resolution is a separate capability."""

import errno
import hashlib
import json
import os
import stat
import struct
import sys
from collections import Counter
from datetime import datetime, timezone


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
        return ("ACCESS_DENIED" if exc.errno in (errno.EPERM, errno.EACCES) else "FAILED"), []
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
    status, access = _posix_acl(path, "access")
    default_status, default = (
        _posix_acl(path, "default") if kind == "directory" else ("NOT_APPLICABLE", [])
    )
    return {
        "provider": "posix",
        "status": status,
        "owner": st.st_uid,
        "group": st.st_gid,
        "mode": stat.S_IMODE(st.st_mode),
        "access_acl": access,
        "default_acl": default,
        "default_status": default_status,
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


class Permissions:
    def __init__(self, request, provider=None):
        self.resolve = request.identity
        self.enrich = request.directory_service
        if (self.resolve or self.enrich) and not request.policy.identity:
            raise ValueError("Identity lookup disabled by policy")
        self.with_acl = request.acl
        self.identifiers = request.policy.identifiers
        self.file_findings = request.policy.file_findings
        self.scope = request.options.get("acl_scope", "all")
        if self.scope not in ("all", "directories"):
            raise ValueError("Invalid permission scope")
        self.provider = provider
        if self.enrich and self.provider is None and request.options.get("ldap_host"):
            from .identity import ActiveDirectory

            self.provider = ActiveDirectory(request.options)
        self.query_budget = min(512, max(0, int(request.options.get("identity_budget", 128))))
        self.current_groups = (
            set(os.getgroups()) | {os.getegid()} if os.name == "posix" and self.resolve else None
        )
        self.lookups = 0
        self.checked = 0
        self.status = Counter()
        self.default_status = Counter()
        self.states = Counter()
        self.groups = {}
        self.cache = {}
        self.retained_bytes = self.capped = 0
        self.details = []
        self.owners = Counter()
        self.owners_capped = 0
        self.ownership = {"owner": {}, "group": {}}
        self.unattributed = Counter()
        self.impacts = {}
        self.focus = request.options.get("permission_focus")
        self.cache_hits = 0

    def principal(self, kind, identifier):
        key = kind, identifier
        if key in self.cache:
            self.cache_hits += 1
            return self.cache[key]
        item = {"resolution": "NOT_CHECKED", "enrichment": "NOT_CHECKED"}
        if self.resolve or self.enrich:
            if self.lookups >= self.query_budget:
                return {
                    "resolution": "BUDGET_LIMIT" if self.resolve else "NOT_CHECKED",
                    "enrichment": "BUDGET_LIMIT" if self.enrich else "NOT_CHECKED",
                }
            self.lookups += 1
            item["time"] = datetime.now(timezone.utc).isoformat()
        if kind == "group" and self.current_groups is not None:
            item["current_process_group_member"] = identifier in self.current_groups
        if self.resolve:
            try:
                item["name"] = resolve_identifier(kind, identifier)[:1024]
                item["resolution"] = "RESOLVED"
            except KeyError, ValueError, OverflowError:
                item["resolution"] = "UNRESOLVED"
            except (OSError, ImportError) as exc:
                item["resolution"] = (
                    "UNRESOLVED" if getattr(exc, "winerror", None) == 1332 else "PROVIDER_UNAVAILABLE"
                )
        if self.enrich:
            if self.provider is None:
                item["enrichment"] = "PROVIDER_UNAVAILABLE"
            else:
                try:
                    record = self.provider.lookup(kind, identifier)
                    item.update(account=record, enrichment=record["status"])
                except Exception:
                    item["enrichment"] = "PROVIDER_UNAVAILABLE"
        if self.resolve or self.enrich:
            self.cache[key] = item
        return item

    def observe(self, rel, path, st, kind):
        if self.scope == "directories" and kind != "directory":
            return
        self.checked += 1
        # Windows owner/group are part of the native descriptor. ACL acquisition is separately gated.
        if self.with_acl:
            try:
                descriptor = native_descriptor(path, st, kind)
            except PermissionError:
                descriptor = {"status": "ACCESS_DENIED"}
            except OSError, ValueError:
                descriptor = {"status": "FAILED"}
        elif os.name == "nt" and kind in ("directory", "file"):
            from .windows_security import security_descriptor

            try:
                descriptor = security_descriptor(path, include_dacl=False)
            except OSError:
                descriptor = {"status": "FAILED"}
        elif os.name == "posix":
            descriptor = {"status": "NOT_REQUESTED", "owner": st.st_uid, "group": st.st_gid}
        else:
            descriptor = {"status": "UNSUPPORTED"}
        self.status[descriptor["status"]] += 1
        if descriptor.get("default_status") and kind == "directory":
            self.default_status[descriptor["default_status"]] += 1
        principals = {("user", descriptor["owner"])} if descriptor.get("owner") is not None else set()
        if descriptor.get("group") is not None:
            principals.add(("group", descriptor["group"]))
        for row in descriptor.get("access_acl", []) + descriptor.get("default_acl", []):
            if row["tag"] in ("user", "group") and row["id"] is not None:
                principals.add((row["tag"], row["id"]))
        for ace in descriptor.get("aces", []):
            if ace.get("sid"):
                principals.add(("sid", ace["sid"]))
        identities = []
        for principal in sorted(principals):
            if principal in self.owners or len(self.owners) < 256:
                self.owners[principal] += 1
            else:
                self.owners_capped += 1
            observation = self.principal(*principal)
            self.states[observation["resolution"]] += 1
            if self.enrich:
                self.states[observation["enrichment"]] += 1
            if self.identifiers:
                identities.append({"type": principal[0], "id": principal[1], **observation})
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
            info = self.cache.get(("user", owner), {})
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
        if self.focus and not any(
            str(identifier) == str(self.focus.get("id")) and typ == self.focus.get("type")
            for typ, identifier in principals
        ):
            return
        if self.identifiers and (kind == "directory" or self.file_findings) and len(self.details) < 128:
            row = dict(
                path=rel, kind=kind, logical_bytes=amount, descriptor=descriptor, identities=identities
            )
            n = len(json.dumps(row))
            if self.retained_bytes + n <= 256 * 1024:
                self.details.append(row)
                self.retained_bytes += n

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
        return {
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
                            ("user" if role == "owner" else "group", identifier), uncached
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
                dict(type=k[0], id=k[1], **self.cache.get(k, uncached))
                for k in dict.fromkeys((*self.cache, *self.owners))
            ]
            if self.identifiers
            else [],
            "detail_limit": 128,
            "detail_bytes_limit": 256 * 1024,
            "detail_count": len(self.details),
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
            "details": self.details,
            "limitations": [
                "Parent traversal, share ACLs, group membership and token privileges may be unknown.",
                "The mounted client may expose only a translated permission view.",
            ],
        }
