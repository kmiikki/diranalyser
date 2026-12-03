"""Human projections of one observation. No filesystem or identity-provider access."""

import stat


def platform_of(permissions, fallback):
    for row in permissions.get("details", []):
        provider = row["descriptor"].get("provider")
        if provider in ("posix", "windows"):
            return provider
    return fallback


def principal(kind, identifier, facts=None):
    facts = facts or {}
    name = facts.get("name") or facts.get("account", {}).get("name")
    if name:
        return name
    if identifier is None:
        return "Unavailable"
    if str(identifier).startswith("S-"):
        from .windows_security import unix_identity

        unix = unix_identity(identifier)
        if unix:
            role = unix["unix_kind"]
            return (
                "UNIX other"
                if role == "other"
                else f"UNIX {'UID' if role == 'user' else 'GID'} {unix['unix_id']}"
            )
    if str(identifier).startswith("S-") or kind == "sid":
        return str(identifier)
    return f"{'GID' if kind == 'group' else 'UID'} {identifier}"


def identity_index(entries):
    return {(row["type"], str(row["id"])): row for row in entries}


def observed_name(kind, identifier, index):
    return principal(kind, identifier, index.get((kind, str(identifier))))


def status_text(status):
    return str(status or "Unknown").replace("_", " ").capitalize()


def mode_text(value):
    return stat.filemode(value)[1:] if type(value) is int else "Unavailable"


def mode_octal(value):
    return f"{value:04o}" if type(value) is int else "Unavailable"


def dacl_text(desc):
    return {
        "NONEMPTY": f"Available ({len(desc.get('aces', []))} ACEs)",
        "EMPTY": "Empty DACL",
        "NULL": "NULL DACL",
        "ABSENT": "Absent DACL",
    }.get(desc.get("dacl"), desc.get("status", "Unknown").replace("_", " ").title())


def layout(platform, view):
    windows = platform == "windows"
    owner, group = ("Owner SID", "Group SID") if windows else ("UID", "GID")
    if view == "Permissions":
        columns = (
            "Path",
            "Object type",
            "Owner",
            "Group",
            "DACL summary" if windows else "Permissions",
            owner,
            group,
            "Native status",
        )
        columns = (*columns, "Logical size") if windows else (*columns, "Octal mode", "Logical size")
        return columns, (*columns[:5], "Logical size")
    if view in ("Owners", "Groups"):
        role = "Owner" if view == "Owners" else "Group"
        columns = (role, "Directories", "Files", "Logical size", owner if role == "Owner" else group)
        return columns, columns[:-1]
    if view == "ACE":
        columns = (
            "Order",
            "Principal",
            "Type",
            "Configured rights",
            "Origin",
            "Flags",
            "Access mask",
            "Principal SID",
        )
        return columns, columns[:5]
    columns = (
        "Principal",
        "Kind",
        "Resolution",
        "Account status",
        "Disabled",
        "Expired",
        "Lookup time (local)",
        "Principal SID" if windows else "UID / GID",
    )
    return columns, columns[:-1]


def valid_columns(selections):
    for scope, visible in selections.items():
        if not isinstance(scope, str) or scope.count("/") != 1:
            return False
        platform, view = scope.split("/")
        if (
            platform not in ("posix", "windows")
            or view
            not in ("Owners", "Groups", "Permissions", "Account status", "Unresolved identities", "ACE")
            or (view == "ACE" and platform != "windows")
        ):
            return False
        columns, _ = layout(platform, view)
        if not isinstance(visible, list) or not all(
            isinstance(k, str) and k in columns for k in visible
        ):
            return False
        if columns[0] not in visible or len(set(visible)) != len(visible):
            return False
    return True


def permission_rows(perm, platform, view, query, format_size, local_time):
    """Yield the native drill-down key, displayed cells and raw values for formatted fields."""
    if view in ("Owners", "Groups"):
        role = "owner" if view == "Owners" else "group"
        for row in perm.get("ownership", {}).get(role, []):
            identifier = row["id"]
            name = principal("user" if role == "owner" else "group", identifier, row.get("identity"))
            cells = (
                name,
                row["directories"],
                row["files"],
                format_size(row["logical_bytes"]),
                identifier,
            )
            if (
                query in name.casefold()
                or query in principal("user" if role == "owner" else "group", identifier).casefold()
            ):
                yield identifier, cells, {"Logical size": row["logical_bytes"]}
    elif view == "Permissions":
        for row in perm.get("details", []):
            desc = row["descriptor"]
            index = identity_index(row.get("identities", []))
            owner, group = desc.get("owner"), desc.get("group")
            cells = (
                row["path"],
                row["kind"].title(),
                observed_name("user", owner, index),
                observed_name("group", group, index),
                dacl_text(desc) if platform == "windows" else mode_text(desc.get("mode")),
                owner,
                group,
                desc.get("status"),
            )
            if platform != "windows":
                cells += (mode_octal(desc.get("mode")),)
            amount = row.get("logical_bytes")
            raw = {"Logical size": amount}
            if owner is None:
                raw["Owner"] = None
            if group is None:
                raw["Group"] = None
            if platform != "windows":
                raw["Permissions"] = raw["Octal mode"] = desc.get("mode")
            yield row["path"], (*cells, format_size(amount)), raw
    else:
        for i, row in enumerate(perm.get("accounts", [])):
            if view == "Unresolved identities" and not any(
                row.get(k)
                in ("UNRESOLVED", "NOT_FOUND_IN_SCOPE", "PROVIDER_UNAVAILABLE", "BUDGET_LIMIT")
                for k in ("resolution", "enrichment")
            ):
                continue
            account = row.get("account", {})
            yield (
                i,
                (
                    principal(row["type"], row["id"], row),
                    account.get("account_type", row.get("unix_kind", row["type"])),
                    status_text(row["resolution"]),
                    status_text(row.get("enrichment", "NOT_CHECKED")),
                    account.get("disabled"),
                    account.get("expired"),
                    local_time(row.get("time")),
                    row["id"],
                ),
                {"Lookup time (local)": row.get("time")},
            )


def configured_rights(mask):
    if type(mask) is not int:
        return "Undecoded"
    rights = []
    for bit, label in (
        (0x80000000, "Generic read"),
        (0x40000000, "Generic write"),
        (0x20000000, "Generic execute"),
        (0x10000000, "Generic all"),
        (0x10000, "Delete"),
        (0x20000, "Read control"),
        (0x40000, "Write DACL"),
        (0x80000, "Write owner"),
        (0x100000, "Synchronize"),
        (1, "Read data / list directory"),
        (2, "Write data / add file"),
        (4, "Append data / add subdirectory"),
        (8, "Read extended attributes"),
        (16, "Write extended attributes"),
        (32, "Execute / traverse"),
        (64, "Delete child"),
        (128, "Read attributes"),
        (256, "Write attributes"),
    ):
        if mask & bit:
            rights.append(label)
            mask &= ~bit
    if mask:
        rights.append(f"Other bits 0x{mask:08X}")
    return ", ".join(rights) or "No rights set"


def native_tables(desc, index):
    """Ordered ACEs or separate access/default ACLs with their own masks."""
    if "aces" in desc:
        rows = []
        for i, entry in enumerate(desc["aces"], 1):
            sid, mask = entry.get("sid"), entry.get("mask")
            flags = entry["flags"]
            flag_names = [
                label
                for bit, label in (
                    (1, "Object inherit"),
                    (2, "Container inherit"),
                    (4, "No propagate"),
                    (8, "Inherit only"),
                    (16, "Inherited"),
                )
                if flags & bit
            ]
            flag_text = f"0x{flags:02X}" + (" · " + ", ".join(flag_names) if flag_names else "")
            rows.append(
                (
                    i,
                    observed_name("sid", sid, index),
                    f"{entry.get('effect', 'Other').title()} ({entry['type']})",
                    configured_rights(mask),
                    "Inherited" if entry["inherited"] else "Explicit",
                    flag_text,
                    f"0x{mask:08X}" if mask is not None else "Unknown",
                    sid,
                )
            )
        yield "Ordered DACL entries", layout("windows", "ACE")[0], rows
    tags = {
        "owner": "Owning user",
        "user": "Named user",
        "group_owner": "Owning group",
        "group": "Named group",
        "mask": "Mask",
        "other": "Other",
    }
    for field, title in (("access_acl", "Access ACL"), ("default_acl", "Default directory ACL")):
        if (
            field not in desc
            or field == "default_acl"
            and desc.get("default_status") == "NOT_APPLICABLE"
        ):
            continue
        entries = desc[field]
        mask = next((e["rwx"] for e in entries if e["tag"] == "mask"), None)
        rows = []
        for e in entries:
            tag, value = e["tag"], e["rwx"]
            kind = {"owner": "user", "group_owner": "group"}.get(tag, tag)
            identifier = (
                desc.get("owner")
                if tag == "owner"
                else desc.get("group")
                if tag == "group_owner"
                else e.get("id")
            )
            limited = "Not applicable"
            if tag in ("user", "group", "group_owner"):
                limited = mode_text(value & mask)[-3:] if mask is not None else "No mask recorded"
            rows.append(
                (
                    tags.get(tag, tag),
                    observed_name(kind, identifier, index) if kind in ("user", "group") else "—",
                    mode_text(value)[-3:],
                    limited,
                )
            )
        status = desc.get("default_status" if field == "default_acl" else "status", "Unknown")
        yield (
            f"{title} · {status_text(status)}",
            ("ACL entry", "Principal", "Configured", "Mask-limited"),
            rows,
        )


def record_branch(record):
    path = record["path"]
    if record["kind"] == "file" and "/" not in path:
        return "."
    return path.split("/", 1)[0]


def branch_ownership_rows(perm, role, query):
    """Count bounded retained objects by branch and native identity; file bytes never overlap."""
    groups = {}
    kind = "user" if role == "owner" else "group"
    for record in perm.get("details", []):
        if record["path"] == ".":
            continue
        identifier = record["descriptor"].get(role)
        branch = record_branch(record)
        name = observed_name(kind, identifier, identity_index(record.get("identities", [])))
        if query and not any(
            query.casefold() in value.casefold() for value in (name, str(identifier), branch)
        ):
            continue
        data = groups.setdefault((branch, identifier), [name, 0, 0, 0])
        if record["kind"] == "file":
            data[2] += 1
            if record.get("logical_bytes") is None:
                data[3] = None
            elif data[3] is not None:
                data[3] += record["logical_bytes"]
        else:
            data[1] += 1
    rows = []
    for (branch, identifier), (name, directories, files, amount) in groups.items():
        label = "Files in current directory" if branch == "." else branch
        rows.append(((branch, identifier), (label, name, directories, files, amount, identifier), {}))
    return rows
