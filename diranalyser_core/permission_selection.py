"""Bounded permission selection settings and predicates over native observations."""

import re

SCOPES = ("directories", "files", "all")
ACCOUNT_STATES = ("unresolved", "disabled", "expired")
SELECTORS = ("owner", "group", "principal", "acl_principal")
MODES = ("acl-present", "acl-absent", "dacl-empty", "dacl-null", "dacl-absent", "ace-allow", "ace-deny")
LIMITS = {
    "permission_limit": (1000, 1, 5000),
    "permission_page_size": (100, 1, 1000),
    "permission_detail_bytes": (4 << 20, 1024, 8 << 20),
}
CRITERIA = (*SELECTORS, "account_status", "native", "minimum_bytes")
COUNTS = (
    "checked",
    "matching",
    "unknown",
    "acl_unavailable",
    "retained",
    "omitted_limit",
    "omitted_bytes",
    "omitted_policy",
    "partial_sizes",
    "largest_bytes",
)


def validate_filters(filters):
    if type(filters) is not dict or filters.keys() - set(CRITERIA):
        raise ValueError("Invalid permission filters")
    for key, value in filters.items():
        if key == "minimum_bytes":
            if type(value) is not int or not 0 <= value < 2**63:
                raise ValueError("Invalid permission minimum size")
            continue
        if (
            type(value) is not str
            or not value.strip()
            or len(value) > 1024
            or any(not c.isprintable() for c in value)
        ):
            raise ValueError("Invalid permission filter text")
        if key == "account_status" and value not in ACCOUNT_STATES:
            raise ValueError("Select an available account status")
        if key == "native" and value not in MODES and not re.fullmatch(r"[0-7]{3,4}", value):
            raise ValueError("Use an octal POSIX mode or a supported ACL criterion")
        if key == "principal" and native_selector(value) is None:
            raise ValueError("Use UID n, GID n or a full SID for a native identifier")


def native_selector(value):
    if re.fullmatch(r"S-[0-9]+(?:-[0-9]+)+", value, re.IGNORECASE):
        return "sid", value.upper()
    token = re.fullmatch(r"(uid|gid)\s+([0-9]{1,20})", value, re.IGNORECASE)
    if token:
        return ("user" if token[1].lower() == "uid" else "group"), int(token[2])
    return None


def principal_match(key, selector, observations, *, bare_number=False):
    kind, ident = key
    if ident is None:
        return None
    native = native_selector(selector)
    if native is not None:
        typ, value = native
        return ident == value and (typ == kind or typ == "sid" and isinstance(ident, str))
    if bare_number and re.fullmatch(r"[0-9]{1,20}", selector):
        return ident == int(selector)
    facts = observations[key]
    names = [facts.get("name"), facts.get("account", {}).get("name")]
    if any(name and name.casefold() == selector.casefold() for name in names):
        return True
    if any(names) or facts["resolution"] == "UNRESOLVED":
        return False
    return None


def any_match(checks, complete=True):
    unknown = not complete
    for status in checks:
        if status is True:
            return True
        unknown |= status is None
    return None if unknown else False


def account_match(key, facts, state):
    record = facts.get("account", {})
    if state == "unresolved":
        if facts["resolution"] == "UNRESOLVED" or facts["enrichment"] == "NOT_FOUND_IN_SCOPE":
            return True
        if facts["resolution"] == "RESOLVED" and facts["enrichment"] in (
            "NOT_CHECKED",
            "ENABLED",
            "DISABLED",
            "EXPIRED",
            "UNKNOWN",
        ):
            return False
        return None
    if key[0] == "group" or record.get("account_type") == "group":
        return False
    return record.get(state)


def acl_evidence(desc):
    status = desc["status"]
    if "dacl" in desc:
        return status == "AVAILABLE"
    return (
        status in ("AVAILABLE", "NO_EXTENDED_ACL")
        and desc.get("default_status")
        in (
            None,
            "AVAILABLE",
            "NO_EXTENDED_ACL",
            "NOT_APPLICABLE",
        )
        and "access_acl" in desc
    )


def native_match(desc, criterion, complete):
    if criterion[0].isdigit():
        return desc["mode"] == int(criterion, 8) if "mode" in desc else None
    if criterion in ("acl-present", "acl-absent"):
        present = desc.get("dacl") in ("EMPTY", "NULL", "NONEMPTY") or any(
            desc.get(key) for key in ("access_acl", "default_acl")
        )
        if present or complete:
            return present == (criterion == "acl-present")
        return None
    if criterion.startswith("dacl-"):
        return desc["dacl"].lower() == criterion[5:] if "dacl" in desc else None
    return any_match(
        (
            ace.get("effect") == criterion[4:] if "effect" in ace else None
            for ace in desc.get("aces", [])
        ),
        complete and "dacl" in desc,
    )


def object_matches(filters, desc, references, observations, acl_complete):
    """Return True for confirmed matches, False for excluded rows, None for unknown."""
    owner = "user", desc.get("owner")
    group = "group", desc.get("group")
    principal_complete = acl_complete and not any("sid" not in ace for ace in desc.get("aces", []))
    checks = []
    for key, selector in filters.items():
        if key in ("owner", "group"):
            checks.append(
                principal_match(
                    owner if key == "owner" else group,
                    selector,
                    observations,
                    bare_number=True,
                )
            )
        elif key in ("principal", "acl_principal"):
            keys = observations if key == "principal" else references
            complete = principal_complete and (
                key == "acl_principal" or None not in (owner[1], group[1])
            )
            checks.append(
                any_match(
                    (principal_match(k, selector, observations) for k in keys),
                    complete,
                )
            )
        elif key == "account_status":
            checks.append(
                any_match(
                    (account_match(k, facts, selector) for k, facts in observations.items()),
                    principal_complete and owner[1] is not None,
                )
            )
        elif key == "native":
            checks.append(native_match(desc, selector, acl_complete))
    return False if False in checks else None if None in checks else True


def selection_lines(selection, *, named=True):
    filters = selection["filters"]
    criteria = [
        f"{key.replace('_', ' ')}: {value if named or key not in SELECTORS else 'restricted'}"
        for key, value in filters.items()
        if value
    ]
    lines = [
        "Selection order: " + selection["order"],
        "Filters: " + (", ".join(criteria) or "All objects"),
    ]
    for kind, stats in selection["objects"].items():
        if not stats["limit"]:
            continue
        label = {"root": "Scan root", "directory": "Descendant directories", "file": "Regular files"}[
            kind
        ]
        matches = "match" if stats["matching"] == 1 else "matches"
        sizes = "size" if stats["partial_sizes"] == 1 else "sizes"
        lines.append(
            f"{label}: {stats['checked']:,} checked, {stats['matching']:,} confirmed {matches}, "
            f"{stats['retained']:,} retained (limit {stats['limit']:,}), "
            f"{stats['omitted_limit']:,} omitted by count, {stats['omitted_bytes']:,} by byte budget, "
            f"{stats['omitted_policy']:,} by policy, {stats['unknown']:,} unknown, "
            f"{stats['acl_unavailable']:,} ACL unavailable, {stats['partial_sizes']:,} partial {sizes}."
        )
        if stats["matching"] and stats["largest_bytes"] is not None:
            unit = "byte" if stats["largest_bytes"] == 1 else "bytes"
            lines.append(f"{label}: largest observed match {stats['largest_bytes']:,} logical {unit}.")
        if any(stats[key] for key in ("omitted_bytes", "omitted_policy", "unknown", "partial_sizes")):
            lines.append(f"{label}: exact Top N for the full scope cannot be established.")
    for channel, counts in selection.get("lookup", {}).items():
        if counts:
            lines.append(
                "Principal "
                + channel
                + " observations: "
                + ", ".join(
                    f"{key.lower().replace('_', ' ')} {value:,}" for key, value in counts.items()
                )
            )
    return lines
