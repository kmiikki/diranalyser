"""Optional, scoped AD enrichment over verified LDAPS with integrated Kerberos."""

import re
import ssl
from collections import deque
from datetime import datetime, timedelta, timezone


def filetime(value):
    if value in (None, "", 0, "0", 2**63 - 1, str(2**63 - 1)):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(value) // 10)
    except OverflowError, ValueError, TypeError:
        return None


def account_observation(attributes, when):
    classes = {str(v).lower() for v in attributes.get("objectClass", [])}
    account_type = next(
        (
            name
            for name in (
                "group",
                "computer",
                "msds-groupmanagedserviceaccount",
                "msds-managedserviceaccount",
                "user",
            )
            if name in classes
        ),
        "other",
    )
    flags = attributes.get("userAccountControl")
    expiry = filetime(attributes.get("accountExpires"))
    logon = filetime(attributes.get("lastLogonTimestamp"))
    disabled = bool(int(flags) & 2) if account_type != "group" and flags is not None else None
    expired = when >= expiry if expiry is not None and account_type != "group" else None
    status = (
        "DISABLED"
        if disabled
        else "EXPIRED"
        if expired
        else "ENABLED"
        if disabled is False
        else "UNKNOWN"
    )
    return {
        "status": status,
        "account_type": account_type,
        "disabled": disabled,
        "expired": expired,
        "expires_utc": expiry.isoformat() if expiry else None,
        "queried_at": when.isoformat(),
        "approximate_account_logon_utc": logon.isoformat() if logon else None,
    }


def group_walk(direct, parents, budget):
    """Bounded, cycle-safe ancestry. Return observed DN count and whether the search ended."""
    frontier = deque(direct[:budget])
    partial = len(direct) > budget
    seen = set()
    while frontier and len(seen) < budget:
        dn = frontier.popleft()
        key = dn.casefold()
        if key in seen:
            continue
        seen.add(key)
        values = parents(dn)
        if values is None:
            partial = True
        else:
            room = max(0, 2 * budget - len(frontier))
            partial |= len(values) > room
            frontier.extend(v for v in values[:room] if v.casefold() not in seen)
    return {"observed_group_count": len(seen), "partial": partial or bool(frontier)}


class ActiveDirectory:
    def __init__(self, options):
        self.host = options["ldap_host"]
        self.base = options.get("ldap_base", "")
        if (
            not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", self.host)
            or not self.base
            or len(self.base) > 2048
        ):
            raise ValueError("Supply an explicit LDAPS host and search base")
        self.connection = None
        self.failed = False
        self.remaining = min(512, max(1, options.get("identity_budget", 128)))
        self.groups = min(32, max(0, options.get("nested_groups", 0)))

    def _connect(self):
        if not self.connection:
            import ldap3

            server = ldap3.Server(
                self.host,
                port=636,
                use_ssl=True,
                get_info=ldap3.NONE,
                tls=ldap3.Tls(validate=ssl.CERT_REQUIRED),
                connect_timeout=5,
            )
            conn = ldap3.Connection(
                server,
                authentication=ldap3.SASL,
                sasl_mechanism=ldap3.KERBEROS,
                auto_referrals=False,
                receive_timeout=5,
                read_only=True,
                auto_range=False,
            )
            if not conn.bind():
                conn.unbind()
                raise ValueError("Directory provider unavailable")
            self.connection = conn

    def search(self, query, attrs):
        if self.remaining <= 0:
            return None, "BUDGET_LIMIT"
        self.remaining -= 1
        self.connection.search(self.base, query, attributes=attrs, time_limit=4, size_limit=2)
        if self.connection.result.get("result") != 0:
            return None, "UNRESOLVED"
        rows = [r for r in self.connection.response if r.get("type") == "searchResEntry"]
        if not rows:
            return None, "NOT_FOUND_IN_SCOPE"
        if len(rows) != 1:
            return None, "UNRESOLVED"
        attrs = rows[0]["attributes"]
        if any(";range=" in k.lower() for k in attrs):
            attrs["_range_partial"] = True
        return attrs, "AVAILABLE"

    def lookup(self, kind, identifier):
        if self.failed:
            return {"status": "PROVIDER_UNAVAILABLE"}
        try:
            self._connect()
            from ldap3.utils.conv import escape_filter_chars

            if isinstance(identifier, str) and identifier.startswith("S-"):
                field = "objectSid"
            elif type(identifier) is int:
                field = "uidNumber" if kind == "user" else "gidNumber"
            else:
                return {"status": "UNRESOLVED"}
            value = escape_filter_chars(str(identifier))
            query = f"({field}={value})"
            attrs, status = self.search(
                query,
                [
                    "objectClass",
                    "userAccountControl",
                    "accountExpires",
                    "lastLogonTimestamp",
                    "sAMAccountName",
                ]
                + (["memberOf"] if self.groups else []),
            )
            if attrs is None:
                return {"status": status}
            for k in ("userAccountControl", "accountExpires", "lastLogonTimestamp"):
                if isinstance(attrs.get(k), list):
                    attrs[k] = attrs[k][0] if attrs[k] else None
            record = account_observation(attrs, datetime.now(timezone.utc))
            name = attrs.get("sAMAccountName")
            if isinstance(name, list):
                name = name[0] if name else None
            if isinstance(name, str):
                record["name"] = name[:1024]
            record["authority"] = self.base
            if self.groups:

                def parents(dn):
                    result, _ = self.search(
                        f"(distinguishedName={escape_filter_chars(dn)})", ["memberOf"]
                    )
                    return (
                        None
                        if result is None or result.get("_range_partial")
                        else result.get("memberOf", [])
                    )

                record.update(group_walk(attrs.get("memberOf", []), parents, self.groups))
                record["partial"] |= bool(attrs.get("_range_partial"))
            return record
        except Exception:
            self.failed = True
            return {"status": "PROVIDER_UNAVAILABLE"}

    def close(self):
        if self.connection is not None:
            self.connection.unbind()
