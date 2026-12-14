"""Interactive session using the same sealed observations and jobs as batch."""

import json
import shlex
from pathlib import Path, PurePosixPath

from .cli import display_unit, printable, size, summary, wait_job
from .model import ScanRequest
from .presentation import directory_rows
from .session import Session

HELP = """scan PATH | refresh | pwd | ls | open ID | cd NAME | up | summary
search [PATH] [OPTIONS] | search-results [OPTIONS] (reuses the selected Search observation)
largest files N | largest dirs N | inactive AGE | permissions [OPTIONS] | permission-page N | compatibility PROFILE
quota BYTES | report pdf|html|evidence|json|csv|xlsx|svg DESTINATION
policy FILE (tighten and clear session) | settings | load FILE | reload | defaults | save | save-as FILE | help | exit
Permission analysis resolves OS names by default and may contact directory services.
Quote names containing spaces. Backslashes inside quoted Windows paths are literal."""


def words(line):
    # Keep native Windows backslashes. Strip only balanced grouping quotes.
    lex = shlex.shlex(line, posix=False)
    lex.whitespace_split = True
    lex.commenters = ""
    return [x[1:-1] if len(x) > 1 and x[0] == x[-1] and x[0] in "\"'" else x for x in lex]


class Browser:
    def __init__(self, policy, settings):
        self.policy, self.settings = policy, settings
        self.session = None
        self.path = "."
        self.roots = set()
        self.result = None
        self.quota = None
        self.search_evidence = None

    def scan(self, path=None, **changes):
        session, scope = self.session, self.path
        if path is not None:
            req = ScanRequest(
                root=path,
                policy=self.policy,
                profile=self.settings.values["profile"],
                aggregation_depth=self.settings.values["aggregation_depth"],
                largest_files=self.settings.values["largest_files"],
                rate_limit=self.settings.values["rate_limit"],
            )
            session, scope = Session(req), "."
            self.roots.add(req.root)
        if not session:
            raise ValueError("Select a source with scan PATH")
        req = session.request_for(scope, **changes)
        result, _ = wait_job(req)
        if not session.integrate(result):
            from .output import scan_issue
            from .report_renderer import local_time

            print(result["status"].title(), scan_issue(result["reasons"]))
            if self.result:
                print("Retained observation", self.result["result_id"], local_time(self.result["ended"]))
            return
        self.session, self.path, self.result = session, scope, result
        if path is not None:
            self.quota = None
        print(
            summary(result, display_unit(self.settings))
            if self.policy.aggregates
            else "Scan " + result["status"]
        )
        if result.get("output_error"):
            print("Output failed: " + printable(result["output_error"]))

    def rows(self):
        if not self.session:
            raise ValueError("Select a source with scan PATH")
        return sorted(
            directory_rows(self.session, self.path),
            key=lambda r: (r["bytes"] is None, -(r["bytes"] or 0), r["label"]),
        )

    def listing(self, limit=None):
        if not self.policy.aggregates:
            print("Aggregate output restricted by policy.")
            return
        rows = self.rows()
        total = sum(r["bytes"] or 0 for r in rows)
        for i, row in enumerate(rows[:limit], 1):
            name = (
                row["label"]
                if self.policy.identifiers
                and self.policy.identified_reports
                and not self.settings.values["pseudonymise"]
                else f"Item {i}"
            )
            if row["bytes"] is None:
                print(f"{i:4}  {name}  N/A  ·  {printable(row['coverage'])}")
            else:
                share = row["bytes"] / total if total else 0
                coverage = f"  ·  {row['coverage']} coverage" if row["key"] == "\0files" else ""
                print(
                    f"{i:4}  {name}  {size(row['bytes'], display_unit(self.settings))}  "
                    f"{share:6.1%}  {'#' * round(share * 20)}{coverage}"
                )

    def navigate(self, key):
        if key == "\0files":
            if (
                not self.policy.identifiers
                or not self.policy.identified_reports
                or not self.policy.file_findings
                or self.settings.values["pseudonymise"]
            ):
                print("Identified file inspection restricted.")
                return
            from .fileview import filtered, page, retained_rows
            from .report_renderer import count_label

            result = self.session.latest(self.path)
            rows, count, _ = page(
                filtered(retained_rows(result, self.policy), Path(self.session.base.root, self.path))
            )
            for name, n, *_ in rows:
                print(printable(name), count_label(n, "byte"))
            print(f"{len(rows)} of {count_label(count, 'file')}")
            return
        if key == self.path:
            self.listing()
            return
        if self.session.needs_navigation(key):
            mount = self.session.mount_boundary(key)
            question = (
                "Scan the mounted filesystem as a separate observation?"
                if mount
                else "Collect missing directory detail in this branch?"
            )
            reply = input(question + " This may take time. Ctrl+C cancels the scan. [y/N] ")
            if reply.strip().lower() != "y":
                return
            result, _ = wait_job(
                self.session.navigation_request(key, self.path, enter_mount=bool(mount)), quiet=False
            )
            if not self.session.integrate(result):
                from .output import scan_issue

                print(result["status"].title(), scan_issue(result["reasons"]))
                return
            from .report_renderer import local_time

            print(
                f"Branch observation: {local_time(result['started'])} – {local_time(result['ended'])}"
                f" · {result['coverage']} coverage"
            )
        self.quota = None
        self.session.visit(self.path)
        self.path = key
        self.session.visit(key)
        self.listing()

    def execute(self, args):
        action, *p = args
        if action == "help":
            print(HELP)
        elif action == "scan" and len(p) == 1:
            self.scan(p[0])
        elif action in {"search", "search-results"}:
            self.search(action, p)
        elif action == "policy" and len(p) == 1:
            from .policy import load_policy

            effective = self.policy.intersect(load_policy(p[0]))
            if self.session:
                self.session.clear()
            self.clear_search()
            self.session = self.result = self.quota = None
            self.roots.clear()
            self.settings.auto = False
            self.path = "."
            self.policy = self.settings.policy = effective
            print("Policy active. Previously exported files remain in their chosen destinations.")
        elif action == "settings":
            print(
                f"Settings target: {printable(self.settings.target)}\n{json.dumps(self.settings.values, indent=2)}"
            )
        elif action == "load" and len(p) == 1:
            self.settings.load(p[0])
        elif action == "reload":
            self.settings.reload()
        elif action == "defaults":
            self.settings.restore()
        elif action in {"save", "save-as"}:
            target = Path(p[0]) if action == "save-as" and len(p) == 1 else self.settings.target
            overwrite = target.exists()
            if not overwrite or input("Replace existing settings? [y/N] ").strip().lower() == "y":
                self.settings.save(target, overwrite=overwrite, roots=self.roots)
        elif not self.session:
            raise ValueError("Select a source with scan PATH")
        elif action == "refresh":
            self.scan()
        elif action == "ls":
            self.listing()
        elif action == "pwd":
            print(
                printable(self.path)
                if self.policy.identifiers
                and self.policy.identified_reports
                and not self.settings.values["pseudonymise"]
                else "Current directory (redacted)"
            )
        elif action == "up" or (action == "cd" and p == [".."]):
            self.navigate(str(PurePosixPath(self.path).parent))
        elif action in {"open", "cd"} and len(p) == 1:
            rows = self.rows()
            if action == "open":
                idx = int(p[0]) - 1
                match = rows[idx] if 0 <= idx < len(rows) else None
            else:
                match = next(
                    (r for r in rows if r["key"] and PurePosixPath(r["key"]).name == p[0]), None
                )
            if not match or not match["key"]:
                raise ValueError("Select a retained directory")
            self.navigate(match["key"])
        elif action == "largest" and len(p) == 2 and p[0] == "dirs":
            self.listing(max(0, int(p[1])))
        elif action == "largest" and len(p) == 2 and p[0] == "files":
            self.scan(largest_files=int(p[1]))
            self._details("largest_files")
        elif action == "inactive" and len(p) == 1:
            self.scan(inactive=p[0])
            self._details("candidates")
        elif action == "permissions":
            import argparse
            from .cli import permission_arguments, permission_options

            parser = argparse.ArgumentParser(prog="permissions")
            permission_arguments(parser)
            parser.add_argument("--identity", action=argparse.BooleanOptionalAction)
            parser.add_argument("--directory-service", action="store_true")
            parser.add_argument("--ldap-host")
            parser.add_argument("--ldap-base")
            parser.add_argument("--nested-groups", type=int, choices=range(33), default=0)
            try:
                args = parser.parse_args(p)
            except SystemExit as exc:
                if exc.code:
                    raise ValueError("Invalid permission options. See scan --help.") from None
                return
            options, page_size = permission_options(args, self.settings)
            resolve = (
                self.settings.values["resolve_os_names"] and self.policy.identity
                if args.identity is None
                else args.identity
            )
            self.scan(
                acl=True,
                identity=resolve,
                directory_service=args.directory_service,
                options={
                    **options,
                    **{
                        key: getattr(args, key)
                        for key in ("ldap_host", "ldap_base", "nested_groups")
                        if getattr(args, key) is not None
                    },
                },
            )
            self.permission_page_size = page_size
            self.permission_page(args.permission_page)
            if (
                self.result
                and self.policy.acl
                and self.policy.identifiers
                and self.policy.identified_reports
                and not self.settings.values["pseudonymise"]
            ):
                from .permission_display import principal

                perm = self.result.get("extensions", {}).get("permissions", {})
                for role, entries in perm.get("ownership", {}).items():
                    print(role.title(), "| Directories | Files | Logical size (scope totals)")
                    for row in entries:
                        name = principal(
                            "user" if role == "owner" else "group", row["id"], row["identity"]
                        )
                        print(
                            printable(name),
                            row["directories"],
                            row["files"],
                            size(row["logical_bytes"], display_unit(self.settings)),
                            sep=" | ",
                        )
        elif action == "permission-page" and len(p) == 1 and int(p[0]) > 0:
            self.permission_page(int(p[0]))
        elif action == "compatibility" and len(p) == 1:
            self.scan(compatibility=p[0])
            self._details("extensions")
        elif action == "quota" and len(p) == 1 and int(p[0]) > 0:
            if not self.policy.aggregates:
                raise ValueError("Aggregate output restricted by policy")
            self.quota = int(p[0])
            amount = self.session.node(self.path)["logical_bytes"]
            percent = f"{amount / self.quota:.1%}" if amount is not None else "N/A"
            print("Observed logical bytes / manual target: " + percent)
        elif action == "summary":
            self._details_node()
        elif action == "report" and len(p) in (1, 2):
            from .reports import export_report

            res = self.session.report_result(self.path)
            if not res or str(Path(res["root"]).absolute()) != str(
                Path(self.session_root, self.path).absolute()
            ):
                raise ValueError("Run refresh at this scope for a sealed branch report")
            from datetime import datetime, timezone
            from .output import filename, output_directory, publication_risk, validate_directory

            prefs = self.settings.values
            profile = prefs["report_profile"]
            named = (
                self.policy.identifiers
                and self.policy.identified_reports
                and not prefs["pseudonymise"]
                and profile != "performance"
            )
            if len(p) == 1:
                if not prefs["automatic_filename"]:
                    raise ValueError("Specify a filename or enable automatic names")
                directory = validate_directory(output_directory(self.settings), self.roots, self.policy)
                from .output import report_extension

                ext = report_extension(p[0], prefs["delimiter"])
                target = filename(
                    directory, res["root"], profile, ext, prefs, named, datetime.now(timezone.utc)
                )
            else:
                target = Path(p[1])
                directory = target if p[0] == "evidence" else target.parent
            if (
                named
                and publication_risk(directory)
                and input(
                    "This destination may be published or synchronised. Allow identifiable output? [y/N] "
                )
                .strip()
                .lower()
                != "y"
            ):
                return
            if p[0] == "evidence" and profile == "executive":
                from .bundle import export_bundle

                print(
                    printable(
                        export_bundle(
                            res,
                            directory,
                            policy=self.policy,
                            preferences=prefs,
                            identified=named,
                            moment=datetime.now(timezone.utc),
                            all_reports=False,
                            fmt="evidence",
                            quota_bytes=self.quota,
                        )
                    )
                )
                return
            print(
                printable(
                    export_report(
                        res,
                        target,
                        policy=self.policy,
                        format=p[0],
                        csv_options=prefs,
                        profile=profile,
                        named_bundle=len(p) == 1 and p[0] == "evidence",
                        quota_bytes=self.quota,
                        identified=named,
                    )
                )
            )
        else:
            raise ValueError("Unknown command or arguments. Use help.")

    def clear_search(self):
        if self.search_evidence is not None:
            self.search_evidence[1].close()
            self.search_evidence = None

    def search(self, action, words):
        import argparse

        from .search_cli import (
            display_result, export_options, list_anomalies, observe, presentation_arguments,
            projection_options, search_arguments, search_request, status_code, write_export,
        )

        parser = argparse.ArgumentParser(prog=action)
        fresh = action == "search"
        (search_arguments if fresh else presentation_arguments)(parser)
        parser.add_argument("--approve-publication-risk", action="store_true")
        try:
            args = parser.parse_args(words)
        except SystemExit as exc:
            if exc.code:
                raise ValueError(f"Invalid Search options. See {action} --help.") from None
            return
        if fresh and args.list_anomalies:
            list_anomalies()
            return

        retained = self.search_evidence
        if not fresh and retained is None:
            raise ValueError("Run search PATH to select a Search observation")
        view = projection_options(args, self.policy, self.settings, None if fresh else retained[2])
        if fresh:
            default_path = Path(self.session.base.root, self.path) if self.session else None
            request, criteria = search_request(args, self.policy, self.settings, default_path,
                                               prior_roots=self.roots)
            root = request.root
        else:
            result, store, _ = retained
            root = result["root"]
        target, export = export_options(
            args, root, self.policy, self.settings, view,
            approve=args.approve_publication_risk, prior_roots=self.roots,
        )
        if fresh:
            self.roots.add(root)
            result, store, interrupted = observe(args, self.policy, request, criteria)
            code = status_code(result, interrupted, limited=bool(store and store.limited))
            usable = result.get("usable_observation", result["coverage"] != "unknown")
            if store is None or not usable or code not in (0, 3) or (retained is not None and store.limited):
                try:
                    display_result(args, result, store, self.policy, self.settings, view)
                    if retained is not None:
                        print("Retained Search observation " + printable(retained[0]["result_id"]))
                finally:
                    if store is not None:
                        store.close()
                return
            self.clear_search()
        for key in ("mode", "view", "sort", "descending", "page_size", "identified"):
            setattr(args, key, view[key])
        args.result_filter = view["filter"]
        self.search_evidence = result, store, args
        display_result(args, result, store, self.policy, self.settings, view)
        if target is not None:
            write_export(result, store, target, self.policy, view, export)

    @property
    def session_root(self):
        return self.session.latest(".")["root"]

    def _details_node(self):
        if not self.policy.aggregates:
            raise ValueError("Aggregate output restricted by policy")
        row = self.session.node(self.path)
        allowed = (
            "logical_bytes",
            "allocated_bytes",
            "files",
            "directories",
            "direct_files",
            "direct_bytes",
            "coverage",
            "freshness",
            "stale",
            "newest_mtime_ns",
            "missing_file_mtimes",
        )
        print(json.dumps({k: row.get(k) for k in allowed}, ensure_ascii=True, indent=2))

    def permission_page(self, page):
        from .presentation import permission_page_lines

        if not self.policy.acl or not self.policy.aggregates:
            raise PermissionError("Permission output is restricted by policy")
        perm = (self.result or {}).get("extensions", {}).get("permissions")
        if not perm:
            print("Permissions have not been collected.")
            return
        named = (
            self.policy.identifiers
            and self.policy.identified_reports
            and not self.settings.values["pseudonymise"]
        )
        print(
            "\n".join(
                permission_page_lines(
                    perm,
                    display_unit(self.settings),
                    page,
                    getattr(self, "permission_page_size", self.settings.values["permission_page_size"]),
                    named,
                )
            )
        )

    def _details(self, key):
        from .reports import report_view

        view = report_view(
            self.result,
            policy=self.policy,
            profile="technical",
            identified=self.policy.identifiers
            and self.policy.identified_reports
            and not self.settings.values["pseudonymise"],
        )
        section = "additional_findings" if key == "extensions" else key
        print(json.dumps(view.get(section), ensure_ascii=True, indent=2))


def interactive_cli(policy, settings, path):
    state = Browser(policy, settings)
    print("Diranalyser interactive CLI. Use help for commands.")
    try:
        if path:
            state.scan(path)
        while True:
            try:
                args = words(input("diranalyser> "))
                if not args:
                    continue
                if args[0] in {"exit", "quit"}:
                    break
                state.execute(args)
            except (ValueError, OSError, RuntimeError) as exc:
                print(printable(exc))
            except EOFError:
                break
    finally:
        state.clear_search()
        try:
            warning = settings.close(roots=state.roots)
            if warning:
                print(printable(warning))
        except (ValueError, OSError) as exc:
            print("Settings: " + printable(exc))
    return 0
