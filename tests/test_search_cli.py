"""Exercise Search through the portable CLI against independent native fixtures."""

import contextlib
import csv
import gzip
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile

APP = Path(__file__).resolve().parents[1]
RESULT = "Search results"
DIRECTORIES = {
    "dir1", "dir1/docs", "dir1/src", "dir2", "dir2/include", "dir3", "dir4", "dir5", "dir6",
    "dir10", "dir10/data", "dir10/data/measurements", "dir10/archive",
}
FILE_SIZES = {
    "dir1/README.md": 1,
    "dir1/LICENSE": 2,
    "dir1/src/main.py": 3,
    "dir1/src/module.py": 4,
    "dir1/docs/manual.pdf": 5,
    "dir2/main.cpp": 6,
    "dir2/include/header.h": 7,
    "dir3/old.txt": 8,
    "dir4/old_data.csv": 9,
    "dir6/old.py": 10,
    "dir10/README.md": 11,
    "dir10/data/measurements/run1.csv": 12,
    "dir10/data/measurements/run2.csv": 13,
    "dir10/archive/old_data.csv": 14,
    "notes.txt": 15,
}
MATCHES = {"dir1/src/main.py", "dir2/main.cpp", "dir4", "dir5", "dir10/data/measurements/run1.csv"}
NORMAL = (DIRECTORIES | FILE_SIZES.keys()) - {"dir3/old.txt", "dir6/old.py"}
FIRST_LEVEL = {name for name in DIRECTORIES | FILE_SIZES.keys() if "/" not in name}


def ns(year, month, day, hour=0, minute=0):
    return int(datetime(year, month, day, hour, minute, tzinfo=timezone.utc).timestamp()) * 1_000_000_000


def timestamp(path, value):
    os.utime(path, ns=(value, value))


def rows(payload, name=RESULT):
    return payload["tables"][name]["rows"]


class SearchCLITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.install = APP
        if archive := os.environ.get("DIRANALYSER_TEST_ZIP"):
            work = tempfile.TemporaryDirectory(prefix="diranalyser-search-portable-cli-")
            cls.addClassCleanup(work.cleanup)
            cls.install = Path(work.name).resolve() / "Extracted portable 例"
            with ZipFile(archive) as source:
                source.extractall(cls.install)
        cls.launcher = cls.install / "diranalyser.py"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="diranalyser-search-cli-")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name).resolve()
        self.root = self.work / "Synthetic sources"
        self.root.mkdir()
        self.output = self.work / "Output"
        self.output.mkdir()
        self.config = self.work / "config.json"
        self.config.write_bytes((self.install / "diranalyser.example.json").read_bytes())
        self.env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
        self.env.pop("DIRANALYSER_POLICY", None)

    def invoke(self, *args, expected=0, command="search", stdin=None):
        config = ["--config", str(self.config)] if command in ("search", "cli") else []
        result = subprocess.run(
            [sys.executable, "-B", str(self.launcher), command, *config, *map(str, args)],
            cwd=self.work, env=self.env, input=stdin, capture_output=True, encoding="utf-8", timeout=25,
        )
        self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def result(self, *args, expected=0):
        process = self.invoke(self.root, "--quiet", "--identified", "--json", *args, expected=expected)
        return json.loads(process.stdout)

    def project_fixture(self):
        for path in DIRECTORIES:
            (self.root / path).mkdir(parents=True, exist_ok=True)
        for path, length in FILE_SIZES.items():
            (self.root / path).write_bytes(b"x" * length)
        for path in DIRECTORIES | FILE_SIZES.keys() | {"."}:
            value = ns(2024, 2, 29, 8) if path in MATCHES else ns(2023, 12, 31, 23)
            if path == "dir10/data/measurements/run1.csv":
                value += 1_000_000_000
            timestamp(self.root / path, value)

    def test_batch_modes_pagination_summary_and_full_gzip_export(self):
        self.project_fixture()
        original = {name: ((self.root / name).stat().st_size, (self.root / name).stat().st_mtime_ns)
                    for name in FILE_SIZES}
        query = ("--condition", "on", "--date", "2024-02-29", "--timezone", "UTC")
        strict = self.result(*query, "--strict", "--sort", "path")
        self.assertEqual({row["path"] for row in rows(strict)}, MATCHES)
        self.assertEqual(strict["metadata"]["counts"]["matching_files"], 3)
        self.assertEqual(strict["metadata"]["counts"]["matching_directories"], 2)
        self.assertEqual(strict["metadata"]["counts"]["matching_bytes"], 21)
        self.assertEqual(strict["coverage"], "complete")

        normal = self.result(*query, "--view", "flat")
        self.assertEqual({row["path"] for row in rows(normal)}, NORMAL)
        self.assertEqual(normal["metadata"]["counts"]["match_count"], len(MATCHES))
        self.assertEqual(normal["metadata"]["counts"]["listed_bytes"], 102)
        hierarchy = self.result(*query, "--strict", "--view", "tree")
        context = {".", "dir1", "dir1/src", "dir2", "dir10", "dir10/data", "dir10/data/measurements"}
        self.assertEqual({row["path"] for row in rows(hierarchy)}, MATCHES | context)
        self.assertEqual(hierarchy["metadata"]["counts"]["match_count"], 5)

        summary = self.result(*query, "--view", "summary")
        branches = {row["path"]: row for row in rows(summary, "Search directory summary")}
        self.assertEqual(set(branches), DIRECTORIES | {"."})
        self.assertEqual(branches["dir1"]["files"], 5)
        self.assertEqual(branches["dir1"]["logical_bytes"], 15)
        self.assertEqual(branches["dir1"]["matching_files"], 1)
        self.assertEqual(branches["dir1"]["matching_bytes"], 3)
        self.assertEqual(branches["dir5"]["files"], 0)
        self.assertIsNone(branches["dir5"]["file_percentage"])
        filtered = self.result(*query, "--view", "summary", "--min-match-percentage", "20")
        self.assertEqual({row["path"] for row in rows(filtered, "Search directory summary")},
                         {".", "dir1", "dir1/src", "dir2", "dir10", "dir10/data", "dir10/data/measurements"})
        filtered = self.result(*query, "--view", "summary", "--filter", "no-match")
        self.assertEqual({row["path"] for row in rows(filtered, "Search directory summary")},
                         {"dir1/docs", "dir2/include", "dir3", "dir6", "dir10/archive"})

        zipped = self.output / "strict.csv.gz"
        page = self.result(*query, "--strict", "--page-size", 2, "--page", 2, "--format", "csv.gz",
                           "--delimiter", ",", "--export-content", "results", "--columns", "path,size,modified",
                           "--output", zipped)
        self.assertEqual([row["path"] for row in rows(page)], sorted(MATCHES)[2:4])
        with gzip.open(zipped, "rt", encoding="utf-8-sig", newline="") as stream:
            records = csv.reader(stream)
            header = next(row for row in records if row[:3] == ["Path", "Logical bytes", "Modified (UTC)"])
            exported = [dict(zip(header, row)) for row in records if row]
        self.assertEqual({row["Path"] for row in exported}, MATCHES)
        self.assertEqual(next(row["Logical bytes"] for row in exported if row["Path"] == "dir1/src/main.py"), "3")
        self.assertTrue(all(row["Modified (UTC)"].startswith("2024-02-29T08:") for row in exported))
        self.assertEqual(original, {name: ((self.root / name).stat().st_size, (self.root / name).stat().st_mtime_ns)
                                    for name in FILE_SIZES})
        self.assertEqual(list(self.output.iterdir()), [zipped])

    def test_rank_then_expand_and_filter_by_native_metadata(self):
        self.project_fixture()
        ranked = self.result("--condition", "newest", "--top", 1, "--view", "flat")
        paths = {row["path"] for row in rows(ranked)}
        self.assertEqual(paths, FIRST_LEVEL | {name for name in NORMAL if name.startswith("dir10/")})
        self.assertEqual(ranked["metadata"]["counts"]["match_count"], 1)
        newest = sorted(MATCHES - {"dir10/data/measurements/run1.csv"})
        strict = self.result("--condition", "newest", "--strict", "--top", 5)
        self.assertEqual([row["path"] for row in rows(strict)], ["dir10/data/measurements/run1.csv", *newest])
        oldest = self.result("--condition", "oldest", "--strict", "--object-type", "files", "--top", 2)
        self.assertEqual([row["path"] for row in rows(oldest)], sorted(FILE_SIZES.keys() - MATCHES)[:2])

        unicode = "dir1/src/Résumé 例.CSV"
        (self.root / unicode).write_bytes(b"12345")
        filtered = self.result("--strict", "--object-type", "files", "--name", "résumé*", "--name-mode", "wildcard",
                               "--relative-path", "dir1/src", "--extension", "csv", "--extension", "py",
                               "--min-size", 5, "--max-size", 5, "--min-depth", 3, "--max-depth", 3)
        self.assertEqual([row["path"] for row in rows(filtered)], [unicode])
        empty = self.result("--strict", "--object-type", "directories", "--empty-directories")
        self.assertEqual([row["path"] for row in rows(empty)], ["dir5"])

    def test_nanosecond_boundaries_utc_and_calendar_age(self):
        start = ns(2024, 2, 29)
        end = ns(2024, 3, 1)
        clock = ns(2024, 2, 29, 12)
        tick = 100 if os.name == "nt" else 1
        expected = {"previous": start - tick, "start": start, "clock": clock, "clock plus": clock + tick,
                    "last": end - tick, "next": end, "later": end + 1_000_000_000}
        for name, value in expected.items():
            path = self.root / name
            path.write_bytes(b"metadata only")
            timestamp(path, value)
        if any((self.root / name).stat().st_mtime_ns != value for name, value in expected.items()):
            self.skipTest("Temporary filesystem does not retain the fixture boundaries at the expected native tick")

        def find(condition, *options):
            payload = self.result("--strict", "--object-type", "files", "--timezone", "UTC",
                                  "--condition", condition, *options)
            return {row["path"] for row in rows(payload)}

        self.assertEqual(find("before", "--date", "2024-02-29"), {"previous"})
        self.assertEqual(find("after", "--date", "2024-02-29"), {"next", "later"})
        self.assertEqual(find("on", "--date", "2024-02-29"), {"start", "clock", "clock plus", "last"})
        self.assertEqual(find("between", "--date", "2024-02-29", "--to-date", "2024-03-01"),
                         set(expected) - {"previous"})
        self.assertEqual(find("after", "--date", "2024-02-29", "--from-time", "12:00"),
                         {"clock plus", "last", "next", "later"})
        self.assertEqual(find("between", "--date", "2024-02-29", "--to-date", "2024-02-29",
                              "--from-time", "00:00", "--to-time", "12:00"), {"start", "clock"})
        fresh = self.root / "today"
        fresh.touch()
        self.assertEqual(find("within", "--age", 1, "--age-unit", "months"), {"today"})
        self.assertEqual(find("older", "--age", 1, "--age-unit", "months"), set(expected))

    def test_anomalies_native_or_and_and_redaction(self):
        subtree = self.root / "Sensitive fixture canary"
        empty = subtree / "Empty folder"
        empty.mkdir(parents=True)
        for name, length, when in (
            ("Future zero.csv", 0, ns(2099, 1, 1)), ("Past zero.csv", 0, ns(2020, 1, 1)),
            ("Future normal.txt", 1, ns(2099, 1, 1)),
        ):
            (subtree / name).write_bytes(b"x" * length)
            timestamp(subtree / name, when)
        args = ("--strict", "--anomaly", "zero_byte_files", "--anomaly", "future_modification_time",
                "--anomaly", "empty_directories")
        any_result = self.result(*args)
        self.assertEqual({row["name"] for row in rows(any_result)},
                         {"Future zero.csv", "Past zero.csv", "Future normal.txt", "Empty folder"})
        both = self.result(*args[:-2], "--anomaly-logic", "all")
        self.assertEqual([row["name"] for row in rows(both)], ["Future zero.csv"])
        anomalies = self.result(*args, "--view", "anomalies")
        findings = rows(anomalies, "Search anomalies")
        self.assertEqual({row["anomaly"] for row in findings if row["path"].endswith("Future zero.csv")},
                         {"zero_byte_files", "future_modification_time"})

        report = self.output / "pseudonymous.json"
        redacted = self.invoke(self.root, *args, "--quiet", "--pseudonymise", "--json", "--name", "canary",
                               "--output", report, "--format", "json")
        for content in (redacted.stdout, redacted.stderr, report.read_text(encoding="utf-8")):
            self.assertNotIn("canary", content)
            self.assertNotIn(str(self.root), content)
        identified = self.invoke(self.root, *args, "--quiet", "--json", "--report", "performance")
        self.assertEqual(json.loads(identified.stdout)["tables"], {})
        self.assertNotIn("Sensitive fixture", identified.stdout)

    def test_invalid_queries_and_policy_are_refused_before_scan(self):
        missing = self.work / "nonexistent scan source"
        checks = (
            (("--condition", "on", "--date", "2024-02-30"), "date"),
            (("--condition", "between", "--date", "2024-04-04", "--to-date", "2024-03-01"), "interval"),
            (("--name-mode", "regex", "--name", "["), "expression"),
            (("--min-size", 10, "--max-size", 1), "minimum"),
            (("--top", 5), "newest"),
            (("--page-size", 0), "page"),
            (("--condition", "all", "--date", "2024-02-29"), "date"),
            (("--anomaly", "unknown_owner"), "--acl"),
            (("--acl", "--identity"), "unresolved"),
        )
        for options, message in checks:
            with self.subTest(options=options):
                result = self.invoke(missing, *options, expected=2)
                self.assertIn(message, result.stderr.lower())
                self.assertFalse(result.stdout)
        policy = self.work / "read-only-aggregate.json"
        policy.write_text('{"schema_version":1,"identifiers":false}', encoding="utf-8")
        denied = self.invoke(self.root, "--policy", policy, "--json", expected=2)
        self.assertIn("policy", denied.stderr.lower())
        self.assertFalse(denied.stdout)
        self.assertIn("zero_byte_files", self.invoke("--list-anomalies").stdout.splitlines())

    @unittest.skipUnless(sys.platform.startswith("linux"), "native no-follow and permission fixture is Linux")
    def test_native_link_scope_and_unreadable_directory_diagnostics(self):
        (self.root / "broken").symlink_to("missing.txt")
        (self.root / "loop").symlink_to("loop")
        elsewhere = self.work / "Outside source"
        elsewhere.mkdir()
        (elsewhere / "outside payload.txt").write_bytes(b"outside")
        (self.root / "outside").symlink_to(elsewhere, target_is_directory=True)
        secret = self.root / "Restricted branch"
        secret.mkdir()
        (secret / "unseen.txt").write_bytes(b"inaccessible")
        secret.chmod(0)
        self.addCleanup(secret.chmod, 0o700)
        if os.access(secret, os.R_OK | os.X_OK):
            self.skipTest("Unprivileged directory enumeration could not be denied")
        args = ("--strict", "--view", "anomalies", "--anomaly", "broken_symbolic_links",
                "--anomaly", "link_loop", "--anomaly", "unavailable_link_target",
                "--anomaly", "directory_enumeration_failure", "--anomaly", "empty_directories",
                "--anomaly", "access_denied")
        data = self.result(*args, expected=3)
        findings = {(row["path"], row["anomaly"]): row for row in rows(data, "Search anomalies")}
        self.assertEqual(set(findings), {
            ("broken", "broken_symbolic_links"), ("loop", "link_loop"), ("outside", "unavailable_link_target"),
            ("Restricted branch", "directory_enumeration_failure"), ("Restricted branch", "access_denied"),
        })
        self.assertEqual(data["coverage"], "partial")
        self.assertEqual(findings[("Restricted branch", "access_denied")]["errno"], 13)
        self.assertEqual(findings[("outside", "unavailable_link_target")]["details"], "policy excluded")
        self.assertNotIn("outside payload", json.dumps(data))

    def test_read_only_file_metadata_never_opens_content(self):
        hook = self.work / "audit hook"
        hook.mkdir()
        log = self.work / "content attempt.txt"
        filename = "long content sentinel 例.md"
        source = self.root.joinpath(*(f"Deep level {i:02}" for i in range(10)))
        source.mkdir(parents=True)
        item = source / filename
        item.write_bytes(b"content should never be opened by Search")
        marker = self.work / "audit installed.txt"
        (hook / "sitecustomize.py").write_text(
            """import os
import sys

path = os.environ['SEARCH_AUDIT_BASENAME']
log = os.environ['SEARCH_AUDIT_LOG']
with open(os.environ['SEARCH_AUDIT_READY'], 'a', encoding='utf-8') as stream:
    stream.write('installed\\n')

def audit(event, args):
    if event == 'open' and isinstance(args[0], (bytes, str)) and os.path.basename(os.fsdecode(args[0])) == path:
        if not (args[2] & getattr(os, 'O_PATH', 0)):
            with open(log, 'a', encoding='utf-8') as stream:
                stream.write('source content opened\\n')
            raise RuntimeError('source content opened')

sys.addaudithook(audit)
""",
            encoding="utf-8",
        )
        self.env.update(PYTHONPATH=str(hook), SEARCH_AUDIT_BASENAME=filename, SEARCH_AUDIT_LOG=str(log),
                        SEARCH_AUDIT_READY=str(marker))
        before = item.stat()
        plain = self.result("--strict", "--name", "sentinel", "--min-depth", 10)
        self.assertEqual([row["path"] for row in rows(plain)], [item.relative_to(self.root).as_posix()])
        findings = self.result("--strict", "--anomaly", "zero_byte_files")
        self.assertEqual(rows(findings), [])
        self.assertFalse(log.exists())
        self.assertGreaterEqual(marker.read_text(encoding="utf-8").count("installed"), 4)
        after = item.stat()
        self.assertEqual((before.st_mtime_ns, before.st_size), (after.st_mtime_ns, after.st_size))

    def test_workspace_resource_limit_and_policy_controlled_cleanup(self):
        scratch = self.work / "Permitted local workspace"
        scratch.mkdir()
        (self.root / "one.csv").touch()
        refused = self.invoke(self.root, "--search-disk-directory", scratch, "--json", expected=2)
        self.assertIn("permission", refused.stderr.lower())
        self.assertFalse(list(scratch.iterdir()))
        allowed = self.result("--personal", "--search-disk-directory", scratch)
        self.assertEqual(allowed["metadata"]["counts"]["retained"], 2)
        self.assertFalse(list(scratch.iterdir()))
        self.invoke(self.root, "--personal", "--search-disk-directory", self.root, expected=2)

        for index in range(4300):
            (self.root / (f"entry-{index:04}-" + "abc" * 35 + ".csv")).touch()
        constrained = self.result("--strict", "--object-type", "files", "--workspace-bytes", 1 << 20,
                                  "--page-size", 3, expected=3)
        self.assertEqual(constrained["coverage"], "partial")
        self.assertTrue(constrained["metadata"]["counts"]["limited"])
        self.assertGreater(constrained["metadata"]["counts"]["omitted"], 0)
        self.assertEqual(len(rows(constrained)), 3)
        self.assertFalse(list(scratch.iterdir()))

    def test_cli_evidence_bundle_create_only_and_verify(self):
        (self.root / "Synthetic report canary.csv").write_bytes(b"abc")
        self.invoke(self.root, "--strict", "--pseudonymise", "--quiet", "--format", "evidence", "--output", self.output)
        bundles = list(self.output.iterdir())
        self.assertEqual(len(bundles), 1)
        manifest_path = bundles[0] / "manifest.json"
        self.assertEqual(self.invoke(manifest_path, command="verify").stdout.strip(), "Verified")
        summary = (bundles[0] / "summary.json").read_text(encoding="utf-8")
        self.assertNotIn("canary", summary)
        self.assertNotIn(str(self.root), summary)
        self.assertIn("Search overview", summary)

        target = self.output / "preexisting.json"
        target.write_bytes(b"keep existing bytes")
        failed = self.invoke(self.root, "--strict", "--pseudonymise", "--quiet", "--format", "json",
                             "--output", target, expected=4)
        self.assertIn("exists", failed.stderr)
        self.assertEqual(target.read_bytes(), b"keep existing bytes")

    def test_interactive_reprojection_preserves_the_observation_and_privacy(self):
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings
        from diranalyser_core.shell import Browser

        self.project_fixture()
        state = Browser(Policy.administration(), Settings(self.work))
        self.addCleanup(state.clear_search)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            state.execute(["search", str(self.root), "--quiet", "--pseudonymise", "--json", "--name", "main"])
        first = state.search_evidence[0]["result_id"]
        (self.root / "dir2/main.cpp").unlink()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            state.execute(["search-results", "--strict", "--json", "--page-size", "2"])
        strict = json.loads(out.getvalue())
        self.assertEqual(first, strict["metadata"]["result_id"])
        self.assertEqual(len(rows(strict)), 2)
        self.assertNotIn("main", out.getvalue())
        self.assertNotIn("dir2", out.getvalue())

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            state.execute(["search", str(self.work / "missing"), "--quiet"])
        self.assertEqual(state.search_evidence[0]["result_id"], first)
        self.assertIn("Retained Search observation", out.getvalue())

        shell = self.invoke(command="cli",
                            stdin=f'search "{self.root}" --quiet --strict --name main --json\nexit\n')
        self.assertIn('"match_count": 1', shell.stdout)

    @unittest.skipUnless(os.name == "posix", "SIGINT delivery to the real batch entry point needs POSIX")
    def test_batch_interrupt_returns_130_and_does_not_export(self):
        import select

        for index in range(600):
            (self.root / f"item-{index:04d}.csv").touch()
        target = self.output / "cancelled.json"
        process = subprocess.Popen(
            [sys.executable, "-B", str(self.launcher), "search", str(self.root), "--rate-limit", "30",
             "--json", "--config", str(self.config), "--output", str(target), "--format", "json"],
            cwd=self.work, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", start_new_session=True,
        )
        try:
            ready, _, _ = select.select([process.stderr], [], [], 10)
            self.assertTrue(ready, "Search did not report progress")
            progress = process.stderr.readline()
            self.assertIn("running", progress)
            process.send_signal(signal.SIGINT)
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 130, stdout + stderr)
            self.assertEqual(json.loads(stdout)["status"], "cancelled")
            self.assertFalse(target.exists())
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=10)

    @unittest.skipUnless(os.name == "posix", "SIGINT delivery to the real interactive shell needs POSIX")
    def test_interactive_interrupt_preserves_sealed_selection(self):
        import select

        (self.root / "retained.csv").touch()
        slow = self.work / "Slow synthetic source"
        slow.mkdir()
        for index in range(600):
            (slow / f"item-{index:04d}.csv").touch()
        process = subprocess.Popen(
            [sys.executable, "-B", str(self.launcher), "cli", "--config", str(self.config)],
            cwd=self.work, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.PIPE, encoding="utf-8", start_new_session=True,
        )
        try:
            process.stdin.write(f'search "{self.root}" --quiet --strict --object-type files --json\n')
            process.stdin.write(f'search "{slow}" --rate-limit 30\n')
            process.stdin.flush()
            ready, _, _ = select.select([process.stderr], [], [], 10)
            self.assertTrue(ready, "Second Search did not report progress")
            self.assertIn("running", process.stderr.readline())
            process.send_signal(signal.SIGINT)
            process.stdin.write("search-results --strict --json\nexit\n")
            process.stdin.flush()
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stdout + stderr)
            payloads = [json.loads(line[line.index('{"status"'):]) for line in stdout.splitlines()
                        if '{"status"' in line]
            self.assertEqual(len(payloads), 2)
            self.assertEqual(payloads[0]["metadata"]["result_id"], payloads[1]["metadata"]["result_id"])
            self.assertEqual([row["path"] for row in rows(payloads[1])], ["retained.csv"])
            self.assertIn("Retained Search observation", stdout)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=10)
