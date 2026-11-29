"""Synthetic only: policy, recursive accounting, calendar/reduction, and lifecycle."""

import json
import multiprocessing as mp
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest, cutoff
from diranalyser_core.policy import Policy, check_output, load_policy
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings
from diranalyser_core.supervisor import ScanJob, run


class Generated:
    """Lazy fixed-shape metadata source. No filenames or tuples accumulated."""

    def __init__(self, files=1, directories=0, recent=False, block=0):
        self.files, self.directories, self.recent, self.block = files, directories, recent, block
        self.dstat = SimpleNamespace(st_mode=stat.S_IFDIR, st_mtime_ns=1, st_dev=1)
        self.fstat = SimpleNamespace(st_mode=stat.S_IFREG, st_size=7, st_mtime_ns=1, st_dev=1)

    def root_stat(self, root):
        if self.block:
            time.sleep(self.block)
        return SimpleNamespace(
            **{**vars(self.dstat), "st_mtime_ns": 1710000000000000000 if self.recent else 1}
        )

    def volume(self, root):
        return None

    def open(self, frame, absolute, parent, name, st):
        if frame.depth == 0 and self.directories:
            return (SimpleNamespace(name=f"d{i}", info=self.dstat) for i in range(self.directories))
        return (SimpleNamespace(name=f"f{i}", info=self.fstat) for i in range(self.files))

    def metadata(self, entry):
        return entry.info

    def close(self, frame):
        if frame.iterator is not None:
            frame.iterator.close()


class Blocked(Generated):
    def __init__(self, entered):
        super().__init__()
        self.entered = entered

    def root_stat(self, root):
        self.entered.set()
        time.sleep(30)
        return super().root_stat(root)


class Crashed(Generated):
    def root_stat(self, root):
        os._exit(19)


class UnsupportedAttributes(Generated):
    def open(self, frame, absolute, parent, name, st):
        def obj(name, info):
            return SimpleNamespace(name=name, info=SimpleNamespace(**{**vars(self.fstat), **info}))

        return iter(
            [
                obj("provider-placeholder", dict(st_file_attributes=0x40000)),
                obj("normal", dict(st_dev=0)),
                obj("missing-time", dict(st_mtime_ns=None)),
            ]
        )

    def close(self, frame):
        pass


def wait(job, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if job.poll() is not None:
            return job.poll()
        time.sleep(0.01)
    raise AssertionError("Job timed out")


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="diranalyser-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "source"
        self.root.mkdir()

    def req(self, **kwargs):
        return ScanRequest(str(self.root), **kwargs)

    def test_counts_timestamp_largest(self):
        d = self.root / "branch"
        d.mkdir()
        (d / "empty").mkdir()
        (d / "f").write_bytes(b"12")
        (self.root / "direct").write_bytes(b"1234")
        res = run(self.req(largest_files=1))
        self.assertEqual(res["status"], "completed")
        summary = res["summary"]
        self.assertEqual(
            (summary["direct_bytes"], summary["logical_bytes"], summary["files"], summary["directories"]),
            (4, 6, 2, 2),
        )
        self.assertEqual(res["largest_files"][0]["path"], "direct")
        self.assertEqual(res["counters"]["metadata_calls"], 4)
        self.assertIsNotNone(summary["newest_file_mtime_ns"])
        self.assertTrue(next(n for n in res["nodes"] if n["path"] == "branch/empty")["confirmed_empty"])

    def test_sticky_partial_resource_limit(self):
        (self.root / "deep").mkdir()
        (self.root / "deep" / "lost").write_text("synthetic")
        res = scan(self.req(max_frames=1, inactive="2025-01-01"))
        self.assertEqual(res["reasons"]["RESOURCE_LIMIT"], 1)
        self.assertEqual(res["summary"]["coverage"], "partial")
        self.assertEqual(res["candidate_count"], 0)

    def test_wide_and_calendar(self):
        ref = datetime(2024, 2, 29, tzinfo=timezone.utc)
        self.assertEqual(cutoff("1y", ref).isoformat(), "2023-02-28T00:00:00+00:00")
        res = scan(
            self.req(inactive="2020-01-01", max_nodes=5, candidate_limit=3),
            fs=Generated(directories=10000, recent=True),
        )
        self.assertEqual(res["coverage"], "complete")
        self.assertEqual(
            (res["candidate_count"], res["candidate_bytes"], len(res["candidates"])), (10000, 70000, 3)
        )
        self.assertEqual(res["detail"]["first_level_omitted"], 9996)
        self.assertEqual(res["detail"]["candidates_omitted"], 9997)
        collapsed = scan(
            self.req(inactive="2020-01-01", candidate_limit=3, max_nodes=10),
            fs=Generated(directories=10000),
        )
        self.assertEqual(
            (
                collapsed["candidate_count"],
                collapsed["candidate_bytes"],
                collapsed["candidates"][0]["path"],
            ),
            (1, 70000, "."),
        )

    def test_inactivity_zero_and_equality(self):
        f = self.root / "zero"
        f.touch()
        os.utime(f, ns=(0, 0))
        os.utime(self.root, ns=(0, 0))
        self.assertEqual(scan(self.req(inactive="1970-01-01"))["candidate_count"], 0)
        res = scan(self.req(inactive="1970-01-02"))
        self.assertEqual(res["candidate_count"], 1)
        self.assertFalse(res["summary"]["confirmed_empty"])
        tomorrow = self.req(departure="2099-01-01")
        self.assertFalse(scan(tomorrow)["criteria"]["eligible"])

    @unittest.skipUnless(os.name == "posix", "requires POSIX symlink permission")
    def test_links_exclusions_and_alias_output(self):
        (self.root / "outside").symlink_to(self.base, target_is_directory=True)
        res = scan(self.req())
        self.assertEqual(res["exclusions"]["LINK"], 1)
        self.assertFalse(res["summary"]["confirmed_empty"])
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            check_output(alias / "report.json", [self.root])
        with self.assertRaises(ValueError):
            check_output(self.root / "outside", [self.root])

    def test_policy_validation(self):
        path = self.base / "required"
        with patch.dict(os.environ, DIRANALYSER_POLICY=str(path)):
            with self.assertRaises(ValueError):
                load_policy(personal=True)
            path.write_text('{"schema_version": 1, "inventory": false}')
            policy = load_policy(personal=True)
            self.assertFalse(policy.inventory)
            with self.assertRaises(ValueError):
                self.req(policy=policy, sink={"listing": "private-canary"})
            path.write_text('{"schema_version":1,"inventory":"false"}')
            with self.assertRaises(ValueError):
                load_policy()

    def test_settings(self):
        first, second = Settings(self.base), Settings(self.base)
        first.values["aggregation_depth"] = 7
        first.close()
        second.close()
        target = first.target
        self.assertEqual(json.loads(target.read_bytes())["aggregation_depth"], 7)
        a, b = Settings(self.base), Settings(self.base)
        a.values["aggregation_depth"] = 4
        a.save(overwrite=True)
        with self.assertRaises(ValueError):
            b.save(overwrite=True)
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["diranalyser.json", "source"])
        a.values["identity"] = {"path": "canary"}
        with self.assertRaises(ValueError):
            a.save(overwrite=True)
        self.assertNotIn("canary", target.read_text())
        self.assertIsNotNone(Settings(self.root).close(roots=[self.root]))
        alt = self.root / "alt.json"
        alt.write_text('{"schema_version":1}')
        Settings(self.root, alt).close()
        self.assertFalse((self.root / "diranalyser.json").exists())
        first, second = Settings(self.root), Settings(self.root)
        self.assertIsNone(second.close())
        created = second.target.read_bytes()
        self.assertIsNone(first.close(roots=[self.root]))
        self.assertEqual(second.target.read_bytes(), created)

    def test_branch_replacement_stale_and_generation(self):
        d = self.root / "d"
        d.mkdir()
        (d / "child").mkdir()
        (d / "child" / "f").write_bytes(b"aa")
        req = self.req(aggregation_depth=1)
        session = Session(req)
        base = scan(req)
        self.assertTrue(session.integrate(base))
        self.assertIsNone(session.children("d"))
        old = session.request_for("d")
        current = session.request_for("d")
        (d / "child" / "f").write_bytes(b"b")
        self.assertFalse(session.integrate(scan(old)))
        self.assertTrue(session.integrate(scan(current)))
        self.assertEqual(session.node("d")["logical_bytes"], 1)
        self.assertEqual(session.children("d")[0]["path"], "d/child")
        self.assertTrue(session.node(".")["stale"])
        self.assertTrue(session.node(".")["mixed_counts"])
        self.assertEqual(session.node(".")["logical_bytes"], 1)
        self.assertIn("stale", session.report_result(".")["freshness"])
        self.assertEqual(base["summary"]["logical_bytes"], 2)
        self.assertFalse(session.integrate(scan(old)))

    def test_blocked_worker_cancel_and_reuse(self):
        entered = mp.get_context("spawn").Event()
        job = ScanJob(self.req(), fs=Blocked(entered), cancel_grace=0.1).start()
        self.assertTrue(entered.wait(10))
        self.assertEqual(job.pause(), "pause_requested")
        start = time.monotonic()
        job.cancel()
        self.assertLess(time.monotonic() - start, 0.25)
        with self.assertRaises(ValueError):
            ScanJob(self.req()).start()
        self.assertEqual(wait(job)["status"], "cancelled")
        self.assertEqual(run(self.req())["status"], "completed")

    def test_pause_then_resume(self):
        job = ScanJob(self.req(rate_limit=100), fs=Generated(files=50)).start()
        job.pause()
        end = time.monotonic() + 10
        while time.monotonic() < end and job.state != "paused":
            time.sleep(0.01)
        self.assertEqual(job.state, "paused")
        job.resume()
        self.assertEqual(wait(job)["summary"]["files"], 50)
        self.assertEqual(job.cancel(), "completed")

    def test_unexpected_exit_never_seals(self):
        result = wait(ScanJob(self.req(), fs=Crashed()).start())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["coverage"], "unknown")
        self.assertEqual(run(self.req())["status"], "completed")

    def test_directory_distribution_and_timestamp_provenance(self):
        d = self.root / "branch"
        d.mkdir()
        f = d / "a"
        f.write_text("data")
        os.utime(f, ns=(0, 0))
        result = scan(self.req(profile="detailed", inactive="1970-01-02"))
        summary = result["summary"]
        hist = result["histogram"]
        self.assertEqual(hist["monthly"], {"1970-01": [1, 4]})
        self.assertEqual(hist["yearly"], {"1970": [1, 4]})
        self.assertEqual(summary["files_before_cutoff"], 1)
        self.assertEqual(summary["bytes_before_cutoff"], 4)
        self.assertEqual(summary["age_oldest_first"][0], [1, 4])
        self.assertEqual(summary["age_oldest_first"], result["nodes"][1]["age_oldest_first"])
        st = f.stat()
        if hasattr(st, "st_blocks"):
            self.assertEqual(summary["allocated_bytes"], st.st_blocks * 512)
        self.assertIn("ctime", result["timestamp_provenance"]["birth"])
        quick = scan(self.req())
        self.assertIsNone(quick["histogram"])
        self.assertIsNone(quick["summary"]["files_before_cutoff"])

    def test_placeholder_and_missing_timestamp(self):
        result = scan(self.req(inactive="2020-01-01"), fs=UnsupportedAttributes())
        self.assertEqual(result["exclusions"]["PLACEHOLDER"], 1)
        self.assertEqual(result["summary"]["files"], 2)
        self.assertEqual(result["summary"]["missing_file_mtimes"], 1)
        self.assertIsNone(result["summary"]["allocated_bytes"])
        self.assertEqual(result["summary"]["files_without_allocation"], 2)
        self.assertEqual(result["candidate_count"], 0)
        self.assertEqual(result["histogram"]["monthly"]["unknown_or_future"], [1, 7])

    @unittest.skipUnless(os.name == "posix", "requires POSIX symlink support")
    def test_read_only_source_and_anchored_replacement(self):
        from diranalyser_core.engine import NativeFS

        secret = self.base / "elsewhere"
        secret.mkdir()
        (secret / "out-of-scope").write_text("never count")
        d = self.root / "watched"
        d.mkdir()

        class Swapped(NativeFS):
            def open(adapter, frame, absolute, parent, name, st):
                if frame.rel == "watched":
                    d.rename(self.root / "renamed")
                    d.symlink_to(secret, target_is_directory=True)
                return super().open(frame, absolute, parent, name, st)

        res = scan(self.req(), fs=Swapped())
        self.assertEqual(res["coverage"], "partial")
        self.assertEqual(res["summary"]["files"], 0)
        self.assertGreater(sum(res["reasons"].values()), 0)

    def test_deployment_forbids_transient_top_files(self):
        with self.assertRaisesRegex(ValueError, "Individual file findings"):
            self.req(largest_files=1, policy=Policy(file_findings=False))
        self.assertEqual(scan(self.req(policy=Policy(file_findings=False)))["largest_files"], [])

    def test_program_within_source_and_clean_interactive_shutdown(self):
        project = Path(__file__).resolve().parents[1]
        program = self.root / "program Ω spaces"
        program.mkdir()
        shutil.copyfile(project / "diranalyser.py", program / "diranalyser.py")
        (program / "diranalyser_core").mkdir()
        for source in (project / "diranalyser_core").glob("*.py"):
            shutil.copyfile(source, program / "diranalyser_core" / source.name)
        isolated = self.base / "isolated"
        isolated.mkdir()
        env = dict(
            os.environ,
            HOME=str(isolated),
            XDG_CACHE_HOME=str(isolated / "cache"),
            MPLCONFIGDIR=str(isolated / "mpl"),
            PYTHONNOUSERSITE="1",
        )
        for key in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX", "PYTHONPATH", "DIRANALYSER_POLICY"):
            env.pop(key, None)

        def observed():
            return {
                str(p.relative_to(self.root)): (
                    p.stat().st_mode,
                    p.stat().st_mtime_ns,
                    p.read_bytes() if p.is_file() else None,
                )
                for p in self.root.rglob("*")
            }

        before = observed()
        for args, stdin in (
            (["scan", str(self.root), "--quiet"], None),
            (["cli", str(self.root)], "exit\n"),
        ):
            proc = subprocess.run(
                [sys.executable, str(program / "diranalyser.py"), *args],
                cwd=isolated,
                env=env,
                input=stdin,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(before, observed())
        self.assertEqual(list(isolated.iterdir()), [])
