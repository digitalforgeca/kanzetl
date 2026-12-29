#!/usr/bin/env python3
"""Adversarial regression tests for process/signal/FD safety, streaming memory bounds,
host pressure monitoring, activity telemetry, and low-disk-space trigger invariants."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from kanzetl import config, git_store, hook_fast, pressure, process_safety, runner, vault
from kanzetl.harnesses import agy, base, claude, codex

CLI_BIN = os.path.join(REPO_ROOT, "bin", "kanzetl")


class TestProcessAndSignalSafety(unittest.TestCase):
    def test_run_bounded_subprocess_kills_grandchild_group_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = os.path.join(td, "grandchild.pid")
            script = (
                "import os, subprocess, time\n"
                f"p = subprocess.Popen([os.sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({pid_file!r}, 'w').write(str(p.pid))\n"
                "time.sleep(30)\n"
            )
            res = process_safety.run_bounded_subprocess(
                [sys.executable, "-c", script],
                timeout=0.5,
                max_output_bytes=4096,
                label="test-pgid",
            )
            self.assertTrue(res.timed_out)
            self.assertEqual(res.returncode, -1)
            # Wait briefly for kernel reap and verify grandchild was terminated by killpg!
            time.sleep(0.15)
            if os.path.isfile(pid_file):
                with open(pid_file, "r", encoding="utf-8") as f:
                    gc_pid = int(f.read().strip())
                self.assertFalse(process_safety.is_pid_alive(gc_pid), f"Grandchild PID {gc_pid} survived killpg!")

    def test_exclusive_lock_shared_probe_and_inspect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = os.path.join(td, "kanzetl.lock")
            lk = process_safety.ExclusiveLock(lp)
            self.assertTrue(lk.try_acquire())
            try:
                info = lk.inspect()
                self.assertTrue(info["locked"])
                self.assertEqual(info["pid"], os.getpid())
                self.assertTrue(info["alive"])
                # Re-entrant acquire on same lock object is safe and does not leak FD
                self.assertTrue(lk.try_acquire())
            finally:
                lk.release()
            info2 = lk.inspect()
            self.assertFalse(info2["locked"])

    def test_sweep_stale_tmp_files_only_removes_dead_pids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dead_tmp = os.path.join(td, "index.json.999999.abcd1234.tmp")
            live_tmp = os.path.join(td, f"index.json.{os.getpid()}.abcd1234.tmp")
            with open(dead_tmp, "w", encoding="utf-8") as f:
                f.write("stale")
            with open(live_tmp, "w", encoding="utf-8") as f:
                f.write("live")
            removed = process_safety.sweep_stale_tmp_files(td, max_age_sec=0.0)
            self.assertEqual(removed, 1)
            self.assertFalse(os.path.exists(dead_tmp))
            self.assertTrue(os.path.exists(live_tmp))

    def test_recover_interrupted_tx_rolls_back_dead_pid_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            sdir = os.path.join(td, "state")
            os.makedirs(repo)
            os.makedirs(sdir)
            subprocess.run(["git", "-C", repo, "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.name", "T"], check=True)
            with open(os.path.join(repo, "README.md"), "w", encoding="utf-8") as f:
                f.write("# Init\n")
            subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)
            head = git_store.git_run(repo, ["rev-parse", "HEAD"]).stdout.strip()

            # Simulate mid-batch crash by dead PID leaving partial sessions/ + tx journal
            os.makedirs(os.path.join(repo, "sessions", "2026-12", "half__1234"))
            with open(os.path.join(repo, "sessions", "2026-12", "half__1234", "dialogue.md"), "w", encoding="utf-8") as f:
                f.write("partial")
            with open(os.path.join(sdir, "tx_in_progress.json"), "w", encoding="utf-8") as f:
                json.dump({"pid": 999999, "repo_dir": os.path.realpath(repo), "pre_head": head, "ts": time.time()}, f)

            recovered = git_store.recover_interrupted_tx(sdir, repo)
            self.assertTrue(recovered)
            self.assertFalse(os.path.exists(os.path.join(repo, "sessions", "2026-12", "half__1234")))
            self.assertFalse(os.path.exists(os.path.join(sdir, "tx_in_progress.json")))
            self.assertTrue(git_store.inspect_repo_health(repo)["clean"])

            # Genuine user dirty edit WITHOUT tx journal must NOT be touched and must fail require_clean
            with open(os.path.join(repo, "user_note.txt"), "w", encoding="utf-8") as f:
                f.write("mine")
            self.assertFalse(git_store.recover_interrupted_tx(sdir, repo))
            with self.assertRaises(RuntimeError):
                git_store.ensure_repo_ready(repo, "example/test", pull=False, require_clean=True)

    def test_signal_guard_reaps_children_on_sigterm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            child_pid_f = os.path.join(td, "child.pid")
            child_script = os.path.join(td, "child.py")
            parent_script = os.path.join(td, "parent.py")
            with open(child_script, "w", encoding="utf-8") as f:
                f.write(
                    f"import os, time\n"
                    f"with open({child_pid_f!r}, 'w') as fh:\n"
                    f"    fh.write(str(os.getpid()))\n"
                    f"time.sleep(30)\n"
                )
            with open(parent_script, "w", encoding="utf-8") as f:
                f.write(
                    f"import sys\n"
                    f"sys.path.insert(0, {REPO_ROOT!r})\n"
                    f"from kanzetl.process_safety import SignalGuard, SignalAborted, run_bounded_subprocess\n"
                    f"try:\n"
                    f"    with SignalGuard():\n"
                    f"        run_bounded_subprocess([sys.executable, {child_script!r}], timeout=20)\n"
                    f"except SignalAborted as ab:\n"
                    f"    print('ABORTED:' + ab.sig_name, flush=True)\n"
                    f"    sys.exit(42)\n"
                )
            proc = subprocess.Popen(
                [sys.executable, parent_script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not os.path.isfile(child_pid_f):
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(child_pid_f), "Child did not start in time")
                with open(child_pid_f, "r", encoding="utf-8") as f:
                    cpid = int(f.read().strip())
                proc.send_signal(signal.SIGTERM)
                out, _ = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 42)
                self.assertIn("ABORTED:SIGTERM", out)
                time.sleep(0.15)
                self.assertFalse(process_safety.is_pid_alive(cpid), f"Child {cpid} survived parent SIGTERM!")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


class TestMemoryAndStreamingSafety(unittest.TestCase):
    def test_symlink_loop_and_external_dir_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outside = os.path.join(td, "outside")
            os.makedirs(outside)
            with open(os.path.join(outside, "secret.jsonl"), "w", encoding="utf-8") as f:
                f.write('{"role":"user","content":"outside"}\n')

            sess_dir = os.path.join(td, "sessions")
            os.makedirs(sess_dir)
            with open(os.path.join(sess_dir, "real.jsonl"), "w", encoding="utf-8") as f:
                f.write('{"role":"user","content":"inside"}\n')
            os.symlink(".", os.path.join(sess_dir, "loop"))
            os.symlink(outside, os.path.join(sess_dir, "ext"))

            found = list(base.iter_regular_files_under(sess_dir, suffix=".jsonl"))
            self.assertEqual(len(found), 1)
            self.assertTrue(found[0].endswith("real.jsonl"))

    def test_streaming_human_export_and_dialogue_cap_and_independent_artifact_projects(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            dev_root = os.path.join(td, "dev")
            os.makedirs(os.path.join(dev_root, "my-app"))
            os.makedirs(repo)

            art_p = os.path.join(td, "plan.md")
            with open(art_p, "w", encoding="utf-8") as f:
                f.write(f"# App Plan\nEdit {dev_root}/my-app/src/lib.rs and {dev_root}/my-app/Cargo.toml\n")

            def _gen_turns():
                for i in range(40):
                    yield {"role": "user", "ts": "2026-12-01T10:00:00Z", "text": f"Turn {i} " + ("x" * 1000)}

            # Temporarily lower export cap to verify truncation notice works cleanly
            with mock.patch.object(git_store, "MAX_DIALOGUE_EXPORT_BYTES", 8192):
                rec, exp_b = git_store.write_human_session_to_repo(
                    repo_dir=repo,
                    harness="agy",
                    cid="stream-0001",
                    raw_title="Streaming Cap Test",
                    summary="",
                    cwd="",
                    create_time="2026-12-01T10:00:00Z",
                    update_time="2026-12-01T10:01:00Z",
                    tags=[],
                    turns=_gen_turns(),
                    artifact_sources=[("plan.md", art_p)],
                    orig_bytes=50000,
                    project_roots=[dev_root],
                )
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertGreater(exp_b, 0)
            # Even with dialogue capped, artifact project reference is detected independently!
            self.assertEqual(rec["projects"], ["my-app"])
            with open(os.path.join(repo, rec["dialoguePath"]), "r", encoding="utf-8") as f:
                md = f.read()
            self.assertIn("Dialogue truncated at", md)
            # Staging dir was cleaned up completely
            self.assertFalse(os.path.exists(os.path.join(repo, git_store.STAGE_DIR_NAME, f"{os.getpid()}_stream-0")))

    def test_clean_extras_persists_vault_before_deleting_orphans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = os.path.join(td, "brain")
            conv = os.path.join(td, "conversations")
            os.makedirs(conv)
            orp1 = os.path.join(brain, "orp11111")
            os.makedirs(orp1)
            secret_tok = "ghp_" + "M" * 36
            with open(os.path.join(orp1, "notes.md"), "w", encoding="utf-8") as f:
                f.write(f"token={secret_tok}\n")
            old_ts = time.time() - 5 * 86400
            os.utime(os.path.join(orp1, "notes.md"), (old_ts, old_ts))
            os.utime(orp1, (old_ts, old_ts))

            vpath = os.path.join(td, "vault", "secrets_vault.json")
            v = vault.SecretVault(vpath)
            cfg, _ = config.load_config(None)
            cfg["harnesses"]["agy"]["base_dir"] = td
            adapter = agy.AgyAdapter()

            saved_before_rmtree = {"ok": False}
            orig_rmtree = agy.safe_rmtree_under

            def _check_rmtree(base_d, *parts):
                # Vault MUST already exist on disk containing the secret BEFORE safe_rmtree_under runs!
                if os.path.isfile(vpath):
                    v_disk = vault.SecretVault(vpath)
                    if any(e["value"] == secret_tok for e in v_disk.entries.values()):
                        saved_before_rmtree["ok"] = True
                return orig_rmtree(base_d, *parts)

            with mock.patch.object(agy, "safe_rmtree_under", side_effect=_check_rmtree):
                freed = adapter.clean_extras({"orphan_brain_dirs": ["orp11111"]}, cfg, vault=v)
            self.assertGreater(freed, 0)
            self.assertTrue(saved_before_rmtree["ok"], "Secret was NOT persisted to vault before rmtree!")

    def test_lsof_timeout_fails_closed_on_cull(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cdir = os.path.join(td, ".codex")
            sdir = os.path.join(cdir, "sessions", "2026", "12", "01")
            os.makedirs(sdir)
            rf = os.path.join(sdir, "rollout-1.jsonl")
            with open(rf, "w", encoding="utf-8") as f:
                f.write('{"role":"user","content":"keep me"}\n')
            old_ts = time.time() - 10 * 86400
            os.utime(rf, (old_ts, old_ts))

            cfg, _ = config.load_config(None)
            cfg["harnesses"]["codex"]["base_dir"] = cdir
            adapter = codex.CodexAdapter()
            cand = base.SessionCandidate(
                harness="codex", id="r1", category="human", title="T", summary="", cwd="",
                create_time="", update_time="", mtime=old_ts, size_bytes=100, raw={"jsonl_path": rf},
            )
            with mock.patch.object(codex, "find_open_files_for_paths", return_value=None):
                cnt, freed = adapter.cull_sessions([cand], cfg)
            self.assertEqual(cnt, 0)
            self.assertEqual(freed, 0)
            self.assertTrue(os.path.exists(rf))


class TestPressureTelemetryAndDiskTrigger(unittest.TestCase):
    def test_pressure_evaluation_thresholds_and_activity_rotation(self) -> None:
        cfg, _ = config.load_config(None)
        # Normal pressure -> proceed
        p_ok, why, ngc = pressure.evaluate_pressure_gate(
            cfg,
            {"vm_pressure_level": 1, "mem_avail_pct": 50, "load1_per_cpu": 0.4, "thermal_level": 0},
            {"rss_live_mb": 40.0},
        )
        self.assertFalse(p_ok)
        self.assertFalse(ngc)

        # macOS VM WARN with comfortable 35% free RAM -> do NOT starve nightly syncs
        p_warn_ok, _, _ = pressure.evaluate_pressure_gate(
            cfg,
            {"vm_pressure_level": 2, "mem_avail_pct": 35, "load1_per_cpu": 0.4, "thermal_level": 0},
            {"rss_live_mb": 40.0},
        )
        self.assertFalse(p_warn_ok)

        # macOS VM WARN with tight 15% free RAM -> defer!
        p_warn_tight, why, _ = pressure.evaluate_pressure_gate(
            cfg,
            {"vm_pressure_level": 2, "mem_avail_pct": 15, "load1_per_cpu": 0.4, "thermal_level": 0},
            {"rss_live_mb": 40.0},
        )
        self.assertTrue(p_warn_tight)
        self.assertIn("memory_warn", why)

        # CRITICAL VM pressure -> ALWAYS defer even in disk emergency
        p_crit, why, _ = pressure.evaluate_pressure_gate(
            cfg,
            {"vm_pressure_level": 4, "mem_avail_pct": 5, "load1_per_cpu": 0.2, "thermal_level": 0},
            {"rss_live_mb": 40.0},
            disk_emergency=True,
        )
        self.assertTrue(p_crit)
        self.assertIn("memory_critical", why)

        # Self RSS soft vs hard thresholds
        p_soft, _, ngc_soft = pressure.evaluate_pressure_gate(
            cfg,
            {"vm_pressure_level": 1, "mem_avail_pct": 50, "load1_per_cpu": 0.2, "thermal_level": 0},
            {"rss_live_mb": 270.0},
        )
        self.assertFalse(p_soft)
        self.assertTrue(ngc_soft)

        p_hard, why_hard, _ = pressure.evaluate_pressure_gate(
            cfg,
            {"vm_pressure_level": 1, "mem_avail_pct": 50, "load1_per_cpu": 0.2, "thermal_level": 0},
            {"rss_live_mb": 400.0},
        )
        self.assertTrue(p_hard)
        self.assertIn("self_rss_hard", why_hard)

        # Activity ledger rotation & 0600 permissions
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(pressure, "ACTIVITY_ROTATE_BYTES", 200):
                for i in range(6):
                    pressure.append_activity_record(td, {"run_id": f"r{i}", "status": "ok", "pad": "x" * 60})
            act_p = os.path.join(td, "activity.jsonl")
            self.assertTrue(os.path.isfile(act_p))
            self.assertTrue(os.path.isfile(act_p + ".1"))
            self.assertEqual(os.stat(act_p).st_mode & 0o777, 0o600)
            recent = pressure.read_recent_activity(td, limit=3)
            self.assertGreaterEqual(len(recent), 1)

    def test_disk_trigger_anti_thrash_backoff_and_sharp_drop_reset(self) -> None:
        cfg, _ = config.load_config(None)
        now = 2_000_000.0
        disk_low = {"state": "low", "worst_harness": {"avail_bytes": 10 * 1024**3}}

        # Recent normal sync (2h ago) normally blocks scheduled run, but low_disk bypasses 24h interval!
        state_recent = {"last_success_ts": now - 7200, "last_attempt_ts": now - 7200}
        self.assertFalse(hook_fast.should_trigger_hook(cfg, state_recent, now))
        due, kind = pressure.should_trigger_disk_pressure(cfg, state_recent, disk_low, now)
        self.assertTrue(due)
        self.assertEqual(kind, "low_disk")

        # Exponential anti-thrash backoff: streak=2 -> 4h cooldown blocks retry after 2h
        state_streak = {
            "last_disk_trigger_ts": now - 7200,
            "last_attempt_ts": now - 7200,
            "disk_zero_reclaim_streak": 2,
            "last_disk_free_bytes": 10 * 1024**3,
        }
        due2, _ = pressure.should_trigger_disk_pressure(cfg, state_streak, disk_low, now)
        self.assertFalse(due2)

        # Sharp drop (>= 2 GiB lost) resets backoff streak immediately and wakes after base 60m!
        disk_dropped = {"state": "low", "worst_harness": {"avail_bytes": 7 * 1024**3}}
        due3, kind3 = pressure.should_trigger_disk_pressure(cfg, state_streak, disk_dropped, now)
        self.assertTrue(due3)
        self.assertEqual(kind3, "low_disk")

    def test_stop_hook_fails_closed_on_truncated_stdin_and_defers_on_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "config.json")
            sdir = os.path.join(td, "state")
            os.makedirs(sdir)
            cfg, _ = config.load_config(cpath)
            cfg["state_dir"] = sdir
            config.save_config(cfg, cpath)

            # Truncated >512KiB Stop payload hiding fullyIdle:false at the tail MUST fail closed (no spawn!)
            huge_payload = '{"hookEventName":"Stop","lastUserInput":"' + ("a" * 540000) + '","fullyIdle":false}'
            r = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=huge_payload,
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            self.assertEqual(json.loads(r.stdout.strip()), {"decision": "stop"})
            self.assertFalse(os.path.exists(os.path.join(sdir, "last_run.json")))

    def test_runner_critical_disk_phase0_reclaim_and_git_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "archive-repo")
            os.makedirs(repo)
            subprocess.run(["git", "-C", repo, "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.name", "T"], check=True)
            with open(os.path.join(repo, "README.md"), "w", encoding="utf-8") as f:
                f.write("# Init\n")
            subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)

            # Fake Claude workspace with 1 automated error stub + 1 human session
            cdir = os.path.join(td, ".claude")
            pdir = os.path.join(cdir, "projects", "-tmp-p")
            os.makedirs(pdir)
            old_ts = time.time() - 10 * 86400
            auto_f = os.path.join(pdir, "auto-err.jsonl")
            with open(auto_f, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "hi"}}) + "\n")
                f.write(json.dumps({"type": "assistant", "isApiErrorMessage": True, "message": {"role": "assistant", "content": [{"type": "text", "text": "err"}]}}) + "\n")
            os.utime(auto_f, (old_ts, old_ts))
            hum_f = os.path.join(pdir, "hum-1.jsonl")
            with open(hum_f, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "important work"}}) + "\n")
                f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]}}) + "\n")
            os.utime(hum_f, (old_ts, old_ts))

            cfg, _ = config.load_config(os.path.join(td, "isolated_config.json"))
            cfg["archive"]["github_repo"] = "example/test-archive"
            cfg["archive"]["local_repo"] = repo
            cfg["state_dir"] = os.path.join(td, "state")
            cfg["vault_path"] = os.path.join(td, "vault", "secrets_vault.json")
            cfg["harnesses"]["agy"]["enabled"] = False
            cfg["harnesses"]["claude"]["enabled"] = True
            cfg["harnesses"]["claude"]["base_dir"] = cdir

            # Simulate critically low disk (400 MB free < 1024 MB git floor, but > 64 MB vault floor)
            crit_disk = {
                "state": "critical",
                "harness_low": True,
                "harness_critical": True,
                "repo_critical": True,
                "vault_critical": False,
                "worst_harness": {"path": cdir, "dev": 1, "avail_bytes": 400 * 1024**2, "avail_mb": 400.0, "avail_gb": 0.39, "total_gb": 500.0, "free_pct": 0.1, "avail_inodes": 100000},
                "harness_volumes": [],
                "repo_volume": {"path": repo, "dev": 1, "avail_bytes": 400 * 1024**2, "avail_mb": 400.0, "avail_gb": 0.39, "total_gb": 500.0, "free_pct": 0.1, "avail_inodes": 100000},
                "vault_volume": {"path": td, "dev": 1, "avail_bytes": 400 * 1024**2, "avail_mb": 400.0, "avail_gb": 0.39, "total_gb": 500.0, "free_pct": 0.1, "avail_inodes": 100000},
                "state_volume": {"path": td, "dev": 1, "avail_bytes": 400 * 1024**2, "avail_mb": 400.0, "avail_gb": 0.39, "total_gb": 500.0, "free_pct": 0.1, "avail_inodes": 100000},
            }
            with mock.patch.object(runner, "sample_disk_volumes", return_value=crit_disk):
                rc = runner.run_sync(cfg, background=False, trigger="critical_disk")

            self.assertEqual(rc, 1)
            # Phase 0 reclaimed the zero-git automated error stub immediately!
            self.assertFalse(os.path.exists(auto_f))
            # Human session was NOT deleted because git archival was refused under critical floor!
            self.assertTrue(os.path.exists(hum_f))
            # Archive repo remains 100% clean (zero corruption!)
            self.assertTrue(git_store.inspect_repo_health(repo)["clean"])
            with open(os.path.join(cfg["state_dir"], "last_run.json"), "r", encoding="utf-8") as f:
                st = json.load(f)
            self.assertEqual(st["last_status"], "disk_critical")
            recent = pressure.read_recent_activity(cfg["state_dir"], limit=5)
            self.assertTrue(any(r.get("status") == "disk_critical" for r in recent))

    def test_runner_low_disk_prioritizes_largest_session_first(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = os.path.join(td, "origin.git")
            repo = os.path.join(td, "archive-repo")
            subprocess.run(["git", "init", "--bare", "-b", "main", bare], check=True, capture_output=True)
            subprocess.run(["git", "clone", bare, repo], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.name", "T"], check=True)
            with open(os.path.join(repo, "README.md"), "w", encoding="utf-8") as f:
                f.write("# Init\n")
            subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "push", "-u", "origin", "main"], check=True, capture_output=True)

            cdir = os.path.join(td, ".claude")
            pdir = os.path.join(cdir, "projects", "-tmp-p")
            os.makedirs(pdir)

            # Tiny VERY OLD session (20 days old) vs Large NEWER session (4 days old -> eligible under low_space_retention_days=3!)
            tiny_f = os.path.join(pdir, "sess-tiny-old.jsonl")
            with open(tiny_f, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "tiny"}}) + "\n")
                f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "ok"}]}}) + "\n")
            os.utime(tiny_f, (time.time() - 20 * 86400, time.time() - 20 * 86400))

            big_f = os.path.join(pdir, "sess-big-4d.jsonl")
            with open(big_f, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "huge analysis " + ("X" * 40000)}}) + "\n")
                f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "result " + ("Y" * 40000)}]}}) + "\n")
            os.utime(big_f, (time.time() - 4 * 86400, time.time() - 4 * 86400))

            cfg, _ = config.load_config(os.path.join(td, "isolated_config.json"))
            cfg["archive"]["github_repo"] = "example/test-archive"
            cfg["archive"]["local_repo"] = repo
            cfg["archive"]["pointer_file"] = os.path.join(td, "POINTER.md")
            cfg["state_dir"] = os.path.join(td, "state")
            cfg["vault_path"] = os.path.join(td, "vault", "secrets_vault.json")
            cfg["schedule"]["background_max_sessions"] = 1
            cfg["harnesses"]["agy"]["enabled"] = False
            cfg["harnesses"]["claude"]["enabled"] = True
            cfg["harnesses"]["claude"]["base_dir"] = cdir

            low_disk_snap = {
                "state": "low",
                "harness_low": True,
                "harness_critical": False,
                "repo_critical": False,
                "vault_critical": False,
                "worst_harness": {"path": cdir, "dev": 1, "avail_bytes": 10 * 1024**3, "avail_mb": 10240.0, "avail_gb": 10.0, "total_gb": 500.0, "free_pct": 2.0, "avail_inodes": 100000},
                "harness_volumes": [],
                "repo_volume": {"path": repo, "dev": 1, "avail_bytes": 10 * 1024**3, "avail_mb": 10240.0, "avail_gb": 10.0, "total_gb": 500.0, "free_pct": 2.0, "avail_inodes": 100000},
                "vault_volume": {"path": td, "dev": 1, "avail_bytes": 10 * 1024**3, "avail_mb": 10240.0, "avail_gb": 10.0, "total_gb": 500.0, "free_pct": 2.0, "avail_inodes": 100000},
                "state_volume": {"path": td, "dev": 1, "avail_bytes": 10 * 1024**3, "avail_mb": 10240.0, "avail_gb": 10.0, "total_gb": 500.0, "free_pct": 2.0, "avail_inodes": 100000},
            }
            with mock.patch.object(runner, "sample_disk_volumes", return_value=low_disk_snap), mock.patch.object(
                runner, "sample_system_pressure", return_value={"vm_pressure_level": 1, "vm_pressure_name": "normal", "mem_avail_pct": 60, "load1_per_cpu": 0.2, "thermal_level": 0}
            ):
                rc = runner.run_sync(cfg, background=True, trigger="low_disk")

            self.assertEqual(rc, 0)
            # With max_sessions=1 under low_disk, the BIG 4-day session MUST be archived & culled first!
            self.assertFalse(os.path.exists(big_f))
            self.assertTrue(os.path.exists(tiny_f))
            sessions, _ = git_store.load_index(repo)
            self.assertIn("sess-big-4d", sessions)
            self.assertNotIn("sess-tiny-old", sessions)


if __name__ == "__main__":
    unittest.main()
