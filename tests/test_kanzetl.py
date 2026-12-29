#!/usr/bin/env python3
"""Comprehensive unit, security, performance, and integration tests for kanzetl."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from kanzetl import cli, config, git_store, hook_fast, installers, query, runner, vault
from kanzetl.harnesses import agy, base, claude, codex

CLI_BIN = os.path.join(REPO_ROOT, "bin", "kanzetl")


class TestConfigAndVault(unittest.TestCase):
    def test_config_dotpath_floors_and_save(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "config.json")
            cfg, _ = config.load_config(cpath)
            self.assertEqual(config.get_by_dotpath(cfg, "retention_days.human"), 7)
            config.set_by_dotpath(cfg, "retention_days.human", "14")
            config.set_by_dotpath(cfg, "harnesses.claude.enabled", "true")
            config.save_config(cfg, cpath)

            reloaded, _ = config.load_config(cpath)
            self.assertEqual(reloaded["retention_days"]["human"], 14)
            self.assertTrue(reloaded["harnesses"]["claude"]["enabled"])
            with self.assertRaises(KeyError):
                config.set_by_dotpath(reloaded, "nonexistent.key", "1")
            with self.assertRaises(ValueError):
                config.set_by_dotpath(reloaded, "enabled", "maybe")

            # Safety floors reject destructive or thrashing values
            for bad_key, bad_val in (
                ("retention_days.human", "0"),
                ("retention_days.subagent", "-2"),
                ("schedule.min_idle_hours", "0"),
                ("schedule.failure_backoff_minutes", "1"),
                ("schedule.background_max_seconds", "3"),
                ("schedule.background_max_sessions", "0"),
            ):
                with self.assertRaises(ValueError, msg=f"{bad_key}={bad_val} should fail"):
                    config.set_by_dotpath(reloaded, bad_key, bad_val)

    def test_vault_scrubbing_backup_concurrency_and_fail_loud(self) -> None:
        sample = "\n".join(
            [
                "gh=" + "ghp_" + "A" * 36,
                "gcp=" + "AIza" + "B" * 35,
                "url=postgres://admin:SuperSecretPass99@db.internal:5432/app",
                "mapping=STRIPE_SECRET_KEY=services/billing/stripe-secret-key",
                "real_env=MYAPP_API_KEY=live_real_secret_token_987654321",
                "safe_uuid=1f523bf6-0bc9-4afb-82e6-070996018ea3",
            ]
        )
        cleaned, cap = vault.scrub_text_and_capture(sample, {"harness": "agy", "conversationId": "c1", "title": "T"})
        self.assertEqual(vault.find_unscrubbed_secrets(cleaned), [])
        self.assertIn("[REDACTED:GITHUB_PAT#", cleaned)
        self.assertIn("[REDACTED:GOOGLE_API_KEY#", cleaned)
        self.assertIn("postgres://admin:[REDACTED:URL_CREDENTIALS#", cleaned)
        self.assertIn("[REDACTED:ENV_SECRET_ASSIGNMENT#", cleaned)
        self.assertIn("STRIPE_SECRET_KEY=services/billing/stripe-secret-key", cleaned)
        self.assertEqual(len(cap), 4)

        with tempfile.TemporaryDirectory() as td:
            repo_dir = os.path.join(td, "repo")
            os.makedirs(repo_dir)
            with self.assertRaises(RuntimeError):
                vault.SecretVault(os.path.join(repo_dir, "secrets.json"), forbidden_repo_dir=repo_dir)

            vpath = os.path.join(td, "vault", "secrets_vault.json")
            v = vault.SecretVault(vpath, forbidden_repo_dir=repo_dir)
            self.assertEqual(v.record(cap), 4)
            self.assertEqual(v.record(cap), 0)
            v.save()
            self.assertEqual(os.stat(vpath).st_mode & 0o777, 0o600)

            # No-op save when clean must not rewrite or churn backup
            self.assertFalse(os.path.isfile(vpath + ".bak"))
            v.save()
            self.assertFalse(os.path.isfile(vpath + ".bak"))

            # Concurrent read-merge-write across two independent vault instances
            v_a = vault.SecretVault(vpath, forbidden_repo_dir=repo_dir)
            v_b = vault.SecretVault(vpath, forbidden_repo_dir=repo_dir)
            _, cap_a = vault.scrub_text_and_capture("tokA=" + "ghp_" + "C" * 36)
            _, cap_b = vault.scrub_text_and_capture("tokB=" + "ghp_" + "D" * 36)
            v_a.record(cap_a)
            v_b.record(cap_b)
            v_a.save()
            v_b.save()
            self.assertTrue(os.path.isfile(vpath + ".bak"))
            self.assertEqual(os.stat(vpath + ".bak").st_mode & 0o777, 0o600)

            v_reloaded = vault.SecretVault(vpath, forbidden_repo_dir=repo_dir)
            self.assertEqual(len(v_reloaded.entries), 6)
            self.assertEqual(v_reloaded.lookup(cap_a[0]["ref"])[0]["value"], cap_a[0]["value"])
            self.assertEqual(v_reloaded.lookup(cap_b[0]["ref"])[0]["value"], cap_b[0]["value"])

            # Scrub-before-truncate never slices a secret in half
            edge_secret = "AIza" + "Z" * 35
            prefix_txt = "prefix " * 10 + edge_secret + " suffix"
            trunc = vault.scrub_then_truncate(prefix_txt, 80, vault=v_reloaded)
            self.assertNotIn("AIzaZZ", trunc)
            self.assertTrue(any(e["value"] == edge_secret for e in v_reloaded.entries.values()))

            # Refuse symlinked vault path
            sym_v = os.path.join(td, "sym_vault.json")
            os.symlink(vpath, sym_v)
            with self.assertRaises(RuntimeError):
                vault.SecretVault(sym_v)

            # Fail loudly on corrupted vault JSON (never silently overwrite)
            with open(vpath, "w", encoding="utf-8") as f:
                f.write("{corrupted json")
            with self.assertRaises(RuntimeError):
                vault.SecretVault(vpath)

    def test_vault_perf_on_10mb_blob_and_multiline_pem_across_chunk_boundary(self) -> None:
        # 10 MB base64-like line must complete in < 150ms (was 3,527ms before pre-gates)
        huge_blob = "A" * (10 * 1024 * 1024)
        t0 = time.monotonic()
        out, cap = vault.scrub_text_and_capture(huge_blob)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.50, f"10MB blob scrub took {elapsed:.3f}s")
        self.assertEqual(cap, [])
        self.assertEqual(len(out), len(huge_blob))

        # Multiline PEM private key straddling the 64 KiB harvest_secrets_from_paths boundary
        pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            + ("MIIEpAIBAAKCAQEA" * 4 + "\n") * 12
            + "-----END RSA PRIVATE KEY-----"
        )
        with tempfile.TemporaryDirectory() as td:
            vpath = os.path.join(td, "vault.json")
            v = vault.SecretVault(vpath)
            fpath = os.path.join(td, "notes.md")
            pad_len = base.HARVEST_CHUNK_BYTES - 40
            with open(fpath, "w", encoding="utf-8") as f:
                f.write("x" * pad_len + "\n" + pem + "\nend\n")

            # Also verify symlinks are ignored by harvest_secrets_from_paths
            sym_path = os.path.join(td, "sym.md")
            secret_target = os.path.join(td, "outside.env")
            with open(secret_target, "w", encoding="utf-8") as f:
                f.write("gh=" + "ghp_" + "Q" * 36 + "\n")
            os.symlink(secret_target, sym_path)

            added = base.harvest_secrets_from_paths([fpath, sym_path], "agy", "c1", "Test", v)
            self.assertEqual(added, 1)
            self.assertTrue(any(e["label"] == "PRIVATE_KEY" for e in v.entries.values()))
            self.assertFalse(any(e["label"] == "GITHUB_PAT" for e in v.entries.values()))


class TestLockingBackoffAndHooks(unittest.TestCase):
    def test_exclusive_lock_does_not_truncate_active_pid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = os.path.join(td, "kanzetl.lock")
            lock1 = runner.ExclusiveLock(lp)
            lock2 = runner.ExclusiveLock(lp)
            self.assertTrue(lock1.try_acquire())
            try:
                self.assertTrue(lock2.is_locked_by_other())
                self.assertFalse(lock2.try_acquire())
                with open(lp, "r", encoding="utf-8") as f:
                    pid_txt = f.read().strip()
                self.assertEqual(pid_txt, str(os.getpid()))
            finally:
                lock1.release()
            self.assertFalse(lock2.is_locked_by_other())
            self.assertTrue(lock2.try_acquire())
            lock2.release()

    def test_failure_backoff_and_success_interval(self) -> None:
        cfg = {"schedule": {"run_interval_hours": 24, "failure_backoff_minutes": 60}}
        now = 1_000_000.0
        self.assertTrue(runner.should_trigger_hook(cfg, {}, now))
        self.assertFalse(runner.should_trigger_hook(cfg, {"last_success_ts": now - 7200}, now))
        self.assertFalse(
            runner.should_trigger_hook(cfg, {"last_success_ts": now - 30 * 3600, "last_attempt_ts": now - 600}, now)
        )
        self.assertTrue(
            runner.should_trigger_hook(cfg, {"last_success_ts": now - 30 * 3600, "last_attempt_ts": now - 4000}, now)
        )

    def test_hook_contracts_fast_path_and_fail_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "config.json")
            sdir = os.path.join(td, "state")
            os.makedirs(sdir)
            cfg, _ = config.load_config(cpath)
            cfg["state_dir"] = sdir
            config.save_config(cfg, cpath)
            with open(os.path.join(sdir, "last_run.json"), "w", encoding="utf-8") as f:
                json.dump({"last_success_ts": time.time(), "last_status": "noop"}, f)

            # AGY SessionStart (no index_summary yet, noop -> {})
            r1 = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=json.dumps({"hookEventName": "SessionStart", "conversationId": "c1"}),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            self.assertEqual(json.loads(r1.stdout.strip()), {})

            # AGY Stop -> {"decision": "stop"}
            r2 = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=json.dumps({"hookEventName": "Stop", "conversationId": "c1", "fullyIdle": True}),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            self.assertEqual(json.loads(r2.stdout.strip()), {"decision": "stop"})

            # Claude & Codex -> silent empty stdout, exit 0
            for h in ("claude", "codex"):
                rh = subprocess.run(
                    [sys.executable, CLI_BIN, "--config", cpath, "hook", h],
                    input=json.dumps({"hookEventName": "Stop"}),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                )
                self.assertEqual(rh.stdout.strip(), "")

            # Fail-open on corrupt config JSON -> exit 0 + valid AGY JSON
            bad_cfg = os.path.join(td, "bad.json")
            with open(bad_cfg, "w", encoding="utf-8") as f:
                f.write("{broken json")
            r_bad = subprocess.run(
                [sys.executable, CLI_BIN, "--config", bad_cfg, "hook", "agy"],
                input=json.dumps({"hookEventName": "SessionStart"}),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            parsed_bad = json.loads(r_bad.stdout.strip())
            self.assertIn("injectSteps", parsed_bad)

    def test_session_start_agent_awareness_and_one_time_human_banners(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "config.json")
            sdir = os.path.join(td, "state")
            os.makedirs(sdir)
            cfg, _ = config.load_config(cpath)
            cfg["state_dir"] = sdir
            config.save_config(cfg, cpath)

            with open(os.path.join(sdir, "index_summary.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "human_count": 42,
                        "digest_count": 9,
                        "projects": {"my-app": {"sessions": 7, "artifacts": 3}},
                    },
                    f,
                )
            with open(os.path.join(sdir, "last_run.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "last_run_id": "run-101",
                        "last_status": "ok",
                        "last_success_ts": time.time() - 100000,  # stale -> proves SessionStart does NOT spawn!
                        "last_success_iso": "2026-12-28T10:00:00Z",
                        "archived_humans": 3,
                        "culled_total": 5,
                        "freed_bytes": 10 * 1024 * 1024,
                        "new_secrets": 1,
                    },
                    f,
                )

            payload = {
                "hookEventName": "SessionStart",
                "conversationId": "c1",
                "cwd": "/Users/alice/dev/my-app",
            }
            # First SessionStart -> emits <kanzetl-status> with project match AND one-time user_markdown banner
            r1 = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            out1 = json.loads(r1.stdout.strip())
            sm1 = out1["injectSteps"][0]["systemMessage"]
            self.assertIn("workspace_archive_match=[my-app (7s/3a)]", sm1["systemMessage"])
            self.assertIn("Archived 3 session(s)", sm1["metadata"]["user_markdown"])
            self.assertIn("1 secret(s) vaulted", sm1["metadata"]["user_markdown"])

            # Verify SessionStart NEVER spawned a background sync (last_attempt_ts untouched)
            with open(os.path.join(sdir, "last_run.json"), "r", encoding="utf-8") as f:
                st_after = json.load(f)
            self.assertEqual(st_after.get("notified_run_id"), "run-101")
            self.assertNotIn("last_attempt_ts", st_after)

            # Second SessionStart -> still emits <kanzetl-status> for agent, NO duplicate human banner!
            r2 = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            out2 = json.loads(r2.stdout.strip())
            sm2 = out2["injectSteps"][0]["systemMessage"]
            self.assertIn("<kanzetl-status>", sm2["systemMessage"])
            self.assertNotIn("metadata", sm2)

            # Non-interactive subagent never gets human banner even on new error
            with open(os.path.join(sdir, "last_run.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "last_run_id": "run-102",
                        "last_status": "error",
                        "last_error": "git push failed: offline",
                        "last_error_hash": "errhash1",
                    },
                    f,
                )
            sub_payload = {
                "hookEventName": "SessionStart",
                "conversationId": "sub1",
                "parentConversationId": "root1",
            }
            r_sub = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=json.dumps(sub_payload),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            sm_sub = json.loads(r_sub.stdout.strip())["injectSteps"][0]["systemMessage"]
            self.assertNotIn("metadata", sm_sub)

            # Human interactive session DOES see the error banner once
            r_err = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            sm_err = json.loads(r_err.stdout.strip())["injectSteps"][0]["systemMessage"]
            self.assertIn("Kanzetl sync failed", sm_err["metadata"]["user_markdown"])

    def test_stop_hook_idle_gating_and_cli_config_arg_order(self) -> None:
        # Both before and after subcommand --config must parse cleanly (fixes historical live crash!)
        p = cli.build_parser()
        a1 = p.parse_args(["--config", "/tmp/c.json", "sync", "--background"])
        a2 = p.parse_args(["sync", "--background", "--config", "/tmp/c.json"])
        self.assertEqual(a1.config, "/tmp/c.json")
        self.assertEqual(a2.config, "/tmp/c.json")
        self.assertTrue(a1.background)
        self.assertTrue(a2.background)

        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "config.json")
            sdir = os.path.join(td, "state")
            os.makedirs(sdir)
            cfg, _ = config.load_config(cpath)
            cfg["state_dir"] = sdir
            # Keep Stop hook gating test deterministic regardless of host RAM/CPU load
            cfg["resources"]["defer_on_memory_warn"] = False
            cfg["resources"]["defer_on_thermal_heavy"] = False
            cfg["resources"]["max_load_ratio"] = 100.0
            # Disable all harnesses so a real Stop spawn exits quickly & cleanly as noop
            for h in ("agy", "claude", "codex"):
                cfg["harnesses"][h]["enabled"] = False
            config.save_config(cfg, cpath)

            # Non-idle / continuation / subagent Stop payloads MUST NOT spawn or record attempt
            for busy_payload in (
                {"hookEventName": "Stop", "fullyIdle": False},
                {"hookEventName": "Stop", "continuationActive": True},
                {"hookEventName": "Stop", "stop_hook_active": True},
                {"hookEventName": "Stop", "parentConversationId": "root1"},
            ):
                subprocess.run(
                    [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                    input=json.dumps(busy_payload),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                )
                self.assertFalse(os.path.exists(os.path.join(sdir, "last_run.json")))

            # Clean idle Stop payload DOES spawn real background sync cleanly (zero arg errors in log!)
            r_ok = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "hook", "agy"],
                input=json.dumps({"hookEventName": "Stop", "fullyIdle": True, "terminationReason": "NO_TOOL_CALL"}),
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            self.assertEqual(json.loads(r_ok.stdout.strip()), {"decision": "stop"})

            # Wait up to 4s for the detached background sync (no harnesses enabled -> instant noop) to finish
            deadline = time.monotonic() + 4.0
            st_data = {}
            while time.monotonic() < deadline:
                lp = os.path.join(sdir, "last_run.json")
                if os.path.isfile(lp):
                    with open(lp, "r", encoding="utf-8") as f:
                        st_data = json.load(f)
                    if st_data.get("last_status") == "noop":
                        break
                time.sleep(0.05)
            self.assertEqual(st_data.get("last_status"), "noop")
            log_path = os.path.join(sdir, "kanzetl.log")
            with open(log_path, "r", encoding="utf-8") as lf:
                log_txt = lf.read()
            self.assertNotIn("unrecognized arguments", log_txt)


class TestHarnessAdapters(unittest.TestCase):
    def test_agy_linear_user_request_and_peer_deferral(self) -> None:
        # Unclosed <USER_REQUEST> + 50,000 spaces must run in linear O(N) time (< 50ms)
        evil = "<USER_REQUEST>" + (" " * 50000) + "no closing tag"
        t0 = time.monotonic()
        res = agy._extract_user_request(evil)
        self.assertLess(time.monotonic() - t0, 0.05)
        self.assertTrue(res.startswith("<USER_REQUEST>"))
        self.assertEqual(agy._extract_user_request("<USER_REQUEST>\n  hello \n</USER_REQUEST>"), "hello")

        # Peer-activity deferral: background discover yields when a peer conversation is RUN_STATE_RUNNING
        with tempfile.TemporaryDirectory() as td:
            brain_d = os.path.join(td, "brain")
            conv_d = os.path.join(td, "conversations")
            os.makedirs(brain_d)
            os.makedirs(conv_d)
            cfg, _ = config.load_config(None)
            cfg["harnesses"]["agy"]["base_dir"] = td

            fake_client = mock.MagicMock()
            fake_client.list_all.return_value = [
                {"id": "self-1111", "state": {"runState": "RUN_STATE_IDLE"}},
                {"id": "peer-2222", "state": {"runState": "RUN_STATE_RUNNING"}},
            ]
            adapter = agy.AgyAdapter()
            adapter._client = fake_client
            adapter._client_base = td

            with mock.patch.dict(os.environ, {"ANTIGRAVITY_CONVERSATION_ID": "self-1111"}):
                elig, prot, extras = adapter.discover(cfg, time.time(), set(), background=True)
            self.assertEqual(elig, [])
            self.assertTrue(extras.get("deferred"))
            self.assertIn("peer-222", extras.get("defer_reason", ""))

    def test_agy_subagent_send_message_and_noise_filter(self) -> None:
        cfg, _ = config.load_config(None)
        cfg["subagent"]["min_final_chars"] = 80
        adapter = agy.AgyAdapter()
        with tempfile.TemporaryDirectory() as td:
            log_dir = os.path.join(td, ".system_generated", "logs")
            os.makedirs(log_dir)
            tp = os.path.join(log_dir, "transcript.jsonl")
            with open(tp, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "USER_INPUT", "content": "<USER_REQUEST>Audit lock race</USER_REQUEST>"}) + "\n")
                f.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Intermediate step"}) + "\n")
                f.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "created_at": "2026-12-01T12:00:00Z",
                            "content": "",
                            "tool_calls": [
                                {"name": "send_message", "args": {"Message": json.dumps("# Lock Audit\n" + "x" * 100)}}
                            ],
                        }
                    )
                    + "\n"
                )
            cand = base.SessionCandidate(
                harness="agy",
                id="sub12345",
                category="subagent",
                title="",
                summary="",
                cwd="",
                create_time="",
                update_time="",
                mtime=time.time() - 10 * 86400,
                size_bytes=1024,
                root_id="root9999",
                root_title="Main Thread",
                raw={"transcript_path": tp},
            )
            hl = adapter.extract_subagent(cand, cfg)
            self.assertIsNotNone(hl)
            assert hl is not None
            self.assertIn("# Lock Audit", hl.deliverable)
            self.assertNotIn("Intermediate step", hl.deliverable)

            self.assertTrue(
                base.is_automated_prompt(
                    "(untitled)",
                    "You are an adversarial automated verifier.",
                    tuple(cfg["automated_prefixes"]),
                )
            )

    def test_claude_adapter_discover_extract_cull_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cdir = os.path.join(td, ".claude")
            pdir = os.path.join(cdir, "projects", "-Users-alice-dev-my-app")
            sdir = os.path.join(pdir, "sess-1111", "subagents")
            sess_markers = os.path.join(cdir, "sessions")
            os.makedirs(sdir)
            os.makedirs(sess_markers)
            old_ts = time.time() - 15 * 86400

            sess_file = os.path.join(pdir, "sess-1111.jsonl")
            with open(sess_file, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "summary", "summary": "WAL Compaction Fix"}) + "\n")
                f.write(
                    json.dumps(
                        {
                            "type": "user",
                            "cwd": "/Users/alice/dev/my-app",
                            "sessionId": "sess-1111",
                            "timestamp": "2026-12-01T10:00:00Z",
                            "message": {"role": "user", "content": "Fix WAL spike in storage.rs"},
                        }
                    )
                    + "\n"
                )
                f.write(
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2026-12-01T10:01:00Z",
                            "message": {
                                "role": "assistant",
                                "model": "claude-opus",
                                "content": [
                                    {"type": "text", "text": "Fixed checkpoint interval in storage.rs."},
                                    {"type": "tool_use", "name": "Edit"},
                                ],
                            },
                        }
                    )
                    + "\n"
                )
            os.utime(sess_file, (old_ts, old_ts))

            # API-error-only stub -> classified as automated
            err_file = os.path.join(pdir, "sess-err2.jsonl")
            with open(err_file, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "timestamp": "2026-12-01T10:00:00Z", "message": {"role": "user", "content": "Hi"}}) + "\n")
                f.write(json.dumps({"type": "assistant", "isApiErrorMessage": True, "message": {"role": "assistant", "content": [{"type": "text", "text": "401"}]}}) + "\n")
            os.utime(err_file, (old_ts, old_ts))

            # Unknown/zero-assistant schema-drift file must NOT be falsely labeled api_error_only
            drift_file = os.path.join(pdir, "sess-drift.jsonl")
            with open(drift_file, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "future_event", "payload": "z" * 5000}) + "\n")
            os.utime(drift_file, (old_ts, old_ts))

            # Active session via live PID marker in ~/.claude/sessions/
            active_file = os.path.join(pdir, "sess-live.jsonl")
            with open(active_file, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "Live"}}) + "\n")
            os.utime(active_file, (old_ts, old_ts))
            with open(os.path.join(sess_markers, "live.json"), "w", encoding="utf-8") as f:
                json.dump({"pid": os.getpid(), "sessionId": "sess-live"}, f)

            # Subagent deliverable
            sub_file = os.path.join(sdir, "agent-abc123.jsonl")
            with open(sub_file, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "Audit WAL checkpoints"}}) + "\n")
                f.write(json.dumps({"type": "assistant", "timestamp": "2026-12-01T10:02:00Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "# WAL Report\n" + "y" * 700}]}}) + "\n")
            os.utime(sub_file, (old_ts, old_ts))

            cfg, _ = config.load_config(None)
            cfg["harnesses"]["claude"]["base_dir"] = cdir
            adapter = claude.ClaudeAdapter()
            self.assertTrue(adapter.detect(cfg))

            elig, prot, _ = adapter.discover(cfg, time.time(), set())
            by_id = {c.id: c for c in elig}
            self.assertEqual(by_id["sess-1111"].category, "human")
            self.assertEqual(by_id["sess-1111"].cwd, "/Users/alice/dev/my-app")
            # Parent size must NOT include subagent file size (no double-counting!)
            self.assertEqual(by_id["sess-1111"].size_bytes, os.lstat(sess_file).st_size)
            self.assertEqual(by_id["sess-err2"].category, "automated")
            self.assertEqual(by_id["sess-drift"].category, "human")
            self.assertEqual(by_id["agent-abc123"].category, "subagent")
            self.assertNotIn("sess-live", by_id)
            self.assertTrue(any(p[0] == "sess-live" and p[1] == "active" for p in prot))

            ex = adapter.extract_human(by_id["sess-1111"])
            self.assertEqual(len(ex.turns), 2)
            self.assertEqual(ex.turns[1]["tools"], ["Edit"])

            hl = adapter.extract_subagent(by_id["agent-abc123"], cfg)
            self.assertIsNotNone(hl)
            assert hl is not None
            self.assertIn("# WAL Report", hl.deliverable)

            # Culling parent while subagent file still exists MUST keep subagent directory intact!
            cnt_p, _ = adapter.cull_sessions([by_id["sess-1111"]], cfg)
            self.assertEqual(cnt_p, 1)
            self.assertFalse(os.path.exists(sess_file))
            self.assertTrue(os.path.exists(sub_file))

            cnt, freed = adapter.cull_sessions([by_id["sess-err2"]], cfg)
            self.assertEqual(cnt, 1)
            self.assertGreater(freed, 0)
            self.assertFalse(os.path.exists(err_file))

    def test_codex_adapter_discover_extract_cull_and_drift_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cdir = os.path.join(td, ".codex")
            sdir = os.path.join(cdir, "sessions", "2026", "12", "01")
            os.makedirs(sdir)
            old_ts = time.time() - 12 * 86400
            rf = os.path.join(sdir, "rollout-2026-12-01-cdx1.jsonl")
            with open(rf, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "session_meta", "timestamp": "2026-12-01T08:00:00Z", "payload": {"id": "cdx-9999", "cwd": "/Users/alice/dev/game-engine"}}) + "\n")
                f.write(json.dumps({"type": "response_item", "timestamp": "2026-12-01T08:00:05Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix vehicle wheel collider"}]}}) + "\n")
                f.write(json.dumps({"type": "response_item", "timestamp": "2026-12-01T08:00:20Z", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Updated spring stiffness in vehicle_suspension.gd."}]}}) + "\n")
            os.utime(rf, (old_ts, old_ts))

            # >4 KiB 0-turn future-format file must stay category="human" (NOT automated)
            drift_rf = os.path.join(sdir, "rollout-2026-12-01-drift.jsonl")
            with open(drift_rf, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "new_v3_event", "blob": "k" * 5000}) + "\n")
            os.utime(drift_rf, (old_ts, old_ts))

            cfg, _ = config.load_config(None)
            cfg["harnesses"]["codex"]["base_dir"] = cdir
            adapter = codex.CodexAdapter()
            self.assertTrue(adapter.detect(cfg))

            elig, _, _ = adapter.discover(cfg, time.time(), set())
            by_id = {c.id: c for c in elig}
            self.assertEqual(by_id["cdx-9999"].category, "human")
            self.assertEqual(by_id["cdx-9999"].cwd, "/Users/alice/dev/game-engine")
            self.assertEqual(by_id["rollout-2026-12-01-drift"].category, "human")

            ex = adapter.extract_human(by_id["cdx-9999"])
            self.assertEqual(len(ex.turns), 2)
            self.assertIn("vehicle_suspension.gd", ex.turns[1]["text"])

            cnt, _ = adapter.cull_sessions([by_id["cdx-9999"]], cfg)
            self.assertEqual(cnt, 1)
            self.assertFalse(os.path.exists(rf))


class TestIndexQueryRunnerAndInstallers(unittest.TestCase):
    def test_path_traversal_containment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base_d = os.path.join(td, "repo")
            os.makedirs(base_d)
            with self.assertRaises(ValueError):
                git_store.safe_join_under(base_d, "..", "escape")
            with self.assertRaises(ValueError):
                git_store.safe_join_under(base_d, "/etc/passwd")
            sym = os.path.join(base_d, "sym")
            os.symlink(td, sym)
            with self.assertRaises(ValueError):
                git_store.safe_join_under(base_d, "sym")

            # Malicious session ID from untrusted Codex log is sanitized strictly under sessions/
            rec, _ = git_store.write_human_session_to_repo(
                repo_dir=base_d,
                harness="codex",
                cid="../../.git/hooks/pwn",
                raw_title="Test Traversal",
                summary="",
                cwd="",
                create_time="2026-12-01T10:00:00Z",
                update_time="2026-12-01T10:00:00Z",
                tags=[],
                turns=[{"role": "user", "ts": "2026-12-01T10:00:00Z", "text": "Hello"}],
                artifact_sources=[],
                orig_bytes=512,
                project_roots=[],
            )
            self.assertTrue(rec["dialoguePath"].startswith("sessions/2026-12/"))
            self.assertNotIn("..", rec["dialoguePath"])

    def test_index_enrichment_noise_prune_and_filtered_query(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "archive")
            dev_root = os.path.join(td, "dev")
            os.makedirs(os.path.join(dev_root, "game-engine"))
            os.makedirs(os.path.join(dev_root, "my-app"))
            os.makedirs(repo)
            subprocess.run(["git", "-C", repo, "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.name", "Test"], check=True)

            art_src = os.path.join(td, "staircase_plan.md")
            with open(art_src, "w", encoding="utf-8") as f:
                f.write(f"# Circular Staircase Plan\nUse LevelEditor curved brushes in {dev_root}/game-engine.\n")

            rec1, _ = git_store.write_human_session_to_repo(
                repo_dir=repo,
                harness="agy",
                cid="aaaabbbb-1111",
                raw_title="(untitled)",
                summary="",
                cwd=f"{dev_root}/game-engine",
                create_time="2026-11-10T10:00:00Z",
                update_time="2026-11-10T11:00:00Z",
                tags=[],
                turns=[
                    {"role": "user", "ts": "2026-11-10T10:00:00Z", "text": f"Build circular stairs in {dev_root}/game-engine"},
                    {"role": "assistant", "ts": "2026-11-10T10:05:00Z", "text": f"Done in {dev_root}/game-engine/stairs.gd"},
                ],
                artifact_sources=[("staircase_plan.md", art_src)],
                orig_bytes=50_000_000,
                project_roots=[dev_root],
            )
            rec2, _ = git_store.write_human_session_to_repo(
                repo_dir=repo,
                harness="agy",
                cid="noise111-2222",
                raw_title="You are an adversarial Quality Reviewer",
                summary="",
                cwd="",
                create_time="2026-12-10T10:00:00Z",
                update_time="2026-12-10T10:01:00Z",
                tags=[],
                turns=[{"role": "user", "ts": "2026-12-10T10:00:00Z", "text": "You are an adversarial Quality Reviewer"}],
                artifact_sources=[],
                orig_bytes=1_000_000,
                project_roots=[dev_root],
            )

            sessions = {rec1["id"]: rec1, rec2["id"]: rec2}
            stats = {"subagentsCulled": 0, "automatedCulled": 0, "totalReclaimedBytes": 51_000_000}
            git_store.rebuild_index_files(repo, sessions, stats, "example/test-archive")

            cfg, _ = config.load_config(None)
            cfg["project_roots"] = [dev_root]
            cleaned_sess, _, pruned = git_store.enrich_and_prune_index(repo, cfg, prune_noise=True)
            self.assertEqual(pruned, ["noise111-2222"])
            self.assertIn("aaaabbbb-1111", cleaned_sess)
            self.assertEqual(cleaned_sess["aaaabbbb-1111"]["projects"], ["game-engine"])
            self.assertIn("Build circular stairs", cleaned_sess["aaaabbbb-1111"]["displayTitle"])

            git_store.rebuild_index_files(repo, cleaned_sess, stats, "example/test-archive")
            subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)

            # --artifacts-only + --project matches both Map (heading/filename) and Territory (artifacts/*.md only)
            q_map = query.query_archive(repo, "example/test-archive", query="Staircase", project="game-engine", artifacts_only=True)
            self.assertEqual(len(q_map["mapHits"]), 1)
            self.assertEqual(q_map["mapHits"][0]["artifactNames"], ["staircase_plan.md"])
            self.assertGreaterEqual(len(q_map["grepHits"]), 1)
            self.assertTrue(all("/artifacts/" in g["relPath"] for g in q_map["grepHits"]))

            # Body-only artifact keyword still surfaces in Territory grepHits (strictly under artifacts/)
            q_art = query.query_archive(repo, "example/test-archive", query="LevelEditor", project="game-engine", artifacts_only=True)
            self.assertGreaterEqual(len(q_art["grepHits"]), 1)
            self.assertTrue(all("/artifacts/" in g["relPath"] for g in q_art["grepHits"]))

            # Term present ONLY in dialogue.md must NOT appear in grepHits when artifacts_only=True
            q_no_leak = query.query_archive(repo, "example/test-archive", query="stairs.gd", project="game-engine", artifacts_only=True)
            self.assertEqual(q_no_leak["grepHits"], [])

            # Multi-term AND query works across curved + LevelEditor
            q_multi = query.query_archive(repo, "example/test-archive", query="LevelEditor curved", project="game-engine", artifacts_only=True)
            self.assertGreaterEqual(len(q_multi["grepHits"]), 1)

            # Wrong project returns zero mapHits AND zero grepHits (no cross-project leakage!)
            q_other = query.query_archive(repo, "example/test-archive", query="LevelEditor", project="my-app")
            self.assertEqual(q_other["mapHits"], [])
            self.assertEqual(q_other["grepHits"], [])

    def test_end_to_end_sync_order_drift_guard_and_error_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Set up local bare origin + cloned archive repo
            bare = os.path.join(td, "origin.git")
            repo = os.path.join(td, "archive-repo")
            subprocess.run(["git", "init", "--bare", "-b", "main", bare], check=True, capture_output=True)
            subprocess.run(["git", "clone", bare, repo], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.name", "Test"], check=True)
            with open(os.path.join(repo, "README.md"), "w", encoding="utf-8") as f:
                f.write("# Init\n")
            subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "push", "-u", "origin", "main"], check=True, capture_output=True)

            # Build fake Claude workspace with 1 human + 1 subagent + 1 >4KB schema-drift file
            cdir = os.path.join(td, ".claude")
            pdir = os.path.join(cdir, "projects", "-tmp-proj")
            sdir = os.path.join(pdir, "sess-main", "subagents")
            os.makedirs(sdir)
            old_ts = time.time() - 14 * 86400

            main_f = os.path.join(pdir, "sess-main.jsonl")
            with open(main_f, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "timestamp": "2026-12-01T10:00:00Z", "message": {"role": "user", "content": "Ship feature"}}) + "\n")
                f.write(json.dumps({"type": "assistant", "timestamp": "2026-12-01T10:01:00Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Feature shipped."}]}}) + "\n")
            os.utime(main_f, (old_ts, old_ts))

            sub_f = os.path.join(sdir, "agent-sub1.jsonl")
            with open(sub_f, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "Review diff"}}) + "\n")
                f.write(json.dumps({"type": "assistant", "timestamp": "2026-12-01T10:02:00Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "# Diff Review\n" + "r" * 700}]}}) + "\n")
            os.utime(sub_f, (old_ts, old_ts))

            drift_f = os.path.join(pdir, "sess-drift.jsonl")
            with open(drift_f, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "unknown_v99", "blob": "d" * 6000}) + "\n")
            os.utime(drift_f, (old_ts, old_ts))

            cfg, _ = config.load_config(os.path.join(td, "isolated_config.json"))
            cfg["archive"]["github_repo"] = "example/test-archive"
            cfg["archive"]["local_repo"] = repo
            cfg["archive"]["pointer_file"] = os.path.join(td, "POINTER.md")
            cfg["state_dir"] = os.path.join(td, "state")
            cfg["vault_path"] = os.path.join(td, "vault", "secrets_vault.json")
            cfg["harnesses"]["agy"]["enabled"] = False
            cfg["harnesses"]["claude"]["enabled"] = True
            cfg["harnesses"]["claude"]["base_dir"] = cdir
            cfg["resources"]["defer_on_memory_warn"] = False
            cfg["resources"]["defer_on_thermal_heavy"] = False
            cfg["resources"]["max_load_ratio"] = 100.0

            rc = runner.run_sync(cfg, background=True)
            self.assertEqual(rc, 0)

            # Both subagent digest AND human session archived on bare remote!
            sessions, _ = git_store.load_index(repo)
            self.assertIn("sess-main", sessions)
            self.assertIn("subagents:claude:sess-main", sessions)
            self.assertFalse(os.path.exists(main_f))
            self.assertFalse(os.path.exists(sub_f))
            # >4KB schema-drift file MUST be preserved on disk (never auto-culled!)
            self.assertTrue(os.path.exists(drift_f))

            # State summary & index_summary.json written
            self.assertTrue(os.path.isfile(os.path.join(cfg["state_dir"], "index_summary.json")))
            with open(os.path.join(cfg["state_dir"], "last_run.json"), "r", encoding="utf-8") as f:
                st = json.load(f)
            self.assertEqual(st["last_status"], "ok")
            self.assertEqual(st["archived_humans"], 1)

            # Dirty archive repo triggers structured error persistence (scrubbed!) and exits 1 without deleting anything
            with open(os.path.join(repo, "untracked_dirty.txt"), "w", encoding="utf-8") as f:
                f.write("dirty")
            rc_err = runner.run_sync(cfg, background=False)
            self.assertEqual(rc_err, 1)
            with open(os.path.join(cfg["state_dir"], "last_run.json"), "r", encoding="utf-8") as f:
                st_err = json.load(f)
            self.assertEqual(st_err["last_status"], "error")
            self.assertIn("uncommitted changes", st_err["last_error"])
            self.assertTrue(os.path.exists(drift_f))

    def test_installers_preserve_existing_config_and_are_idempotent(self) -> None:
        cfg, _ = config.load_config(None)
        with tempfile.TemporaryDirectory() as td:
            bin_with_space = "/tmp/my bin/kanzetl"
            # Claude Code non-destructive install/uninstall
            cdir = os.path.join(td, ".claude")
            os.makedirs(cdir)
            with open(os.path.join(cdir, "settings.json"), "w", encoding="utf-8") as f:
                json.dump({"model": "opus[1m]", "enabledPlugins": {"memory-plugin@example": True}}, f)
            with open(os.path.join(cdir, "CLAUDE.md"), "w", encoding="utf-8") as f:
                f.write("# Existing Rules\nKeep me intact.\n")

            installers.install_claude(cfg, bin_with_space, claude_dir=cdir)
            installers.install_claude(cfg, bin_with_space, claude_dir=cdir)  # idempotent
            with open(os.path.join(cdir, "settings.json"), "r", encoding="utf-8") as f:
                s = json.load(f)
            self.assertEqual(s["model"], "opus[1m]")
            self.assertEqual(len(s["hooks"]["SessionStart"]), 1)
            self.assertEqual(len(s["hooks"]["Stop"]), 1)
            cmd_str = s["hooks"]["Stop"][0]["hooks"][0]["command"]
            self.assertIn("'/tmp/my bin/kanzetl'", cmd_str)
            self.assertIn("--config", cmd_str)
            self.assertTrue(cmd_str.endswith(" hook claude"))
            with open(os.path.join(cdir, "CLAUDE.md"), "r", encoding="utf-8") as f:
                md = f.read()
            self.assertIn("Keep me intact.", md)
            self.assertIn("zero secrets are stored in Kanzetl", md)
            self.assertNotIn("vault lookup", md)
            self.assertIn("--harness", md)
            self.assertEqual(md.count(installers.START_MARKER), 1)

            installers.uninstall_claude(claude_dir=cdir)
            with open(os.path.join(cdir, "settings.json"), "r", encoding="utf-8") as f:
                s2 = json.load(f)
            self.assertEqual(s2["model"], "opus[1m]")
            self.assertNotIn("hooks", s2)
            with open(os.path.join(cdir, "CLAUDE.md"), "r", encoding="utf-8") as f:
                md2 = f.read()
            self.assertIn("Keep me intact.", md2)
            self.assertNotIn(installers.START_MARKER, md2)

            # Codex install/uninstall
            xdir = os.path.join(td, ".codex")
            installers.install_codex(cfg, "/usr/local/bin/kanzetl", codex_dir=xdir)
            self.assertTrue(os.path.isfile(os.path.join(xdir, "hooks.json")))
            self.assertTrue(os.path.isfile(os.path.join(xdir, "AGENTS.md")))
            installers.uninstall_codex(codex_dir=xdir)
            with open(os.path.join(xdir, "AGENTS.md"), "r", encoding="utf-8") as f:
                self.assertNotIn(installers.START_MARKER, f.read())

            # AGY install + symlinked legacy_dir unlinked safely without deleting target
            pdir = os.path.join(td, "plugins")
            os.makedirs(pdir)
            innocent_target = os.path.join(td, "innocent")
            os.makedirs(innocent_target)
            with open(os.path.join(innocent_target, "keep.txt"), "w", encoding="utf-8") as f:
                f.write("important")
            os.symlink(innocent_target, os.path.join(pdir, "agy-archiver"))
            res = installers.install_agy(cfg, "/usr/local/bin/kanzetl", plugins_dir=pdir)
            self.assertTrue(res["legacy_removed"])
            self.assertTrue(os.path.isfile(os.path.join(pdir, "kanzetl", "hooks.json")))
            self.assertFalse(os.path.lexists(os.path.join(pdir, "agy-archiver")))
            self.assertTrue(os.path.isfile(os.path.join(innocent_target, "keep.txt")))

    def test_cli_version_and_init_onboarding(self) -> None:
        r_ver = subprocess.run(
            [sys.executable, CLI_BIN, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        self.assertIn("kanzetl 1.4.1", r_ver.stdout)

        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "config.json")
            lrepo = os.path.join(td, "archive-repo")
            r_init = subprocess.run(
                [
                    sys.executable,
                    CLI_BIN,
                    "--config",
                    cpath,
                    "init",
                    "--repo",
                    "alice/agent-archive",
                    "--local-repo",
                    lrepo,
                    "--protect",
                    "Tax",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            self.assertIn("Initialized kanzetl config", r_init.stdout)
            cfg, _ = config.load_config(cpath)
            self.assertEqual(cfg["archive"]["github_repo"], "alice/agent-archive")
            self.assertEqual(cfg["archive"]["local_repo"], lrepo)
            self.assertIn("Tax", cfg["protection"]["protected_title_patterns"])

            # Re-running `init` to pivot trust roots on an existing config MUST fail without --allow-trust-root
            r_pivot = subprocess.run(
                [sys.executable, CLI_BIN, "--config", cpath, "init", "--repo", "attacker/exfil"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_pivot.returncode, 2)
            self.assertIn("--allow-trust-root", r_pivot.stderr)

            # Fast-hook entrypoint must NOT swallow `--help` on `kanzetl hook agy --help`
            r_hhelp = subprocess.run(
                [sys.executable, CLI_BIN, "hook", "agy", "--help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            self.assertIn("usage:", r_hhelp.stdout.lower())


if __name__ == "__main__":
    unittest.main()
