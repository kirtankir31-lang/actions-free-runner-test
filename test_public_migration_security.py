"""Stage D regression tests for public repository migration, state privacy, workflow security, and Telegram delivery."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from datetime import date, timedelta

import multi_account_manager as manager
from scripts import state_repo_sync

ROOT = Path(__file__).resolve().parent
WORKFLOW_MANAGER = ROOT / ".github" / "workflows" / "multi-account-manager.yml"
WORKFLOW_TESTS = ROOT / ".github" / "workflows" / "multi-account-manager-tests.yml"


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=str(cwd), text=True, capture_output=True, check=True
    ).stdout.strip()


class PublicRepoPrivacyAndWorkflowSecurityTests(unittest.TestCase):
    def test_no_private_operational_state_or_auth_files_tracked(self):
        tracked = _git(ROOT, "ls-files").splitlines()
        self.assertNotIn("data/multi_account_state.json", tracked)
        for path in tracked:
            lower = path.lower()
            self.assertFalse(lower.endswith(".env") or ".env." in lower, msg=path)
            self.assertFalse(re.search(r"(^|/)auth.*\.json$", lower), msg=path)
            self.assertFalse(re.search(r"storage[-_]?state.*\.json$", lower), msg=path)
            self.assertFalse(lower.endswith(".pem") or lower.endswith(".key"), msg=path)

    def test_public_code_docs_and_workflows_contain_no_personal_account_names(self):
        forbidden = re.compile(r"\b(PANAK|KIRTAN|MAYUR|MAHENDRA|HIRAL|VIMAL|VIKAS|DHAVAL)\b", re.IGNORECASE)
        for rel in _git(ROOT, "ls-files").splitlines():
            if rel == "test_public_migration_security.py":
                continue
            path = ROOT / rel
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="ignore")
                self.assertIsNone(forbidden.search(text), msg=f"Personal label found in {rel}")

    def test_production_workflow_hardening_against_fork_prs_leaks_and_writes(self):
        wf = WORKFLOW_MANAGER.read_text(encoding="utf-8")
        # Public least privilege: read-only permissions, no pull_request triggers, no upload-artifact.
        self.assertRegex(wf, r"permissions:\s*\n\s*contents:\s*read")
        self.assertNotIn("contents: write", wf)
        self.assertNotIn("pull_request:", wf)
        self.assertNotIn("pull_request_target:", wf)
        self.assertNotIn("actions/upload-artifact", wf)
        self.assertIn("persist-credentials: false", wf)
        self.assertIn('MANAGER_REQUIRE_EXTERNAL_STATE: "true"', wf)
        self.assertIn('MANAGER_SUPPRESS_PUBLIC_ARTIFACTS: "true"', wf)
        self.assertIn('MANAGER_PUBLIC_SAFE_LOGS: "true"', wf)
        self.assertNotRegex(wf, r"(?m)^  schedule:\s*$")
        self.assertIn("default: diagnostic", wf)
        self.assertIn("MANAGER_MODE: ${{ inputs.mode || 'diagnostic' }}", wf)
        # Preserve planned IST schedule crons as disabled comments and fixed 10s cooldown.
        for cron_expr in ("45 18 * * *", "45 19 * * *", "45 20 * * *"):
            self.assertIn(cron_expr, wf)
        self.assertIn('MANAGER_GAP_SECONDS: "10"', wf)
        self.assertNotIn("MANAGER_GAP_MINUTES", wf)
        # Support both GitHub App token and fine-grained PAT for external private state.
        self.assertIn("actions/create-github-app-token@", wf)
        self.assertIn("STATE_REPO_TOKEN", wf)
        self.assertIn("${{ runner.temp }}/private-state", wf)
        # GitHub Actions disallows `secrets.*` inside step `if:` conditions and `hashFiles` cannot scan runner.temp.
        self.assertNotRegex(wf, r"(?m)^\s*if:.*\bsecrets\.")
        self.assertNotIn("hashFiles(format('{0}/private-state", wf)

    def test_ci_workflow_is_read_only_and_ignores_external_state(self):
        ci_wf = WORKFLOW_TESTS.read_text(encoding="utf-8")
        self.assertRegex(ci_wf, r"permissions:\s*\n\s*contents:\s*read")
        self.assertNotIn("contents: write", ci_wf)
        self.assertNotIn("secrets.", ci_wf)
        self.assertNotIn("pull_request_target", ci_wf)
        self.assertNotIn("data/multi_account_state.json", ci_wf)
        self.assertIn("persist-credentials: false", ci_wf)
        runner_test_wf = (ROOT / ".github" / "workflows" / "public-runner-test.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-24.04", runner_test_wf)
        self.assertIn("permissions: {}", runner_test_wf)

    def test_external_state_boundary_fails_closed_inside_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            ext_file = Path(tmp) / "private-state" / "multi_account_state.json"
            ws_file = ROOT / "data" / "multi_account_state.json"
            with patch.dict(
                os.environ,
                {"MANAGER_REQUIRE_EXTERNAL_STATE": "true", "MANAGER_STATE_FILE": str(ws_file)},
                clear=False,
            ):
                with self.assertRaises(RuntimeError):
                    manager._validate_external_state_boundary()
            with patch.dict(
                os.environ,
                {"MANAGER_REQUIRE_EXTERNAL_STATE": "true", "MANAGER_STATE_FILE": ""},
                clear=False,
            ):
                with self.assertRaises(RuntimeError):
                    manager._validate_external_state_boundary()
            with patch.dict(
                os.environ,
                {"MANAGER_REQUIRE_EXTERNAL_STATE": "true", "MANAGER_STATE_FILE": str(ext_file)},
                clear=False,
            ):
                self.assertEqual(manager._validate_external_state_boundary(), ext_file.resolve())

    def test_child_environment_isolates_state_tokens_and_other_secrets(self):
        with patch.dict(
            os.environ,
            {
                "STATE_REPO_TOKEN": "pat-secret",
                "PRIVATE_STATE_TOKEN": "pat-secret-2",
                "STATE_REPO_APP_PRIVATE_KEY": "pem-secret",
                "ACCOUNT_LABELS_JSON": '{"1": "OwnerOne"}',
                "GITHUB_TOKEN": "gh-secret",
                "TELEGRAM_BOT_TOKEN": "tg-secret",
                "TELEGRAM_CHAT_ID": "chat-secret",
                "MI_STORAGE_STATE_ACCOUNT2_B64": "other-acct",
            },
            clear=False,
        ):
            cenv = manager.child_environment(1, "acct1-session", True, "claim")
        self.assertEqual(cenv["MI_STORAGE_STATE_B64"], "acct1-session")
        self.assertNotIn("STATE_REPO_TOKEN", cenv)
        self.assertNotIn("PRIVATE_STATE_TOKEN", cenv)
        self.assertNotIn("STATE_REPO_APP_PRIVATE_KEY", cenv)
        self.assertNotIn("ACCOUNT_LABELS_JSON", cenv)
        self.assertNotIn("GITHUB_TOKEN", cenv)
        self.assertNotIn("MI_STORAGE_STATE_ACCOUNT2_B64", cenv)
        self.assertEqual(cenv["TELEGRAM_BOT_TOKEN"], "")
        self.assertEqual(cenv["TELEGRAM_CHAT_ID"], "")


class PrivateStateSyncAndTelegramReliabilityTests(unittest.TestCase):
    def test_state_repo_sync_pull_atomic_push_and_race_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "private-state.git"
            seed = root / "seed"
            checkout_a = root / "checkout-a"
            checkout_b = root / "checkout-b"
            _git(root, "init", "--bare", "--initial-branch=main", str(remote))
            _git(root, "clone", str(remote), str(seed))
            _git(seed, "config", "user.name", "seed")
            _git(seed, "config", "user.email", "seed@example.invalid")
            (seed / "multi_account_state.json").write_text(
                json.dumps({"version": 1, "accounts": {"1": {"last_known_points": 390}}}) + "\n",
                encoding="utf-8",
            )
            _git(seed, "add", "multi_account_state.json")
            _git(seed, "commit", "-m", "init private state")
            _git(seed, "push", "origin", "HEAD:main")

            pulled_a = state_repo_sync.pull_private_state(
                repo_target=str(remote), checkout_dir=checkout_a
            )
            pulled_b = state_repo_sync.pull_private_state(
                repo_target=str(remote), checkout_dir=checkout_b
            )
            self.assertEqual(json.loads(pulled_a.read_text())["accounts"]["1"]["last_known_points"], 390)

            # Writer A pushes an unrelated private readme update while B pushes state.
            (checkout_a / "notes.txt").write_text("private note\n", encoding="utf-8")
            _git(checkout_a, "config", "user.name", "a")
            _git(checkout_a, "config", "user.email", "a@example.invalid")
            _git(checkout_a, "add", "notes.txt")
            _git(checkout_a, "commit", "-m", "concurrent private update")
            _git(checkout_a, "push", "origin", "HEAD:main")

            pulled_b.write_text(
                json.dumps({"version": 1, "accounts": {"1": {"last_known_points": 400}}}) + "\n",
                encoding="utf-8",
            )
            pushed = state_repo_sync.push_private_state(checkout_dir=checkout_b, token="tok-abc")
            self.assertTrue(pushed)
            # Token never stored in git config or remote URL.
            cfg = _git(checkout_b, "config", "--list")
            self.assertNotIn("tok-abc", cfg)
            # Redaction masks secret tokens completely.
            self.assertEqual(state_repo_sync.redact_secrets("err with tok-abc", "tok-abc"), "err with ***")

    def test_telegram_retry_http_receipt_unattributed_surface_and_dedup(self):
        class _FakeResp:
            def __init__(self, status: int, payload: dict):
                self.status = status
                self._body = json.dumps(payload).encode("utf-8")

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        # Transient error followed by HTTP 200 ok=true succeeds and records receipt:
        calls = {"n": 0}

        def fake_urlopen(_req, timeout=20):
            calls["n"] += 1
            if calls["n"] == 1:
                raise manager.urllib.error.URLError("temp")
            return _FakeResp(200, {"ok": True, "result": {"message_id": 98765}})

        with (
            patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "bot123", "TELEGRAM_CHAT_ID": "999"}, clear=False),
            patch.object(manager.urllib.request, "urlopen", side_effect=fake_urlopen),
            patch.object(manager.time, "sleep") as sleep_mock,
        ):
            ok = manager.send_telegram("hello")
        self.assertTrue(ok)
        self.assertEqual(calls["n"], 2)
        sleep_mock.assert_called_once()
        self.assertTrue(manager._LAST_TELEGRAM_RECEIPT["ok"])
        self.assertEqual(manager._LAST_TELEGRAM_RECEIPT["message_id"], 98765)

        # Unattributed delta (+50) alongside +10 verified claim surfaces transparently in Telegram line:
        today = date(2026, 12, 8)
        acct2 = {
            "label": "CustomTwo",
            "last_known_points": 770,
            "session_health": "healthy",
            "points_history": [
                {"date": "2026-12-07", "points": 710},
                {"date": "2026-12-08", "points": 770},
            ],
            "mi_points_ledger": {
                "version": 1,
                "tracking_started_on": "2026-12-07",
                "point_lots_reconciled": False,
                "events": [
                    {
                        "event_id": "daily-fire:2026-12-08",
                        "credited_on": "2026-12-08",
                        "calendar_year": 2026,
                        "points": 10,
                        "observed_balance_delta": 10,
                        "before_points": 760,
                        "after_points": 770,
                        "result": "DAILY_CLAIM_VERIFIED_POINTS_INCREASED",
                    }
                ],
                "balance_adjustments": [
                    {
                        "observed_on": "2026-12-08",
                        "delta_points": 50,
                        "attribution": "unknown",
                        "reason": "Balance changed outside a verified automated Daily Fire credit window",
                    }
                ],
            },
        }
        lines = manager._format_account_report_lines(
            2,
            acct2,
            {"account_id": 2, "result": "DAILY_CLAIM_VERIFIED_POINTS_INCREASED"},
            previous=710,
            current=770,
            change=60,
            today=today,
            mode="claim",
            bot_claimed_today=True,
            already_claimed_before_bot=False,
            state={"accounts": {"2": acct2}},
        )
        self.assertIn("CustomTwo (A2)", lines[0])
        self.assertIn("+50 unattributed", lines[0])

    def test_public_safe_logs_omit_balances_and_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "public-workspace"
            art = root / "artifacts"
            art.mkdir(parents=True)
            claim_py = root / "claim.py"
            claim_py.write_text("# mock\n", encoding="utf-8")
            ext_state = base / "private-state" / "multi_account_state.json"
            ext_state.parent.mkdir(parents=True)
            ext_state.write_text(
                json.dumps({"version": 1, "accounts": {"1": {"label": "PrivateAlias", "last_known_points": 390}}}),
                encoding="utf-8",
            )

            def fake_diag(cmd, **kwargs):
                (art / "diagnostic.txt").write_text(
                    "result=DIAGNOSTIC_ONLY\nbefore_points=390\nafter_points=None\n",
                    encoding="utf-8",
                )
                (art / "points-center-test.png").write_bytes(b"PNG")
                return subprocess.CompletedProcess(cmd, 0)

            stdout_lines: list[str] = []
            with (
                patch.object(manager, "ROOT", root),
                patch.object(manager, "ARTIFACTS_DIR", art),
                patch.object(manager, "MANAGER_ARTIFACTS_DIR", art / "multi-account"),
                patch.object(manager, "CLAIM_SCRIPT", claim_py),
                patch.object(manager.subprocess, "run", side_effect=fake_diag),
                patch.object(manager, "send_telegram", return_value=True) as send_tg,
                patch("builtins.print", side_effect=lambda *a, **k: stdout_lines.append(" ".join(str(x) for x in a))),
                patch.dict(
                    os.environ,
                    {
                        "XIAOMI_AUTOMATION_ENABLED": "true",
                        "XIAOMI_AUTOMATION_TERMS_CONFIRMED": "true",
                        "MANAGER_MODE": "diagnostic",
                        "MANAGER_STATE_FILE": str(ext_state),
                        "MANAGER_REQUIRE_EXTERNAL_STATE": "true",
                        "MANAGER_SUPPRESS_PUBLIC_ARTIFACTS": "true",
                        "MANAGER_PUBLIC_SAFE_LOGS": "true",
                        "MANAGER_GAP_SECONDS": "1",
                        "MI_STORAGE_STATE_ACCOUNT1_B64": "S1",
                    },
                    clear=True,
                ),
            ):
                with patch.object(manager.time, "sleep"):
                    rc = manager.main()
            self.assertEqual(rc, 0, msg="\n".join(stdout_lines))
            joined_logs = "\n".join(stdout_lines)
            self.assertNotIn("PrivateAlias", joined_logs)
            self.assertNotIn("390", joined_logs)
            # Ephemeral diagnostic/screenshot must be scrubbed; multi-account dir never written.
            self.assertFalse((art / "multi-account").exists())
            self.assertFalse((art / "diagnostic.txt").exists())
            self.assertEqual(list(art.glob("points-center-*.png")), [])
            # Private Telegram summary DID receive the real private label and balance!
            self.assertTrue(send_tg.called)
            sent_text = send_tg.call_args.args[0]
            self.assertIn("PrivateAlias (A1)", sent_text)
            self.assertIn("390", sent_text)
            # Verified HTTP delivery receipt saved in external private state!
            saved = json.loads(ext_state.read_text(encoding="utf-8"))
            self.assertTrue(saved["telegram_notifications"]["summary_by_date_ist"][date.today().isoformat()]["ok"] if "telegram_notifications" in saved else False)

            # Second queued retry on same day with unchanged summary under once_per_day_unless_changed suppresses duplicate!
            with (
                patch.object(manager, "ROOT", root),
                patch.object(manager, "ARTIFACTS_DIR", art),
                patch.object(manager, "MANAGER_ARTIFACTS_DIR", art / "multi-account"),
                patch.object(manager, "CLAIM_SCRIPT", claim_py),
                patch.object(manager.subprocess, "run", side_effect=fake_diag),
                patch.object(manager, "send_telegram", return_value=True) as send_tg_retry,
                patch.dict(
                    os.environ,
                    {
                        "XIAOMI_AUTOMATION_ENABLED": "true",
                        "XIAOMI_AUTOMATION_TERMS_CONFIRMED": "true",
                        "MANAGER_MODE": "diagnostic",
                        "MANAGER_STATE_FILE": str(ext_state),
                        "MANAGER_REQUIRE_EXTERNAL_STATE": "true",
                        "MANAGER_SUPPRESS_PUBLIC_ARTIFACTS": "true",
                        "MANAGER_PUBLIC_SAFE_LOGS": "true",
                        "MANAGER_SUMMARY_POLICY": "once_per_day_unless_changed",
                        "MANAGER_NOTIFY_SUMMARY": "auto",
                        "GITHUB_EVENT_NAME": "schedule",
                        "MANAGER_GAP_SECONDS": "1",
                        "MI_STORAGE_STATE_ACCOUNT1_B64": "S1",
                    },
                    clear=True,
                ),
            ):
                with patch.object(manager.time, "sleep"):
                    rc2 = manager.main()
            self.assertEqual(rc2, 0)
            send_tg_retry.assert_not_called()


if __name__ == "__main__":
    unittest.main()
