# Xiaomi Nine-Account Manager — Setup and Operating Rules

**Owner-reported clearance (6 December 2026):** The owner reports that Xiaomi cleared the intended nine accounts and the Daily Fire check-in automation method. This is an owner-provided operational attestation. The repository does not independently verify or store Xiaomi correspondence. Keep the automation within the reported account/method scope.

## Public code + private state architecture

This repository is structured for **public Actions execution on standard GitHub-hosted `ubuntu-24.04` runners** with **all private operational state isolated in a separate private repository**:

- **Public repository (`<owner>/actions-free-runner-test`):** source code, tests, sanitized documentation, and read-only workflows (`permissions: contents: read`, zero `pull_request` triggers on production).
- **Private state repository (`<owner>/xiaomi-rewards-state`, PRIVATE):** stores `multi_account_state.json` (nine-account balances, labels, ledgers, pacing calendars, monthly reservations, and Telegram delivery receipts).
- **Runner isolation:** `scripts/state_repo_sync.py` clones and commits state exclusively inside `${{ runner.temp }}/private-state` (outside `${{ github.workspace }}`), `MANAGER_REQUIRE_EXTERNAL_STATE=true` fails closed if a workspace state path is ever used, `MANAGER_SUPPRESS_PUBLIC_ARTIFACTS=true` prevents screenshots/diagnostics from being uploaded publicly, and `MANAGER_PUBLIC_SAFE_LOGS=true` redacts personal labels and balances from public runner stdout.

### Required private-state credentials (choose one)

1. **Single-repo GitHub App (recommended):** Create a GitHub App installed **only** on the private state repository with `Contents: Read and write`, add repository variable `STATE_REPO_APP_ID`, and add secret `STATE_REPO_APP_PRIVATE_KEY` (and optional `STATE_REPO` / `STATE_REPO_NAME`).
2. **Fine-grained PAT:** Create a fine-grained PAT restricted **only** to the private state repository with `Contents: Read and write`, and save it as secret `STATE_REPO_TOKEN` (alongside variable `STATE_REPO`, e.g. `<owner>/xiaomi-rewards-state`).

## Scheduled manager

The production workflow `.github/workflows/multi-account-manager.yml` is staged for sequential nine-account execution (planned **00:15, 01:15, and 02:15 IST** schedule disabled during migration review; manual `workflow_dispatch` defaults safely to `diagnostic`). Runs are serialized sequentially with a fixed 10-second inter-account cooldown (`MANAGER_GAP_SECONDS="10"`). With `MANAGER_SUMMARY_POLICY=once_per_day_unless_changed`, the primary slot sends the daily Telegram summary immediately upon verified HTTP `200 ok=true`, while subsequent retries avoid duplicates unless status/outcomes change.

The production workflow explicitly sets `XIAOMI_AUTOMATION_ENABLED`, `XIAOMI_AUTOMATION_TERMS_CONFIRMED`, and `XIAOMI_ADAPTIVE_CLAIMS_RELEASED` to true for the owner-reported scope. Local scripts retain a default-deny posture when those controls are not supplied.

## Generic account and secret mapping

| Slot label placeholder | ID | Session secret |
|---|---:|---|
| Account 2 | 2 | `MI_STORAGE_STATE_ACCOUNT2_B64` |
| Account 1 | 1 | `MI_STORAGE_STATE_ACCOUNT1_B64` (fallback `MI_STORAGE_STATE_B64`) |
| Account 3 | 3 | `MI_STORAGE_STATE_ACCOUNT3_B64` |
| Account 4 | 4 | `MI_STORAGE_STATE_ACCOUNT4_B64` |
| Account 5 | 5 | `MI_STORAGE_STATE_ACCOUNT5_B64` |
| Account 6 | 6 | `MI_STORAGE_STATE_ACCOUNT6_B64` |
| Account 7 | 7 | `MI_STORAGE_STATE_ACCOUNT7_B64` |
| Account 8 | 8 | `MI_STORAGE_STATE_ACCOUNT8_B64` |
| Account 9 | 9 | `MI_STORAGE_STATE_ACCOUNT9_B64` |

Individual enable variables use `ENABLE_DAILY_CLAIM_ACCOUNT1` (fallback `ENABLE_DAILY_CLAIM` for Account 1) through `ENABLE_DAILY_CLAIM_ACCOUNT9`, defaulting to `true` in production unless paused. Real private labels for Telegram reporting can be kept inside `multi_account_state.json` (`accounts[id].label`) or optional secret `ACCOUNT_LABELS_JSON`.

Telegram configuration uses secrets `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`. Never commit any session JSON (`auth*.json`, `storage-state*.json`), `.env*`, tokens, or private `data/multi_account_state.json`.

## Post-5,000 rule — check-ins continue

An eligible daily check-in is not blocked merely because:
- the wallet is at or above 5,000;
- the expected +10 or +110 credit may not fit below the published 5,000 wallet ceiling; or
- the annual-credit ledger is unreconciled.

If the wallet does not increase after Xiaomi confirms the check-in, the manager records an uncredited observation, not a point-credit event. Only verified wallet increases are counted as credits.

## Session, streak, and annual-ledger safeguards

- Fresh Xiaomi `hasSignedToday` and streak status are checked before an action.
- Logged-out, manually reauthentication-required, or degraded sessions are not clicked; resolve session refreshes manually via `save_session.py` (`--account-id N`) and update the matching GitHub Actions secret.
- A streak-six observation (`streak == 6` and `has_signed_today == false`) triggers seventh-day protection regardless of slower pacing tiers.
- Independent per-account reset-aware streak memory (`streak_memory.py`) records IST claim dates and resets cleanly without mistaking pacing waits for missed days.
- Run offline ledger/redemption scripts (`scripts/reconcile_mi_points_ledger.py`, `scripts/record_mi_points_redemption.py`, `scripts/record_mi_points_adjustment.py`) against your private state checkout using `--state-file /path/to/private-state/multi_account_state.json`.
