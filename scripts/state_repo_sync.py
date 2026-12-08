#!/usr/bin/env python3
"""Pull and atomically persist manager state from an external private Git repository.

Used by public GitHub Actions workflows so operational account state never lives in
the public repository, public artifacts, or public Git history. Authentication tokens
are passed exclusively through ``GIT_ASKPASS`` in memory (never written to
``.git/config``, command arguments, or stdout/stderr logs).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence


def validate_repo_slug(repo_slug: str) -> str:
    """Validate owner/name repository slug format to prevent injection."""
    slug = str(repo_slug or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug):
        raise ValueError("STATE_REPO must be formatted as '<owner>/<repo>'.")
    return slug


def resolve_remote_url(repo_or_url: str) -> str:
    """Accept either an owner/repo slug or an HTTPS/local path Git remote for tests."""
    raw = str(repo_or_url or "").strip()
    if not raw:
        raise ValueError("Private state repository target is required.")
    if raw.startswith("https://"):
        return raw
    if Path(raw).exists():
        return str(Path(raw).resolve())
    slug = validate_repo_slug(raw)
    return f"https://github.com/{slug}.git"


def redact_secrets(text: str, *secrets: str) -> str:
    """Scrub any supplied token values from text before emitting logs or errors."""
    out = str(text or "")
    for secret in secrets:
        val = str(secret or "").strip()
        if val:
            out = out.replace(val, "***")
    return out


class _AskPassEnv:
    """Context manager providing ephemeral GIT_ASKPASS without persisting tokens."""

    def __init__(self, token: str | None) -> None:
        self.token = str(token or "").strip()
        self._dir: tempfile.TemporaryDirectory[str] | None = None
        self.env = os.environ.copy()
        self.env["GIT_TERMINAL_PROMPT"] = "0"

    def __enter__(self) -> dict[str, str]:
        if not self.token:
            return self.env
        self._dir = tempfile.TemporaryDirectory(prefix="state-git-askpass-")
        askpass_path = Path(self._dir.name) / "askpass.py"
        askpass_path.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "prompt = (sys.argv[1] if len(sys.argv) > 1 else '').lower()\n"
            "if 'username' in prompt:\n"
            "    print('x-access-token')\n"
            "else:\n"
            "    print(os.environ.get('_STATE_GIT_TOKEN', ''))\n",
            encoding="utf-8",
        )
        askpass_path.chmod(stat.S_IRUSR | stat.S_IXUSR)
        if os.name == "nt":
            wrapper = Path(self._dir.name) / "askpass.cmd"
            wrapper.write_text(
                f'@"{sys.executable}" "{askpass_path}" %*\r\n',
                encoding="utf-8",
            )
            self.env["GIT_ASKPASS"] = str(wrapper)
        else:
            self.env["GIT_ASKPASS"] = str(askpass_path)
        self.env["_STATE_GIT_TOKEN"] = self.token
        return self.env

    def __exit__(self, *_args: object) -> None:
        if self._dir is not None:
            self._dir.cleanup()
            self._dir = None


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    token: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and result.returncode != 0:
        msg = redact_secrets(
            (result.stderr or result.stdout or f"git {' '.join(args)} failed"),
            token or "",
        )
        raise RuntimeError(msg.strip())
    return result


def pull_private_state(
    *,
    repo_target: str,
    checkout_dir: Path,
    state_relpath: str = "multi_account_state.json",
    branch: str = "main",
    token: str | None = None,
    require_existing: bool = True,
) -> Path:
    """Clone or fast-forward external private state outside the public workspace."""
    remote_url = resolve_remote_url(repo_target)
    checkout_dir = checkout_dir.resolve()
    state_file = (checkout_dir / state_relpath).resolve()
    if checkout_dir not in state_file.parents and state_file.parent != checkout_dir:
        raise ValueError("State relative path escapes checkout_dir.")

    with _AskPassEnv(token) as env:
        if (checkout_dir / ".git").is_dir():
            _run_git(
                ["remote", "set-url", "origin", remote_url],
                cwd=checkout_dir,
                env=env,
                token=token,
            )
            _run_git(
                ["fetch", "--no-tags", "origin", branch],
                cwd=checkout_dir,
                env=env,
                token=token,
            )
            _run_git(
                ["checkout", "-B", branch, f"origin/{branch}"],
                cwd=checkout_dir,
                env=env,
                token=token,
            )
        else:
            checkout_dir.mkdir(parents=True, exist_ok=True)
            _run_git(
                [
                    "clone",
                    "--branch",
                    branch,
                    "--single-branch",
                    "--depth",
                    "5",
                    remote_url,
                    str(checkout_dir),
                ],
                cwd=checkout_dir.parent,
                env=env,
                token=token,
            )

    if require_existing and not state_file.is_file():
        raise FileNotFoundError(
            f"Expected private state file not found in state repository: {state_relpath}"
        )
    if state_file.is_file():
        parsed = json.loads(state_file.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict) or not isinstance(parsed.get("accounts"), dict):
            raise ValueError(f"Invalid manager state JSON in private repo: {state_relpath}")
    return state_file


def push_private_state(
    *,
    checkout_dir: Path,
    state_relpath: str = "multi_account_state.json",
    branch: str = "main",
    token: str | None = None,
    commit_message: str = "Update private multi-account manager state",
    max_attempts: int = 3,
) -> bool:
    """Commit and push private state changes with bounded fetch/rebase retries."""
    checkout_dir = checkout_dir.resolve()
    state_file = (checkout_dir / state_relpath).resolve()
    if not state_file.is_file():
        raise FileNotFoundError(f"Private state file missing before push: {state_relpath}")
    parsed = json.loads(state_file.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict) or not isinstance(parsed.get("accounts"), dict):
        raise ValueError("Refusing to push invalid or corrupted manager state JSON.")

    with _AskPassEnv(token) as env:
        _run_git(["config", "user.name", "github-actions[bot]"], cwd=checkout_dir, env=env, token=token)
        _run_git(
            ["config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"],
            cwd=checkout_dir,
            env=env,
            token=token,
        )
        _run_git(["add", "--", state_relpath], cwd=checkout_dir, env=env, token=token)
        diff = _run_git(
            ["diff", "--cached", "--quiet"],
            cwd=checkout_dir,
            env=env,
            token=token,
            check=False,
        )
        if diff.returncode == 0:
            print("No private manager-state changes to commit.")
            return False

        _run_git(["commit", "-m", commit_message], cwd=checkout_dir, env=env, token=token)
        digest = hashlib.sha256(state_file.read_bytes()).hexdigest()[:12]
        for attempt in range(1, max(1, max_attempts) + 1):
            _run_git(
                ["fetch", "--no-tags", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}"],
                cwd=checkout_dir,
                env=env,
                token=token,
            )
            rebase = _run_git(
                ["rebase", f"origin/{branch}"],
                cwd=checkout_dir,
                env=env,
                token=token,
                check=False,
            )
            if rebase.returncode != 0:
                _run_git(["rebase", "--abort"], cwd=checkout_dir, env=env, token=token, check=False)
                raise RuntimeError(
                    f"Private state rebase conflicted with newer {branch} commit; aborting without force-push."
                )
            push = _run_git(
                ["push", "origin", f"HEAD:refs/heads/{branch}"],
                cwd=checkout_dir,
                env=env,
                token=token,
                check=False,
            )
            if push.returncode == 0:
                print(f"Private manager state persisted (sha256:{digest}...).")
                return True
            if attempt >= max_attempts:
                err_txt = redact_secrets(push.stderr or push.stdout, token or "")
                raise RuntimeError(
                    f"Private state push rejected after {max_attempts} attempts: {err_txt.strip()}"
                )
            print("Private state push raced with remote update; refreshing and retrying.")
    return False


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync private Xiaomi manager state JSON.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pull = sub.add_parser("pull", help="Pull external private state repository.")
    p_pull.add_argument("--repo", required=True, help="owner/repo slug or remote path")
    p_pull.add_argument("--dir", required=True, help="Checkout dir outside workspace")
    p_pull.add_argument("--file", default="multi_account_state.json", help="Relative state JSON path")
    p_pull.add_argument("--branch", default="main")
    p_pull.add_argument("--allow-missing", action="store_true")

    p_push = sub.add_parser("push", help="Commit and push private state updates.")
    p_push.add_argument("--dir", required=True, help="Checkout dir outside workspace")
    p_push.add_argument("--file", default="multi_account_state.json", help="Relative state JSON path")
    p_push.add_argument("--branch", default="main")

    args = parser.parse_args(list(argv) if argv is not None else None)
    token = (
        os.getenv("STATE_REPO_TOKEN", "").strip()
        or os.getenv("PRIVATE_STATE_TOKEN", "").strip()
        or None
    )
    try:
        if args.command == "pull":
            pull_private_state(
                repo_target=args.repo,
                checkout_dir=Path(args.dir),
                state_relpath=args.file,
                branch=args.branch,
                token=token,
                require_existing=not args.allow_missing,
            )
            return 0
        if args.command == "push":
            push_private_state(
                checkout_dir=Path(args.dir),
                state_relpath=args.file,
                branch=args.branch,
                token=token,
            )
            return 0
    except Exception as exc:
        print(f"ERROR: {redact_secrets(str(exc), token or '')}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
