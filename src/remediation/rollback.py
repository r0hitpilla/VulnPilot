"""
Rollback engine — applies the rollback_artefact when a production fix fails.

The RollbackEngine mirrors the RemediationEngine but always executes
the rollback_artefact field from the AI analysis instead of fix_artefact.
It is invoked automatically by the pipeline when apply_to_production fails
and the vulnerability record has a valid rollback artefact.

On rollback failure the engine logs at CRITICAL level and returns False,
which the pipeline treats as requiring immediate human escalation via Jira
and Slack/email notification.
"""
from __future__ import annotations

import os
import subprocess
import tempfile

import paramiko
import ansible_runner
import structlog

from src.config import settings

log = structlog.get_logger()


class RollbackEngine:
    """
    Applies rollback_artefact from the AI analysis to reverse a failed
    production fix.

    Supported fix types:
      ansible    — run the rollback playbook via ansible_runner
      shell      — SSH and execute the rollback script
      code_diff  — apply the reverse patch (git apply -R) and commit
      terraform  — run terraform destroy / terraform apply with previous state
      manual     — log the rollback runbook, return True (human must execute)
    """

    def __init__(self, settings_obj=None) -> None:
        # Allow injection for testing; default to global settings
        self._settings = settings_obj or settings

    # ── Public entry point ────────────────────────────────────────────────────

    def rollback(self, vuln, target_host: str) -> bool:
        """
        Dispatch the rollback to the correct handler based on vuln.fix_type.

        Args:
            vuln:        Vulnerability ORM object with ai_analysis populated.
            target_host: IP address or hostname of the production asset.

        Returns:
            True if the rollback succeeded (or is manual-only).
            False if the rollback failed — human escalation required.
        """
        ai = vuln.ai_analysis or {}
        fix_type          = ai.get("fix_type", "manual")
        rollback_artefact = ai.get("rollback_artefact", "")

        log.info(
            "rollback.start",
            vuln_id=vuln.id,
            fix_type=fix_type,
            host=target_host,
        )

        if not rollback_artefact:
            log.warning("rollback.no_artefact", vuln_id=vuln.id, fix_type=fix_type)
            return False

        if fix_type == "manual":
            log.warning(
                "rollback.manual_required",
                vuln_id=vuln.id,
                runbook=rollback_artefact,
            )
            return True  # Manual — human will execute; not a failure

        handlers = {
            "ansible":    self._rollback_ansible,
            "shell":      self._rollback_shell,
            "code_diff":  self._rollback_code_diff,
            "terraform":  self._rollback_terraform,
        }

        handler = handlers.get(fix_type)
        if not handler:
            log.error("rollback.unknown_fix_type", fix_type=fix_type, vuln_id=vuln.id)
            return False

        try:
            return handler(rollback_artefact, target_host)
        except Exception as exc:
            log.critical(
                "rollback.exception",
                vuln_id=vuln.id,
                fix_type=fix_type,
                host=target_host,
                error=str(exc),
                exc_info=True,
            )
            return False

    # ── ANSIBLE ───────────────────────────────────────────────────────────────

    def _rollback_ansible(self, playbook_yaml: str, host: str) -> bool:
        """
        Run the rollback Ansible playbook against the target host.

        The rollback playbook is written to a temp directory and executed via
        ansible_runner with a minimal inventory.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            pb_path  = os.path.join(tmpdir, "rollback.yml")
            inv_path = os.path.join(tmpdir, "inventory.ini")

            with open(pb_path, "w") as fh:
                fh.write(playbook_yaml)
            with open(inv_path, "w") as fh:
                fh.write(f"[targets]\n{host}\n")

            log.info("rollback.ansible_start", host=host)
            result = ansible_runner.run(
                playbook=pb_path,
                inventory=inv_path,
                private_data_dir=tmpdir,
                quiet=False,
            )

            output = f"Status: {result.status}\nRC: {result.rc}\n" + "\n".join(
                str(e) for e in result.events
                if e.get("event") in ("runner_on_ok", "runner_on_failed")
            )

            if result.rc == 0 and result.status == "successful":
                log.info("rollback.ansible_success", host=host)
                return True
            else:
                log.critical(
                    "rollback.ansible_failed",
                    host=host,
                    rc=result.rc,
                    status=result.status,
                    output=output,
                )
                return False

    # ── SHELL via SSH ─────────────────────────────────────────────────────────

    def _rollback_shell(self, script: str, host: str) -> bool:
        """
        SSH into the target host and execute the rollback shell script.
        """
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            ssh.connect(
                hostname=host,
                username=self._settings.SSH_USER,
                key_filename=self._settings.SSH_KEY_PATH,
                timeout=30,
            )
            log.info("rollback.shell_start", host=host)
            _stdin, stdout, stderr = ssh.exec_command(script)
            out = stdout.read().decode()
            err = stderr.read().decode()
            rc  = stdout.channel.recv_exit_status()
            ssh.close()

            if rc == 0:
                log.info("rollback.shell_success", host=host)
                return True
            else:
                log.critical(
                    "rollback.shell_failed",
                    host=host,
                    rc=rc,
                    stdout=out,
                    stderr=err,
                )
                return False

        except Exception as exc:
            log.critical("rollback.ssh_error", host=host, error=str(exc))
            return False

    # ── CODE DIFF (reverse patch) ─────────────────────────────────────────────

    def _rollback_code_diff(self, reverse_diff: str, host: str) -> bool:
        """
        Apply a reverse unified diff to the local repository.

        The rollback_artefact for code_diff should be either a reverse diff
        (produced by `git diff HEAD~1 HEAD` in reverse) or explicit instructions
        to revert a commit. We attempt `git apply -R` first; if the artefact
        contains a commit SHA, we do `git revert`.
        """
        repo_path = self._settings.CODE_REPO_PATH

        if not repo_path or not os.path.isdir(repo_path):
            log.critical(
                "rollback.code_diff_no_repo",
                repo_path=repo_path,
            )
            return False

        # If the artefact looks like a SHA, try git revert
        stripped = reverse_diff.strip()
        if len(stripped) in (7, 8, 40) and all(c in "0123456789abcdef" for c in stripped):
            return self._git_revert_commit(repo_path, stripped)

        # Otherwise apply as a reverse patch
        with tempfile.NamedTemporaryFile(suffix=".patch", mode="w", delete=False) as fh:
            fh.write(reverse_diff)
            patch_file = fh.name

        try:
            check = subprocess.run(
                ["git", "apply", "--check", "-R", patch_file],
                cwd=repo_path,
                capture_output=True,
                text=True,
            )
            if check.returncode != 0:
                log.critical(
                    "rollback.code_diff_check_failed",
                    stderr=check.stderr,
                )
                return False

            subprocess.run(
                ["git", "apply", "-R", patch_file],
                cwd=repo_path,
                check=True,
            )
            subprocess.run(["git", "add", "-A"], cwd=repo_path, check=True)
            subprocess.run(
                ["git", "commit", "-m", "rollback: reverse vuln-ai remediation [vuln-ai-bot]"],
                cwd=repo_path,
                check=True,
            )
            log.info("rollback.code_diff_success", repo=repo_path)
            return True

        except subprocess.CalledProcessError as exc:
            log.critical("rollback.code_diff_apply_failed", error=str(exc))
            return False
        finally:
            if os.path.exists(patch_file):
                os.unlink(patch_file)

    def _git_revert_commit(self, repo_path: str, sha: str) -> bool:
        """Create a revert commit for the given SHA."""
        try:
            subprocess.run(
                ["git", "revert", "--no-edit", sha],
                cwd=repo_path,
                check=True,
                capture_output=True,
            )
            log.info("rollback.git_revert_success", sha=sha)
            return True
        except subprocess.CalledProcessError as exc:
            log.critical("rollback.git_revert_failed", sha=sha, error=str(exc))
            return False

    # ── TERRAFORM ─────────────────────────────────────────────────────────────

    def _rollback_terraform(self, tf_rollback: str, host: str) -> bool:
        """
        Execute the Terraform rollback artefact.

        The rollback_artefact for terraform should be one of:
          - A path to a state snapshot to restore (terraform state push <file>)
          - HCL that reverts the infrastructure change
          - The literal string "destroy" to run terraform destroy (dangerous)
        """
        tf_dir = self._settings.TERRAFORM_DIR

        if not tf_dir or not os.path.isdir(tf_dir):
            log.critical("rollback.terraform_no_dir", tf_dir=tf_dir)
            return False

        stripped = tf_rollback.strip()

        # If artefact is a state file path, restore state
        if stripped.endswith(".tfstate") and os.path.exists(stripped):
            try:
                subprocess.run(
                    ["terraform", "state", "push", stripped],
                    cwd=tf_dir,
                    check=True,
                    capture_output=True,
                )
                log.info("rollback.terraform_state_restored", state_file=stripped)
                return True
            except subprocess.CalledProcessError as exc:
                log.critical("rollback.terraform_state_push_failed", error=str(exc))
                return False

        # If artefact is HCL, write it and apply
        rollback_tf = os.path.join(tf_dir, "_vuln_ai_rollback.tf")
        try:
            with open(rollback_tf, "w") as fh:
                fh.write(tf_rollback)

            plan = subprocess.run(
                ["terraform", "plan", "-out=rollback.tfplan"],
                cwd=tf_dir,
                capture_output=True,
                text=True,
            )
            if plan.returncode != 0:
                log.critical(
                    "rollback.terraform_plan_failed",
                    stderr=plan.stderr,
                )
                return False

            apply = subprocess.run(
                ["terraform", "apply", "-auto-approve", "rollback.tfplan"],
                cwd=tf_dir,
                capture_output=True,
                text=True,
            )
            if apply.returncode == 0:
                log.info("rollback.terraform_success")
                return True
            else:
                log.critical(
                    "rollback.terraform_apply_failed",
                    stderr=apply.stderr,
                )
                return False

        except Exception as exc:
            log.critical("rollback.terraform_exception", error=str(exc))
            return False
        finally:
            if os.path.exists(rollback_tf):
                os.unlink(rollback_tf)
