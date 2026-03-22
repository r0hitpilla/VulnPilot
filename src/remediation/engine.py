"""
Remediation Engine — applies the AI-generated fix artefact to the target asset.

Supported fix types:
  ansible    — runs an Ansible playbook against the asset
  shell      — SSH into the asset and run shell commands
  code_diff  — applies a unified diff to a local git repo, opens a PR
  terraform  — runs terraform apply with the generated HCL patch
  manual     — no auto-apply; fix is in Jira for the dev to action
"""
import subprocess
import tempfile
import os
import paramiko
import ansible_runner
from src.config import settings
from src.models.vulnerability import AssetType
import structlog

log = structlog.get_logger()


class RemediationResult:
    def __init__(self, success: bool, output: str, error: str = ""):
        self.success = success
        self.output  = output
        self.error   = error


class RemediationEngine:

    def apply(self, finding: dict, ai: dict) -> RemediationResult:
        fix_type = ai.get("fix_type", "manual")

        if fix_type == "manual":
            return RemediationResult(
                success=True,
                output="Manual fix — see Jira ticket for runbook. No automated action taken.",
            )
        if fix_type == "ansible":
            return self._run_ansible(finding, ai)
        if fix_type == "shell":
            return self._run_shell(finding, ai)
        if fix_type == "code_diff":
            return self._apply_code_diff(finding, ai)
        if fix_type == "terraform":
            return self._run_terraform(finding, ai)

        return RemediationResult(success=False, output="", error=f"Unknown fix_type: {fix_type}")

    # ── ANSIBLE ───────────────────────────────────────────────────────────────

    def _run_ansible(self, finding: dict, ai: dict) -> RemediationResult:
        playbook_yaml = ai.get("fix_artefact", "")
        host_ip       = finding.get("asset_ip")

        with tempfile.TemporaryDirectory() as tmpdir:
            # Write the generated playbook
            pb_path = os.path.join(tmpdir, "remediation.yml")
            with open(pb_path, "w") as f:
                f.write(playbook_yaml)

            # Write a minimal inventory
            inv_path = os.path.join(tmpdir, "inventory.ini")
            with open(inv_path, "w") as f:
                f.write(f"[targets]\n{host_ip}\n")

            log.info("remediation.ansible_start", host=host_ip)
            result = ansible_runner.run(
                playbook=pb_path,
                inventory=inv_path,
                private_data_dir=tmpdir,
            )

            output = f"Status: {result.status}\nRC: {result.rc}\n" + "\n".join(
                str(e) for e in result.events if e.get("event") in ("runner_on_ok", "runner_on_failed")
            )

            if result.rc == 0 and result.status == "successful":
                log.info("remediation.ansible_success", host=host_ip)
                return RemediationResult(success=True, output=output)
            else:
                log.error("remediation.ansible_failed", host=host_ip, rc=result.rc)
                return RemediationResult(success=False, output=output, error=f"Ansible RC={result.rc}")

    # ── SHELL via SSH ─────────────────────────────────────────────────────────

    def _run_shell(self, finding: dict, ai: dict) -> RemediationResult:
        commands = ai.get("fix_artefact", "")
        host_ip  = finding.get("asset_ip")

        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            ssh.connect(
                hostname=host_ip,
                username=settings.SSH_USER,
                key_filename=settings.SSH_KEY_PATH,
                timeout=30,
            )
            stdin, stdout, stderr = ssh.exec_command(commands)
            out = stdout.read().decode()
            err = stderr.read().decode()
            rc  = stdout.channel.recv_exit_status()
            ssh.close()

            if rc == 0:
                log.info("remediation.shell_success", host=host_ip)
                return RemediationResult(success=True, output=out)
            else:
                log.error("remediation.shell_failed", host=host_ip, rc=rc, err=err)
                return RemediationResult(success=False, output=out, error=err)

        except Exception as e:
            log.error("remediation.ssh_error", host=host_ip, error=str(e))
            return RemediationResult(success=False, output="", error=str(e))

    # ── CODE DIFF ─────────────────────────────────────────────────────────────

    def _apply_code_diff(self, finding: dict, ai: dict) -> RemediationResult:
        """
        Applies a unified diff to the repository path configured in settings.
        In practice you'd clone the repo, apply, commit, and push a branch.
        """
        diff = ai.get("fix_artefact", "")
        repo_path = settings.CODE_REPO_PATH  # local checkout of the affected repo

        if not repo_path or not os.path.isdir(repo_path):
            return RemediationResult(
                success=False, output="",
                error="CODE_REPO_PATH not configured or not found."
            )

        with tempfile.NamedTemporaryFile(suffix=".patch", mode="w", delete=False) as f:
            f.write(diff)
            patch_file = f.name

        try:
            # Apply patch
            apply = subprocess.run(
                ["git", "apply", "--check", patch_file],
                cwd=repo_path, capture_output=True, text=True,
            )
            if apply.returncode != 0:
                return RemediationResult(success=False, output="", error=apply.stderr)

            subprocess.run(["git", "apply", patch_file], cwd=repo_path, check=True)

            # Commit
            asset = finding.get("asset_hostname", "asset")
            cves  = ",".join(finding.get("cve_ids") or []) or "vuln"
            msg   = f"fix: remediate {cves} on {asset} [vuln-ai-bot]"
            subprocess.run(["git", "add", "-A"], cwd=repo_path, check=True)
            subprocess.run(["git", "commit", "-m", msg], cwd=repo_path, check=True)

            log.info("remediation.code_diff_applied", repo=repo_path)
            return RemediationResult(success=True, output=f"Patch applied and committed: {msg}")

        except subprocess.CalledProcessError as e:
            return RemediationResult(success=False, output="", error=str(e))
        finally:
            os.unlink(patch_file)

    # ── TERRAFORM ─────────────────────────────────────────────────────────────

    def _run_terraform(self, finding: dict, ai: dict) -> RemediationResult:
        hcl     = ai.get("fix_artefact", "")
        tf_dir  = settings.TERRAFORM_DIR

        if not tf_dir or not os.path.isdir(tf_dir):
            return RemediationResult(
                success=False, output="",
                error="TERRAFORM_DIR not configured or not found."
            )

        patch_file = os.path.join(tf_dir, "_vuln_ai_patch.tf")
        try:
            with open(patch_file, "w") as f:
                f.write(hcl)

            plan = subprocess.run(
                ["terraform", "plan", "-out=vuln_ai.tfplan"],
                cwd=tf_dir, capture_output=True, text=True,
            )
            if plan.returncode != 0:
                return RemediationResult(success=False, output=plan.stdout, error=plan.stderr)

            apply = subprocess.run(
                ["terraform", "apply", "-auto-approve", "vuln_ai.tfplan"],
                cwd=tf_dir, capture_output=True, text=True,
            )
            if apply.returncode == 0:
                log.info("remediation.terraform_success")
                return RemediationResult(success=True, output=apply.stdout)
            else:
                return RemediationResult(success=False, output=apply.stdout, error=apply.stderr)
        except Exception as e:
            return RemediationResult(success=False, output="", error=str(e))
        finally:
            if os.path.exists(patch_file):
                os.unlink(patch_file)
