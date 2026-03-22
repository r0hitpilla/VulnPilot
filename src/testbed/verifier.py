"""
Testbed Verifier — runs the AI-generated post_fix_verification command on
the testbed host and returns pass/fail + output.

Also optionally triggers a Tenable re-scan of the testbed asset (if
TENABLE_SCAN_ID is configured) to confirm the plugin no longer fires.
"""
import paramiko
import structlog
from src.config import settings

log = structlog.get_logger()


class VerificationResult:
    def __init__(self, passed: bool, output: str, error: str = ""):
        self.passed = passed
        self.output = output
        self.error  = error


class TestbedVerifier:

    def verify(self, testbed_ip: str, verification_cmd: str) -> VerificationResult:
        """
        SSH into the testbed and run the verification command.
        A return code of 0 = verified.
        """
        if not verification_cmd:
            return VerificationResult(
                passed=False, output="",
                error="No verification command provided by AI."
            )

        log.info("verifier.start", host=testbed_ip)
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            ssh.connect(
                hostname=testbed_ip,
                username=settings.SSH_USER,
                key_filename=settings.SSH_KEY_PATH,
                timeout=30,
            )
            _, stdout, stderr = ssh.exec_command(verification_cmd)
            out = stdout.read().decode().strip()
            err = stderr.read().decode().strip()
            rc  = stdout.channel.recv_exit_status()
            ssh.close()

            passed = rc == 0
            log.info("verifier.done", host=testbed_ip, passed=passed, rc=rc)
            return VerificationResult(
                passed=passed,
                output=out,
                error=err if not passed else "",
            )
        except Exception as e:
            log.error("verifier.ssh_error", host=testbed_ip, error=str(e))
            return VerificationResult(passed=False, output="", error=str(e))

    def trigger_tenable_rescan(self, asset_id: str) -> bool:
        """
        Optionally kicks off a Tenable scan targeting just this asset.
        Requires TENABLE_SCAN_ID to be set in config.
        Returns True if scan was launched.
        """
        if not settings.TENABLE_SCAN_ID:
            return False
        try:
            from src.tenable.client import TenableClient
            tc = TenableClient()
            tc.client.post(
                f"{settings.TENABLE_URL}/scans/{settings.TENABLE_SCAN_ID}/launch",
                json={"alt_targets": [asset_id]},
            )
            log.info("verifier.tenable_rescan_launched", asset_id=asset_id)
            return True
        except Exception as e:
            log.warning("verifier.tenable_rescan_failed", error=str(e))
            return False
