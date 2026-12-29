"""Execution agent: applies only a reviewed saved plan, then verifies a repeat plan."""
from __future__ import annotations

import secrets
import shutil
from pathlib import Path

from .. import approval as appr
from ..engine import DestroyNotAuthorized, StalePlanError
from .drift import actionable


class ExecutionAgent:
    def __init__(self, runner, cfg, audit):
        self.runner, self.cfg, self.audit = runner, cfg, audit

    def apply(self, plan_path: Path, approval: dict, verify_dir: Path) -> dict:
        # Check and apply one private copy, so the file cannot be swapped between the check and the apply.
        sealed = Path(plan_path).with_name(f".apply-{secrets.token_hex(8)}.tfplan")
        try:
            shutil.copyfile(plan_path, sealed)
            sealed.chmod(0o600)
            appr.verify(approval, sealed, self.cfg)
            self.audit.record("apply_started", plan_id=approval["plan_id"], digest=approval["plan_digest"],
                              approver=approval["approver"])
            res = self.runner.apply(sealed, allow_destroy=False)
        except appr.ApprovalError as e:
            return self._blocked(approval, e.code, str(e))
        except StalePlanError as e:
            return self._blocked(approval, "stale_plan", str(e))
        except DestroyNotAuthorized as e:
            return self._blocked(approval, "destroy_not_authorized", str(e))
        finally:
            sealed.unlink(missing_ok=True)
        verify = self.runner.plan(Path(verify_dir) / "verify.tfplan.json")
        remaining = [{"address": c["address"], "actions": c["change"]["actions"]} for c in actionable(verify)]
        out = {"status": "applied", **res,
               "verification": {"plan_empty": not remaining, "remaining_changes": remaining,
                                "explanation": "repeat plan has no changes" if not remaining
                                else "repeat plan still proposes changes; review before next apply"}}
        self.audit.record("apply_completed", plan_id=approval["plan_id"], result=out)
        return out

    def _blocked(self, approval, code, msg):
        self.audit.record("apply_blocked", plan_id=approval.get("plan_id"), code=code, message=msg)
        return {"status": "blocked", "code": code, "message": msg, "action_required": "re-plan and obtain a new approval"}
