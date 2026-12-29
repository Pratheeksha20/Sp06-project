"""Runner that drives a real Terraform/OpenTofu binary. Same interface as SimRunner.

The tests cover this file with a fake terraform command and AWS-shaped plan JSON. It has NOT been run
against AWS yet. Use SP06_BACKEND=terraform in a sandbox account only.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from . import normalize
from .sim import DestroyNotAuthorized, StalePlanError


class TerraformRunner:
    name = "terraform"

    def __init__(self, workdir: Path, binary: str, account: str, workspace: str):
        self.dir, self.bin, self.account, self.workspace = Path(workdir), binary, account, workspace

    def _run(self, *args, check=True, write=False):
        env = {**os.environ, "TF_IN_AUTOMATION": "1", "TF_INPUT": "0"}
        # Planning and applying can use different AWS profiles, so planning never needs write access.
        profile = os.environ.get("SP06_APPLY_PROFILE" if write else "SP06_PLAN_PROFILE")
        if profile:
            env["AWS_PROFILE"] = profile
        r = subprocess.run([self.bin, *args], cwd=self.dir, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env=env)
        if check and r.returncode != 0:
            raise RuntimeError(f"terraform {args[0]} failed: {r.stderr.strip()[:500]}")
        return r

    def init(self):
        r = self._run("init", "-input=false", "-no-color", check=False)
        if r.returncode == 0:
            r = self._run("workspace", "select", "-or-create=true", self.workspace, check=False)
        return {"ok": r.returncode == 0, "detail": r.stderr.strip()[:300]}

    def fmt_check(self):
        r = self._run("fmt", "-check", "-recursive", check=False)
        return {"ok": r.returncode == 0, "files_needing_format": r.stdout.split()}

    def validate(self):
        r = self._run("validate", "-json", check=False)
        d = json.loads(r.stdout or "{}")
        return {"ok": d.get("valid", False), "errors": [x.get("summary") for x in d.get("diagnostics", [])]}

    def state_serial(self) -> int:
        out = self._run("state", "pull").stdout.strip()
        return json.loads(out)["serial"] if out else 0

    def plan(self, out: Path, refresh_only: bool = False) -> dict:
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        args = ["plan", "-input=false", "-no-color", "-lock=true", f"-out={out}"]
        self._run(*args, *(["-refresh-only"] if refresh_only else []))
        out.chmod(0o600)
        plan = self.show_json(out)
        plan["mode"] = "refresh_only" if refresh_only else "normal"
        # The provider's allowed_account_ids makes Terraform itself fail on any other AWS account.
        plan["meta"] = {"workspace": self._run("workspace", "show").stdout.strip(), "account": self.account,
                        "state_serial": self.state_serial()}
        return plan

    def show_json(self, planfile: Path) -> dict:
        return normalize.plan(json.loads(self._run("show", "-json", str(planfile)).stdout))

    def apply(self, planfile: Path, allow_destroy: bool = False) -> dict:
        plan = self.show_json(planfile)
        real = [c for c in plan["resource_changes"] if c["change"]["actions"] != ["no-op"]]
        if not allow_destroy and any("delete" in c["change"]["actions"] for c in real):
            raise DestroyNotAuthorized("plan contains delete/replace and destroy is not authorized")
        r = self._run("apply", "-input=false", "-no-color", "-lock=true", str(planfile), check=False, write=True)
        if r.returncode != 0:
            if "stale" in r.stderr.lower():
                raise StalePlanError(r.stderr.strip()[:300])
            raise RuntimeError(r.stderr.strip()[:500])
        return {"applied_changes": len(real), "new_serial": self.state_serial()}

    def resources(self) -> list[dict]:
        """What the Terraform state holds. It is not a live read; drift detection does that."""
        out = self._run("show", "-json").stdout.strip()
        root = (json.loads(out) if out else {}).get("values", {}).get("root_module", {})
        found, todo = [], [root]
        while todo:
            m = todo.pop()
            todo += m.get("child_modules", [])
            found += [{"address": r["address"], "type": r["type"], "id": r["values"].get("id", ""),
                       "attrs": {k: v for k, v in normalize.attrs(r["type"], r["values"]).items()
                                 if k == "tags" or (isinstance(v, (str, bool)) and v != "")}}
                      for r in m.get("resources", [])]
        return sorted(found, key=lambda r: r["address"])

    def destroy_all(self) -> list[str]:
        gone = [r["address"] for r in self.resources()]
        self._run("destroy", "-auto-approve", "-input=false", "-no-color", write=True)
        return gone
