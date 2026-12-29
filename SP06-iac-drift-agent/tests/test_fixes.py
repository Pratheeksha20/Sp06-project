"""One test for each weakness found in the review, so that it cannot come back."""
import importlib
import json
import sys
import types
from pathlib import Path

import pytest

import sp06.engine.filelock as filelock
from sp06.agents.requirements import RequestError
from sp06.engine import SimConsole, SimRunner, StalePlanError, normalize
from sp06.engine.real import TerraformRunner
from sp06.workflow import Workflow
from tests.conftest import REQ
from tests.test_workflow import BUCKET, VPC, provisioned

PAB = "module.storage.aws_s3_bucket_public_access_block.this"


# ---- approval is bound to the plan that was reviewed ----------------------
def test_plan_changed_before_approval_is_refused(cfg):
    wf = Workflow.create(cfg, REQ)
    b = wf.prepare()
    doc = json.loads(Path(b["path"]).read_text(encoding="utf-8"))
    for c in doc["plan"]["resource_changes"]:
        if c["address"] == PAB:
            c["change"]["after"]["block_public_acls"] = False
    Path(b["path"]).write_text(json.dumps(doc), encoding="utf-8")
    r = wf.approve(b["plan_id"])
    assert r["status"] == "refused" and r["code"] == "digest_mismatch" and r["new_plan"]["decision"] == "allow"
    assert wf.apply(b["plan_id"])["code"] == "no_approval"
    assert SimConsole(wf.dir).known_addresses() == []


def test_requester_cannot_approve_own_change(cfg):
    wf = Workflow.create(cfg, REQ, actor="rita")
    b = wf.prepare()
    assert wf.approve(b["plan_id"], "rita")["code"] == "separation_of_duties"


def test_replan_keeps_the_original_requester(cfg):
    wf = Workflow.create(cfg, REQ, actor="rita")
    b = wf.prepare()
    wf.approve(b["plan_id"], "arun")
    wf.lab_tamper_plan(b["plan_id"])
    wf.actor = "dev-admin"
    new = wf.apply(b["plan_id"])["new_plan"]["plan_id"]
    assert wf.approve(new, "rita")["code"] == "separation_of_duties"


def test_apply_sent_twice_runs_once(cfg):
    wf = provisioned(cfg)
    first = next(iter(wf.ctx["plans"]))
    plans, serial = len(wf.ctx["plans"]), wf.runner.state_serial()
    assert wf.apply(first)["code"] == "already_applied"
    assert (len(wf.ctx["plans"]), wf.runner.state_serial()) == (plans, serial)


def test_sealed_copy_is_removed_after_apply(cfg):
    assert not list((provisioned(cfg).dir / "plans").glob(".apply-*"))


def test_accept_is_refused_if_more_drift_appeared(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "CostCenter", "1")
    wf.detect_drift("intentional")
    SimConsole(wf.dir).set_attr(PAB, "block_public_acls", False)
    assert wf.accept_drift()["status"] == "refused"
    assert wf.approve(wf.ctx["latest_plan_id"])["status"] == "refused"
    assert json.loads((wf.dir / "terraform.tfvars.json").read_text(encoding="utf-8"))["extra_tags"] == {}


def test_names_must_start_with_sp06(cfg):
    with pytest.raises(RequestError):
        Workflow.create(cfg, {**REQ, "project": "payroll"})


# ---- Windows --------------------------------------------------------------
def test_lock_works_with_only_the_windows_module(monkeypatch, tmp_path):
    held = set()

    def locking(fd, mode, n):
        if mode == 2:
            if held:
                raise PermissionError(13, "Permission denied")
            held.add(fd)
        else:
            held.discard(fd)

    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=locking))
    monkeypatch.setitem(sys.modules, "fcntl", None)  # importing it now fails, as on Windows
    try:
        importlib.reload(filelock)
        with open(tmp_path / "l", "w") as a, open(tmp_path / "l", "w") as b:
            filelock.acquire(a)
            with pytest.raises(OSError):
                filelock.acquire(b)
            filelock.release(a)
            filelock.acquire(b)
    finally:
        monkeypatch.undo()
        importlib.reload(filelock)


# ---- AWS-shaped plans through the real runner -----------------------------
def aws_shape(typ, a):
    """Nest attributes the way the AWS provider does."""
    if a is None:
        return None
    a = json.loads(json.dumps(a))
    if "sse_algorithm" in a:
        return {"expected_bucket_owner": None, "rule": [{"apply_server_side_encryption_by_default": [
            {"kms_master_key_id": "", "sse_algorithm": a["sse_algorithm"]}], "bucket_key_enabled": None}]}
    if "status" in a:
        return {"mfa": None, "versioning_configuration": [{"status": a["status"], "mfa_delete": ""}]}
    if "tags" in a:
        a["tags_all"] = a["tags"]
    if typ == "aws_s3_bucket":
        a["versioning"] = [{"enabled": True}]
    return a


@pytest.fixture
def real(monkeypatch, cfg):
    """TerraformRunner with a fake `terraform` command that answers in AWS-shaped JSON."""
    sims = {}

    def fake(self, *args, check=True, write=False):
        sim = sims.setdefault(self.dir, SimRunner(self.dir, self.account, self.workspace))
        out, err, code = "", "", 0
        if args[0] == "plan":
            path = next(a for a in args if a.startswith("-out="))[5:]
            sim.plan(Path(path), refresh_only="-refresh-only" in args)
        elif args[0] == "show" and len(args) == 3:
            p = sim.show_json(Path(args[2]))
            for sec in ("resource_changes", "resource_drift"):
                for c in p[sec]:
                    for side in ("before", "after"):
                        c["change"][side] = aws_shape(c["type"], c["change"][side])
            # A provider refresh of computed copies must not count as drift.
            p["resource_drift"].append({"address": BUCKET, "type": "aws_s3_bucket", "change": {"actions": ["update"],
                                       "before": {"tags": {}, "versioning": []}, "after": {"tags": None, "versioning": [{"enabled": True}]}}})
            out = json.dumps(p)
        elif args[0] == "show":
            out = json.dumps({"values": {"root_module": {"child_modules": [{"resources": [
                {"address": a, "type": r["type"], "values": {"id": r["id"], **aws_shape(r["type"], r["attrs"])}}
                for a, r in sim._state()["resources"].items()]}]}}})
        elif args[0] == "apply":
            assert write
            try:
                sim.apply(Path(args[-1]))
            except StalePlanError:
                code, err = 1, "Error: Saved plan is stale"
        elif args[:2] == ("state", "pull"):
            out = json.dumps({"serial": sim.state_serial()})
        elif args[:2] == ("workspace", "show"):
            out = self.workspace + "\n"
        elif args[0] == "validate":
            out = '{"valid": true, "diagnostics": []}'
        return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)

    monkeypatch.setattr(TerraformRunner, "_run", fake)
    monkeypatch.setattr("sp06.engine.shutil.which", lambda name: "terraform" if name == "terraform" else None)
    cfg.backend, cfg.account_id = "terraform", "222233334444"
    return cfg


def test_real_shape_full_cycle(real):
    wf = provisioned(real)  # AC-01
    assert not any(r["drifted"] for r in wf.snapshot()["resources"])
    assert wf.detect_drift()["report"]["drift_detected"] is False  # computed copies are not drift
    SimConsole(wf.dir).set_tag(VPC, "CostCenter", "1")
    d = wf.detect_drift("intentional")
    assert d["report"]["recommendation"] == "accept_update_code"
    pid = wf.accept_drift()["plan"]["plan_id"]
    wf.approve(pid)
    assert wf.apply(pid)["verification"]["plan_empty"]
    SimConsole(wf.dir).set_tag(VPC, "Owner", "mallory")  # AC-02
    pid = wf.detect_drift()["restore_plan"]["plan_id"]
    wf.approve(pid)
    wf.lab_tamper_plan(pid)  # AC-03
    r = wf.apply(pid)
    assert r["code"] == "digest_mismatch"


def test_real_shape_weak_bucket_is_still_denied(real, monkeypatch):
    wf = Workflow.create(real, REQ)
    monkeypatch.setattr("tests.test_fixes.aws_shape", lambda t, a: {"rule": []} if t.endswith("encryption_configuration") else
                        ({"versioning_configuration": [{"status": "Suspended"}]} if t.endswith("versioning") else a))
    b = wf.prepare()
    assert b["policy"]["decision"] == "deny" and [v["rule"] for v in b["policy"]["violations"]] == ["P007", "P007"]


def test_real_bucket_changes_that_matter_are_kept_as_drift():
    before, after = {"tags": {}, "policy": ""}, {"tags": {}, "policy": "public"}
    p = normalize.plan({"resource_drift": [{"address": BUCKET, "type": "aws_s3_bucket",
                                            "change": {"actions": ["update"], "before": before, "after": after}}]})
    assert len(p["resource_drift"]) == 1


def test_real_backend_needs_a_real_account_id(cfg, monkeypatch):
    monkeypatch.setattr("sp06.engine.shutil.which", lambda name: "terraform" if name == "terraform" else None)
    cfg.backend = "terraform"
    with pytest.raises(RuntimeError, match="SP06_ACCOUNT_ID"):
        Workflow.create(cfg, REQ)
