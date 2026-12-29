import pytest
from fastapi.testclient import TestClient

import sp06.api as api
import sp06.auth as auth
from sp06.config import Settings
from tests.conftest import REQ

PW = "only-for-tests-123"


@pytest.fixture
def people(tmp_path, monkeypatch):
    """One signed-in browser for each role."""
    monkeypatch.setenv("SP06_USERS_FILE", str(tmp_path / "users.json"))
    monkeypatch.setattr(auth, "sessions", auth.Sessions())
    monkeypatch.setattr(api, "cfg", Settings(runs_root=tmp_path / "runs", backend="sim"))
    out = {}
    for name, role in (("rita", "requester"), ("arun", "approver"), ("dev-admin", "admin")):
        auth.add_user(name, role, PW)
        out[role] = TestClient(api.app)
        assert out[role].post("/login", json={"name": name, "password": PW}).status_code == 200
    return out


def test_nobody_gets_in_without_login(people):
    c = TestClient(api.app)
    rid = people["requester"].post("/requests", json=REQ).json()["run_id"]
    for path in ("/runs", f"/runs/{rid}", f"/runs/{rid}/audit", "/catalog", "/me"):
        assert c.get(path).status_code == 401
    for path in ("/requests", f"/runs/{rid}/approve", f"/runs/{rid}/apply", f"/runs/{rid}/drift/accept", f"/runs/{rid}/cleanup"):
        assert c.post(path, json={"token": "x"}).status_code == 401
    assert c.delete(f"/runs/{rid}").status_code == 401
    assert "account" not in c.get("/health").json()


def test_each_role_can_only_do_its_own_actions(people):
    req, app, adm = people["requester"], people["approver"], people["admin"]
    rid = req.post("/requests", json=REQ).json()["run_id"]
    assert req.post(f"/runs/{rid}/approve", json={}).status_code == 403
    assert adm.post(f"/runs/{rid}/approve", json={}).status_code == 403
    assert app.post("/requests", json=REQ).status_code == 403
    assert app.post(f"/runs/{rid}/apply", json={}).status_code == 403
    assert req.post(f"/runs/{rid}/cleanup", json={}).status_code == 403
    assert req.delete(f"/runs/{rid}").status_code == 403


def test_every_changing_route_needs_a_role():
    open_routes = {"/login", "/logout"}
    for r in api.app.routes:
        if {"POST", "PUT", "PATCH", "DELETE"} & set(getattr(r, "methods", None) or ()) and r.path not in open_routes:
            assert any(d.call.__qualname__.startswith("require.") for d in r.dependant.dependencies), r.path


def test_approver_name_comes_from_login_not_from_the_body(people):
    rid = people["requester"].post("/requests", json=REQ).json()["run_id"]
    a = people["approver"].post(f"/runs/{rid}/approve", json={"approver": "someone-else"}).json()
    assert a["approval"]["approver"] == "arun"


def test_wrong_password_locks_after_five_tries(people):
    c = TestClient(api.app)
    codes = [c.post("/login", json={"name": "arun", "password": "nope"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_cross_site_request_is_refused(people):
    r = people["requester"].post("/requests", json=REQ, headers={"origin": "http://evil.example"})
    assert r.status_code == 403


def test_logout_and_password_storage(people, tmp_path):
    assert PW not in (tmp_path / "users.json").read_text(encoding="utf-8")
    people["approver"].post("/logout")
    assert people["approver"].get("/me").status_code == 401


def test_api_end_to_end(people):
    c, ok, adm = people["requester"], people["approver"], people["admin"]
    assert c.get("/health").json()["status"] == "ok"
    assert c.post("/requests", json={**REQ, "region": "bad"}).status_code == 422
    r = c.post("/requests", json=REQ).json()
    rid, pid = r["run_id"], r["plan"]["plan_id"]
    assert c.post(f"/runs/{rid}/apply", json={}).json()["code"] == "no_approval"
    assert ok.post(f"/runs/{rid}/approve", json={}).json()["status"] == "approved"
    assert c.post(f"/runs/{rid}/apply", json={}).json()["verification"]["plan_empty"]
    c.post(f"/runs/{rid}/sandbox/console-tag", json={"address": "module.network.aws_vpc.this", "key": "Owner", "value": "x"})
    d = c.post(f"/runs/{rid}/drift/detect", json={"intent": "unknown"}).json()
    assert d["report"]["recommendation"] == "restore_apply_plan"
    v = {x["check"]: x["passed"] for x in c.get(f"/runs/{rid}/validate").json()}
    assert v["state matches real resources"] is False  # validator independently sees the drift
    assert v["audit chain intact"]
    assert c.get(f"/runs/{rid}/trace").json() and c.get(f"/runs/{rid}/audit").json()
    assert c.get("/catalog/search", params={"q": "encrypted bucket"}).json()[0]["doc"]["id"] == "storage-s3-secure"
    assert c.get("/runs/nope/trace").status_code == 404


def test_dashboard_features(people):
    c, ok, adm = people["requester"], people["approver"], people["admin"]
    assert "SP-06" in c.get("/").text
    assert len(c.get("/catalog").json()) >= 9
    r = c.post("/requests", json=REQ).json()
    rid, plan = r["run_id"], r["plan"]
    assert plan["cost"]["monthly_usd"] == 0.46 and plan["changes"]
    ok.post(f"/runs/{rid}/approve", json={})
    c.post(f"/runs/{rid}/apply", json={})
    assert not any(x["drifted"] for x in c.get(f"/runs/{rid}/resources").json()["resources"])
    vpc = "module.network.aws_vpc.this"
    c.post(f"/runs/{rid}/sandbox/console-tag", json={"address": vpc, "key": "CostCenter", "value": "cc-9"})
    assert any(x["drifted"] for x in c.get(f"/runs/{rid}/resources").json()["resources"])
    d = c.post(f"/runs/{rid}/drift/detect", json={"intent": "intentional"}).json()
    assert d["report"]["recommendation"] == "accept_update_code"
    k = c.post(f"/runs/{rid}/drift/accept").json()
    assert k["status"] == "awaiting_approval" and c.post(f"/runs/{rid}/apply", json={}).json()["code"] == "no_approval"
    ok.post(f"/runs/{rid}/approve", json={"plan_id": k["plan"]["plan_id"]})
    assert c.post(f"/runs/{rid}/apply", json={}).json()["verification"]["plan_empty"]
    h = c.get(f"/runs/{rid}/drift/history").json()
    assert h[0]["classification"] == "intentional" and h[0]["resolution"] == "accepted in code"
    c.post(f"/runs/{rid}/sandbox/console-tag", json={"address": vpc, "key": "Owner", "value": "x"})
    pid = c.post(f"/runs/{rid}/drift/detect", json={"intent": "unknown"}).json()["restore_plan"]["plan_id"]
    ok.post(f"/runs/{rid}/approve", json={"plan_id": pid})
    c.post(f"/runs/{rid}/sandbox/tamper-plan", json={"plan_id": pid})
    assert c.post(f"/runs/{rid}/apply", json={"plan_id": pid}).json()["code"] == "digest_mismatch"
    ch = c.post(f"/runs/{rid}/change", json={**REQ, "want_storage": False}).json()
    assert ch["policy"]["decision"] == "deny"
    assert c.get(f"/runs/{rid}").json()["plans"] and c.get("/runs").json()[0]["run_id"] == rid
    assert adm.delete(f"/runs/{rid}").json()["status"] == "reset" and adm.delete("/runs/../etc").status_code in (400, 404)
