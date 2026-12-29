# SP-06 AI-Powered Infrastructure Provisioning and Drift Management

A set of cooperating agents that turns a typed request into reviewed Terraform changes, detects manual console
changes (drift), and either accepts them (update the code) or restores them (normal plan). Every apply needs an
approval tied to the exact plan file.

> By default the project runs against a **built-in sandbox simulator** (no cloud account, no Terraform install,
> no cost). See [Simulated vs real](#simulated-vs-real).

---

## 1. Quick start on Windows (PowerShell)

You need Python 3.11 or newer and Git. The simulator needs nothing else.

```powershell
# In the project folder
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m sp06 demo
```

On Linux or macOS use `python3 -m venv .venv` and `.venv/bin/python` instead.

### Create the users, then start the dashboard

Each person gets one role. The password is typed at a hidden prompt and only its salted hash is stored in
`users.json`, which Git ignores.

```powershell
.\.venv\Scripts\python.exe -m sp06 adduser pratheeksha requester
.\.venv\Scripts\python.exe -m sp06 adduser shreya approver
.\.venv\Scripts\python.exe -m sp06 adduser labadmin admin
.\.venv\Scripts\python.exe -m sp06 serve
```

Open http://127.0.0.1:8006/. API docs are at http://127.0.0.1:8006/docs. Press `Ctrl+C` to stop.

| Role | Can do |
|---|---|
| requester | Request, change, detect drift, propose keeping drift, apply an approved plan, lab helpers |
| approver | Approve a plan that somebody else requested |
| admin | Cleanup, reset, apply an approved plan, lab helpers. Cannot approve |

---

## 2. Use the dashboard

Use two browser windows: a normal one for the requester and a private one for the approver.

1. **Requester:** fill the form and click *Generate & plan*. Try `prod` to see the policy deny it.
2. **Approver:** reload the page, read the plan, click *Approve latest*.
3. **Requester:** reload, click *Apply approved plan*. *Verify* turns green.
4. **Requester, operator console:** set a tag, open S3 public access or delete a resource by hand.
5. **Requester, Drift tab:** pick the intent and click *Detect drift*. Choose *Keep the change* or *Restore*.
   Both only prepare a plan. The approver must approve it before it can be applied.
6. **Tamper test:** click *Tamper with plan file* before or after approval. Approve or Apply is refused and a new plan appears.
7. **Request storage removal** shows the delete being denied.

---

## 3. Features

**Workflow**
- Typed request with owner, region, environment and budget. Free text such as `owner=siri region=us-east-1 env=sandbox budget=20` also works.
- Module selection from an approved catalog using retrieval (RAG), with environment and cost limits. Unapproved or too-expensive modules are rejected with a reason.
- Terraform generation from approved modules (network and S3 storage), plus format, validate and init checks.
- Plans with machine-readable JSON evidence and policy results.
- Cost estimate per plan from list-price assumptions stored with each module.

**Drift management**
- Manual console changes are found with a refresh-only plan. A refresh-only plan only reports drift and does not restore anything.
- The drift agent compares the refresh-only plan with the normal plan and recommends one of:
  - `accept_update_code`: the change is an intentional, additive, non-required tag. The code is updated and state is synced.
  - `restore_apply_plan`: a normal plan puts the resource back to the declared configuration.
  - `manual_review`: the restore plan would delete or touch unrelated resources.
- Security-relevant drift (encryption, public access, versioning, required tags, deletions) can never be accepted as intentional.
- Resources deleted outside Terraform are recreated by the restore plan.

**Safety**
- Approval is signed and bound to the account, workspace, digest of the plan that was reviewed, and an expiry (15 minutes). Any change to the plan file, an expired approval, a forged approval or a stale state blocks the apply and creates a new plan for review.
- Every action needs login. The approver is the signed-in user and must differ from the person who asked for the change.
- Apply checks and uses one private copy of the plan, and each plan can be applied only once.
- Delete and replace actions are denied by policy and also refused by the engine, so two layers stop them.
- Ten policy rules (P001 to P010): region, environment, delete/replace, budget, resource quota, required tags, S3 security, approved resource types, account/workspace, and unchanged provider settings.
- Quotas and rules live in code (`sp06/config.py`, `sp06/agents/policy.py`), outside any model.
- State has a single-writer lock. Plan files are private (0600 in a 0700 folder). Secrets are redacted from traces and audit logs.
- Cleanup (destroy) needs a separate token (`SP06_CLEANUP_TOKEN`) and is never part of a normal approval.

**Dashboard and extras**
- Web dashboard with live resource map, plan viewer, policy verdicts and pipeline progress.
- Cost annotation on every plan, with the assumptions behind each line.
- Drift-history log: every detected drift classified as intentional, unauthorized or unclassified, with how it was resolved.
- Module-catalog browser with search over the approved modules and runbooks.
- Lab helpers for the demo: console tag change, open S3 public access, delete a resource, tamper with a plan, reset a run.

**Evidence and verification**
- Hash-chained audit log, so edits to past entries are detected.
- Trace of each step: input, retrieved evidence, tool call, policy decision, output.
- An independent validator re-checks results from the raw files without using the agents (12 checks).

### The six agents

| Agent | File | Job |
|---|---|---|
| Requirements | `sp06/agents/requirements.py` | Request to validated spec |
| Architecture | `sp06/agents/architecture.py` | Pick approved modules (RAG, cost, environment) |
| IaC | `sp06/agents/iac.py` | Generate and validate Terraform; patch tags |
| Drift | `sp06/agents/drift.py` | Interpret plans; accept vs restore |
| Policy | `sp06/agents/policy.py` | Security, budget and approval-bound rules |
| Execution | `sp06/agents/execution.py` | Apply the reviewed saved plan; verify |

`sp06/workflow.py` connects them.

---

## 4. Outputs

After `python -m sp06 demo`, look in `artifacts/`:

| File | What it is |
|---|---|
| `acceptance-report.md` | Pass/fail table for AC-01 to AC-04, cleanup and validation |
| `plans/` | Initial, drift (refresh-only), restore and re-review plans |
| `approval-audit.jsonl` | Hash-chained approval and apply audit |
| `policy-results.json` | Policy decision for every plan |
| `evidence/` | Initial plan, drift report and cleanup record |
| `trace.json` | Step-by-step demo trace |
| `independent-validation.json` | Results of the independent checks |

Other documents: `docs/state-handling.md` (state procedure), `terraform/modules/` (the Terraform modules).

---

## 5. Acceptance tests

| Test | Covered by |
|---|---|
| AC-01 valid request provisions resources | demo, `test_ac01_*` |
| AC-02 manual tag change, refresh-only evidence, restore | demo, `test_ac02_*` |
| AC-03 approve, then alter the plan: blocked, new review | demo, `test_ac03_*`, expiry, forged and stale tests |
| AC-04 prohibited delete denied, resource intact | demo, `test_ac04_*` |

Run only one group while developing:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_workflow.py -k ac03
```

---

## 6. Configuration

| Setting | Where | Default |
|---|---|---|
| Sandbox account, allowed regions and environments, budget cap, resource quota, approval lifetime | `sp06/config.py` | `111122223333`, `us-east-1`/`eu-west-1`, `sandbox`/`dev`, $25, 10, 900 s |
| `SP06_ACCOUNT_ID`, `SP06_ALLOWED_REGIONS` | environment | dummy account; `us-east-1,eu-west-1`. The account ID is required for real Terraform |
| `SP06_PLAN_PROFILE`, `SP06_APPLY_PROFILE` | environment | separate AWS profiles for planning and applying |
| `SP06_USERS_FILE` | environment | `users.json` |
| `SP06_BACKEND` | environment | `sim` (use `terraform` for the real CLI) |
| `SP06_APPROVAL_KEY` | environment | random key saved in `runs/.approval_key` |
| `SP06_CLEANUP_TOKEN` | environment | unset, so cleanup is denied |

---

## 7. Simulated vs real

- **Real:** the Terraform modules and the generated root configuration (real HCL), the policy rules, approvals, audit, and all tests.
- **Simulated:** the cloud. `sp06/engine/sim.py` produces plan JSON in the `terraform show -json` shape and models state, locking, saved plans and stale plans. `SimConsole` plays the operator making manual changes.
- **Not run against AWS yet:** `sp06/engine/real.py` (real Terraform, `SP06_BACKEND=terraform`). Its tests use a fake
  `terraform` command that answers in the nested shape the AWS provider uses. OPA and Checkov run automatically if installed;
  the Rego files in `policies/` have not been run on this machine (`opa test policies` runs them).
- **Not used:** an LLM, LangGraph/LangChain, pgvector and Infracost. The agents are deterministic and retrieval is a local TF-IDF search.

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: fastapi` | Use `.\.venv\Scripts\python.exe`, not plain `python`, and install `requirements.txt`. |
| `login required` | Sign in again. Restarting the server signs everybody out. |
| `role ... cannot do this` | Sign in as a user with the role shown in the message. |
| Port 8006 in use | Stop the other server, or edit the port in `sp06/__main__.py`. |
| API returns `unknown run` | The run folder is missing. Submit the request again and use the new `run_id`. |
| `approval refused: separation_of_duties` | Sign in as a different person: nobody can approve their own request. |
| `blocked: digest_mismatch` / `stale_plan` / `expired` | Expected safety behavior. Approve the new plan from the response and apply it. |
| Start over (simulator only) | `Remove-Item -Recurse -Force runs, artifacts/demo-runs`, then rerun. Never do this with real AWS: it deletes the Terraform state. |

## 9. Limits

- Someone who can edit files on the server computer can also read the approval key there. Keep that computer private.
- On Windows, plan files are protected only by the permissions of your user folder, because Windows has no `0600` mode.

One provider (AWS resource shapes), one sandbox account, no production, no import of unmanaged resources, no destroy outside the cleanup path. Drift intent is declared by a person, never guessed by the agent.
