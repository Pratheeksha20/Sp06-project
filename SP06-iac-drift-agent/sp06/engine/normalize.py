"""Turns real `terraform show -json` attributes into the flat shape that the policy and drift code read.

The AWS provider nests some settings in blocks and adds computed copies. For example, encryption is
rule[0].apply_server_side_encryption_by_default[0].sse_algorithm, and every tag also shows up in tags_all.
A block that is missing or has an unexpected shape becomes None, so the policy denies it (fail closed).
"""
from __future__ import annotations

import copy

TAGGABLE = {"aws_vpc", "aws_subnet", "aws_s3_bucket"}
# Computed copies only. Anything not listed here is still reported as drift.
COMPUTED_COPIES = {
    "aws_vpc": {"tags_all"},
    "aws_subnet": {"tags_all"},
    # Encryption and versioning are checked on their own resources; the bucket only mirrors them.
    "aws_s3_bucket": {"tags_all", "versioning", "server_side_encryption_configuration"},
}


def _only(blocks):
    return blocks[0] if isinstance(blocks, list) and len(blocks) == 1 and isinstance(blocks[0], dict) else {}


def attrs(rtype: str, values: dict | None) -> dict | None:
    if values is None:
        return None
    out = {k: v for k, v in copy.deepcopy(values).items() if k not in COMPUTED_COPIES.get(rtype, set())}
    if rtype in TAGGABLE:
        out["tags"] = out.get("tags") or {}
    if rtype == "aws_s3_bucket_server_side_encryption_configuration" and "rule" in out:
        default = _only(_only(out.pop("rule")).get("apply_server_side_encryption_by_default"))
        out["sse_algorithm"] = default.get("sse_algorithm")
        out["kms_master_key_id"] = default.get("kms_master_key_id") or ""
    if rtype == "aws_s3_bucket_versioning" and "versioning_configuration" in out:
        out["status"] = _only(out.pop("versioning_configuration")).get("status")
    return out


def plan(raw: dict) -> dict:
    out = copy.deepcopy(raw)
    for section in ("resource_changes", "resource_drift"):
        for c in out.get(section, []):
            for side in ("before", "after"):
                c["change"][side] = attrs(c["type"], c["change"].get(side))
    # Drop drift entries whose only difference was a computed copy.
    out["resource_drift"] = [c for c in out.get("resource_drift", []) if c["change"]["before"] != c["change"]["after"]]
    out.setdefault("resource_changes", [])
    return out
