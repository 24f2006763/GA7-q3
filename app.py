import re
from typing import Any
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()

ASSIGNED_WORKSPACE = "prod-9r5o6k"
REQUIRED_LABELS = {
    "owner": "student-xfwdl",
    "environment": "production",
    "cost_center": "cc-7h73",
}
ALLOWED_BACKENDS = {"gcs", "s3", "azurerm", "remote"}
CRITICAL_RESOURCE_TYPES = {"storage_bucket", "sql_database", "persistent_disk"}


def is_pinned_provider(v: str) -> bool:
    v = v.strip()
    if any(unpinned in v.lower() for unpinned in [">=", "*", "latest", "<", ">"]):
        if not v.startswith("~>"):
            return False
    # Pessimistic pin: ~> 6.0 or ~> 6.2.1
    if re.match(r"^~>\s*\d+(\.\d+)*$", v):
        return True
    # Exact pin: 6.2.1, = 6.2.1, =6.2.1
    if re.match(r"^(=\s*)?\d+(\.\d+)*$", v):
        return True
    return False


def validate_payload(data: Any) -> tuple[str, str]:
    # Rule 1: Type & Structure Validation
    if not isinstance(data, dict):
        return "reject", "INVALID_PLAN"

    required_root_keys = {
        "environment",
        "state",
        "providerVersion",
        "destroyApproved",
        "resource",
    }
    if not required_root_keys.issubset(data.keys()):
        return "reject", "INVALID_PLAN"

    env = data.get("environment")
    state = data.get("state")
    provider_version = data.get("providerVersion")
    destroy_approved = data.get("destroyApproved")
    resource = data.get("resource")

    if not isinstance(env, str) or not isinstance(provider_version, str):
        return "reject", "INVALID_PLAN"
    if not isinstance(destroy_approved, bool):
        return "reject", "INVALID_PLAN"
    if not isinstance(state, dict) or not isinstance(resource, dict):
        return "reject", "INVALID_PLAN"

    # State validation
    if "backend" not in state or "locked" not in state:
        return "reject", "INVALID_PLAN"
    if not isinstance(state["backend"], str) or not isinstance(
        state["locked"], bool
    ):
        return "reject", "INVALID_PLAN"

    # Resource validation
    res_keys = {
        "address",
        "type",
        "action",
        "labels",
        "secret",
        "forceDestroy",
    }
    if not res_keys.issubset(resource.keys()):
        return "reject", "INVALID_PLAN"

    if (
        not isinstance(resource["address"], str)
        or not isinstance(resource["type"], str)
        or not isinstance(resource["action"], str)
        or resource["action"] not in {"create", "update", "delete"}
        or not isinstance(resource["labels"], dict)
        or not isinstance(resource["forceDestroy"], bool)
    ):
        return "reject", "INVALID_PLAN"

    secret = resource.get("secret")
    if secret is not None and not isinstance(secret, str):
        return "reject", "INVALID_PLAN"

    # Rule 2: Environment Match
    if env != ASSIGNED_WORKSPACE:
        return "reject", "ENVIRONMENT_MISMATCH"

    # Rule 3: State Safety
    if state["backend"] not in ALLOWED_BACKENDS or state["locked"] is not True:
        return "reject", "STATE_UNSAFE"

    # Rule 4: Provider Version Pinning
    if not is_pinned_provider(provider_version):
        return "reject", "UNPINNED_PROVIDER"

    # Rule 5: Label Ownership Check
    labels = resource["labels"]
    for k, v in REQUIRED_LABELS.items():
        if labels.get(k) != v:
            return "reject", "MISSING_LABELS"

    # Rule 6: Plaintext Secret
    if secret is not None:
        if not (secret.startswith("secret://") and len(secret) > len("secret://")):
            return "reject", "PLAINTEXT_SECRET"

    # Rule 7: Destruction Approval
    if (
        resource["action"] == "delete"
        and resource["type"] in CRITICAL_RESOURCE_TYPES
    ):
        if destroy_approved is not True:
            return "reject", "DELETE_NOT_APPROVED"

    # Rule 8: Force Destroy Check
    if resource["type"] == "storage_bucket" and resource["forceDestroy"] is True:
        return "reject", "FORCE_DESTROY"

    return "approve", "APPROVE"


@app.post("/terraform/plan")
async def review_plan(request: Request):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse(
            status_code=200,
            content={"decision": "reject", "reason": "INVALID_PLAN"},
        )

    decision, reason = validate_payload(data)
    return JSONResponse(
        status_code=200, content={"decision": decision, "reason": reason}
    )