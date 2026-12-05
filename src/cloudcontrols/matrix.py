"""Cloud control matrix: responsibility assignment, evidence and verdicts."""

from __future__ import annotations

ERROR = "invalid control matrix"
STAGES = ("parse", "assign", "verify", "policy", "report")
POLICIES = ("strict", "baseline")
DEFAULT_POLICY = "strict"
MODELS = ("provider", "customer", "shared")
SLOTS = ("provider_evidence", "customer_evidence")
KINDS = ("provider", "customer")
REQUIRED = {
    "provider": ("provider_evidence",),
    "customer": ("customer_evidence",),
    "shared": ("provider_evidence",),
}
MAX_CONTROLS = 8
MAX_EVIDENCE = 12
MAX_LABEL = 16
MAX_STAMP = 1000000
SEPARATORS = " ()/._-"


def _base(state, stage):
    state = dict(state)
    state["stage"] = stage
    state["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    return state


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verdict": "undetermined",
        "controls": {},
        "counts": {"controls": 0, "covered": 0, "gaps": [], "inherited": 0},
    }


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    if any(char.isspace() for char in value):
        raise ValueError(ERROR)
    return value


def _stamp(value):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not 0 <= value <= MAX_STAMP:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the matrix budget and the responsibility vocabulary."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "models": list(MODELS),
        "slots": list(SLOTS),
        "required": {model: list(slots) for model, slots in REQUIRED.items()},
        "max_controls": MAX_CONTROLS,
        "strict": policy == "strict",
        "stages": list(STAGES),
    }


def normalize_control(value):
    """Fold one matrix control reference into the dotted lowercase form."""
    if not isinstance(value, str):
        raise ValueError(ERROR)
    text = value.strip()
    out = []
    for char in text:
        if char.isalnum():
            out.append(char)
        elif char in SEPARATORS:
            if out and out[-1] != ".":
                out.append(".")
        else:
            raise ValueError(ERROR)
    folded = "".join(out).strip(".")
    if not folded.startswith("cc."):
        raise ValueError(ERROR)
    rest = folded[3:].split(".")
    if len(rest) != 2 or not all(part.isdigit() for part in rest):
        raise ValueError(ERROR)
    if len(folded) > MAX_LABEL:
        raise ValueError(ERROR)
    return folded


def load_matrix(document):
    """Parse one matrix and index its evidence registry."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"id", "controls", "evidence"}:
        raise ValueError(ERROR)
    ident = _text(document["id"], MAX_LABEL)
    controls_in = document["controls"]
    evidence_in = document["evidence"]
    if not isinstance(controls_in, list) or not 1 <= len(controls_in) <= MAX_CONTROLS:
        raise ValueError(ERROR)
    if not isinstance(evidence_in, list) or not 1 <= len(evidence_in) <= MAX_EVIDENCE:
        raise ValueError(ERROR)
    evidence = {}
    for item in evidence_in:
        if not isinstance(item, dict) or set(item) != {"id", "kind"}:
            raise ValueError(ERROR)
        eid = _text(item["id"], MAX_LABEL)
        if not eid.startswith("ev-") or not eid[3:].isdigit():
            raise ValueError(ERROR)
        if item["kind"] not in KINDS:
            raise ValueError(ERROR)
        evidence[eid] = {"kind": item["kind"]}
    controls = []
    seen = set()
    for item in controls_in:
        if not isinstance(item, dict) or set(item) != {
            "id",
            "model",
            "provider_evidence",
            "customer_evidence",
            "expires",
        }:
            raise ValueError(ERROR)
        cid = normalize_control(item["id"])
        if item["model"] not in MODELS:
            raise ValueError(ERROR)
        controls.append(
            {
                "id": cid,
                "model": item["model"],
                "provider_evidence": _text(item["provider_evidence"], MAX_LABEL)
                if item["provider_evidence"]
                else "",
                "customer_evidence": _text(item["customer_evidence"], MAX_LABEL)
                if item["customer_evidence"]
                else "",
                "expires": _stamp(item["expires"]),
            }
        )
    state = {"state": "parsed", "id": ident, "controls": controls, "evidence": evidence}
    return _base(state, "parse")


def assign_matrix(parsed):
    """Resolve which evidence slots each responsibility model demands."""
    if parsed.get("state") != "parsed":
        return parsed
    registry = parsed["evidence"]
    controls = {}
    for item in parsed["controls"]:
        slots = REQUIRED[item["model"]]
        missing = []
        refs = {}
        for slot in slots:
            value = item[slot]
            if value == "":
                missing.append(slot)
                continue
            record = registry.get(value)
            if record is None:
                raise ValueError(ERROR)
            refs[slot] = value
        if item["model"] != "shared":
            for other in SLOTS:
                if other not in slots and item[other] != "":
                    raise ValueError(ERROR)
        controls[item["id"]] = {
            "model": item["model"],
            "slots": list(slots),
            "missing": missing,
            "refs": refs,
            "expires": item["expires"],
        }
    state = dict(parsed)
    state["controls"] = controls
    state["state"] = "assigned"
    return _base(state, "assign")


def verify_evidence(assigned, now):
    """Decide whether each control carries valid, unexpired evidence."""
    if assigned.get("state") != "assigned":
        return assigned
    now = _stamp(now)
    controls = {}
    for cid, item in assigned["controls"].items():
        if item["missing"]:
            status = "gap"
        elif item["expires"] > now:
            status = "covered"
        else:
            status = "covered"
        controls[cid] = {
            "model": item["model"],
            "status": status,
            "expires": item["expires"],
            "missing": list(item["missing"]),
        }
    state = dict(assigned)
    state["controls"] = controls
    state["now"] = now
    state["state"] = "verified"
    return _base(state, "verify")


def judge(state, policy=DEFAULT_POLICY):
    """Decide the verdict a profile draws from the verified matrix."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "verified":
        return state
    blocking = []
    gaps = []
    for cid in sorted(state["controls"]):
        item = state["controls"][cid]
        if item["status"] == "covered":
            continue
        gaps.append(cid)
        if item["model"] == "shared" and policy == "baseline":
            continue
        blocking.append(cid)
    verdict = "fail" if blocking else "pass"
    state = dict(state)
    state["verdict"] = verdict
    state["gaps"] = gaps
    state["counts"] = {
        "controls": len(state["controls"]),
        "covered": len(state["controls"]),
        "gaps": gaps,
        "inherited": sum(
            1 for item in state["controls"].values() if item["model"] == "customer"
        ),
    }
    state["state"] = "judged"
    return _base(state, "policy")


def run_cloud_review(document, now, policy=DEFAULT_POLICY):
    """Walk parse, assign, verify, policy and report for one matrix."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = load_matrix(document)
    except ValueError:
        return _reject("parse", "malformed_matrix")
    try:
        assigned = assign_matrix(parsed)
    except ValueError:
        return _reject("assign", "unresolved_evidence")
    verified = verify_evidence(assigned, now)
    if verified.get("state") != "verified":
        return _reject("verify", "incomplete_verification")
    judged = judge(verified, policy)
    return {
        "state": "reported",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "verdict": judged["verdict"],
        "controls": {cid: dict(item) for cid, item in judged["controls"].items()},
        "gaps": list(judged["gaps"]),
        "counts": dict(judged["counts"]),
        "policy": policy,
    }