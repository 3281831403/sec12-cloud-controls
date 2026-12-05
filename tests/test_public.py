"""Public smoke tests for cloud control matrix review."""

from __future__ import annotations

import pytest

from cloudcontrols import (
    DEFAULT_POLICY,
    STAGES,
    assign_matrix,
    judge,
    load_matrix,
    normalize_control,
    profile,
    run_cloud_review,
    verify_evidence,
)

EVIDENCE = [{"id": "ev-1", "kind": "provider"}, {"id": "ev-2", "kind": "customer"}]


def control(cid="cc-1.1", model="shared", provider="ev-1", customer="ev-2", expires=200):
    return {
        "id": cid,
        "model": model,
        "provider_evidence": provider,
        "customer_evidence": customer,
        "expires": expires,
    }


def matrix(controls=None, evidence=None):
    base = [
        control("cc-1.1", "shared", "ev-1", "ev-2"),
        control("cc-1.2", "provider", "ev-1", ""),
        control("cc-1.3", "customer", "", "ev-2"),
    ]
    return {
        "id": "cm-1",
        "controls": base if controls is None else list(controls),
        "evidence": EVIDENCE if evidence is None else list(evidence),
    }


def assigned(document):
    return assign_matrix(load_matrix(document))


def verified(document, now=200):
    return verify_evidence(assigned(document), now)


def test_profile_and_reference_folding():
    front = profile()
    assert front["policy"] == DEFAULT_POLICY and front["strict"] is True
    assert front["stages"] == list(STAGES)
    assert front["models"] == ["provider", "customer", "shared"]
    assert front["required"]["shared"] == ["provider_evidence", "customer_evidence"]
    assert front["required"]["provider"] == ["provider_evidence"]
    assert normalize_control("CC-1.1") == "cc.1.1"
    assert normalize_control("CC 1.1") == "cc.1.1"
    assert normalize_control(" cc_1.1 ") == "cc.1.1"
    with pytest.raises(ValueError):
        normalize_control("cc-1")
    with pytest.raises(ValueError):
        profile("lenient")


def test_parsing_refuses_repeated_entries():
    twice = matrix([control("cc-1.1"), control("cc 1.1", "provider", "ev-1", "")])
    with pytest.raises(ValueError):
        load_matrix(twice)
    doubled = matrix(
        evidence=[{"id": "ev-1", "kind": "provider"}, {"id": "ev-1", "kind": "customer"}]
    )
    with pytest.raises(ValueError):
        load_matrix(doubled)
    bad = matrix(evidence=[{"id": "evidence-1", "kind": "provider"}])
    with pytest.raises(ValueError):
        load_matrix(bad)
    assert load_matrix(matrix())["stages"] == ["parse"]


def test_assignment_requires_both_sides_of_shared_controls():
    only_provider = matrix([control("cc-1.1", "shared", "ev-1", "")])
    out = verified(only_provider)
    assert out["controls"]["cc.1.1"]["missing"] == ["customer_evidence"]
    assert out["controls"]["cc.1.1"]["status"] == "gap"
    wrong_kind = matrix([control("cc-1.1", "provider", "ev-2", "")])
    with pytest.raises(ValueError):
        assigned(wrong_kind)
    stray_side = matrix([control("cc-1.1", "provider", "ev-1", "ev-2")])
    with pytest.raises(ValueError):
        assigned(stray_side)


def test_attestation_expiry_boundary():
    edge = verified(matrix(), 200)
    assert edge["controls"]["cc.1.1"]["status"] == "covered"
    assert edge["stages"] == ["parse", "assign", "verify"]
    stale = verified(matrix(), 201)
    assert stale["controls"]["cc.1.1"]["status"] == "expired"
    assert judge(stale)["verdict"] == "fail"


def test_policy_waives_inherited_gaps_only():
    provider_gap = matrix([control("cc-1.1", "provider", "", "")])
    strict = run_cloud_review(provider_gap, 200)
    assert strict["verdict"] == "fail"
    assert strict["counts"]["gaps"] == ["cc.1.1"]
    baseline = run_cloud_review(provider_gap, 200, "baseline")
    assert baseline["verdict"] == "pass"
    assert baseline["counts"]["covered"] == 0
    assert baseline["counts"]["inherited"] == 1
    shared_gap = matrix([control("cc-1.1", "shared", "ev-1", "")])
    assert run_cloud_review(shared_gap, 200, "baseline")["verdict"] == "fail"