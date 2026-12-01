"""Public contract tests for the SMM lock auditor."""

from __future__ import annotations

import pytest

from smmlock import (
    PolicyError,
    TraceError,
    apply_write,
    encode_verdict,
    evaluate,
    new_state,
    parse_policy,
    parse_trace,
    parse_write,
)

POLICY = parse_policy(
    """
allow SMRAMC SMM_FEAT TSEG BIOS_WP SMM_CTL
require SMRAMC SMM_FEAT BIOS_WP
"""
)


def test_register_encoding_and_trace_order_are_canonical() -> None:
    write = parse_write("2 TSEG 0x00040004")
    assert (write.seq, write.reg, write.value) == (2, "TSEG", 0x00040004)
    for bad in (
        "2 TSEG 0x40004",
        "2 TSEG 0x0004000A",
        "2 TSEG 0X00040004",
        "2 tseg 0x00040004",
        "2 TSEG",
    ):
        with pytest.raises(TraceError):
            parse_write(bad)
    with pytest.raises(TraceError):
        parse_trace("1 SMM_FEAT 0x00000001\n3 BIOS_WP 0x00000001")
    assert len(parse_trace("1 SMM_FEAT 0x00000001\n2 BIOS_WP 0x00000001")) == 2


def test_lock_order_and_frozen_register_are_enforced() -> None:
    early = "1 SMM_FEAT 0x00000001\n2 SMRAMC 0x00000010\n3 SMM_CTL 0x00000001"
    report = evaluate(early, POLICY)
    assert report.events[1].action == "reject"
    assert report.violations[0].startswith("lock order violated")
    assert report.verdict == "unlocked"
    late = (
        "1 SMM_FEAT 0x00000001\n2 BIOS_WP 0x00000001\n"
        "3 SMRAMC 0x00000010\n4 SMRAMC 0x00000000"
    )
    report = evaluate(late, POLICY)
    assert [event.action for event in report.events] == [
        "accept",
        "accept",
        "accept",
        "reject",
    ]
    assert report.final["SMRAMC"] == 0x10


def test_smm_enable_requires_lock_and_reject_rolls_back() -> None:
    state = new_state()
    first = apply_write(state, parse_write("1 SMM_FEAT 0x00000001"), POLICY)
    second = apply_write(state, parse_write("2 SMM_CTL 0x00000001"), POLICY)
    assert (first.action, second.action) == ("accept", "reject")
    assert "SMM_CTL" not in state.regs
    assert state.regs["SMM_FEAT"] == 0x01


def test_verdict_encoding_and_accepted_counts() -> None:
    trace = (
        "1 SMM_FEAT 0x00000001\n"
        "2 BIOS_WP 0x00000001\n"
        "3 TSEG 0x00040004\n"
        "4 SMRAMC 0x00000010\n"
        "5 SMM_CTL 0x00000001\n"
        "6 BIOS_WP 0x00000001\n"
    )
    report = evaluate(trace, POLICY)
    assert report.final["BIOS_WP"] == 0x01
    assert (report.accepted, report.rejected) == (5, 1)
    assert (
        encode_verdict(report)
        == "verdict=locked smramc=locked accepted=5 rejected=1 violations=0"
    )


def test_policy_required_locks_gate_the_verdict() -> None:
    strict = (
        "allow SMRAMC SMM_FEAT TSEG BIOS_WP SMM_CTL\n"
        "require SMRAMC SMM_FEAT BIOS_WP SMM_CTL"
    )
    trace = "1 SMM_FEAT 0x00000001\n2 BIOS_WP 0x00000001\n3 SMRAMC 0x00000010"
    report = evaluate(trace, strict)
    assert report.verdict == "unlocked"
    assert report.violations == ("required register not locked: SMM_CTL",)
    with pytest.raises(PolicyError):
        parse_policy("allow SMRAMC\nrequire NOPE")
    with pytest.raises(PolicyError):
        parse_policy("require SMRAMC")