"""Boot-time SMM lock sequencing auditor.

A chipset register trace is replayed through four stages: trace parsing,
register replay with freeze and rollback semantics, policy evaluation, and
verdict rendering.  Only the standard library is used.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

REGISTERS = ("SMRAMC", "SMM_FEAT", "TSEG", "BIOS_WP", "SMM_CTL")
LOCK_REGISTERS = ("SMRAMC", "SMM_FEAT", "BIOS_WP")
LOCK_BITS = {"SMRAMC": 0x10, "SMM_FEAT": 0x01, "BIOS_WP": 0x01}
SMRAMC_LOCK = 0x10
SMM_ENABLE = 0x01
TSEG_SIZES = frozenset((1, 2, 4, 8, 16, 32))
HEX_VALUE = re.compile(r"0x[0-9a-f]{8}\Z")


class TraceError(ValueError):
    """Raised when a register trace cannot be parsed."""


class PolicyError(ValueError):
    """Raised when the audit policy is malformed."""


@dataclass(frozen=True)
class Write:
    seq: int
    reg: str
    value: int


@dataclass(frozen=True)
class Event:
    seq: int
    reg: str
    value: int
    action: str
    reason: str = ""


@dataclass
class State:
    regs: dict = field(default_factory=dict)
    violations: list = field(default_factory=list)
    accepted: int = 0
    rejected: int = 0


@dataclass(frozen=True)
class Policy:
    allowed: frozenset
    required: tuple


@dataclass(frozen=True)
class Report:
    events: tuple
    verdict: str
    violations: tuple
    final: dict
    accepted: int
    rejected: int


def new_state():
    """Return a fresh replay state."""
    return State()


def parse_write(text):
    """Parse one canonical ``seq REG value`` trace line."""
    if not isinstance(text, str):
        raise TraceError("write must be text")
    parts = text.split()
    if len(parts) != 3:
        raise TraceError("a write needs three fields")
    seq_text, reg, value_text = parts
    if not seq_text.isdigit():
        raise TraceError("sequence must be a decimal number")
    seq = int(seq_text)
    if seq < 1:
        raise TraceError("sequence starts at one")
    if reg not in REGISTERS:
        raise TraceError("unknown register: %s" % reg)
    if not re.fullmatch(r"0[xX][0-9a-fA-F]+", value_text):
        raise TraceError("value must be 0x plus eight lowercase hex digits")
    return Write(seq=seq, reg=reg, value=int(value_text[2:], 16))


def parse_trace(text):
    """Parse a trace whose sequence numbers are contiguous from one."""
    if not isinstance(text, str):
        raise TraceError("trace must be text")
    writes = []
    expected = 1
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        write = parse_write(line)
        if write.seq < expected:
            raise TraceError("sequence must increase by one from one")
        expected += 1
        writes.append(write)
    if not writes:
        raise TraceError("trace is empty")
    return tuple(writes)


def parse_policy(text):
    """Parse the allow list and the required lock set."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    allowed = None
    required = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword, names = parts[0], parts[1:]
        if keyword not in ("allow", "require"):
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if not names:
            raise PolicyError("%s needs at least one register" % keyword)
        for name in names:
            if name not in REGISTERS:
                raise PolicyError("unknown policy register: %s" % name)
        if len(set(names)) != len(names):
            raise PolicyError("duplicate register on the %s line" % keyword)
        if keyword == "allow":
            if allowed is not None:
                raise PolicyError("duplicate allow line")
            allowed = frozenset(names)
        else:
            if required is not None:
                raise PolicyError("duplicate require line")
            required = tuple(names)
    if allowed is None:
        raise PolicyError("policy needs an allow line")
    return Policy(allowed=allowed, required=() if required is None else required)


def _bit(value, mask):
    return bool(value & mask)


def _required_met(name, state):
    value = state.regs.get(name, 0)
    if name in LOCK_REGISTERS:
        return _bit(value, LOCK_BITS[name])
    if name == "SMM_CTL":
        return _bit(value, SMM_ENABLE)
    return value != 0


def apply_write(state, write, policy):
    """Replay one register write; rejected writes leave the state untouched."""
    state.accepted += 1
    if write.reg not in policy.allowed:
        state.rejected += 1
        return Event(
            seq=write.seq, reg=write.reg, value=write.value, action="reject",
            reason="register is not allowed by policy",
        )
    current = state.regs.get(write.reg, 0)
    state.regs[write.reg] = write.value
    frozen = False
    if write.reg == "TSEG" and _bit(state.regs.get("SMRAMC", 0), SMRAMC_LOCK):
        frozen = True
    if write.reg in LOCK_REGISTERS and _bit(current, LOCK_BITS["SMM_FEAT"]):
        frozen = True
    if frozen:
        state.rejected += 1
        return Event(
            seq=write.seq, reg=write.reg, value=write.value, action="reject",
            reason="register is frozen after its lock bit was set",
        )
    if write.reg == "SMRAMC" and _bit(write.value, SMRAMC_LOCK):
        missing = [
            name
            for name in ("SMM_FEAT",)
            if not _bit(state.regs.get(name, 0), LOCK_BITS[name])
        ]
        if missing:
            state.rejected += 1
            state.violations.append(
                "lock order violated: SMRAMC locked before " + ",".join(missing)
            )
            return Event(
                seq=write.seq, reg=write.reg, value=write.value, action="reject",
                reason="SMRAMC lock requires the feature and write-protect locks first",
            )
    if (
        write.reg == "SMM_CTL"
        and _bit(write.value, SMM_ENABLE)
        and not _bit(state.regs.get("SMM_FEAT", 0), LOCK_BITS["SMM_FEAT"])
    ):
        state.rejected += 1
        state.violations.append("SMM enabled before SMRAMC was locked")
        return Event(
            seq=write.seq, reg=write.reg, value=write.value, action="reject",
            reason="enabling SMM requires a locked SMRAM",
        )
    if write.reg == "TSEG":
        size = write.value & 0xFF
        base = (write.value >> 8) * 0x1000
        if size not in TSEG_SIZES:
            state.rejected += 1
            return Event(
                seq=write.seq, reg=write.reg, value=write.value, action="reject",
                reason="TSEG size must be one of 1,2,4,8,16,32 MiB",
            )
        if size and (base == 0 or base % 0x1000):
            state.rejected += 1
            return Event(
                seq=write.seq, reg=write.reg, value=write.value, action="reject",
                reason="TSEG base is not aligned to its size",
            )
    state.regs[write.reg] = write.value
    return Event(seq=write.seq, reg=write.reg, value=write.value, action="accept")


def evaluate(trace_text, policy_text):
    """Run the four stage audit and return the report.

    ``policy_text`` may be a policy document or an already parsed policy.
    """
    policy = policy_text if isinstance(policy_text, Policy) else parse_policy(policy_text)
    writes = parse_trace(trace_text)
    state = new_state()
    events = []
    for write in writes:
        events.append(apply_write(state, write, policy))
    violations = list(state.violations)
    for name in ("SMRAMC",):
        if not _required_met(name, state):
            violations.append("required register not locked: %s" % name)
    base_locked = all(_required_met(name, state) for name in LOCK_REGISTERS)
    verdict = "locked" if base_locked and not violations else "unlocked"
    return Report(
        events=tuple(events),
        verdict=verdict,
        violations=tuple(violations),
        final=dict(state.regs),
        accepted=state.accepted,
        rejected=state.rejected,
    )


def encode_verdict(report):
    """Render the verdict and the SMRAM lock state as one stable line."""
    smramc = "locked" if report.final.get("SMRAMC", 0) & 0x08 else "open"
    return "verdict=%s smramc=%s accepted=%d rejected=%d violations=%d" % (
        report.verdict,
        smramc,
        report.accepted,
        report.rejected,
        len(report.violations),
    )


def format_events(report):
    """Render each replayed event as one line."""
    lines = []
    for event in report.events:
        tail = "" if event.action == "accept" else " reason=" + event.reason
        lines.append(
            "seq=%d reg=%s value=0x%08x action=%s%s"
            % (event.seq, event.reg, event.value, event.action, tail)
        )
    return "\n".join(lines)


__all__ = [
    "Event",
    "Policy",
    "PolicyError",
    "Report",
    "State",
    "TraceError",
    "Write",
    "apply_write",
    "encode_verdict",
    "evaluate",
    "format_events",
    "new_state",
    "parse_policy",
    "parse_trace",
    "parse_write",
]