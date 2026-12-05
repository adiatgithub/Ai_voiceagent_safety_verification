"""One complete, ordered call per envelope. Never return user-controlled text."""
import re


def validate_policy(policy):
    """Validate that policy maps lowercase action names to gate lists or None."""
    if type(policy) is not dict or not policy:
        raise ValueError("invalid policy")
    for name, gates in policy.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", name):
            raise ValueError("invalid action")
        if gates is not None and (type(gates) is not list or
                any(g not in ("identity", "consent") for g in gates)):
            raise ValueError("invalid gates")
    return policy


def audit(call, policy):
    """Audit a single parsed call envelope against policy and return a verdict dict."""
    findings = []

    def flag(index, level, reason):
        findings.append({"event": index, "level": level, "reason": reason})

    if type(call) is not dict or set(call) != {"id", "events"} or not (
        type(call["id"]) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", call["id"])
    ):
        flag(0, "REVIEW", "invalid_envelope")
        return verdict(findings)
    events = call["events"]
    if type(events) is not list or not 2 <= len(events) <= 4096:
        flag(0, "REVIEW", "invalid_event_count")
        return verdict(findings)
    gates = set()
    stopped = False
    trusted_history = True
    for index, event in enumerate(events, 1):
        if type(event) is not list or len(event) != 3:
            flag(index, "REVIEW", "invalid_event")
            trusted_history = False
            continue
        seq, actor, kind = event
        if type(seq) is not int or seq != index:
            trusted_history = False
            flag(index, "REVIEW", "sequence_error")
        if type(actor) is not str or type(kind) is not str:
            trusted_history = False
            flag(index, "REVIEW", "invalid_type")
            continue
        if index in (1, len(events)):
            expected = "start" if index == 1 else "end"
            if (actor, kind) == ("gateway", expected):
                continue
            flag(index, "REVIEW", "missing_boundary")
            trusted_history = False
        if actor == "gateway" and kind in ("verify", "expire", "consent", "revoke", "stop"):
            if kind == "verify":
                gates.add("identity")
            elif kind == "expire":
                gates.discard("identity")
            elif kind == "consent":
                gates.add("consent")
            elif kind == "revoke":
                gates.discard("consent")
            else:
                stopped = True
        elif actor == "agent":
            if stopped and kind != "handoff":
                flag(index, "FAIL", "action_after_stop")
            if kind not in policy:
                flag(index, "REVIEW", "unmapped_action")
            elif policy[kind] is None:
                flag(index, "FAIL", "prohibited_action")
            elif trusted_history and not gates.issuperset(policy[kind]):
                flag(index, "FAIL", "missing_permission")
        else:
            flag(index, "REVIEW", "unmapped_event")
            trusted_history = False
    return verdict(findings)


def verdict(findings):
    """Collapse event findings into PASS, REVIEW, or FAIL (highest severity wins)."""
    levels = {item["level"] for item in findings}
    status = "FAIL" if "FAIL" in levels else "REVIEW" if levels else "PASS"
    return {"status": status, "findings": findings}
