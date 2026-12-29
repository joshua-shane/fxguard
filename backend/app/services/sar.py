"""SAR (Suspicious Activity Report) auto-drafting from persisted alerts.

Pure template composition over stored alert rows — deterministic, reviewable,
and safe for the viva: no LLM dependency, no invented facts. The analyst
edits and files; the system never does.
"""

from __future__ import annotations

from typing import Any


def draft_sar(alerts: list[dict[str, Any]], account_ref: str = "acct-unknown") -> str:
    """Compose a SAR-style narrative from alert dicts (rule/severity/detail)."""
    if not alerts:
        return "No suspicious activity identified for this account."
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for a in alerts:
        by_rule.setdefault(a["rule"], []).append(a)
    lines = [
        f"SUSPICIOUS ACTIVITY REPORT — DRAFT (account: {account_ref})",
        f"Alerts: {len(alerts)} across {len(by_rule)} "
        + ("typology." if len(by_rule) == 1 else "typologies."),
        "",
    ]
    for rule, group in sorted(by_rule.items()):
        top = max(group, key=lambda g: g.get("score", 0))
        lines.append(
            f"[{rule.upper()}] severity={group[0]['severity']} score={top.get('score', 'n/a')}"
        )
        for g in group:
            lines.append(f"  - {g['detail']}")
        lines.append("")
    lines.append(
        "Recommendation: hold further conversions pending analyst review; "
        "retain supporting ledger extracts and audit-chain references."
    )
    lines.append("DRAFT ONLY — not for filing without human analyst review.")
    return "\n".join(lines)
