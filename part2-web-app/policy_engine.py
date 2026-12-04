"""A deny-by-default JSON policy engine for the illustrative demo."""

from __future__ import annotations

import json
from pathlib import Path


def load_policy(path: str | Path) -> dict:
    with Path(path).open("r", encoding="utf-8") as policy_file:
        policy = json.load(policy_file)

    if policy.get("default_effect") != "deny":
        raise ValueError("Policy must use default_effect='deny'")
    if not isinstance(policy.get("rules"), list):
        raise ValueError("Policy rules must be a list")

    rule_ids = set()
    for rule in policy["rules"]:
        rule_id = rule.get("id")
        if not rule_id or rule_id in rule_ids:
            raise ValueError("Every policy rule needs a unique id")
        rule_ids.add(rule_id)
        if rule.get("effect") not in {"allow", "deny"}:
            raise ValueError(f"Invalid effect in rule {rule_id}")
        for field in ("roles", "tools", "resources"):
            if not isinstance(rule.get(field), list):
                raise ValueError(f"Rule {rule_id} needs a {field} list")
    return policy


def evaluate(policy: dict, context: dict) -> dict:
    denying = []
    allowing = []

    for rule in policy["rules"]:
        if rule_matches(rule, context):
            if rule["effect"] == "deny":
                denying.append(rule)
            else:
                allowing.append(rule)

    if denying:
        return {
            "effect": "deny",
            "reason": denying[0].get("reason", "An explicit policy rule denies this action"),
            "matched_rule_ids": [rule["id"] for rule in denying],
        }
    if allowing:
        return {
            "effect": "allow",
            "reason": allowing[0].get("reason", "A policy rule permits this action"),
            "matched_rule_ids": [rule["id"] for rule in allowing],
        }
    return {
        "effect": "deny",
        "reason": "No policy rule allows this action",
        "matched_rule_ids": [],
    }


def rule_matches(rule: dict, context: dict) -> bool:
    roles = context.get("roles", [])
    if not set(rule["roles"]).intersection(set(roles)):
        return False
    if context.get("tool") not in rule["tools"]:
        return False
    if context.get("resource") not in rule["resources"]:
        return False
    if "clients" in rule and context.get("client") not in rule["clients"]:
        return False
    if "audiences" in rule and context.get("audience") not in rule["audiences"]:
        return False
    return True
