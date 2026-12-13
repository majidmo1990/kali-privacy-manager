def _finding(code, title, evidence, explanation, limitations):
    return {
        "code": code,
        "severity": "INFO",
        "title": title,
        "evidence": evidence,
        "explanation": explanation,
        "confidence": {
            "observation": "high",
            "interpretation": "moderate",
        },
        "status": "observed",
        "limitations": limitations,
    }


def _expression_actions(expressions):
    """Return action names explicitly present in nftables expressions."""
    actions = set()
    known = {
        "accept", "drop", "reject", "masquerade",
        "redirect", "dnat", "snat", "tproxy",
    }

    if not isinstance(expressions, list):
        return actions

    for expression in expressions:
        if not isinstance(expression, dict):
            continue

        for key in expression:
            if key in known:
                actions.add(key)

    return actions


def _analyze_rule_actions(observed):
    action_records = []

    for backend, result in observed:
        rules = result.get("rules", [])
        if not isinstance(rules, list):
            continue

        for rule in rules:
            if not isinstance(rule, dict):
                continue

            actions = set()

            expressions = rule.get("expressions")
            if isinstance(expressions, list):
                actions.update(_expression_actions(expressions))

            indicators = rule.get("indicators")
            if isinstance(indicators, dict):
                for action in (
                    "masquerade", "redirect", "dnat", "tproxy",
                ):
                    if indicators.get(action):
                        actions.add(action)

            if not actions:
                continue

            location = "/".join(
                str(rule.get(key) or "")
                for key in ("family", "table", "chain")
            ).strip("/")

            action_records.append(
                f"{backend} {location}: {', '.join(sorted(actions))}"
            )

    return action_records



def _format_operand(value):
    """Format an nftables operand without interpreting its meaning."""
    import json

    if isinstance(value, dict):
        if "set" in value and isinstance(value["set"], list):
            return "{" + ", ".join(
                _format_operand(item) for item in value["set"]
            ) + "}"

        if "prefix" in value and isinstance(value["prefix"], dict):
            prefix = value["prefix"]
            address = prefix.get("addr")
            length = prefix.get("len")
            if address is not None and length is not None:
                return f"{address}/{length}"

        return json.dumps(value, ensure_ascii=False, sort_keys=True)

    return json.dumps(value, ensure_ascii=False)


def _describe_operand(value):
    """Identify supported nftables match selectors."""
    if not isinstance(value, dict):
        return None

    meta = value.get("meta")
    if isinstance(meta, dict) and meta.get("key"):
        return str(meta["key"])

    payload = value.get("payload")
    if isinstance(payload, dict):
        protocol = payload.get("protocol")
        field = payload.get("field")
        if protocol and field:
            return f"{protocol}.{field}"

    conntrack = value.get("ct")
    if isinstance(conntrack, dict) and conntrack.get("key"):
        return f"ct.{conntrack['key']}"

    return None


def _extract_match_conditions(expressions):
    """Extract explicit match conditions from nftables JSON expressions."""
    conditions = []

    def walk(value):
        if isinstance(value, list):
            for item in value:
                walk(item)
            return

        if not isinstance(value, dict):
            return

        match = value.get("match")
        if isinstance(match, dict):
            selector = _describe_operand(match.get("left"))
            operator = match.get("op")
            right = match.get("right")

            if selector and operator is not None and right is not None:
                conditions.append(
                    f"{selector} {operator} {_format_operand(right)}"
                )

        for nested in value.values():
            if isinstance(nested, (dict, list)):
                walk(nested)

    walk(expressions)

    # Preserve order while removing duplicate expressions.
    return list(dict.fromkeys(conditions))


def _analyze_rule_conditions(observed):
    records = []

    for backend, result in observed:
        rules = result.get("rules", [])
        if not isinstance(rules, list):
            continue

        for rule in rules:
            if not isinstance(rule, dict):
                continue

            expressions = rule.get("expressions")
            conditions = _extract_match_conditions(expressions)

            if not conditions:
                continue

            location = "/".join(
                str(rule.get(key) or "")
                for key in ("family", "table", "chain")
            ).strip("/")

            records.append(
                f"{backend} {location}: " + "; ".join(conditions)
            )

    return records


def _analyze_individual_rules(observed):
    """Build one correlated record per collected firewall rule."""
    records = []

    for backend, result in observed:
        rules = result.get("rules", [])
        if not isinstance(rules, list):
            continue

        for index, rule in enumerate(rules, start=1):
            if not isinstance(rule, dict):
                continue

            expressions = rule.get("expressions")
            conditions = _extract_match_conditions(expressions)
            actions = sorted(_expression_actions(expressions))

            indicators = rule.get("indicators")
            if isinstance(indicators, dict):
                for action in (
                    "masquerade", "redirect", "dnat", "tproxy",
                ):
                    if indicators.get(action) and action not in actions:
                        actions.append(action)
                actions.sort()

            location = "/".join(
                str(rule.get(key) or "")
                for key in ("family", "table", "chain")
            ).strip("/")

            counter = None

            if isinstance(expressions, list):
                for expression in expressions:
                    if not isinstance(expression, dict):
                        continue
                    value = expression.get("counter")
                    if isinstance(value, dict):
                        counter = value
                        break

            parts = [
                f"{backend} rule#{index} {location}",
                "conditions=" + (
                    "; ".join(conditions) if conditions else "none identified"
                ),
                "actions=" + (
                    ", ".join(actions) if actions else "none identified"
                ),
            ]

            if counter is not None:
                packets = counter.get("packets")
                bytes_count = counter.get("bytes")
                parts.append(
                    f"counter_packets={packets if packets is not None else 'unknown'}"
                )
                parts.append(
                    f"counter_bytes={bytes_count if bytes_count is not None else 'unknown'}"
                )

            records.append(" | ".join(parts))

    return records


def analyze_firewall(data):
    """Analyze firewall structure without inferring actual packet flow."""
    if not isinstance(data, dict):
        return []

    observed = [
        (backend, result)
        for backend, result in data.items()
        if backend != "collection"
        and isinstance(result, dict)
        and result.get("status") == "observed"
    ]

    if not observed:
        return []

    findings = []
    summaries = []

    for backend, result in observed:
        summaries.append(
            f"{backend}: tables={result.get('table_count', 0)}, "
            f"chains={result.get('chain_count', 0)}, "
            f"rules={result.get('rule_count', 0)}"
        )

    findings.append(_finding(
        "FIREWALL_RULESET_DETAILS_OBSERVED",
        "Firewall ruleset structure observed",
        "; ".join(summaries),
        "Firewall table, chain, and rule metadata was collected.",
        [
            "The presence of a rule does not prove that packets match it.",
            "The complete packet path and runtime effect were not established.",
            "Different backend commands may expose overlapping rulesets.",
        ],
    ))

    base_chains = []

    for backend, result in observed:
        chains = result.get("chains", [])
        if not isinstance(chains, list):
            continue

        for chain in chains:
            if not isinstance(chain, dict):
                continue

            hook = chain.get("hook")
            policy = chain.get("policy")

            if hook is None or policy is None:
                continue

            base_chains.append(
                f"{backend} {chain.get('family') or ''}/"
                f"{chain.get('table') or ''}/{chain.get('name') or ''}: "
                f"hook={hook}, policy={policy}"
            )

    if base_chains:
        findings.append(_finding(
            "FIREWALL_BASE_CHAIN_POLICIES_OBSERVED",
            "Firewall base-chain hooks and policies observed",
            "; ".join(base_chains),
            "These values describe configured base-chain defaults, "
            "not the result for every packet.",
            [
                "Rules can affect the final result before a chain policy applies.",
                "Chain policies do not describe all possible packet paths.",
                "No live packet test was performed.",
            ],
        ))

    action_records = _analyze_rule_actions(observed)

    if action_records:
        findings.append(_finding(
            "FIREWALL_RULE_ACTIONS_OBSERVED",
            "Firewall rule actions observed",
            "; ".join(action_records),
            "Explicit actions were identified in the collected rule "
            "expressions. These describe configured rule actions only.",
            [
                "A configured action does not prove that its rule matched traffic.",
                "Rule order, preceding conditions, and the complete packet path "
                "were not evaluated.",
                "Only actions exposed by the collected backend data are covered.",
                "No live packet test was performed.",
            ],
        ))

    condition_records = _analyze_rule_conditions(observed)

    if condition_records:
        findings.append(_finding(
            "FIREWALL_RULE_MATCH_CONDITIONS_OBSERVED",
            "Firewall rule match conditions observed",
            "; ".join(condition_records),
            "Match selectors and values were extracted from the "
            "available structured rule expressions.",
            [
                "A match condition does not prove that the rule matched traffic.",
                "Only supported and explicitly represented selectors are reported.",
                "Rule order and the complete packet evaluation path were not analyzed.",
                "No live packet test was performed.",
            ],
        ))


    individual_rules = _analyze_individual_rules(observed)

    if individual_rules:
        findings.append(_finding(
            "FIREWALL_INDIVIDUAL_RULES_OBSERVED",
            "Individual firewall rules correlated",
            " || ".join(individual_rules),
            "Conditions, actions, and available counters are reported "
            "together for each collected rule.",
            [
                "Rule numbering reflects collection order, not necessarily "
                "a globally comparable priority.",
                "A configured rule does not prove that traffic matched it.",
                "Counters are snapshots and may change after collection.",
                "Missing conditions or actions mean they were not identified "
                "by the supported parser.",
                "No live packet test or complete packet-path analysis was performed.",
            ],
        ))

    return findings
