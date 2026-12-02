def detect_rule_shadowing(acl_rules: list) -> list:
    """Kono 'permit any' ba broad rule er pore specific deny thakle seta shadow hoye jay."""
    shadowed = []
    seen_permit_any = False
    
    for rule in acl_rules:
        # Check if we hit a 'permit ip any any'
        if rule["action"] == "permit" and rule["source"] == "any" and rule.get("destination") == "any":
            seen_permit_any = True
            continue
            
        # Any rule after 'permit any any' is functionally dead code (shadowed)
        if seen_permit_any:
            shadowed.append({
                "sequence": rule["sequence"],
                "issue": f"Sequence {rule['sequence']} ({rule['action']} {rule['source']}) is shadowed by a previous 'permit any' rule. It will never be evaluated."
            })
    return shadowed

def detect_implicit_deny(acl_rules: list) -> bool:
    """Check kore ACL er seshe explicit permit kora ache kina."""
    if not acl_rules:
        return False
        
    # Jodi kono ACL-e kothao 'permit ip any any' na thake, tobe implicit deny risk thake
    has_explicit_permit_any = any(
        (r["action"] == "permit" and r["source"] == "any" and r.get("destination") == "any") 
        for r in acl_rules
    )
    
    return not has_explicit_permit_any

def audit_router_security(router_state: dict) -> dict:
    """Puranggo security scan run kore report generate kore."""
    report = {
        "router": router_state["router"],
        "management_ip": router_state["host_ip"],
        "vulnerabilities": []
    }

    # 1. Unprotected VTY Line Check
    vty = router_state.get("vty_security", {})
    if vty.get("vty_found") and not vty.get("protected"):
        report["vulnerabilities"].append({
            "type": "Unprotected Management Lines",
            "severity": "CRITICAL",
            "description": "VTY lines are missing an 'access-class' directive. The router is vulnerable to brute-force SSH/Telnet attacks from any internal VLAN."
        })

    # 2. ACL Configuration Checks
    for acl in router_state.get("acls", []):
        
        # Rule Shadowing Check
        shadowed_rules = detect_rule_shadowing(acl.get("rules", []))
        for sr in shadowed_rules:
            report["vulnerabilities"].append({
                "type": "Rule Shadowing",
                "severity": "MEDIUM",
                "acl_name": acl["name"],
                "sequence": sr["sequence"],
                "description": sr["issue"]
            })

        # Implicit Deny Drops Check
        if detect_implicit_deny(acl.get("rules", [])):
            report["vulnerabilities"].append({
                "type": "Implicit Deny Risk",
                "severity": "LOW",
                "acl_name": acl["name"],
                "description": f"ACL '{acl['name']}' lacks an explicit 'permit any' rule at the end. Unmatched legitimate cross-branch traffic will be silently dropped."
            })

    # Calculate overall risk score
    critical_count = sum(1 for v in report["vulnerabilities"] if v["severity"] == "CRITICAL")
    med_count = sum(1 for v in report["vulnerabilities"] if v["severity"] == "MEDIUM")
    
    if critical_count > 0:
        report["overall_status"] = "AT RISK"
    elif med_count > 0:
        report["overall_status"] = "WARNING"
    else:
        report["overall_status"] = "SECURE"

    return report