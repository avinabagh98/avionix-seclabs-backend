import ipaddress
from typing import Optional

def wildcard_to_netmask(wildcard: str) -> str:
    """Cisco wildcard mask (0.0.0.255) ke standard netmask (255.255.255.0) te convert kore."""
    return ".".join([str(255 - int(octet)) for octet in wildcard.split('.')])

def ip_matches(rule_ip: str, rule_wildcard: str, test_ip: str) -> bool:
    """Check kore test_ip rule-er CIDR block-er modhye pore kina."""
    if rule_ip == "any":
        return True
    if rule_ip == "host":
        return rule_wildcard == test_ip
    
    netmask = wildcard_to_netmask(rule_wildcard)
    network = ipaddress.IPv4Network(f"{rule_ip}/{netmask}", strict=False)
    packet_ip = ipaddress.IPv4Address(test_ip)
    
    return packet_ip in network

def port_matches(rule_port: Optional[int], packet_port: Optional[int]) -> bool:
    """Rule-e specific port thakle packet-er port-er sathe match kore."""
    if rule_port is None:
        return True
    if packet_port is None:
        return False
    return rule_port == packet_port

def evaluate_packet(packet: dict, cached_acl: dict) -> dict:
    """Top-to-bottom 5-tuple Cisco IOS rule evaluation."""
    rules = cached_acl.get("rules", [])
    packet_proto = packet["protocol"].lower()
    
    for rule in rules:
        rule_proto = rule["protocol"].lower()
        
        # 1. Protocol Check ('ip' rule matches tcp, udp, icmp, ip)
        if rule_proto != "ip" and rule_proto != packet_proto:
            continue
        
        # 2. Source & Destination IP Check
        src_match = ip_matches(rule["source"], rule.get("source_wildcard", ""), packet["source_ip"])
        dst_match = ip_matches(rule["destination"], rule.get("destination_wildcard", ""), packet["destination_ip"])
        if not (src_match and dst_match):
            continue

        # 3. Source & Destination Port Check (5-Tuple completion)
        src_port_match = port_matches(rule.get("source_port"), packet.get("source_port"))
        dst_port_match = port_matches(rule.get("destination_port"), packet.get("destination_port"))
        
        if src_port_match and dst_port_match:
            return {
                "verdict": rule["action"].upper(),
                "matched_acl": cached_acl["name"],
                "matched_sequence": rule["sequence"],
                "reason": f"Matched Rule {rule['sequence']}: {rule['action']} {rule['protocol']} {rule['source']} to {rule['destination']}"
            }
            
    return {
        "verdict": "DENY",
        "matched_acl": cached_acl["name"],
        "matched_sequence": None,
        "reason": "IMPLICIT DENY: Traffic did not match any explicitly permitted rule."
    }