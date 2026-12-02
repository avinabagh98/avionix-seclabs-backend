from fastapi import APIRouter, HTTPException
from schemas.payload import SimulatorRequest
from services.simulator_engine import evaluate_packet
from services.ssh_engine import get_cached_router_state
from services.acl_parser import normalize_interface_name
from services.audit_engine import audit_router_security

router = APIRouter()

@router.post("/evaluate")
def evaluate_traffic(request: SimulatorRequest):
    router_state = get_cached_router_state(request.router)
    target_intf_norm = normalize_interface_name(request.interface)
    
    # Short name ('f0/0.20') ba full name ('FastEthernet0/0.20') diye match korbe
    intf = next(
        (i for i in router_state["interfaces"] 
         if normalize_interface_name(i["name"]) == target_intf_norm), 
        None
    )
    if not intf:
        raise HTTPException(status_code=404, detail=f"Interface '{request.interface}' not found on {request.router}")
    
    acl_name = intf["acl_in"] if request.direction.lower() == "in" else intf["acl_out"]
    
    if not acl_name:
        return {
            "verdict": "PERMIT",
            "matched_acl": None,
            "matched_sequence": None,
            "reason": f"No ACL bound to {intf['name']} ({request.direction}). Traffic permitted by default."
        }
        
    target_acl = next((a for a in router_state["acls"] if a["name"] == str(acl_name)), None)
    if not target_acl:
        raise HTTPException(status_code=404, detail=f"ACL '{acl_name}' is applied to interface but not defined.")
        
    return evaluate_packet(request.model_dump(), target_acl)

@router.get("/audit/{router_name}")
def get_security_audit(router_name: str):
    """Cached router state theke security audit generate kore."""
    try:
        router_state = get_cached_router_state(router_name)
    except HTTPException as e:
        raise e
        
    return audit_router_security(router_state)