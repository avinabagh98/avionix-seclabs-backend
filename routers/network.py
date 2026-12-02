from fastapi import APIRouter
from services.ssh_engine import sync_router_via_ssh, get_cached_router_state

router = APIRouter()

@router.post("/{router_name}/sync")
def sync_router(router_name: str):
    state = sync_router_via_ssh(router_name)
    return {
        "status": "success",
        "router": router_name,
        "last_synced": state["last_synced"],
        "interfaces_count": len(state["interfaces"]),
        "acls_count": len(state["acls"])
    }

@router.get("/{router_name}/state")
def get_router_state(router_name: str):
    return get_cached_router_state(router_name)