from fastapi import APIRouter
from services.gns3_client import get_topology_data

# The prefix "/api/topology" is applied in main.py, so this route becomes /api/topology/map
router = APIRouter()

@router.get("/map")
def get_topology_map():
    return get_topology_data()