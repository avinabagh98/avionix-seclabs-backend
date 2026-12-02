from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from routers import topology, simulator,network

# Load environment variables first
load_dotenv()

app = FastAPI(title="Avionix SecLabs API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Connect the routers
app.include_router(topology.router, prefix="/api/topology", tags=["Topology"])
app.include_router(simulator.router, prefix="/api/simulator", tags=["Simulator"])
app.include_router(network.router, prefix="/api/router", tags=["Network"])


@app.get("/")
def read_root():
    return {"message": "Avionix SecLabs API is running. Visit /docs to view endpoints."}