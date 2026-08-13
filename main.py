import os
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from state import TrioGuardState
from url_agent import run_url_agent

app = FastAPI(
    title="TrioGuard AI",
    description="Agentic Phishing Detection Pipeline - Stage 1 (URL Analysis)",
    version="0.1.0"
)

# Enable CORS for frontend requests
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class URLRequest(BaseModel):
    url: str

# 1. SERVE THE DASHBOARD UI AT ROOT (GET and HEAD)
@app.get("/")
@app.head("/")
def serve_dashboard():
    """
    Serves the frontend HTML dashboard at the root URL.
    """
    # Check dashboard folder first, then fallback to root index.html
    dashboard_path = "dashboard/index.html"
    if not os.path.exists(dashboard_path):
        dashboard_path = "index.html"

    if not os.path.exists(dashboard_path):
        raise HTTPException(status_code=404, detail="Dashboard index.html not found.")
    
    return FileResponse(dashboard_path)

# 2. MOVED HEALTH CHECK TO /api/health
@app.get("/api/health")
def health_check():
    """
    API Health Check Endpoint.
    """
    return {
        "status": "online",
        "service": "TrioGuard Phishing Detection Pipeline",
        "stage": "Agent 1 Activated"
    }

# 3. ANALYSIS ENDPOINT
@app.post("/analyze/agent1", response_model=TrioGuardState)
def analyze_url_stage(payload: URLRequest):
    """
    Executes Agent 1 (URL Agent) against a submitted target URL.
    Returns the complete updated TrioGuardState object.
    """
    if not payload.url or not payload.url.strip():
        raise HTTPException(status_code=400, detail="The 'url' field cannot be empty.")
    
    # Initialize state
    initial_state = TrioGuardState(input_url=payload.url)
    
    # Execute Agent 1
    processed_state = run_url_agent(initial_state)
    
    return processed_state

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)