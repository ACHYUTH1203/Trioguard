# main.py
import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from state import TrioGuardState
from url_agent import run_url_agent

app = FastAPI(
    title="TrioGuard AI",
    description="Agentic Phishing Detection Pipeline - Stage 1 (URL Analysis)",
    version="0.1.0"
)

class URLRequest(BaseModel):
    url: str

@app.get("/")
def health_check():
    return {
        "status": "online",
        "service": "TrioGuard Phishing Detection Pipeline",
        "stage": "Agent 1 Activated"
    }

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