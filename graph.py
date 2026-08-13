from typing import TypedDict, Optional, Dict, Any
from langgraph.graph import StateGraph, START, END

# Import Pydantic state container required by run_url_agent
from state import TrioGuardState as PydanticState

# Import agent entry points from root files
from url_agent import run_url_agent
from screen_analysis_agent import run_agent2
from html_agent import run_agent3


# ==========================================
# 1. LANGGRAPH STATE DEFINITION
# ==========================================
class TrioGuardState(TypedDict):
    """Shared state passed across all nodes in the TrioGuard workflow."""
    url: str
    agent1_result: Optional[Dict[str, Any]]
    agent2_result: Optional[Dict[str, Any]]
    agent3_result: Optional[Dict[str, Any]]
    risk_score: float
    final_verdict: str
    is_phishing: bool
    short_circuited: bool
    aggregated_reasoning: str


# ==========================================
# 2. NODE FUNCTIONS
# ==========================================
def node_agent1_url(state: TrioGuardState) -> Dict[str, Any]:
    """Node for Agent 1: URL Structure & Heuristics Analysis."""
    url = state["url"]
    print(f"\n🔍 [Node 1: URL Agent] Analyzing {url}...")

    # 1. Construct Pydantic state object expected by run_url_agent
    pydantic_state = PydanticState(input_url=url)

    # 2. Execute Agent 1
    processed_pydantic_state = run_url_agent(pydantic_state)

    # 3. Extract results into a clean dictionary format for the graph
    a1_data = processed_pydantic_state.url_agent
    a1_result = {
        "status": a1_data.status,
        "is_phishing": a1_data.is_phishing or (processed_pydantic_state.final_status == "Phishing"),
        "reasoning": a1_data.reasoning or processed_pydantic_state.final_reasoning,
        "short_circuit": a1_data.is_phishing or (processed_pydantic_state.final_status == "Phishing"),
        "has_error": processed_pydantic_state.has_error,
        "error_details": processed_pydantic_state.error_message,
        "has_ip_in_url": a1_data.has_ip_in_url,
        "has_typosquatting": a1_data.has_typosquatting,
        "suspicious_tld": a1_data.suspicious_tld
    }

    return {"agent1_result": a1_result}


def node_agent2_screen(state: TrioGuardState) -> Dict[str, Any]:
    """Node for Agent 2: Visual & Screenshot Analysis."""
    url = state["url"]
    print(f"📸 [Node 2: Screen Agent] Analyzing visual content for {url}...")
    result = run_agent2(url)
    return {"agent2_result": result}


def node_agent3_html(state: TrioGuardState) -> Dict[str, Any]:
    """Node for Agent 3: HTML & DOM Structural Analysis."""
    url = state["url"]
    print(f"📄 [Node 3: HTML Agent] Analyzing DOM source code for {url}...")
    result = run_agent3(url)
    return {"agent3_result": result}


def node_consensus(state: TrioGuardState) -> Dict[str, Any]:
    """Node for Master Consensus: Evaluates agent outputs and computes final verdict."""
    print("⚖️  [Node Consensus] Aggregating threat signals and computing risk score...")
    
    a1 = state.get("agent1_result") or {}
    a2 = state.get("agent2_result") or {}
    a3 = state.get("agent3_result") or {}

    # Case 1: Short-Circuited by Agent 1
    if a1.get("short_circuit") and a1.get("is_phishing"):
        return {
            "final_verdict": "PHISHING",
            "is_phishing": True,
            "risk_score": 0.95,
            "short_circuited": True,
            "agent2_result": {"status": "Skipped (Short-Circuited)"},
            "agent3_result": {"status": "Skipped (Short-Circuited)"},
            "aggregated_reasoning": (
                f"[Short-Circuited by Agent 1] {a1.get('reasoning')} "
                "Halted execution early due to explicit URL structural phishing indicators."
            )
        }

    # Case 2: Multi-Agent Dynamic Consensus
    weights = {"a1": 0.30, "a2": 0.35, "a3": 0.35}
    active_weights = 0.0
    weighted_score = 0.0

    # Agent 1 Contribution
    if a1 and not a1.get("has_error"):
        a1_score = 1.0 if a1.get("is_phishing") else 0.0
        weighted_score += a1_score * weights["a1"]
        active_weights += weights["a1"]

    # Agent 2 Contribution
    if a2 and not a2.get("has_error") and not a2.get("is_unreachable"):
        a2_score = 1.0 if a2.get("is_phishing") else 0.0
        weighted_score += a2_score * weights["a2"]
        active_weights += weights["a2"]

    # Agent 3 Contribution
    if a3 and not a3.get("has_error") and not a3.get("is_unreachable"):
        a3_score = 1.0 if a3.get("is_phishing") else 0.0
        weighted_score += a3_score * weights["a3"]
        active_weights += weights["a3"]

    # Calculate Risk Score
    final_risk_score = (weighted_score / active_weights) if active_weights > 0 else 0.0
    final_risk_score = round(final_risk_score, 2)

    # Handle Unreachable Hosts
    is_target_unreachable = a2.get("is_unreachable") or a3.get("is_unreachable")

    if is_target_unreachable and a1.get("is_phishing"):
        final_verdict = "PHISHING"
        is_phishing = True
        final_risk_score = max(final_risk_score, 0.85)
    elif final_risk_score >= 0.50:
        final_verdict = "PHISHING"
        is_phishing = True
    elif is_target_unreachable and not a1.get("is_phishing"):
        final_verdict = "UNREACHABLE_LEGITIMATE"
        is_phishing = False
    else:
        final_verdict = "LEGITIMATE"
        is_phishing = False

    # Aggregate reasoning statements
    reasoning_parts = []
    if a1.get("reasoning"):
        reasoning_parts.append(f"[URL Analysis]: {a1['reasoning']}")
    if a2.get("reasoning"):
        reasoning_parts.append(f"[Visual Analysis]: {a2['reasoning']}")
    if a3.get("reasoning"):
        reasoning_parts.append(f"[DOM Analysis]: {a3['reasoning']}")

    return {
        "final_verdict": final_verdict,
        "is_phishing": is_phishing,
        "risk_score": final_risk_score,
        "short_circuited": False,
        "aggregated_reasoning": "\n\n".join(reasoning_parts)
    }


# ==========================================
# 3. ROUTER / CONDITIONAL EDGE
# ==========================================
def router_after_agent1(state: TrioGuardState) -> str:
    """
    Decides whether to short-circuit directly to consensus
    or continue through visual and DOM agents.
    """
    a1 = state.get("agent1_result") or {}
    if a1.get("short_circuit") and a1.get("is_phishing"):
        print("⚡ Short-Circuit condition met! Routing directly to Consensus.")
        return "consensus"
    return "agent2"


# ==========================================
# 4. BUILD & COMPILE GRAPH
# ==========================================
builder = StateGraph(TrioGuardState)

# Add Nodes
builder.add_node("agent1", node_agent1_url)
builder.add_node("agent2", node_agent2_screen)
builder.add_node("agent3", node_agent3_html)
builder.add_node("consensus", node_consensus)

# Add Entry Edge
builder.add_edge(START, "agent1")

# Add Conditional Edge for Short-Circuiting
builder.add_conditional_edges(
    "agent1",
    router_after_agent1,
    {
        "consensus": "consensus",
        "agent2": "agent2"
    }
)

# Add Sequential Processing Edges
builder.add_edge("agent2", "agent3")
builder.add_edge("agent3", "consensus")
builder.add_edge("consensus", END)

# Export compiled app
app = builder.compile()