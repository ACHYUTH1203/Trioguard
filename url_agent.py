from state import TrioGuardState, URLAgentData
from llm import generate_response
from url_analyzer import analyze_url_structure

# System prompt override specifically tailored for Agent 1 URL Inspection
AGENT1_SYSTEM_PROMPT = (
    "You are Agent 1 (URL Analysis Agent) in the TrioGuard pipeline. "
    "Your sole focus is examining the structural characteristics, domain identity, "
    "and syntax of the provided URL to detect brand impersonation, typosquatting, "
    "or malicious subdomains.\n\n"
    "Guidelines:\n"
    "1. Look closely at the domain structure versus the claimed brand.\n"
    "2. If an unauthorized subdomain mimics a brand (e.g., 'paypal.security-verify.com'), flag as Phishing.\n"
    "3. Check for raw IP addresses used as web endpoints or suspicious TLDs.\n"
    "4. Classify strictly as 'Phishing' or 'Legitimate'. "
    "Provide a succinct 1-2 sentence justification in the reasoning field."
)


def run_url_agent(state: TrioGuardState) -> TrioGuardState:
    """
    Executes Agent 1 (URL Agent) against state.input_url.
    
    Mutates state.url_agent and triggers short-circuit termination 
    if a phishing threat is detected.
    """
    target_url = state.input_url

    try:
        # 1. Perform deterministic URL structural analysis
        analysis_data = analyze_url_structure(target_url)

        # 2. Construct Human Input Prompt with pre-computed structural heuristics
        human_prompt = (
            f"Target URL to Evaluate: {target_url}\n\n"
            f"Pre-computed Structural Analysis:\n"
            f"{analysis_data['analysis_summary']}"
        )

        # 3. Call centralized LLM module for structured decision
        llm_result: URLAgentData = generate_response(
            human_input=human_prompt,
            response_schema=URLAgentData,
            agent_system_prompt=AGENT1_SYSTEM_PROMPT,
            temperature=0.0
        )

        # 4. Merge heuristic boolean flags into the returned Pydantic object
        llm_result.has_ip_in_url = analysis_data["has_ip_in_url"]
        llm_result.suspicious_tld = analysis_data["suspicious_tld"]
        llm_result.has_typosquatting = analysis_data["has_typosquatting"]

        # 5. Populate exclusive namespace state.url_agent
        state.url_agent = llm_result

        # 6. Evaluate Sequential Short-Circuit Condition
        if state.url_agent.is_phishing or state.url_agent.status == "Phishing":
            state.final_status = "Phishing"
            state.final_reasoning = state.url_agent.reasoning
            state.triggered_by = "URL Agent"
            state.is_completed = True
        else:
            state.url_agent.status = "Legitimate"

    except Exception as e:
        state.has_error = True
        state.error_message = f"Error in Agent 1 (URL Agent): {str(e)}"
        state.url_agent.status = "Error"

    return state