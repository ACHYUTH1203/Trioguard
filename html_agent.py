import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from typing import Tuple, Optional
from typing import Optional, Dict, Any
from pydantic import BaseModel, Field
from llm import generate_response
from utils.html_fetcher import fetch_html



class HTMLAnalysisResult(BaseModel):
    """Structured Pydantic output for Agent 3 HTML & DOM threat assessment."""
    is_phishing: bool = Field(
        description="True if HTML structural analysis reveals malicious form actions, credential harvesting, obfuscated scripts, or brand spoofing."
    )
    has_password_field: bool = Field(
        False,
        description="True if the DOM contains sensitive input fields (<input type='password'> or sensitive credential inputs)."
    )
    form_action_mismatch: bool = Field(
        False,
        description="True if a <form action='...'> submits data to a third-party domain or suspicious external URL different from the base domain."
    )
    has_obfuscated_js: bool = Field(
        False,
        description="True if scripts contain heavy obfuscation (e.g., eval(function), unescape, hex/base64 encoded payloads, anti-debugging code)."
    )
    suspicious_external_resources: bool = Field(
        False,
        description="True if external scripts, stylesheets, or images are loaded from known suspicious TLDs or mismatch legitimate brand CDNs."
    )
    reasoning: str = Field(
        description="Detailed technical reasoning based on DOM tags, form actions, input fields, script payloads, and metadata."
    )


AGENT3_SYSTEM_PROMPT = (
    "You are an expert DOM and web source code security analyst specialized in static HTML threat analysis.\n\n"
    "Key Evaluation Cues:\n"
    "1. Form & Action Targets: Check <form action='...'> tags. Submitting credentials to an external domain or raw IP is a critical phishing signal.\n"
    "2. Credential Harvesting Inputs: Check for <input type='password'>, credit card fields, or security pin requests.\n"
    "3. JavaScript Obfuscation: Detect eval(), unescape(), String.fromCharCode(), dynamic script injection, or anti-analysis scripts.\n"
    "4. Brand vs Metadata Mismatch: Look for title tags, open-graph tags, or copyright notices claiming major brands (e.g., 'PayPal', 'Microsoft') when hosted on unrelated domains.\n"
    "5. Zero-Font / Hidden Elements: Check for hidden inputs, invisible overlays, or off-screen text intended to bypass automated crawlers."
)


def run_agent3(url: str, html_content: Optional[str] = None) -> Dict[str, Any]:
    """
    Executes Agent 3 HTML threat analysis pipeline on a target URL.

    Args:
        url: The target URL.
        html_content: Optional pre-fetched HTML string. If None, it will fetch source via `fetch_html`.

    Returns:
        Dictionary containing Agent 3 DOM analysis results.
    """
    error_type = None

    # 1. Fetch HTML content if not provided
    if not html_content:
        print(f"Fetching HTML source code for {url}...")
        html_content, error_type = fetch_html(url)

    # 2. Handle Unreachable Target / Offline Domain
    if error_type:
        return {
            "status": "Unreachable",
            "is_phishing": False,
            "has_error": False,  # Not a system execution crash
            "is_unreachable": True,
            "error_details": f"Target site unreachable ({error_type}).",
            "has_password_field": False,
            "form_action_mismatch": False,
            "has_obfuscated_js": False,
            "suspicious_external_resources": False,
            "reasoning": (
                f"HTML DOM inspection skipped because target host is unreachable ({error_type}). "
                "Unresolved DNS or connection dropouts are commonly associated with suspended or short-lived phishing nodes."
            )
        }

    # 3. Construct Input Payload for Gemini
    human_input = (
        f"Target URL: {url}\n\n"
        f"Evaluate the following HTML source code for structural phishing signals, form action anomalies, and obfuscation:\n\n"
        f"```html\n{html_content[:30000]}\n```"  # Send initial 30k chars for high-signal inspection
    )

    try:
        analysis: HTMLAnalysisResult = generate_response(
            human_input=human_input,
            response_schema=HTMLAnalysisResult,
            agent_system_prompt=AGENT3_SYSTEM_PROMPT,
            temperature=0.0
        )

        return {
            "status": "Phishing" if analysis.is_phishing else "Legitimate",
            "is_phishing": analysis.is_phishing,
            "has_error": False,
            "is_unreachable": False,
            "error_details": None,
            "has_password_field": analysis.has_password_field,
            "form_action_mismatch": analysis.form_action_mismatch,
            "has_obfuscated_js": analysis.has_obfuscated_js,
            "suspicious_external_resources": analysis.suspicious_external_resources,
            "reasoning": analysis.reasoning
        }

    except Exception as e:
        return {
            "status": "Error",
            "is_phishing": False,
            "has_error": True,
            "is_unreachable": False,
            "error_details": f"Error in Agent 3 (HTML Agent): {str(e)}",
            "has_password_field": False,
            "form_action_mismatch": False,
            "has_obfuscated_js": False,
            "suspicious_external_resources": False,
            "reasoning": None
        }