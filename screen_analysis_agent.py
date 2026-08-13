from typing import Optional, Dict, Any
from pydantic import BaseModel, Field
from llm import generate_response
from utils.screenshot import capture_screenshot

class ScreenshotAnalysisResult(BaseModel):
    is_phishing: bool = Field(
        description="True if visual analysis indicates brand impersonation or phishing deception."
    )
    detected_brand_logo: Optional[str] = Field(
        None, description="Name of recognized brand logo."
    )
    has_fake_login_form: bool = Field(
        False, description="True if credential harvesting fields are present."
    )
    reasoning: str = Field(
        description="Detailed visual analysis detailing layout, logos, or domain mismatches."
    )


AGENT2_SYSTEM_PROMPT = (
    "You are an expert computer vision threat analyst specialized in visual phishing detection. "
    "Analyze the provided website screenshot alongside its target URL.\n\n"
    "Key Evaluation Criteria:\n"
    "1. Brand Identification: Identify visible logos or brand assets.\n"
    "2. Impersonation & URL Mismatch: Check if the displayed brand matches the domain name.\n"
    "3. Login & Credential Harvesting: Detect login forms or input prompts.\n"
    "4. Visual Anomalies: Look for stolen logos, misaligned forms, or deceptive alerts."
)


def run_agent2(url: str, screenshot_base64: Optional[str] = None) -> Dict[str, Any]:
    """
    Executes Agent 2 visual threat analysis pipeline.
    Handles unreachable/offline hosts gracefully.
    """
    error_type = None

    # 1. Capture screenshot if not provided
    if not screenshot_base64:
        print(f"📸 Capturing screenshot for {url}...")
        screenshot_base64, error_type = capture_screenshot(url)

    # 2. Handle Unreachable Domain / Off-line target gracefully
    if error_type:
        is_suspicious_unreachable = error_type in ["DNS_UNRESOLVED", "CONNECTION_REFUSED", "TIMEOUT"]
        
        return {
            "status": "Unreachable",
            "is_phishing": False,  # Agent 2 cannot confirm visually; defers to Agent 1 / Agent 3
            "has_error": False,    # Not a code crash!
            "is_unreachable": True,
            "error_details": f"Target site unreachable ({error_type}).",
            "detected_brand_logo": None,
            "has_fake_login_form": False,
            "reasoning": (
                f"Visual inspection skipped because target host is unreachable ({error_type}). "
                "In threat analysis, recently registered or taken-down phishing sites frequently "
                "exhibit unresolved DNS or connection timeouts."
            ),
            "screenshot_base64": None
        }

    # 3. Process Live Screenshot with Gemini Vision
    human_input = [
        {
            "type": "text",
            "text": f"Evaluate this website screenshot for visual phishing and brand impersonation.\nTarget URL: {url}"
        },
        {
            "type": "image_url",
            "image_url": {
                "url": f"data:image/png;base64,{screenshot_base64}"
            }
        }
    ]

    try:
        analysis: ScreenshotAnalysisResult = generate_response(
            human_input=human_input,
            response_schema=ScreenshotAnalysisResult,
            agent_system_prompt=AGENT2_SYSTEM_PROMPT,
            temperature=0.0
        )

        return {
            "status": "Phishing" if analysis.is_phishing else "Legitimate",
            "is_phishing": analysis.is_phishing,
            "has_error": False,
            "is_unreachable": False,
            "error_details": None,
            "detected_brand_logo": analysis.detected_brand_logo,
            "has_fake_login_form": analysis.has_fake_login_form,
            "reasoning": analysis.reasoning,
            "screenshot_base64": screenshot_base64[:30] + "..." if screenshot_base64 else None
        }

    except Exception as e:
        return {
            "status": "Error",
            "is_phishing": False,
            "has_error": True,
            "is_unreachable": False,
            "error_details": f"Error in Agent 2 execution: {str(e)}",
            "detected_brand_logo": None,
            "has_fake_login_form": False,
            "reasoning": None,
            "screenshot_base64": None
        }