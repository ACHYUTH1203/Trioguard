from typing import Optional, Literal
from pydantic import BaseModel, Field

# ============================================================================
# 1. Strict Literal Types
# ============================================================================

ClassificationStatus = Literal["Phishing", "Legitimate", "Skipped", "Error"]
TriggeredByAgent = Literal["URL Agent", "Screenshot Agent", "HTML Agent", "System"]


# ============================================================================
# 2. Exclusive Sub-Models for Each Agent
# ============================================================================

class URLAgentData(BaseModel):
    """Exclusive namespace populated ONLY by Agent 1 (URL Analysis)."""
    status: ClassificationStatus = "Skipped"
    is_phishing: bool = False
    reasoning: Optional[str] = None
    
    # Specific metadata artifacts for Agent 1
    has_ip_in_url: bool = False
    has_typosquatting: bool = False
    suspicious_tld: bool = False


class ScreenshotAgentData(BaseModel):
    """Exclusive namespace populated ONLY by Agent 2 (Screenshot Analysis)."""
    status: ClassificationStatus = "Skipped"
    is_phishing: bool = False
    reasoning: Optional[str] = None
    
    # Specific visual payload artifacts for Agent 2
    screenshot_base64: Optional[str] = None
    detected_brand_logo: Optional[str] = None
    has_fake_login_form: bool = False


class HTMLAgentData(BaseModel):
    """Exclusive namespace populated ONLY by Agent 3 (HTML Analysis)."""
    status: ClassificationStatus = "Skipped"
    is_phishing: bool = False
    reasoning: Optional[str] = None
    
    # Specific code payload artifacts for Agent 3
    cleaned_html: Optional[str] = None
    external_form_action: Optional[str] = None
    has_obfuscated_js: bool = False


# ============================================================================
# 3. Master Shared Data Structure
# ============================================================================

class TrioGuardState(BaseModel):
    """
    Master unified state container passed through the sequential pipeline.
    Each agent mutates only its dedicated namespace payload.
    """
    # 1. Raw Input
    input_url: str

    # 2. Exclusive Agent Sub-Structures
    url_agent: URLAgentData = Field(default_factory=URLAgentData)
    screenshot_agent: ScreenshotAgentData = Field(default_factory=ScreenshotAgentData)
    html_agent: HTMLAgentData = Field(default_factory=HTMLAgentData)

    # 3. Overall Execution Summary
    final_status: ClassificationStatus = "Skipped"
    final_reasoning: Optional[str] = None
    triggered_by: Optional[TriggeredByAgent] = None
    is_completed: bool = False
    has_error: bool = False
    error_message: Optional[str] = None