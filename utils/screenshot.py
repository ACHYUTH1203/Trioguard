import base64
from typing import Tuple, Optional
from playwright.sync_api import sync_playwright, Error as PlaywrightError

def capture_screenshot(url: str, timeout_ms: int = 12000) -> Tuple[Optional[str], Optional[str]]:
    """
    Navigates to a URL and returns (base64_png, error_reason).
    
    Returns:
        (base64_string, None) if successful.
        (None, error_category) if navigation fails.
    """
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=False)
            context = browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36"
            )
            page = context.new_page()
            
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            except PlaywrightError as e:
                msg = str(e)
                if "ERR_NAME_NOT_RESOLVED" in msg:
                    browser.close()
                    return None, "DNS_UNRESOLVED"
                elif "ERR_CONNECTION_REFUSED" in msg:
                    browser.close()
                    return None, "CONNECTION_REFUSED"
                elif "Timeout" in msg or "ERR_TIMED_OUT" in msg:
                    browser.close()
                    return None, "TIMEOUT"
                else:
                    browser.close()
                    return None, f"NETWORK_ERROR: {msg}"

            screenshot_bytes = page.screenshot(type="png", full_page=False)
            browser.close()
            return base64.b64encode(screenshot_bytes).decode("utf-8"), None

    except Exception as e:
        return None, f"SYSTEM_ERROR: {str(e)}"