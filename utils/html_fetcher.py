import requests
from typing import Tuple, Optional

def fetch_html(url: str, timeout_seconds: int = 10) -> Tuple[Optional[str], Optional[str]]:
    """
    Fetches raw HTML source code of a target URL.
    
    Args:
        url: Target website URL.
        timeout_seconds: Timeout limit for the HTTP request.

    Returns:
        Tuple of (html_content_str, error_code).
        If successful: (html_str, None)
        If failed: (None, error_code)
    """
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
    }

    try:
        response = requests.get(
            url, 
            headers=headers, 
            timeout=timeout_seconds, 
            allow_redirects=True, 
            verify=False  # Allow inspecting sites with expired SSL certificates
        )
        response.raise_for_status()
        
        # Truncate extremely large HTML files (e.g. > 150KB) to avoid token bloat
        html_text = response.text
        if len(html_text) > 150_000:
            html_text = html_text[:150_000] + "\n<!-- [TRUNCATED] -->"
            
        return html_text, None

    except requests.exceptions.ConnectionError as e:
        err_msg = str(e)
        if "NameOrServiceKnown" in err_msg or "Failed to resolve" in err_msg or "getaddrinfo" in err_msg:
            return None, "DNS_UNRESOLVED"
        return None, "CONNECTION_REFUSED"
    except requests.exceptions.Timeout:
        return None, "TIMEOUT"
    except requests.exceptions.HTTPError as e:
        # Return partial HTML body if available despite non-200 HTTP code
        if e.response is not None and e.response.text:
            return e.response.text[:100_000], None
        return None, f"HTTP_ERROR_{e.response.status_code if e.response else 'UNKNOWN'}"
    except Exception as e:
        return None, f"FETCH_ERROR: {str(e)}"