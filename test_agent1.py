# test_agent1.py
import json
from state import TrioGuardState
from url_agent import run_url_agent

def run_tests():
    test_urls = [
        "http://bankofamerica.login-auth-verify.com/secure-login",
        "https://www.aub.edu.lb/admissions",
        "http://192.168.1.100/paypal/login.php",
        "http://paypal-security-update.xyz/login"
    ]

    print("=" * 70)
    print("🤖 TESTING AGENT 1 (URL AGENT) STANDALONE PIPELINE")
    print("=" * 70)

    for url in test_urls:
        print(f"\n🔍 Input URL: {url}")
        
        state = TrioGuardState(input_url=url)
        result_state = run_url_agent(state)
        
        agent_data = result_state.url_agent
        print(f"  ├─ Status:        {agent_data.status}")
        print(f"  ├─ Is Phishing:   {agent_data.is_phishing}")
        print(f"  ├─ Short-Circuit: {result_state.is_completed}")
        print(f"  ├─ Has Error:     {result_state.has_error}")
        if result_state.has_error:
            print(f"  ├─ ❌ ERROR DETAILS: {result_state.error_message}")
        print(f"  ├─ Reasoning:     {agent_data.reasoning}")
        print(f"  └─ Flags:         [IP: {agent_data.has_ip_in_url} | Typo: {agent_data.has_typosquatting} | Bad TLD: {agent_data.suspicious_tld}]")
        print("-" * 70)

if __name__ == "__main__":
    run_tests()
