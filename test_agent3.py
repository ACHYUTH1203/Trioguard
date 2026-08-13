from html_agent import run_agent3

def main():
    print("=" * 70)
    print("🤖 TESTING AGENT 3 (HTML / DOM ANALYSIS AGENT) STANDALONE PIPELINE")
    print("=" * 70)

    test_urls = [
        "https://www.aub.edu.lb/admissions",
        "https://www.google.com",
        "http://bankofamerica.login-auth-verify.com/secure-login",
    ]

    for url in test_urls:
        print(f"\n🔍 Input URL: {url}")
        result = run_agent3(url)

        print(f"  ├─ Status:               {result['status']}")
        print(f"  ├─ Is Phishing:          {result['is_phishing']}")
        print(f"  ├─ Has Error:            {result['has_error']}")
        if result.get('is_unreachable'):
            print(f"  ├─ Unreachable Status:   {result['error_details']}")
            print(f"  └─ Reasoning:            {result['reasoning']}")
        elif result['has_error']:
            print(f"  └─ ❌ ERROR:             {result['error_details']}")
        else:
            print(f"  ├─ Password Field:       {result['has_password_field']}")
            print(f"  ├─ Form Action Mismatch: {result['form_action_mismatch']}")
            print(f"  ├─ Obfuscated JS:        {result['has_obfuscated_js']}")
            print(f"  ├─ Suspicious Resources: {result['suspicious_external_resources']}")
            print(f"  └─ Reasoning:            {result['reasoning']}")
        print("-" * 70)

if __name__ == "__main__":
    main()