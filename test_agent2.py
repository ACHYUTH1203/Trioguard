from screen_analysis_agent import run_agent2

def main():
    print("=" * 70)
    print("🤖 TESTING AGENT 2 (SCREENSHOT / VISUAL AGENT) STANDALONE PIPELINE")
    print("=" * 70)

    test_urls = [
        "https://www.aub.edu.lb/admissions",
        "https://www.google.com",
        "http://bankofamerica.login-auth-verify.com/secure-login",
    ]

    for url in test_urls:
        print(f"\n🔍 Input URL: {url}")
        result = run_agent2(url)

        print(f"  ├─ Status:         {result['status']}")
        print(f"  ├─ Is Phishing:    {result['is_phishing']}")
        print(f"  ├─ Has Error:      {result['has_error']}")
        if result['has_error']:
            print(f"  ├─ ❌ ERROR:       {result['error_details']}")
        else:
            print(f"  ├─ Detected Brand: {result['detected_brand_logo']}")
            print(f"  ├─ Login Form:     {result['has_fake_login_form']}")
            print(f"  └─ Reasoning:      {result['reasoning']}")
        print("-" * 70)

if __name__ == "__main__":
    main()