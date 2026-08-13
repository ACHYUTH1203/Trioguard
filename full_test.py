from graph import app

def main():
    print("=" * 75)
    print("🛡️  TESTING TRIOGUARD LANGGRAPH PIPELINE (`test_graph.py`)")
    print("=" * 75)

    test_urls = [
        "https://www.flipkart.com/"
    ]

    for target in test_urls:
        initial_state = {
            "url": target,
            "agent1_result": None,
            "agent2_result": None,
            "agent3_result": None,
            "risk_score": 0.0,
            "final_verdict": "",
            "is_phishing": False,
            "short_circuited": False,
            "aggregated_reasoning": ""
        }

        # Run state graph workflow
        output = app.invoke(initial_state)

        print(f"\n📌 Target URL:        {output['url']}")
        print(f"  ├─ Final Verdict:    {output['final_verdict']}")
        print(f"  ├─ Risk Score:      {output['risk_score']} / 1.0")
        print(f"  ├─ Is Phishing:     {output['is_phishing']}")
        print(f"  ├─ Short-Circuited: {output['short_circuited']}")
        print("\n📝 Aggregated Reasoning:")
        print(output["aggregated_reasoning"])
        print("-" * 75)

if __name__ == "__main__":
    main()