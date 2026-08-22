import json
import time
import os
import pandas as pd
import numpy as np
import ollama
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

# Direct import from your graph.py
from graph import app

CONFIG_FILE = "models_config.json"
OUTPUT_HTML = "CLASP_MultiModel_Evaluation_Report.html"


def load_config():
    """Loads benchmark configuration from models_config.json."""
    if not os.path.exists(CONFIG_FILE):
        raise FileNotFoundError(f"Configuration file '{CONFIG_FILE}' not found. Please create it in the project root.")
    with open(CONFIG_FILE, "r") as f:
        return json.load(f)


def ensure_model_pulled(model_name: str):
    """Verifies model availability in local Ollama instance; pulls automatically if missing."""
    print(f"\n[Ollama System Check] Verifying status for model: '{model_name}'...")
    try:
        local_models = ollama.list()
        models_list = local_models.get('models', [])
        available_names = [m.get('model') or m.get('name') for m in models_list]

        if any(model_name in name for name in available_names):
            print(f"✓ Model '{model_name}' is installed locally and ready.")
        else:
            print(f"↓ Model '{model_name}' not found. Initiating auto-pull via Ollama...")
            ollama.pull(model_name)
            print(f"✓ Successfully pulled '{model_name}'!")
    except Exception as e:
        print(f"⚠️ Warning during Ollama check for {model_name}: {e}")


def load_and_sample_dataset(csv_path: str, n_samples: int):
    """Loads Kaggle PhiUSIIL dataset and returns a 50/50 balanced sample."""
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset file '{csv_path}' not found. Ensure it is placed in the project root.")

    df = pd.read_csv(csv_path)
    url_col = "URL" if "URL" in df.columns else "url"
    label_col = "label" if "label" in df.columns else "Label"

    phishing_df = df[df[label_col] == 1]
    legit_df = df[df[label_col] == 0]

    half_sample = n_samples // 2
    sampled_phish = phishing_df.sample(n=min(half_sample, len(phishing_df)), random_state=42)
    sampled_legit = legit_df.sample(n=min(half_sample, len(legit_df)), random_state=42)

    combined_df = pd.concat([sampled_phish, sampled_legit]).sample(frac=1, random_state=42).reset_index(drop=True)
    return combined_df, url_col, label_col


def generate_html_report(results_data: list, total_samples: int):
    """Generates an HTML evaluation report summarizing model benchmark metrics."""
    
    table_rows = ""
    for res in results_data:
        table_rows += f"""
        <tr>
            <td><strong>{res['model']}</strong></td>
            <td>{res['accuracy']:.4f}</td>
            <td>{res['precision']:.4f}</td>
            <td>{res['recall']:.4f}</td>
            <td>{res['f1_score']:.4f}</td>
            <td>{res['latency']:.2f}s</td>
        </tr>
        """

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TrioGuard Evaluation Report</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            line-height: 1.6;
            color: #2d3748;
            max-width: 900px;
            margin: 40px auto;
            padding: 0 20px;
            background-color: #f7fafc;
        }}
        .container {{
            background: #ffffff;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.05);
        }}
        h1 {{
            color: #1a365d;
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 10px;
            margin-top: 0;
        }}
        .metadata {{
            background-color: #edf2f7;
            padding: 15px;
            border-radius: 6px;
            margin-bottom: 25px;
        }}
        .metadata p {{
            margin: 5px 0;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }}
        th, td {{
            padding: 12px 15px;
            text-align: center;
            border-bottom: 1px solid #e2e8f0;
        }}
        th {{
            background-color: #2b6cb0;
            color: white;
            font-weight: 600;
        }}
        tr:nth-child(even) {{
            background-color: #f7fafc;
        }}
        tr:hover {{
            background-color: #edf2f7;
        }}
        .summary {{
            margin-top: 30px;
            padding: 15px;
            border-left: 4px solid #2b6cb0;
            background: #ebf8ff;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>TrioGuard / CLASP Multi-Model Evaluation Report</h1>
        
        <div class="metadata">
            <p><strong>Benchmark Dataset:</strong> PhiUSIIL Phishing URL Dataset (Kaggle)</p>
            <p><strong>Evaluated Sample Size:</strong> {total_samples} URLs (Balanced 50% Phishing / 50% Legitimate)</p>
            <p><strong>Execution Framework:</strong> LangGraph + Local Ollama Inference</p>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Model Name</th>
                    <th>Accuracy</th>
                    <th>Precision</th>
                    <th>Recall</th>
                    <th>F1 Score</th>
                    <th>Avg Latency</th>
                </tr>
            </thead>
            <tbody>
                {table_rows}
            </tbody>
        </table>

        <div class="summary">
            <h3>Evaluation Methodology</h3>
            <p>All local open-weight LLMs were benchmarked zero-shot using TrioGuard's multi-agent workflow. Performance metrics track threat detection accuracy, precision, recall (sensitivity to phishing), F1 score, and average processing latency per target URL.</p>
        </div>
    </div>
</body>
</html>
"""

    with open(OUTPUT_HTML, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"\n Evaluation HTML successfully generated: '{OUTPUT_HTML}'")


def main():
    config = load_config()
    dataset_path = config["dataset_path"]
    sample_size = config["sample_size"]
    evaluation_models = config.get("evaluation_models", ["qwen2.5:3b", "llama3.2:3b", "mistral:latest"])

    print("Loading benchmark dataset...")
    df, url_col, label_col = load_and_sample_dataset(dataset_path, sample_size)
    y_true = ["phishing" if l == 1 else "legitimate" for l in df[label_col].values]

    results = []

    for model_name in evaluation_models:
        ensure_model_pulled(model_name)

        print(f"\n=========================================")
        print(f" Starting Evaluation for Model: {model_name}")
        print(f"=========================================")

        y_pred = []
        latencies = []

        for idx, row in df.iterrows():
            target_url = row[url_col]
            start_time = time.time()

            initial_graph_state = {
                "url": target_url,
                "agent1_result": None,
                "agent2_result": None,
                "agent3_result": None,
                "risk_score": 0.0,
                "final_verdict": "LEGITIMATE",
                "is_phishing": False,
                "short_circuited": False,
                "aggregated_reasoning": ""
            }

            try:
                final_output = app.invoke(initial_graph_state)
                pred_verdict = final_output.get("final_verdict", "LEGITIMATE").lower()
                pred = "phishing" if "phishing" in pred_verdict else "legitimate"
            except Exception as e:
                print(f"Execution warning on {target_url}: {e}")
                pred = "legitimate"

            elapsed = time.time() - start_time
            latencies.append(elapsed)
            y_pred.append(pred)

            print(f"[{idx+1}/{len(df)}] {model_name} | {target_url[:35]}... -> Pred: {pred} | Ground Truth: {y_true[idx]} ({elapsed:.2f}s)")

        acc = accuracy_score(y_true, y_pred)
        prec = precision_score(y_true, y_pred, pos_label="phishing", zero_division=0)
        rec = recall_score(y_true, y_pred, pos_label="phishing", zero_division=0)
        f1 = f1_score(y_true, y_pred, pos_label="phishing", zero_division=0)
        avg_lat = np.mean(latencies)

        results.append({
            "model": model_name,
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "latency": avg_lat
        })

    generate_html_report(results, len(df))


if __name__ == "__main__":
    main()