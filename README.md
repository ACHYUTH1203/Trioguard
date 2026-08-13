Plain text

flowchart TD
    A[Target URL Input] --> B[Node 1: URL Agent]
    B -->|URL Heuristics| C[Node 2: Screen Agent]
    C -->|Playwright Screenshot & Vision| D[Node 3: HTML Agent]
    D -->|DOM & Script Parsing| E[Node Consensus Engine]
    E --> F{Threat Consensus}
    F -->|Risk Score < 0.5| G[LEGITIMATE]
    F -->|Risk Score >= 0.5| H[PHISHING]
### The 3 Specialized Agent Nodes

**NodeAgent NameCore ResponsibilitiesKey Signals EvaluatedNode 1URL Agent**
Fast structural analysis of the target endpoint.Typosquatting, raw IP hosting, top-level domain (TLD) reputation, suspicious subdomains.
**Node 2Screen Agent**Visual browser rendering via **Playwright**.Headless screenshot capture, logo/brand visual matching, credential harvesting trap detection, OCR.
**Node 3HTML Agent**Deep DOM and static source code parsing.

action target mismatches, password field inputs, JavaScript obfuscation (eval, unescape), external resource domains.

Tech Stack
----------

*   **Orchestration**: [LangGraph](https://github.com/langchain-ai/langgraph) / Python
    
*   **Browser Automation**: [Playwright](https://playwright.dev/)
    
*   **Package Management**: [Poetry](https://python-poetry.org/)
    
*   **Frontend Dashboard**: HTML5, [Tailwind CSS](https://tailwindcss.com/), FontAwesome Icons
    
*   **Typography**: Plus Jakarta Sans & JetBrains Mono
    

Project Structure
-----------------

Plaintext

TrioGuard/
├── agents/
│   ├── url_agent.py          # Node 1: Domain structure & heuristics
│   ├── screen_agent.py       # Node 2: Playwright visual rendering & vision
│   └── html_agent.py         # Node 3: DOM source parsing & script analysis
├── graph/
│   ├── state.py              # LangGraph pipeline state definitions
│   └── workflow.py           # Graph routing & consensus logic
├── dashboard/
│   └── index.html            # Premium dashboard UI
├── full_test.py              # CLI test suite for graph execution
├── pyproject.toml            # Poetry dependencies & environment
└── README.md

Quick Start Guide
-----------------

### Prerequisites

Ensure you have Python **3.10+** and **Poetry** installed on your machine.

### 1\. Clone & Install Dependencies

Bash

Plain text
`   git clone (https://github.com/ACHYUTH1203/Trioguard.git)  

cd TrioGuard  poetry install   `

### 2\. Install Playwright Browsers

Playwright requires chromium binaries to capture site screenshots:Bash

Plaintext
`   poetry run playwright install chromium   `

### 3\. Run Pipeline CLI Test

Execute the full LangGraph pipeline test script:Bash

Plaintext
`   poetry run python full_test.py   `


Web Frontend Dashboard
----------------------

TrioGuard includes a clean, enterprise-grade dashboard designed to display real-time analysis reports:

*   **Hero Verdict Banner**: Centered, high-visibility output showing the final verdict (LEGITIMATE / PHISHING) and consensus metrics.
    
*   **Playwright Browser Viewport**: Renders Playwright's live browser screenshot capture alongside HTTP status, SSL validation, and render times.
    
*   **3-Node Agent Breakdown**: Live inspection badges for each agent node (3 / 3 Passed).
    
*   **Consensus Audit Console**: A structured log detailing reasoning per agent.
    

### Launching the Dashboard

Open dashboard/index.html directly in any web browser, or serve it using Python:Bash

Plain text
`   python -m http.server 8000 --directory dashboard/   `

Then navigate to http://localhost:8000 in your browser.

Consensus Risk Scoring Logic
----------------------------

TrioGuard uses a normalized risk score between 0.0 (Safe) and 1.0 (Critical):

*   0.0 - 0.2 -> **LEGITIMATE**: No malicious indicators found across URL, visual, or DOM analysis.
    
*   0.3 - 0.4 -> **SUSPICIOUS**: Minor anomalies detected (e.g., brand similarity without active login forms).
    
*   0.5 - 1.0 -> **PHISHING**: Critical threat indicators triggered (e.g., mismatched form actions, fake login traps, obfuscated payload).
    

License
-------

Distributed under the MIT License. See LICENSE for details.