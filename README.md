# 🛡️ AI Cybersecurity Digital Twin

**AI Cybersecurity Digital Twin** is a real-time, defensive-only terminal application that builds a live virtual graph of your computer from actual system telemetry. It runs thousands of simulated ("what-if") cyberattack paths against that virtual copy to predict which apps or ports are most at risk. Finally, it uses a local AI (via LM Studio) to explain those risks and how to fix them in plain English.

---

## 📊 How It Works (Visual Flow)

```mermaid
flowchart LR
    A["1. Live Telemetry<br/>(psutil: ports, processes, connections)"] --> B["2. Digital Twin Graph<br/>(NetworkX directed graph)"]
    C["Cached Threat Data<br/>(CISA KEV, NVD, EPSS, MITRE)"] --> B
    B --> D["3. Synthetic Threat Modeling<br/>(5,000 Monte Carlo attack trials)"]
    D --> E["4. Predictive Risk & Anomalies<br/>(EWMA trend + IsolationForest)"]
    E --> F["5. AI Analyst (LM Studio)<br/>(Plain-English story & 3 fixes)"]
    E --> G["Live Rich Dashboard / CLI"]
```

### What-If Simulation Flow
```mermaid
flowchart TD
    T1["Current Digital Twin"] -->|"Clone in memory"| T2["Simulated Twin<br/>(e.g., --close-port 8000)"]
    T2 -->|"Re-run Monte Carlo"| D["Before vs. After Risk Delta"]
    D -->|"Zero changes to real OS"| R["Safe Decision Support"]
```

---

## 💻 Setup on Windows

1. **Install Python 3.11+** (ensure `python` is in your PATH).
2. **Install dependencies** (uses `python -m pip` so it works even if `pip.exe` is restricted):
   ```powershell
   python -m pip install -r requirements.txt
   ```
3. **Sync public threat datasets** (requires internet once; cached in `./data/twin.db` for offline use):
   ```powershell
   python -m twin.cli sync
   ```

---

## 🤖 How to Start the LM Studio Server

1. Open **LM Studio** on your computer.
2. Download or select any small instruction-tuned model (e.g., `Llama-3.2-3B-Instruct` or `Qwen2.5-3B-Instruct`).
3. Go to the **Local Server** tab (the `<->` icon) and click **Start Server** (default port `1234`).
4. The app automatically detects the loaded model via `http://localhost:1234/v1/models`.
   *(Note: If LM Studio is stopped, the app keeps running normally and displays `"AI analyst offline"`.)*

---

## 🎬 2-Minute Live-Demo Script

1. **Start the live dashboard** in Terminal 1:
   ```powershell
   python -m twin.cli monitor
   ```
   Point out the real listening ports, running processes, and baseline risk scores.
2. **Open a new port** in Terminal 2:
   ```powershell
   python -m http.server 8000
   ```
3. **Watch Terminal 1** (within 5–10 seconds):
   - **Live Events** logs: `New listening port 8000 (all-interfaces) opened by python.exe`
   - **Top Risks** updates with `Port 8000 (python.exe)` and its risk score.
   - **AI Analyst** streams a plain-English explanation of what changed and how to fix it.
4. **Test a What-If** in Terminal 2 (press `Ctrl+C` to stop `http.server` first, or run in a 3rd terminal):
   ```powershell
   python -m twin.cli whatif --close-port 8000
   ```
   Show how closing port 8000 reduces total expected impact—without touching the real system.
5. **Explain any score**:
   ```powershell
   python -m twin.cli explain 8000
   ```
6. **Export a report & attack graph PNG**:
   ```powershell
   python -m twin.cli report
   ```

---

## 📖 Plain-English Glossary

- **Digital Twin**: A live, virtual copy of your computer's network, ports, and running programs. We test ideas on the copy so we never break the real machine.
- **Synthetic Threat Modeling**: Instead of waiting for a real hacker, the computer invents thousands of realistic "what-if" attack paths inside the virtual twin to see where an attacker could go.
- **Predictive Risk Assessment**: Using past snapshots and math (EWMA + linear trends + anomaly detection), the system forecasts whether your risk is going up (`↑`), down (`↓`), or staying steady (`→`).
- **Monte Carlo Simulation**: Rolling the dice thousands of times (5,000 trials by default) using real-world vulnerability probabilities to see which attack paths succeed most often.
