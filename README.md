# 🛡️ AI Cybersecurity Digital Twin & Download Sandbox

A real-time Windows security tool that watches your **Downloads** folder, checks new files in **2–5 seconds** using **Digital Signatures** and **SHA-256 fingerprints**, safely tests unknown files in a **Digital Twin / Sandbox**, and uses a **local AI (LM Studio)** to explain in plain English whether a file is safe to install.

---

## 📊 How It Works (At a Glance)

```mermaid
flowchart TD
    A["New File Downloaded"] --> B{"Harmless file?<br/>(.jpg, .mp4, .txt)"}
    B -->|"Yes"| C["Skip in 0 sec"]
    B -->|"No (.exe, .msi, .ps1)"| D["Fast Check (2–5 sec)"]
    D --> E{"Valid Trusted<br/>Digital Signature?"}
    E -->|"Yes (Microsoft, Google, etc.)"| F["SAFE ✅"]
    E -->|"No"| G{"SHA-256 on<br/>Bad Monster List?"}
    G -->|"Yes"| H["UNSAFE ❌ Block & Quarantine"]
    G -->|"No (Mystery File)"| I["Move to Quarantine &<br/>Test in Digital Twin Sandbox"]
    I --> J["Local AI (LM Studio)<br/>Plain-English Explanation"]
    I -->|"If Unsafe"| K["Save SHA-256 to<br/>Bad Monster List (Self-Learn)"]
```

---

## 💻 Setup on Windows

1. **Install Python 3.11+**
2. **Install dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```
3. **Sync the Bad Monster List** (downloads known malware SHA-256 hashes from MalwareBazaar for offline use):
   ```powershell
   python -m sandbox.cli sync
   ```
4. *(Optional)* **Start LM Studio** on port `1234` with any small instruction model for plain-English AI explanations. (If offline, the scanner still works normally.)

---

## 🚀 Usage

- **Launch the Windows Desktop App (Auto-Watches Downloads + System Notifications):**
  ```powershell
  python -m sandbox.app
  ```
- **Or use the Terminal CLI:**

- **Watch Downloads in real time:**
  ```powershell
  python -m sandbox.cli watch
  ```
- **Scan a specific file or folder:**
  ```powershell
  python -m sandbox.cli scan "C:\Users\YourName\Downloads"
  ```
- **Trust or block a file's SHA-256 hash:**
  ```powershell
  python -m sandbox.cli allow <sha256>
  python -m sandbox.cli block <sha256>
  ```
