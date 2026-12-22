# USB Malware Container System

A practical, local-first defensive security system that isolates removable USB drives (or simulated USB folders) inside a safe containment pipeline before allowing file transfer or access.

## Workflow Architecture

```text
USB Drive / Folder
        │
        ▼
1. Deep Inspection          (SHA-256/MD5, Shannon entropy, magic-byte vs extension, PE header, autorun.inf, static patterns)
        │
        ▼
2. Sandbox Execution        (Isolated temporary staging container, hash integrity check, safe AST/directive behavioral tracing — never executes untrusted payloads)
        │
        ▼
3. Behavior Analysis Engine (Aggregates static + sandbox indicators into 0–100 risk scores)
        │
        ▼
4. Policy Decision Engine   (ALLOW / READ_ONLY / BLOCK + automatic quarantine vault copy)
        │
        ▼
5. Logging & Infection Tracking (SQLite audit logs, device history, cross-device SHA-256 threat tracker)
        │
        ▼
6. Admin/User Dashboard     (Flask web console at http://127.0.0.1:5000)
```

## Isolated Virtual Environment Setup

All Python dependencies are installed **only** inside `.venv`. If you delete the `.venv` folder, every downloaded package is completely removed.

```powershell
# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Generate harmless demo USB folders (Clean / Suspicious / Simulated Infected)
.\.venv\Scripts\python.exe sample_usb_generator.py

# Run automated tests
.\.venv\Scripts\python.exe -m unittest discover -s tests -v

# Start the Admin/User Dashboard
.\.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** in your browser.

## Safety Note

- Untrusted files are **never executed** on your host system.
- The included `sample_usb_generator.py` creates **100% harmless mock files** containing only inert text/header markers so you can safely demonstrate `ALLOW`, `READ_ONLY`, and `BLOCK` policies.
- Flagged files copied to the quarantine vault (`data/quarantine/`) are renamed with a `.quarantine` extension and marked read-only.
