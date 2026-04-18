# THKME - YARA AI Rule Assistant (GUI)

Small Windows-friendly GUI that helps you generate **YARA** rules from user inputs, with an optional **AI assist** mode.

## Run

```powershell
cd C:\Users\sreek\Desktop\thkme
python .\app.py
```

## Optional AI (choose one)

### Ollama (local)

```powershell
$env:THKME_AI_PROVIDER="ollama"
$env:THKME_AI_BASE_URL="http://localhost:11434"
$env:THKME_AI_MODEL="llama3.1"
python .\app.py
```

### OpenAI-compatible server

This uses a `/v1/chat/completions`-style endpoint.

```powershell
$env:THKME_AI_PROVIDER="openai_compat"
$env:THKME_AI_BASE_URL="https://your-server.example"
$env:THKME_AI_MODEL="your-model"
$env:THKME_AI_API_KEY="..."
python .\app.py
```
