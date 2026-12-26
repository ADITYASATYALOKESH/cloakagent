# CloakAgent Chrome Extension & Multi-API Guide

Run CloakAgent directly on your real **Google Chrome** browser with a live **Side Panel UI** showing how privacy is enforced step by step, plus support for **Groq**, **Google Gemini**, **OpenAI**, **Custom OpenAI-Compatible** endpoints, **Anthropic**, and **Ollama**.

## 1. Activate environment & install (conda)

```cmd
E:
cd E:\Final_Year_project\cloakagent
conda activate cloakagent
pip install -e ".[dev]"
```

If you already installed the package earlier, you can skip `pip install -e ".[dev]"` and go straight to Step 2.

## 2. Configure an LLM provider (Groq, Gemini, etc.)

Option A — **CLI** (key prompted hidden, encrypted in `~/.cloakagent/`):
```powershell
cloakagent config set --backend groq --model llama-3.3-70b-versatile
cloakagent config set-key groq

# Or Google Gemini:
cloakagent config set --backend gemini --model gemini-2.5-flash
cloakagent config set-key gemini

# Check status (never prints keys):
cloakagent config show
```

Option B — **Environment variables or `.env` file**:
- `GROQ_API_KEY` (Groq)
- `GEMINI_API_KEY` or `GOOGLE_API_KEY` (Google Gemini)
- `OPENAI_API_KEY` (OpenAI)
- `ANTHROPIC_API_KEY` (Anthropic)

Option C — Directly inside the Chrome extension **Settings** tab (saved encrypted on your local bridge server).

## 3. Start the local privacy bridge

```powershell
cloakagent serve --port 8765
```

This binds strictly to `127.0.0.1:8765` and prints a **pairing token** (stored at `~/.cloakagent/bridge_token`). Random websites cannot call the bridge because it checks both `Origin` (`chrome-extension://` / localhost only) and the `X-CloakAgent-Token` header.

## 4. Load the extension in Chrome

1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked**
4. Select `e:\Final_Year_project\cloakagent\extension`
5. Click the **CloakAgent** shield icon in your toolbar to open the Side Panel
6. Go to **Settings**, paste the **pairing token** printed by `cloakagent serve`, and click **Connect & Test**

## 5. What you can do in the Side Panel

- **Agent tab**: Enter a task for your active Chrome tab, toggle the **on-page privacy overlay**, watch the 8-stage pipeline strip light up (`Observe → Detect → Cloak → Minimize → Boundary → LLM → Policy → Execute`), and approve/deny sensitive or credential actions inline (`Allow Once`, `Session`, `24h`, `Deny`).
- **Privacy tab**: Inspect any page (even with zero LLM calls via **Inspect**) to view:
  - Boundary status (`ENFORCED ✓` / `BLOCKED`)
  - Detected counts, cloaked count, token reduction %, elements kept vs dropped
  - Token funnel bar & per-stage latency (`detect`, `cloak`, `minimize`)
  - Filterable page element manifest (`All` / `Sensitive` / `Kept` / `Dropped`)
  - Exact outbound text payload sent across the boundary to Groq/Gemini/etc.
  - Built-in local detector sandbox
- **Vault tab**: One-click allowlist/block current site, manage encrypted origin-bound secrets (values never shown again), tune policy risk tiers (`EGRESS` can never be `allow`), and revoke remembered grants.
- **Settings tab**: Switch between Groq, Gemini, OpenAI, custom OpenAI-compatible URLs, Anthropic, and Ollama; pick models; save encrypted API keys; choose minimization strategy & detection profile; read value-free change reports.
