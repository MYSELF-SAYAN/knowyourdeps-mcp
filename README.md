# KnowYourDeps MCP Server & FastAPI Engine

[![Python: 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://python.org)
[![MCP: 2.x](https://img.shields.io/badge/MCP-2.x-green.svg)](https://modelcontextprotocol.io)
[![FastAPI: 0.115+](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

A high-performance **Model Context Protocol (MCP)** server and **FastAPI** web service for deep package vulnerability auditing, compliance reporting, and supply chain security.

---

## 🚀 Key Capabilities

1. **Multi-Manifest Parsers:**
   - Python: `requirements.txt` (via `packaging.requirements` PEP 508 parser, comments, extras, line numbers)
   - npm: `package.json` (direct, dev, peer, optional dependency groups)
   - npm Lockfiles: `package-lock.json` (v1, v2, and v3 schemas, resolved pinned versions, dependency depth)

2. **Multi-Source Vulnerability Intelligence:**
   - **OSV.dev v1 API:** Primary vulnerability registry with version event ranges.
   - **Google deps.dev v3 API:** Dependency intelligence & advisory cross-referencing.
   - **NVD NIST 2.0 API:** CVSS v3.1 / v3.0 vectors, base scores, and CWE classifications.
   - **GitHub Security Advisories API:** Repository-level CVEs and newly disclosed GHSAs.

3. **Precise Semver Range Matching:**
   - Correctly handles `introduced`, `fixed`, and `last_affected` canary event bounds.
   - Eliminates false positives on production releases.

4. **Dual Compliance Deliverables:**
   - **Markdown (`.md`):** Executive summary, risk rating, clean package list, vulnerable packages with CVE details, copy-pasteable remediation CLI commands, and modern alternatives.
   - **CSV (`.csv`):** 21-column schema with UTF-8 BOM encoding for seamless Microsoft Excel compatibility. Clean packages are explicitly listed with `status=CLEAN` for verification audits.

5. **Centralized External Endpoints:**
   - **Every external API URL, base path, and query route is defined in a single file:** [`src/knowyourdeps/endpoints.py`](src/knowyourdeps/endpoints.py).

6. **Future-Proof Authentication:**
   - **v1.0:** Zero API keys required (uses free public endpoints).
   - **v2.0:** Optional API key middleware via FastAPI `Depends(verify_api_key)` and `mcp_config.json` environment variable injection.

---

## 🛠️ MCP Tools (8 Tools)

| Tool Name | Description |
|---|---|
| `parse_requirements_txt` | Parse Python `requirements.txt` into structured dependency objects with constraints and pinned versions. |
| `parse_package_json_manifest` | Parse npm `package.json` manifest into categorized dependency groups. |
| `parse_lock_file` | Parse npm `package-lock.json` into exact pinned versions for every installed package. |
| `scan_vulnerabilities` | Audit packages and versions across OSV, deps.dev, NVD, and GitHub. |
| `generate_vulnerability_report_md` | Build a comprehensive Markdown compliance audit report. |
| `generate_vulnerability_report_csv` | Build a 21-column Excel-compatible CSV audit dataset. |
| `suggest_alternatives` | Find safe, modern, actively maintained drop-in replacements for vulnerable packages. |
| `get_fix_guidance` | Generate exact CLI upgrade commands and step-by-step remediation instructions. |

---

## 💻 Quick Start with `uv`

### 1. Installation

Install dependencies using [`uv`](https://github.com/astral-sh/uv):

```bash
cd mcp
uv sync
```

### 2. Run the MCP Server (stdio Transport)

For AI agents (Antigravity, Claude Desktop, Cursor):

```bash
uv run knowyourdeps-mcp
```

Or via direct module invocation:
```bash
uv run python -m knowyourdeps.mcp_server
```

### 3. Run the FastAPI HTTP Server

For standalone REST usage or Swagger UI:

```bash
uv run knowyourdeps-api
```

Open your browser to:
- **Interactive Swagger Docs:** [http://localhost:8000/docs](http://localhost:8000/docs)
- **Health Check:** [http://localhost:8000/health](http://localhost:8000/health)

---

## 🧪 Testing & Quality Assurance

Run the test suite:
```bash
uv run pytest
```

Check code style and linting with Ruff:
```bash
uv run ruff check
uv run ruff format --check
```

---

## ⚙️ Configuration (`.env`)

Copy `.env.example` to `.env` if you wish to customize configuration:

```env
# Server Binding (HTTP mode)
KNOWYOURDEPS_HOST=0.0.0.0
KNOWYOURDEPS_PORT=8000
KNOWYOURDEPS_DEBUG=false

# Optional API keys for higher rate limits (both completely optional)
KNOWYOURDEPS_NVD_API_KEY=
KNOWYOURDEPS_GITHUB_TOKEN=

# Future authentication (optional API key)
KNOWYOURDEPS_KNOWYOURDEPS_API_KEY=

# In-memory cache
KNOWYOURDEPS_CACHE_MAX_SIZE=500
KNOWYOURDEPS_CACHE_TTL_SECONDS=600

# Concurrency
KNOWYOURDEPS_MAX_CONCURRENT_REQUESTS=10
```

---

## 🌐 Making the MCP Server & Skill Live for Any Agent

You can expose and distribute **KnowYourDeps** so that **any AI agent or developer** anywhere in the world can immediately use both the MCP tools and the companion audit skill.

### Option 1: Zero-Install Global Access via `uvx` (Local or from Git)

Any developer or agent with `uv` installed can run the MCP server without cloning this repository or installing Python dependencies manually.

#### A. From GitHub Repository Directly
Add this to any agent's MCP configuration (`claude_desktop_config.json`, `.cursor/mcp.json`, `~/.gemini/config/mcp_config.json`, etc.):

```json
{
  "mcpServers": {
    "knowyourdeps": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/<YOUR-USERNAME>/depsdive.git#subdirectory=mcp",
        "knowyourdeps-mcp"
      ]
    }
  }
}
```

#### B. Publish to PyPI (One-Command for the Entire World)
Build and publish to PyPI:
```bash
cd mcp
uv build
uv publish
```
Once published on PyPI, any agent on Windows, macOS, or Linux can run it with:
```json
{
  "mcpServers": {
    "knowyourdeps": {
      "command": "uvx",
      "args": ["knowyourdeps-mcp"]
    }
  }
}
```

---

### Option 2: Live Cloud Deployment via SSE / Web (Zero Local Python Needed)

Host KnowYourDeps as a live cloud microservice so browser agents, mobile apps, remote team members, and CI/CD pipelines can connect without running Python locally.

#### A. Run via Docker
A production-ready [Dockerfile](Dockerfile) is included:
```bash
docker build -t knowyourdeps-mcp .
docker run -d -p 8000:8000 knowyourdeps-mcp
```

#### B. Deploy in 1 Click to Cloud Platforms
- **Render / Railway / Fly.io / Cloud Run:** Point to this `Dockerfile` or run:
  ```bash
  knowyourdeps-mcp --transport sse --host 0.0.0.0 --port $PORT
  ```
- Your live endpoint will be accessible at:
  ```
  https://<your-app-domain>.com/sse
  ```

#### C. Connecting Any Remote Agent via SSE
In Cursor, Claude, or Antigravity:
```json
{
  "mcpServers": {
    "knowyourdeps": {
      "url": "https://<your-app-domain>.com/sse"
    }
  }
}
```

---

### Option 3: Agent Configuration Cheatsheet

| AI Agent / Tool | Config File Location | Protocol |
|---|---|---|
| **Claude Desktop** | `%APPDATA%\Claude\claude_desktop_config.json` (Windows)<br>`~/Library/Application Support/Claude/claude_desktop_config.json` (Mac) | `stdio` or `sse` |
| **Cursor IDE** | `.cursor/mcp.json` or `Settings > Features > MCP` | `stdio` or `sse` |
| **Antigravity / Gemini CLI** | `~/.gemini/config/mcp_config.json` | `stdio` or `sse` |
| **Windsurf / Cascade** | `~/.codeium/windsurf/mcp_config.json` | `stdio` or `sse` |
| **VS Code (Roo Code / Cline)** | `cline_mcp_settings.json` | `stdio` or `sse` |

---

### Option 4: Sharing the Companion Skill (`knowyourdeps-audit`)

The companion skill contains the standardized audit workflow, table format, and compliance rules:

1. **In Any Project Repository:**
   Commit the file at:
   - Antigravity / Gemini: `.agent/skills/knowyourdeps-audit/SKILL.md`
   - Cursor: `.cursor/rules/knowyourdeps-audit.mdc`
   - Claude Code: `.claude/skills/knowyourdeps-audit/SKILL.md`
2. **Globally across all projects on your machine:**
   Copy the folder to your global skills directory:
   - Antigravity: `~/.gemini/antigravity/skills/knowyourdeps-audit/SKILL.md`
3. **Agent Marketplace / Plugin:**
   Package the MCP server and skill into an Antigravity Plugin with `plugin.json` for one-click catalog installation.

