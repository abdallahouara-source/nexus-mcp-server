# NexusMCP — Enterprise Database & Web Intelligence MCP Server

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![FastMCP](https://img.shields.io/badge/MCP-FastMCP%20v4.2-green.svg)](https://github.com/jlowin/fastmcp)
[![Tests Passing](https://img.shields.io/badge/tests-10%2F10%20passed-brightgreen.svg)](./test_server.py)
[![Protocol](https://img.shields.io/badge/Protocol-Model%20Context%20Protocol%202024--11-orange.svg)](https://modelcontextprotocol.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Production Ready](https://img.shields.io/badge/Status-Production%20Grade-success.svg)](#)

A high-performance, production-grade **Model Context Protocol (MCP)** server built for **Claude Desktop**, **Cursor IDE**, and autonomous AI agents. NexusMCP equips LLMs with enterprise-grade data intelligence: safe read-only SQL queries with multi-layer injection guards, live web scraping optimized for LLM token budgets, and AST-powered structural code and document analysis.

---

## Architecture & Core Capabilities

```
+-------------------------------------------------------+
|                 LLM Client Interface                 |
|       (Claude Desktop, Cursor IDE, Custom Agents)    |
+---------------------------+---------------------------+
                            |  JSON-RPC over stdio
                            v
+-------------------------------------------------------+
|              NexusMCP Core Engine (FastMCP)           |
+---------------------------+---------------------------+
       |                    |                    |
       v                    v                    v
+---------------+   +---------------+   +-------------------+
|  SQL Database |   | Web Scraper   |   | Document / Code   |
|  Intelligence |   | & Markdown    |   | AST Analyzer      |
+---------------+   +---------------+   +-------------------+
| * URI mode=ro |   | * DOM Stripper|   | * Python AST      |
| * AST Guards  |   | * Tokenizer   |   | * Markdown Outline|
| * Schema Map  |   | * CSS Targets |   | * JSON Hierarchy  |
+---------------+   +---------------+   +-------------------+
```

### 1. 🛡️ Safe Enterprise SQL Database Querying & Reflection
- **Engine-Level Read-Only Guarantees**: Enforces SQLite C-level URI mode `file:{path}?mode=ro` preventing disk mutations regardless of input queries.
- **Multi-Layer SQL Injection Protection**: Disallows destructive keywords (`DROP`, `DELETE`, `INSERT`, `UPDATE`, `ALTER`, `TRUNCATE`, `ATTACH`, `DETACH`) and query stacking.
- **Deep Schema Reflection**: Inspects tables, views, primary keys, foreign-key relationships, and row counts in one click.

### 2. 🌐 LLM-Optimized Web Intelligence
- **Noise Elimination**: Automatically purges `<script>`, `<style>`, `<nav>`, `<footer>`, `<svg>`, and advertising banners.
- **Clean Markdown Extraction**: Emits formatted, token-efficient Markdown with optional CSS selector targeting (`article`, `main`, etc.).
- **Metadata Extraction**: Calculates word counts, character limits, and estimated token usage.

### 3. 🔍 AST-Powered Codebase & Document Analysis
- **Python AST Inspection**: Extracts module docstrings, classes, methods, parameters, and return type signatures without executing untrusted code.
- **Markdown & JSON Structural Outlines**: Builds hierarchical tables of contents (H1–H6) and maps schema shapes for structured JSON data.

---

## ⚡ 60-Second Quick Start

### Prerequisites
- Python 3.12+
- [`uv`](https://docs.astral.sh/uv/) (Recommended for lightning-fast environment management) or standard `pip`.

```bash
# Clone the repository
git clone https://github.com/abdallahouara-source/nexus-mcp-server.git
cd nexus-mcp-server

# Install dependencies using uv
uv venv
uv pip install -r requirements.txt
```

---

## 🔌 Connecting to Claude Desktop & Cursor

### Option A: Claude Desktop Configuration

Open your Claude Desktop configuration file:
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

Add the `nexus-mcp` entry under `mcpServers`:

```json
{
  "mcpServers": {
    "nexus-mcp": {
      "command": "python3",
      "args": [
        "/path/to/nexus-mcp-server/server.py"
      ],
      "env": {
        "MCP_LOG_LEVEL": "INFO"
      }
    }
  }
}
```

---

### Option B: Cursor IDE Configuration

1. In Cursor, open **Settings** (`Cmd + ,` or `Ctrl + ,`) -> **Features** -> **MCP Servers**.
2. Click **+ Add New MCP Server**.
3. Fill in the parameters:
   - **Name**: `nexus-mcp`
   - **Type**: `command`
   - **Command**: `python3 /path/to/nexus-mcp-server/server.py`

Restart Claude Desktop or Cursor, and the green tool icon will light up!

---

## 🛠️ Tool Reference

### 1. `query_database`
Executes safe, read-only queries with parameter binding and latency metrics.

### 2. `inspect_database_schema`
Reflects complete relational database architecture.

### 3. `fetch_web_content`
Extracts high-signal, noise-free Markdown from web pages for LLMs.

### 4. `analyze_document`
Parses local files for structural metadata, line counts, and AST symbols.

---

## 🧪 Testing & Verification

Run the comprehensive test suite with `pytest`:

```bash
pytest -v test_server.py
```

**Test Results Summary:**
```text
test_server.py::test_query_database_select_with_params PASSED            [ 10%]
test_server.py::test_query_database_join_and_aggregation PASSED          [ 20%]
test_server.py::test_query_database_blocks_mutations_and_injections PASSED [ 30%]
test_server.py::test_inspect_database_schema PASSED                      [ 40%]
test_server.py::test_fetch_web_content_protocol_validation PASSED        [ 50%]
test_server.py::test_fetch_web_content_mocked PASSED                     [ 60%]
test_server.py::test_analyze_document_python_ast PASSED                  [ 70%]
test_server.py::test_analyze_document_markdown_outline PASSED            [ 80%]
test_server.py::test_analyze_document_json_structure PASSED              [ 90%]
test_server.py::test_analyze_document_nonexistent_file PASSED            [100%]

============================== 10 passed in 0.85s ==============================
```

---

## 🔒 Security Best Practices

1. **Stdio Stream Isolation**: All runtime logs are strictly streamed to `sys.stderr`. Stdout is reserved exclusively for JSON-RPC MCP messages to prevent stream desynchronization.
2. **Path Traversal Guards**: Checks file existence, validates extensions, and handles permissions gracefully.
3. **SSRF & Scheme Defense**: Blocks non-standard URI schemes (`file://`, `gopher://`, `ftp://`).

---

## 💼 Commercial & Custom MCP Inquiries

Need a custom MCP server for **PostgreSQL**, **Snowflake**, **Salesforce**, **Jira**, or proprietary internal APIs?

Developed by **LOSI Engineering** — High-performance AI Automation, MCP Servers & Enterprise Multi-Agent Systems.

- **License**: MIT
