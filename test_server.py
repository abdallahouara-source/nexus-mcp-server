"""
NexusMCP — Test Suite & Quality Assurance
=========================================
Tests all 4 enterprise tools:
- SQLite safe querying & injection guardrails
- Database schema inspection & reflection
- Web content fetching & Markdown conversion
- Deep document AST & structural analysis

Security patch tests (v1.1):
- SSRF protection in fetch_web_content
- Path confinement in analyze_document and query_database
- PRAGMA SQL injection prevention in inspect_database_schema
"""

import json
import os
import sqlite3
import tempfile
import pytest
from unittest.mock import AsyncMock, patch
import httpx

from server import (
    query_database,
    inspect_database_schema,
    fetch_web_content,
    analyze_document,
    is_ssrf_safe,
    is_path_safe,
    _ALLOWED_ROOT,
)


@pytest.fixture
def temp_db():
    """Creates a populated temporary SQLite database fixture inside the allowed root."""
    # Must be inside _ALLOWED_ROOT for path confinement to pass
    allowed_dir = str(_ALLOWED_ROOT)
    fd, path = tempfile.mkstemp(suffix=".sqlite3", dir=allowed_dir)
    os.close(fd)

    conn = sqlite3.connect(path)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE departments (
            dept_id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE
        );
        """
    )
    cur.execute(
        """
        CREATE TABLE team_members (
            member_id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE,
            role TEXT DEFAULT 'developer',
            dept_id INTEGER,
            hourly_rate REAL,
            FOREIGN KEY (dept_id) REFERENCES departments(dept_id)
        );
        """
    )
    cur.execute(
        """
        CREATE VIEW active_engineers AS
        SELECT member_id, name, role FROM team_members WHERE role LIKE '%engineer%';
        """
    )

    cur.execute("INSERT INTO departments (dept_id, name) VALUES (1, 'Engineering'), (2, 'Security');")
    cur.executemany(
        "INSERT INTO team_members (name, email, role, dept_id, hourly_rate) VALUES (?, ?, ?, ?, ?);",
        [
            ("Abdellah", "abdellah@losi.ai", "Lead Code & Automation Engineer", 1, 95.0),
            ("Hanan", "hanan@losi.ai", "Chief of Staff", 1, 110.0),
            ("Securisi", "securisi@losi.ai", "Chief Security Auditor", 2, 90.0),
        ],
    )
    conn.commit()
    conn.close()

    yield path

    if os.path.exists(path):
        os.remove(path)


# ---------------------------------------------------------------------------
# Database Tool Tests
# ---------------------------------------------------------------------------
def test_query_database_select_with_params(temp_db):
    """Test standard SELECT query with parameter binding."""
    res_str = query_database(
        database_path=temp_db,
        query="SELECT name, role, hourly_rate FROM team_members WHERE dept_id = ? ORDER BY hourly_rate DESC;",
        params=[1],
    )
    res = json.loads(res_str)

    assert res["success"] is True
    assert res["columns"] == ["name", "role", "hourly_rate"]
    assert res["row_count"] == 2
    assert res["rows"][0]["name"] == "Hanan"
    assert res["rows"][1]["name"] == "Abdellah"
    assert res["execution_time_ms"] >= 0.0


def test_query_database_join_and_aggregation(temp_db):
    """Test SQL aggregation and multi-table joins."""
    sql = """
    SELECT d.name AS dept_name, COUNT(m.member_id) AS total_staff, AVG(m.hourly_rate) AS avg_rate
    FROM departments d
    LEFT JOIN team_members m ON d.dept_id = m.dept_id
    GROUP BY d.name
    ORDER BY d.name;
    """
    res = json.loads(query_database(database_path=temp_db, query=sql))

    assert res["success"] is True
    assert res["row_count"] == 2
    assert res["rows"][0]["dept_name"] == "Engineering"
    assert res["rows"][0]["total_staff"] == 2


def test_query_database_blocks_mutations_and_injections(temp_db):
    """Verify that DROP, DELETE, INSERT, UPDATE, and stacked queries are strictly blocked."""
    forbidden_queries = [
        "DROP TABLE team_members;",
        "DELETE FROM team_members WHERE member_id = 1;",
        "INSERT INTO departments VALUES (99, 'Hacked');",
        "UPDATE team_members SET hourly_rate = 9999;",
        "ALTER TABLE team_members ADD COLUMN backdoor TEXT;",
        "SELECT * FROM departments; DROP TABLE departments;",
        "VACUUM;",
        "ATTACH DATABASE '/tmp/pwned.db' AS pwned;",
    ]

    for malicious_sql in forbidden_queries:
        res = json.loads(query_database(database_path=temp_db, query=malicious_sql))
        assert res["success"] is False, f"Expected query to fail: {malicious_sql}"
        assert "Security violation" in res["error"] or "disallowed" in res["error"]


def test_inspect_database_schema(temp_db):
    """Verify full schema discovery on tables, views, and foreign keys."""
    res = json.loads(inspect_database_schema(database_path=temp_db))

    assert res["success"] is True
    assert res["total_tables"] == 2
    assert res["total_views"] == 1

    table_names = {t["name"] for t in res["tables"]}
    assert "departments" in table_names
    assert "team_members" in table_names

    # Inspect team_members columns
    tm_table = next(t for t in res["tables"] if t["name"] == "team_members")
    col_names = [c["name"] for c in tm_table["columns"]]
    assert "member_id" in col_names
    assert "email" in col_names
    assert "hourly_rate" in col_names

    # Check foreign keys
    assert len(tm_table["foreign_keys"]) == 1
    fk = tm_table["foreign_keys"][0]
    assert fk["from_column"] == "dept_id"
    assert fk["to_table"] == "departments"


# ---------------------------------------------------------------------------
# Web Fetching & Markdown Converter Tests
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_fetch_web_content_protocol_validation():
    """Verify non-HTTP schemes are rejected."""
    for bad_url in ["file:///etc/passwd", "ftp://example.com/test", "gopher://evil.com"]:
        res = json.loads(await fetch_web_content(url=bad_url))
        assert res["success"] is False
        assert "Invalid URL protocol" in res["error"]


@pytest.mark.asyncio
async def test_fetch_web_content_mocked():
    """Test HTML stripping and markdown extraction logic using mocked HTTP response."""
    mock_html = """
    <!DOCTYPE html>
    <html>
      <head>
        <title>LOSI AI Platform Architecture</title>
        <meta name="description" content="Production-ready multi-agent framework.">
      </head>
      <body>
        <nav><a href="/home">Ignored Nav</a></nav>
        <article id="main-content">
          <h1>NexusMCP Overview</h1>
          <p>NexusMCP connects <strong>Claude Desktop</strong> and <strong>Cursor</strong> to enterprise data.</p>
          <ul>
            <li>High throughput</li>
            <li>AST Analysis</li>
          </ul>
        </article>
        <footer><p>Copyright 2026 LOSI</p></footer>
      </body>
    </html>
    """

    mock_resp = httpx.Response(200, text=mock_html, request=httpx.Request("GET", "https://losi.ai/docs"))

    with patch.object(httpx.AsyncClient, "get", AsyncMock(return_value=mock_resp)):
        res = json.loads(await fetch_web_content(url="https://losi.ai/docs", selector="#main-content"))

        assert res["success"] is True
        assert res["title"] == "LOSI AI Platform Architecture"
        assert res["meta_description"] == "Production-ready multi-agent framework."
        assert "NexusMCP Overview" in res["content_markdown"]
        assert "Claude Desktop" in res["content_markdown"]
        # Nav and footer must have been stripped
        assert "Ignored Nav" not in res["content_markdown"]
        assert "Copyright 2026" not in res["content_markdown"]
        assert res["word_count"] > 5


# ---------------------------------------------------------------------------
# Document & AST Code Analyzer Tests
# ---------------------------------------------------------------------------
def test_analyze_document_python_ast():
    """Test structural AST extraction on server.py itself."""
    current_dir = os.path.dirname(os.path.abspath(__file__))
    server_path = os.path.join(current_dir, "server.py")

    res = json.loads(analyze_document(file_path=server_path))

    assert res["success"] is True
    assert res["file_name"] == "server.py"
    assert res["is_binary"] is False
    assert res["total_lines"] > 100
    assert res["symbols"] is not None

    symbol_names = [s["name"] for s in res["symbols"]]
    assert "query_database" in symbol_names
    assert "inspect_database_schema" in symbol_names
    assert "fetch_web_content" in symbol_names
    assert "analyze_document" in symbol_names
    assert "QueryResult" in symbol_names


def test_analyze_document_markdown_outline():
    """Test heading hierarchy extraction on a temporary Markdown file inside allowed root."""
    allowed_dir = str(_ALLOWED_ROOT)
    with tempfile.NamedTemporaryFile("w", suffix=".md", dir=allowed_dir, delete=False) as f:
        f.write("# Main Title\n\nIntro text.\n\n## Section 1: Setup\n\nDetails.\n\n### Step 1.1\n\nMore info.\n")
        temp_path = f.name

    try:
        res = json.loads(analyze_document(file_path=temp_path))
        assert res["success"] is True
        assert res["outline"] is not None
        assert len(res["outline"]) == 3
        assert res["outline"][0]["title"] == "Main Title"
        assert res["outline"][0]["level"] == 1
        assert res["outline"][1]["title"] == "Section 1: Setup"
        assert res["outline"][1]["level"] == 2
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def test_analyze_document_json_structure():
    """Test key/type mapping on a temporary JSON file inside allowed root."""
    allowed_dir = str(_ALLOWED_ROOT)
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=allowed_dir, delete=False) as f:
        f.write(json.dumps({"project": "NexusMCP", "version": 1.0, "active": True, "tags": ["mcp", "ai"]}))
        temp_path = f.name

    try:
        res = json.loads(analyze_document(file_path=temp_path))
        assert res["success"] is True
        assert res["outline"] is not None
        keys = {item["key"]: item["type"] for item in res["outline"]}
        assert keys["project"] == "str"
        assert keys["version"] == "float"
        assert keys["active"] == "bool"
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def test_analyze_document_nonexistent_file():
    """Verify graceful error reporting when file does not exist."""
    res = json.loads(analyze_document(file_path="/tmp/non_existent_file_987654.txt"))
    assert res["success"] is False
    assert "Path confinement violation" in res["error"] or "not found" in res["error"].lower()


# ---------------------------------------------------------------------------
# Security Patch Tests (v1.1) — SSRF & Path Confinement
# ---------------------------------------------------------------------------

def test_is_ssrf_safe_blocks_loopback():
    """SSRF guard must block 127.0.0.1 (loopback)."""
    import pytest
    with pytest.raises(ValueError, match="SSRF protection"):
        is_ssrf_safe("http://127.0.0.1:8080/admin")


def test_is_ssrf_safe_blocks_localhost():
    """SSRF guard must block localhost (resolves to loopback)."""
    import pytest
    with pytest.raises(ValueError, match="SSRF protection"):
        is_ssrf_safe("http://localhost/secret")


@pytest.mark.asyncio
async def test_fetch_web_content_blocks_ssrf_loopback():
    """fetch_web_content must refuse SSRF attempts to 127.0.0.1."""
    res = json.loads(await fetch_web_content(url="http://127.0.0.1:8080/admin"))
    assert res["success"] is False
    assert "SSRF protection" in res["error"]


@pytest.mark.asyncio
async def test_fetch_web_content_blocks_ssrf_localhost():
    """fetch_web_content must refuse SSRF attempts to localhost."""
    res = json.loads(await fetch_web_content(url="http://localhost/internal"))
    assert res["success"] is False
    assert "SSRF protection" in res["error"]


def test_path_confinement_blocks_etc_passwd():
    """analyze_document must refuse /etc/passwd (outside allowed root)."""
    res = json.loads(analyze_document(file_path="/etc/passwd"))
    assert res["success"] is False
    assert "Path confinement violation" in res["error"]


def test_path_confinement_blocks_openmausbot_config():
    """analyze_document must refuse ~/.openmausbot/config.json (outside allowed root)."""
    res = json.loads(analyze_document(file_path=os.path.expanduser("~/.openmausbot/config.json")))
    assert res["success"] is False
    assert "Path confinement violation" in res["error"]


def test_query_database_blocks_path_outside_root():
    """query_database must refuse a database outside the allowed root."""
    res = json.loads(query_database(
        database_path="/tmp/evil.db",
        query="SELECT 1;",
    ))
    assert res["success"] is False
    assert "Path confinement violation" in res["error"]


def test_is_path_safe_blocks_traversal():
    """is_path_safe must block path traversal attempts."""
    import pytest
    with pytest.raises(ValueError, match="Path confinement violation"):
        is_path_safe("/etc/shadow")
