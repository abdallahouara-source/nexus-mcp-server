"""
NexusMCP — Enterprise Database & Web Intelligence MCP Server
============================================================
A production-grade Model Context Protocol (MCP) server providing:
1. Safe, read-only SQL database querying and schema inspection.
2. Smart, LLM-optimized web content scraping and Markdown extraction.
3. Deep structural analysis and AST-level inspection of documents and codebases.

Built for seamless integration with Claude Desktop, Cursor IDE, and custom LLM agents.
"""

import ast
import json
import logging
import mimetypes
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from bs4 import BeautifulSoup
from fastmcp import FastMCP
from markdownify import markdownify as md

# Security & Model Subsystems (Re-exported for seamless API compatibility)
from security import (
    _ALLOWED_ROOT,
    _safe_table_name,
    enforce_sql_read_only,
    is_path_safe,
    is_ssrf_safe,
)
from models import (
    CodeSymbol,
    ColumnInfo,
    DocumentAnalysisResult,
    FetchWebParams,
    ForeignKeyInfo,
    QueryDatabaseParams,
    QueryResult,
    SchemaResult,
    TableSchema,
    WebContentResult,
)

LOG_LEVEL = os.getenv("MCP_LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] [NexusMCP] %(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
)
logger = logging.getLogger("NexusMCP")

mcp = FastMCP(
    name="NexusMCP-Enterprise",
    instructions=(
        "Enterprise Database & Web Intelligence Server: Provides secure read-only SQL querying, "
        "database schema reflection, clean web scraping to LLM-ready markdown, and deep AST code/document analysis."
    ),
)


@mcp.tool()
def query_database(
    database_path: str,
    query: str,
    max_rows: int = 100,
    params: Optional[List[Any]] = None,
) -> str:
    """Execute a secure, read-only SQL query against a local SQLite database."""
    start_time = time.perf_counter()
    logger.info(f"query_database called on '{database_path}' | Query: {query[:80]}...")
    try:
        validated_args = QueryDatabaseParams(
            database_path=database_path,
            query=query,
            max_rows=max_rows,
            params=params,
        )
        enforce_sql_read_only(validated_args.query)

        abs_db_path = Path(validated_args.database_path).resolve()
        sqlite_uri = f"file:{abs_db_path}?mode=ro"

        conn = sqlite3.connect(sqlite_uri, uri=True, timeout=10.0)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        try:
            query_params = validated_args.params or []
            cursor.execute(validated_args.query, query_params)

            columns = [col[0] for col in cursor.description] if cursor.description else []
            raw_rows = cursor.fetchmany(validated_args.max_rows + 1)
            truncated = len(raw_rows) > validated_args.max_rows
            final_rows = raw_rows[: validated_args.max_rows]

            serialized_rows: List[Dict[str, Any]] = []
            for row in final_rows:
                row_dict = {}
                for col in columns:
                    val = row[col]
                    if isinstance(val, bytes):
                        val = f"<BLOB {len(val)} bytes>"
                    row_dict[col] = val
                serialized_rows.append(row_dict)

            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            result = QueryResult(
                success=True,
                columns=columns,
                rows=serialized_rows,
                row_count=len(serialized_rows),
                total_returned=len(serialized_rows),
                truncated=truncated,
                execution_time_ms=elapsed_ms,
            )
            return result.model_dump_json(indent=2)
        finally:
            cursor.close()
            conn.close()

    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        logger.error(f"query_database failed: {exc}")
        return QueryResult(
            success=False,
            execution_time_ms=elapsed_ms,
            error=str(exc),
        ).model_dump_json(indent=2)


@mcp.tool()
def inspect_database_schema(database_path: str) -> str:
    """Inspect full schema of an SQLite database including tables, views, columns, keys, and counts."""
    logger.info(f"inspect_database_schema called on '{database_path}'")
    try:
        abs_db_path = is_path_safe(database_path)
        if not abs_db_path.exists():
            raise FileNotFoundError(f"Database file not found: {abs_db_path}")

        sqlite_uri = f"file:{abs_db_path}?mode=ro"
        conn = sqlite3.connect(sqlite_uri, uri=True, timeout=10.0)
        cursor = conn.cursor()

        try:
            cursor.execute(
                "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name;"
            )
            objects = cursor.fetchall()
            tables: List[TableSchema] = []
            views: List[TableSchema] = []

            for obj_type, obj_name in objects:
                safe_name = _safe_table_name(obj_name)
                cursor.execute(f"PRAGMA table_info([{safe_name}]);")
                col_rows = cursor.fetchall()
                columns = [
                    ColumnInfo(
                        cid=row[0],
                        name=row[1],
                        data_type=row[2] or "ANY",
                        not_null=bool(row[3]),
                        default_value=str(row[4]) if row[4] is not None else None,
                        is_primary_key=bool(row[5]),
                    )
                    for row in col_rows
                ]

                cursor.execute(f"PRAGMA foreign_key_list([{safe_name}]);")
                fk_rows = cursor.fetchall()
                foreign_keys = [
                    ForeignKeyInfo(
                        id=row[0],
                        from_column=row[3],
                        to_table=row[2],
                        to_column=row[4],
                    )
                    for row in fk_rows
                ]

                estimated_count = None
                if obj_type == "table":
                    try:
                        cursor.execute(f"SELECT COUNT(*) FROM [{safe_name}];")
                        count_row = cursor.fetchone()
                        if count_row:
                            estimated_count = count_row[0]
                    except Exception:
                        pass

                schema_item = TableSchema(
                    name=obj_name,
                    type=obj_type,
                    columns=columns,
                    foreign_keys=foreign_keys,
                    estimated_row_count=estimated_count,
                )

                if obj_type == "table":
                    tables.append(schema_item)
                else:
                    views.append(schema_item)

            result = SchemaResult(
                success=True,
                database=str(abs_db_path),
                tables=tables,
                views=views,
                total_tables=len(tables),
                total_views=len(views),
            )
            return result.model_dump_json(indent=2)
        finally:
            cursor.close()
            conn.close()

    except Exception as exc:
        logger.error(f"inspect_database_schema failed: {exc}")
        return SchemaResult(
            success=False,
            database=database_path,
            error=str(exc),
        ).model_dump_json(indent=2)


@mcp.tool()
async def fetch_web_content(
    url: str,
    max_length: int = 25000,
    include_links: bool = True,
    selector: Optional[str] = None,
) -> str:
    """Fetch web page, strip boilerplate noise, and convert main content to LLM-ready Markdown."""
    logger.info(f"fetch_web_content called on '{url}' (selector: {selector})")
    try:
        validated_args = FetchWebParams(
            url=url,
            max_length=max_length,
            include_links=include_links,
            selector=selector,
        )
        is_ssrf_safe(validated_args.url)

        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) NexusMCP/1.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }

        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            response = await client.get(validated_args.url, headers=headers)
            status_code = response.status_code
            if status_code >= 400:
                return WebContentResult(
                    success=False,
                    url=validated_args.url,
                    status_code=status_code,
                    error=f"HTTP request error status: {status_code} ({response.reason_phrase})",
                ).model_dump_json(indent=2)
            html_text = response.text

        soup = BeautifulSoup(html_text, "html.parser")
        title = soup.title.string.strip() if soup.title and soup.title.string else None
        if not title and soup.find("h1"):
            title = soup.find("h1").get_text(strip=True)

        meta_desc = None
        desc_tag = soup.find("meta", attrs={"name": "description"}) or soup.find("meta", attrs={"property": "og:description"})
        if desc_tag and desc_tag.get("content"):
            meta_desc = desc_tag["content"].strip()

        for unwanted in soup(["script", "style", "noscript", "svg", "iframe", "footer", "header", "nav", "aside", "form"]):
            unwanted.decompose()

        target_node = None
        if validated_args.selector:
            target_node = soup.select_one(validated_args.selector)
        if not target_node:
            target_node = soup.find("article") or soup.find("main") or soup.find("div", class_=re.compile(r"content|post|article|body", re.I)) or soup.body
        if not target_node:
            target_node = soup

        strip_tags = [] if validated_args.include_links else ["a"]
        clean_markdown = md(str(target_node), heading_style="ATX", strip=strip_tags, bullets="-")
        clean_markdown = re.sub(r"\n{3,}", "\n\n", clean_markdown).strip()

        truncated = len(clean_markdown) > validated_args.max_length
        final_markdown = clean_markdown[: validated_args.max_length]
        words = len(final_markdown.split())
        estimated_tokens = int(words / 0.75) if words else 0

        result = WebContentResult(
            success=True,
            url=validated_args.url,
            title=title,
            meta_description=meta_desc,
            content_markdown=final_markdown,
            word_count=words,
            estimated_tokens=estimated_tokens,
            truncated=truncated,
            status_code=status_code,
        )
        return result.model_dump_json(indent=2)

    except Exception as exc:
        logger.error(f"fetch_web_content failed: {exc}")
        return WebContentResult(
            success=False,
            url=url,
            error=str(exc),
        ).model_dump_json(indent=2)


@mcp.tool()
def analyze_document(
    file_path: str,
    max_preview_lines: int = 200,
    parse_structure: bool = True,
) -> str:
    """Analyze local source code or document files. Extracts structural AST metadata."""
    logger.info(f"analyze_document called on '{file_path}'")
    try:
        path_obj = is_path_safe(file_path)
        if not path_obj.exists():
            raise FileNotFoundError(f"File not found: {path_obj}")
        if path_obj.is_dir():
            raise IsADirectoryError(f"Target is a directory: {path_obj}")

        file_stat = path_obj.stat()
        file_size = file_stat.st_size
        mime_type, _ = mimetypes.guess_type(str(path_obj))

        is_binary = False
        with open(path_obj, "rb") as f:
            chunk = f.read(8192)
            if b"\x00" in chunk:
                is_binary = True

        if is_binary:
            return DocumentAnalysisResult(
                success=True,
                file_path=str(path_obj),
                file_name=path_obj.name,
                file_size_bytes=file_size,
                mime_type=mime_type or "application/octet-stream",
                is_binary=True,
                preview_content="<Binary file format - preview suppressed>",
            ).model_dump_json(indent=2)

        with open(path_obj, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

        total_lines = len(lines)
        full_text = "".join(lines)
        char_count = len(full_text)
        words = len(full_text.split())
        estimated_tokens = int(words / 0.75) if words else 0

        preview = "".join(lines[:max_preview_lines])
        if total_lines > max_preview_lines:
            preview += f"\n... [Truncated: showing first {max_preview_lines} of {total_lines} lines]"

        symbols: Optional[List[CodeSymbol]] = None
        outline: Optional[List[Dict[str, Any]]] = None

        if parse_structure:
            ext = path_obj.suffix.lower()
            if ext == ".py":
                symbols = []
                try:
                    tree = ast.parse(full_text, filename=path_obj.name)
                    for node in tree.body:
                        if isinstance(node, ast.ClassDef):
                            doc = ast.get_docstring(node)
                            symbols.append(
                                CodeSymbol(
                                    name=node.name,
                                    type="class",
                                    line_number=node.lineno,
                                    docstring=doc.split("\n")[0] if doc else None,
                                )
                            )
                            for item in node.body:
                                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                    fn_doc = ast.get_docstring(item)
                                    args = [a.arg for a in item.args.args]
                                    symbols.append(
                                        CodeSymbol(
                                            name=f"{node.name}.{item.name}",
                                            type="method",
                                            line_number=item.lineno,
                                            parameters=args,
                                            docstring=fn_doc.split("\n")[0] if fn_doc else None,
                                        )
                                    )
                        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            doc = ast.get_docstring(node)
                            args = [a.arg for a in node.args.args]
                            ret = ast.unparse(node.returns) if node.returns else None
                            symbols.append(
                                CodeSymbol(
                                    name=node.name,
                                    type="async_function" if isinstance(node, ast.AsyncFunctionDef) else "function",
                                    line_number=node.lineno,
                                    parameters=args,
                                    return_type=ret,
                                    docstring=doc.split("\n")[0] if doc else None,
                                )
                            )
                except SyntaxError:
                    pass
            elif ext in (".md", ".markdown"):
                outline = []
                header_regex = re.compile(r"^(#{1,6})\s+(.+)$")
                for idx, line in enumerate(lines, 1):
                    match = header_regex.match(line.strip())
                    if match:
                        outline.append({"level": len(match.group(1)), "title": match.group(2).strip(), "line": idx})
            elif ext == ".json":
                outline = []
                try:
                    data = json.loads(full_text)
                    if isinstance(data, dict):
                        outline = [{"key": k, "type": type(v).__name__} for k, v in list(data.items())[:50]]
                    elif isinstance(data, list):
                        sample_type = type(data[0]).__name__ if data else "empty"
                        outline = [{"type": "list", "length": len(data), "item_sample_type": sample_type}]
                except Exception:
                    pass

        result = DocumentAnalysisResult(
            success=True,
            file_path=str(path_obj),
            file_name=path_obj.name,
            file_size_bytes=file_size,
            mime_type=mime_type or "text/plain",
            is_binary=False,
            total_lines=total_lines,
            character_count=char_count,
            estimated_tokens=estimated_tokens,
            outline=outline,
            symbols=symbols,
            preview_content=preview,
        )
        return result.model_dump_json(indent=2)

    except Exception as exc:
        logger.error(f"analyze_document failed: {exc}")
        return DocumentAnalysisResult(
            success=False,
            file_path=file_path,
            file_name=Path(file_path).name,
            file_size_bytes=0,
            error=str(exc),
        ).model_dump_json(indent=2)


if __name__ == "__main__":
    logger.info("Starting NexusMCP Enterprise Server over stdio transport...")
    mcp.run(show_banner=False)
