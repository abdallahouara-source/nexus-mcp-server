"""
NexusMCP — Pydantic Data Models & Schemas
==========================================
Structured type definitions and request/response validation schemas
for all MCP tools and resources.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from pydantic import BaseModel, Field, field_validator
from security import is_path_safe


class QueryDatabaseParams(BaseModel):
    database_path: str = Field(..., description="Absolute or relative path to the SQLite database file.")
    query: str = Field(..., description="SQL query to execute (SELECT, EXPLAIN, or read-only PRAGMA).")
    max_rows: int = Field(100, ge=1, le=1000, description="Maximum number of rows to return (default: 100, max: 1000).")
    params: Optional[List[Any]] = Field(None, description="Optional positional parameter values for parametrized queries.")

    @field_validator("database_path")
    @classmethod
    def validate_db_path(cls, v: str) -> str:
        safe = is_path_safe(v)
        if not safe.exists():
            raise ValueError(f"Database file not found: {safe}")
        if safe.is_dir():
            raise ValueError(f"Target path is a directory, not a database file: {safe}")
        return str(safe)


class QueryResult(BaseModel):
    success: bool
    columns: List[str] = Field(default_factory=list)
    rows: List[Dict[str, Any]] = Field(default_factory=list)
    row_count: int = 0
    total_returned: int = 0
    truncated: bool = False
    execution_time_ms: float = 0.0
    error: Optional[str] = None


class ColumnInfo(BaseModel):
    cid: int
    name: str
    data_type: str
    not_null: bool
    default_value: Optional[str]
    is_primary_key: bool


class ForeignKeyInfo(BaseModel):
    id: int
    from_column: str
    to_table: str
    to_column: str


class TableSchema(BaseModel):
    name: str
    type: str  # table or view
    columns: List[ColumnInfo]
    foreign_keys: List[ForeignKeyInfo] = Field(default_factory=list)
    estimated_row_count: Optional[int] = None


class SchemaResult(BaseModel):
    success: bool
    database: str
    tables: List[TableSchema] = Field(default_factory=list)
    views: List[TableSchema] = Field(default_factory=list)
    total_tables: int = 0
    total_views: int = 0
    error: Optional[str] = None


class FetchWebParams(BaseModel):
    url: str = Field(..., description="Target web URL to fetch (HTTP or HTTPS).")
    max_length: int = Field(25000, ge=500, le=100000, description="Max characters of markdown text to return.")
    include_links: bool = Field(True, description="Whether to preserve hyperlinks in the converted Markdown.")
    selector: Optional[str] = Field(None, description="Optional CSS selector to extract specific DOM node.")

    @field_validator("url")
    @classmethod
    def validate_web_url(cls, v: str) -> str:
        clean = v.strip()
        parsed = urlparse(clean)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Invalid URL protocol '{parsed.scheme}'. Only http and https are permitted.")
        if not parsed.netloc:
            raise ValueError("URL must have a valid hostname/netloc.")
        return clean


class WebContentResult(BaseModel):
    success: bool
    url: str
    title: Optional[str] = None
    meta_description: Optional[str] = None
    content_markdown: str = ""
    word_count: int = 0
    estimated_tokens: int = 0
    truncated: bool = False
    status_code: Optional[int] = None
    error: Optional[str] = None


class CodeSymbol(BaseModel):
    name: str
    type: str
    line_number: int
    docstring: Optional[str] = None
    parameters: Optional[List[str]] = None
    return_type: Optional[str] = None


class DocumentAnalysisResult(BaseModel):
    success: bool
    file_path: str
    file_name: str
    file_size_bytes: int
    mime_type: Optional[str] = None
    is_binary: bool = False
    total_lines: int = 0
    character_count: int = 0
    estimated_tokens: int = 0
    outline: Optional[List[Dict[str, Any]]] = None
    symbols: Optional[List[CodeSymbol]] = None
    preview_content: Optional[str] = None
    error: Optional[str] = None
