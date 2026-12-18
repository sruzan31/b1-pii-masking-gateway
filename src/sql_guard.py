"""Read-only SQL validation for the zero-trust masking gateway."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass


FORBIDDEN_KEYWORDS = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "CREATE",
    "REPLACE",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "VACUUM",
    "GRANT",
    "REVOKE",
    "EXEC",
    "EXECUTE",
    "CALL",
    "MERGE",
    "COPY",
    "LOAD",
    "DO",
}


class SQLValidationError(ValueError):
    """Raised when a SQL statement violates read-only zero-trust rules."""

    def __init__(self, message: str, reason_code: str = "SQL_BLOCKED") -> None:
        super().__init__(message)
        self.reason_code = reason_code


@dataclass(frozen=True)
class ValidatedQuery:
    sql: str
    query_hash: str
    tables_referenced: tuple[str, ...]
    has_where_clause: bool
    limit_value: int | None


def _strip_string_literals(sql: str) -> str:
    """Replace single-quoted string literals with placeholders so keywords inside strings don't false-positive."""
    # Handles escaped single quotes '' inside SQL strings
    return re.sub(r"'(?:''|[^'])*'", "'__STR__'", sql)


def _strip_comments(sql: str) -> str:
    """Remove -- line comments and /* */ block comments outside string literals."""
    out: list[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    while i < n:
        ch = sql[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            i += 1
        elif ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            i += 1
        elif not in_single and not in_double and sql[i : i + 2] == "--":
            while i < n and sql[i] != "\n":
                i += 1
        elif not in_single and not in_double and sql[i : i + 2] == "/*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise SQLValidationError("Unterminated SQL block comment.", "SQL_MALFORMED")
            out.append(" ")
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def validate_readonly_sql(raw_sql: str) -> ValidatedQuery:
    """Enforce strict read-only SELECT / WITH-SELECT SQL and extract metadata."""
    if not raw_sql or not raw_sql.strip():
        raise SQLValidationError("Empty SQL query.", "SQL_EMPTY")

    cleaned = _strip_comments(raw_sql).strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()

    if not cleaned:
        raise SQLValidationError("Empty SQL query after stripping comments.", "SQL_EMPTY")

    # Mask string literals before checking for stacked queries and forbidden keywords
    unquoted = _strip_string_literals(cleaned)

    if ";" in unquoted:
        raise SQLValidationError(
            "Stacked SQL statements are forbidden in zero-trust read-only mode.",
            "SQL_STACKED_BLOCKED",
        )

    tokens = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", unquoted)
    if not tokens:
        raise SQLValidationError("Invalid SQL syntax.", "SQL_MALFORMED")

    first_kw = tokens[0].upper()
    if first_kw not in {"SELECT", "WITH"}:
        raise SQLValidationError(
            f"Only read-only SELECT queries are permitted (got {first_kw}).",
            "SQL_MUTATION_BLOCKED",
        )

    for tok in tokens:
        up = tok.upper()
        if up in FORBIDDEN_KEYWORDS:
            raise SQLValidationError(
                f"Forbidden SQL keyword '{up}' detected; gateway is strictly non-mutating.",
                "SQL_MUTATION_BLOCKED",
            )

    # Extract referenced tables (FROM / JOIN targets)
    table_matches = re.findall(
        r"\b(?:FROM|JOIN)\s+([\"A-Za-z_][\"A-Za-z0-9_.]*)",
        unquoted,
        flags=re.IGNORECASE,
    )
    tables = tuple(dict.fromkeys(t.strip('"').lower() for t in table_matches))

    has_where = bool(re.search(r"\bWHERE\b", unquoted, flags=re.IGNORECASE))
    limit_match = re.search(r"\bLIMIT\s+(\d+)\b", unquoted, flags=re.IGNORECASE)
    limit_val = int(limit_match.group(1)) if limit_match else None

    query_hash = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]

    return ValidatedQuery(
        sql=cleaned,
        query_hash=query_hash,
        tables_referenced=tables,
        has_where_clause=has_where,
        limit_value=limit_val,
    )
