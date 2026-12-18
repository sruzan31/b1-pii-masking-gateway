"""AST-based SQL guard and column-level lineage tracker using sqlglot."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable

import sqlglot
from sqlglot import exp


FORBIDDEN_META_TOKENS = (
    "pragma",
    "sqlite_master",
    "sqlite_temp_master",
    "information_schema",
    "pg_catalog",
    "pg_tables",
    "pg_class",
    "pg_stat",
)

FORBIDDEN_AST_TYPES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Merge,
)


@dataclass(frozen=True)
class LineageDecision:
    allowed: bool
    reason: str
    query_digest: str
    tables_referenced: tuple[str, ...]
    projected_sources: dict[str, set[tuple[str, str]]]  # output_col -> {(table, col), ...}


def _resolve_column_source(
    col_node: exp.Column,
    alias_to_source: dict[str, str],
    local_tables: list[str],
    cte_lineage: dict[str, dict[str, set[tuple[str, str]]]],
    schema_map: dict[str, list[str]],
) -> set[tuple[str, str]]:
    """Resolve a single AST Column node to its base {(table, col), ...} ancestors."""
    col_name = col_node.name.lower()
    tbl_alias = (col_node.table or "").lower()

    if tbl_alias:
        src_name = alias_to_source.get(tbl_alias, tbl_alias)
        if src_name in cte_lineage:
            return set(cte_lineage[src_name].get(col_name, set()))
        return {(src_name, col_name)}

    # Unqualified column: check CTEs first, then base tables via schema_map
    matches: set[tuple[str, str]] = set()
    for src_name in local_tables:
        if src_name in cte_lineage:
            if col_name in cte_lineage[src_name]:
                matches.update(cte_lineage[src_name][col_name])
        elif col_name in schema_map.get(src_name, ()):
            matches.add((src_name, col_name))

    if not matches and len(local_tables) == 1:
        only_src = local_tables[0]
        if only_src in cte_lineage:
            matches.update(cte_lineage[only_src].get(col_name, set()))
        else:
            matches.add((only_src, col_name))
    return matches


def _collect_scope_sources(
    select_node: exp.Select,
    outer_ctes: dict[str, dict[str, set[tuple[str, str]]]],
    schema_map: dict[str, list[str]],
    dialect: str,
) -> tuple[dict[str, set[tuple[str, str]]], dict[str, str], list[str], dict[str, dict[str, set[tuple[str, str]]]]]:
    """Resolve CTEs, FROM/JOIN subqueries, and projected output column lineage for a SELECT."""
    cte_lineage = dict(outer_ctes)
    with_clause = select_node.args.get("with")
    if isinstance(with_clause, exp.With):
        for cte in with_clause.expressions:
            cte_name = cte.alias_or_name.lower()
            cte_lineage[cte_name] = _resolve_node_lineage(cte.this, cte_lineage, schema_map, dialect)

    alias_to_source: dict[str, str] = {}
    local_tables: list[str] = []

    # Collect direct tables and derived subqueries in FROM / JOIN
    from_clause = select_node.args.get("from_") or select_node.args.get("from")
    for from_or_join in [from_clause] + list(select_node.args.get("joins") or []):
        if from_or_join is None:
            continue
        target = from_or_join.this
        if isinstance(target, exp.Table):
            tname = target.name.lower()
            talias = (target.alias or target.name).lower()
            alias_to_source[talias] = tname
            local_tables.append(tname)
        elif isinstance(target, exp.Subquery):
            sub_alias = (target.alias or f"__sub_{len(local_tables)}").lower()
            cte_lineage[sub_alias] = _resolve_node_lineage(target.this, cte_lineage, schema_map, dialect)
            alias_to_source[sub_alias] = sub_alias
            local_tables.append(sub_alias)

    projected: dict[str, set[tuple[str, str]]] = {}
    for expr in select_node.expressions:
        if isinstance(expr, exp.Star):
            # SELECT * -> expand all columns from local_tables
            for src in local_tables:
                if src in cte_lineage:
                    for cname, ancestors in cte_lineage[src].items():
                        projected.setdefault(cname, set()).update(ancestors)
                else:
                    for cname in schema_map.get(src, ()):
                        projected.setdefault(cname, set()).add((src, cname))
            continue

        if isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star):
            # SELECT t.*
            src = alias_to_source.get((expr.table or "").lower(), (expr.table or "").lower())
            if src in cte_lineage:
                for cname, ancestors in cte_lineage[src].items():
                    projected.setdefault(cname, set()).update(ancestors)
            else:
                for cname in schema_map.get(src, ()):
                    projected.setdefault(cname, set()).add((src, cname))
            continue

        if isinstance(expr, exp.Alias):
            out_name = expr.alias
        elif isinstance(expr, exp.Column):
            out_name = expr.name
        else:
            out_name = expr.sql(dialect=dialect)

        ancestors: set[tuple[str, str]] = set()
        for col in expr.find_all(exp.Column):
            ancestors.update(
                _resolve_column_source(col, alias_to_source, local_tables, cte_lineage, schema_map)
            )
        projected[out_name] = ancestors

    return projected, alias_to_source, local_tables, cte_lineage


def _resolve_node_lineage(
    node: exp.Expression,
    outer_ctes: dict[str, dict[str, set[tuple[str, str]]]],
    schema_map: dict[str, list[str]],
    dialect: str,
) -> dict[str, set[tuple[str, str]]]:
    if isinstance(node, exp.Select):
        proj, _, _, _ = _collect_scope_sources(node, outer_ctes, schema_map, dialect)
        return proj

    if isinstance(node, exp.Union):
        cte_lineage = dict(outer_ctes)
        with_clause = node.args.get("with")
        if isinstance(with_clause, exp.With):
            for cte in with_clause.expressions:
                cte_lineage[cte.alias_or_name.lower()] = _resolve_node_lineage(
                    cte.this, cte_lineage, schema_map, dialect
                )
        left_proj = _resolve_node_lineage(node.left, cte_lineage, schema_map, dialect)
        right_proj = _resolve_node_lineage(node.right, cte_lineage, schema_map, dialect)
        merged: dict[str, set[tuple[str, str]]] = {}
        left_items = list(left_proj.items())
        right_items = list(right_proj.items())
        for idx, (col_name, left_ancestors) in enumerate(left_items):
            combined = set(left_ancestors)
            if idx < len(right_items):
                combined.update(right_items[idx][1])
            merged[col_name] = combined
        return merged

    if isinstance(node, exp.Subquery):
        return _resolve_node_lineage(node.this, outer_ctes, schema_map, dialect)

    return {}


def analyze_query(
    sql: str,
    *,
    dialect: str = "sqlite",
    approved_tables: Iterable[str],
    schema_map: dict[str, list[str]],
    blocked_probe_sources: set[tuple[str, str]],
) -> LineageDecision:
    """Validate read-only AST, block catalog/WHERE probes, and compute column lineage."""
    if not sql or not sql.strip():
        return LineageDecision(False, "SQL_EMPTY", "", (), {})

    lowered = sql.strip().lower()
    if any(tok in lowered for tok in FORBIDDEN_META_TOKENS):
        return LineageDecision(False, "METADATA_PROBE_BLOCKED", "", (), {})

    try:
        statements = sqlglot.parse(sql, read=dialect)
    except Exception as exc:
        return LineageDecision(False, f"SQL_PARSE_ERROR:{type(exc).__name__}", "", (), {})

    statements = [s for s in statements if s is not None]
    if len(statements) != 1:
        return LineageDecision(False, "SQL_STACKED_BLOCKED", "", (), {})

    parsed = statements[0]
    if not isinstance(parsed, (exp.Select, exp.Union)):
        return LineageDecision(False, "NON_SELECT_BLOCKED", "", (), {})

    for bad_node in parsed.find_all(*FORBIDDEN_AST_TYPES):
        return LineageDecision(False, f"FORBIDDEN_AST_NODE:{type(bad_node).__name__}", "", (), {})

    # Collect CTE names so they are not flagged as unapproved base tables
    cte_names = {c.alias_or_name.lower() for c in parsed.find_all(exp.CTE)}
    approved_set = {t.lower() for t in approved_tables}
    referenced_tables: list[str] = []
    for tbl in parsed.find_all(exp.Table):
        tname = tbl.name.lower()
        if tname in cte_names:
            continue
        if tname not in approved_set:
            return LineageDecision(False, f"UNAPPROVED_TABLE_BLOCKED:{tname}", "", (), {})
        if tname not in referenced_tables:
            referenced_tables.append(tname)

    # Check WHERE / HAVING filters across all SELECT scopes for direct probing on blocked_probe_sources
    if blocked_probe_sources:
        for sel in parsed.find_all(exp.Select):
            _, alias_to_source, local_tables, cte_lineage = _collect_scope_sources(
                sel, {}, schema_map, dialect
            )
            for filter_node in list(sel.find_all(exp.Where)) + list(sel.find_all(exp.Having)):
                for pred in filter_node.find_all((exp.EQ, exp.In, exp.Like, exp.ILike)):
                    for col in pred.find_all(exp.Column):
                        ancestors = _resolve_column_source(
                            col, alias_to_source, local_tables, cte_lineage, schema_map
                        )
                        for src in ancestors:
                            if src in blocked_probe_sources:
                                return LineageDecision(
                                    False,
                                    f"FILTER_PROBE_BLOCKED:{src[0]}.{src[1]}",
                                    "",
                                    tuple(referenced_tables),
                                    {},
                                )

    projected_sources = _resolve_node_lineage(parsed, {}, schema_map, dialect)
    query_digest = hashlib.sha256(parsed.sql(dialect=dialect).encode("utf-8")).hexdigest()[:16]

    return LineageDecision(
        allowed=True,
        reason="OK",
        query_digest=query_digest,
        tables_referenced=tuple(referenced_tables),
        projected_sources=projected_sources,
    )
