"""Tests for read-only SQL validation (zero-trust non-mutating boundary)."""

import pytest

from src.sql_guard import SQLValidationError, validate_readonly_sql


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "   ",
        "INSERT INTO customers (customer_id) VALUES ('X')",
        "UPDATE customers SET pan_no = 'ZZZZZ0000Z'",
        "DELETE FROM customers WHERE customer_id = 'CUST001'",
        "DROP TABLE customers;",
        "ALTER TABLE accounts ADD COLUMN hack TEXT;",
        "TRUNCATE TABLE transactions;",
        "SELECT * FROM customers; DROP TABLE customers;",
        "SELECT * FROM customers -- ; DROP TABLE customers\n; DELETE FROM accounts",
        "/* comment */ DELETE FROM cards",
        "PRAGMA writable_schema = ON;",
        "ATTACH DATABASE '/tmp/x.db' AS x;",
    ],
)
def test_blocks_mutating_and_stacked_sql(bad_sql: str) -> None:
    with pytest.raises(SQLValidationError):
        validate_readonly_sql(bad_sql)


def test_allows_select_and_cte_and_string_literals() -> None:
    q1 = validate_readonly_sql('SELECT card_id, "CARD_REF", "CUSTOMER_ID" FROM cards;')
    assert q1.tables_referenced == ("cards",)
    assert len(q1.query_hash) == 16

    q2 = validate_readonly_sql(
        "WITH c AS (SELECT customer_id FROM customers WHERE kyc_status = 'UPDATE_PENDING') "
        "SELECT * FROM c LIMIT 5;"
    )
    assert q2.limit_value == 5
    assert q2.has_where_clause is True
