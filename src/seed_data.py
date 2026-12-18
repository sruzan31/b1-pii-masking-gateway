"""Synthetic Saffron Bank (BFSI-01) CSV generator and multi-backend seeder."""

from __future__ import annotations

import csv
import sqlite3
from pathlib import Path
from typing import Any

try:
    import psycopg2
except ImportError:  # pragma: no cover
    psycopg2 = None


SCHEMA_DEFINITIONS: dict[str, dict[str, Any]] = {
    "customers": {
        "columns": [
            ("customer_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("full_name", "TEXT", "TEXT"),
            ("dob", "TEXT", "TEXT"),
            ("pan_no", "TEXT", "TEXT"),
            ("aadhaar_no", "TEXT", "TEXT"),
            ("phone", "TEXT", "TEXT"),
            ("email", "TEXT", "TEXT"),
            ("address", "TEXT", "TEXT"),
            ("kyc_status", "TEXT", "TEXT"),
        ],
        "rows": [
            {
                "customer_id": "CUST001",
                "full_name": "Aarav Sharma",
                "dob": "1991-04-12",
                "pan_no": "ABCDE0000F",
                "aadhaar_no": "1234 5678 9012",
                "phone": "+91-9000012345",
                "email": "aarav.sharma@saffronmail.in",
                "address": "42 MG Road, Indiranagar, Bengaluru 560038",
                "kyc_status": "VERIFIED",
            },
            {
                "customer_id": "CUST002",
                "full_name": "Priya Nair",
                "dob": "1988-09-23",
                "pan_no": "BXZPN1234K",
                "aadhaar_no": "999988887777",
                "phone": "9999900001",
                "email": "priya.nair@example.in",
                "address": "18 Marine Drive, Kochi 682031",
                "kyc_status": "VERIFIED",
            },
            {
                "customer_id": "CUST003",
                "full_name": "Rohan Deshmukh",
                "dob": "1995-01-30",
                "pan_no": "CQWPD0000M",
                "aadhaar_no": "4567-8901-2345",
                "phone": "+91 9000098765",
                "email": "rohan.d@saffronbank.in",
                "address": "7 FC Road, Pune 411004",
                "kyc_status": "PENDING",
            },
            {
                "customer_id": "CUST004",
                "full_name": "Meera Iyer",
                "dob": "1984-11-05",
                "pan_no": "DERTI5678P",
                "aadhaar_no": "2222 3333 4444",
                "phone": "9999911223",
                "email": "meera.iyer@nri-us.com",
                "address": "101 Anna Salai, Chennai 600002",
                "kyc_status": "VERIFIED",
            },
            {
                "customer_id": "CUST005",
                "full_name": "Vikram Malhotra",
                "dob": "1979-07-19",
                "pan_no": "EFGHM9012Q",
                "aadhaar_no": "555566667777",
                "phone": "+91-9811100009",
                "email": "vikram.m@saffroncorp.in",
                "address": "14 Connaught Place, New Delhi 110001",
                "kyc_status": "VERIFIED",
            },
        ],
    },
    "accounts": {
        "columns": [
            ("account_no", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("customer_id", "TEXT", "TEXT"),
            ("account_type", "TEXT", "TEXT"),
            ("ifsc", "TEXT", "TEXT"),
            ("curr_bal", "REAL", "NUMERIC(14,2)"),
            ("branch_code", "TEXT", "TEXT"),
            ("opened_at", "TEXT", "TIMESTAMP"),
        ],
        "rows": [
            {
                "account_no": "000012345678",
                "customer_id": "CUST001",
                "account_type": "SAVINGS",
                "ifsc": "SAFF0001234",
                "curr_bal": "245000.5",
                "branch_code": "0012",
                "opened_at": "2021-03-15 10:30:00",
            },
            {
                "account_no": "000098765432",
                "customer_id": "CUST002",
                "account_type": "CURRENT",
                "ifsc": "SAFF0004567",
                "curr_bal": "1850000",
                "branch_code": "0045",
                "opened_at": "2020-08-01 14:15:00",
            },
            {
                "account_no": "000055556666",
                "customer_id": "CUST003",
                "account_type": "SAVINGS",
                "ifsc": "SAFF0001234",
                "curr_bal": "18500",
                "branch_code": "0012",
                "opened_at": "2023-06-20 09:05:00",
            },
            {
                "account_no": "000077778888",
                "customer_id": "CUST004",
                "account_type": "NRE",
                "ifsc": "SAFF0009001",
                "curr_bal": "4200000",
                "branch_code": "0090",
                "opened_at": "2019-11-11 11:45:00",
            },
            {
                "account_no": "000033334444",
                "customer_id": "CUST005",
                "account_type": "SALARY",
                "ifsc": "SAFF0002020",
                "curr_bal": "620000",
                "branch_code": "0020",
                "opened_at": "2022-01-10 16:00:00",
            },
        ],
    },
    "cards": {
        "columns": [
            ("card_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ('"CARD_REF"', "TEXT", "TEXT"),
            ('"CUSTOMER_ID"', "TEXT", "TEXT"),
            ("account_no", "TEXT", "TEXT"),
            ("card_type", "TEXT", "TEXT"),
            ("cvv_hash", "TEXT", "TEXT"),
            ("expiry", "TEXT", "TEXT"),
            ("credit_limit", "REAL", "NUMERIC(14,2)"),
            ("status", "TEXT", "TEXT"),
        ],
        "rows": [
            {
                "card_id": "CRD01",
                "CARD_REF": "4111-1111-1111-4242",
                "CUSTOMER_ID": "CUST001",
                "account_no": "000012345678",
                "card_type": "VISA_PLATINUM",
                "cvv_hash": "9f86d081884c7d65",
                "expiry": "08/28",
                "credit_limit": "300000",
                "status": "ACTIVE",
            },
            {
                "card_id": "CRD02",
                "CARD_REF": "5500-0000-0000-0004",
                "CUSTOMER_ID": "CUST002",
                "account_no": "000098765432",
                "card_type": "MASTERCARD_BIZ",
                "cvv_hash": "3b7c8a11992e4f01",
                "expiry": "12/27",
                "credit_limit": "1200000",
                "status": "ACTIVE",
            },
            {
                "card_id": "CRD03",
                "CARD_REF": "4000-1234-5678-9010",
                "CUSTOMER_ID": "CUST004",
                "account_no": "000077778888",
                "card_type": "VISA_NRI",
                "cvv_hash": "7a22d910fe31c800",
                "expiry": "05/29",
                "credit_limit": "2500000",
                "status": "ACTIVE",
            },
        ],
    },
    "transactions": {
        "columns": [
            ("txn_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("account_no", "TEXT", "TEXT"),
            ("customer_id", "TEXT", "TEXT"),
            ("amount", "REAL", "NUMERIC(14,2)"),
            ("txn_type", "TEXT", "TEXT"),
            ("merchant", "TEXT", "TEXT"),
            ("upi_id", "TEXT", "TEXT"),
            ("txn_ts", "TEXT", "TIMESTAMP"),
            ("remarks", "TEXT", "TEXT"),
        ],
        "rows": [
            {
                "txn_id": "TXN1001",
                "account_no": "000012345678",
                "customer_id": "CUST001",
                "amount": "4500",
                "txn_type": "UPI_DEBIT",
                "merchant": "BigBasket",
                "upi_id": "aarav.sharma@oksbi",
                "txn_ts": "2026-12-01 09:15:00",
                "remarks": "Groceries order #441 🛒",
            },
            {
                "txn_id": "TXN1002",
                "account_no": "000098765432",
                "customer_id": "CUST002",
                "amount": "125000",
                "txn_type": "NEFT_CREDIT",
                "merchant": "Vendor Settlement",
                "upi_id": "priya.nair@okicici",
                "txn_ts": "2026-12-02 14:40:00",
                "remarks": "Invoice cleared via SAFF0004567",
            },
            {
                "txn_id": "TXN1003",
                "account_no": "000055556666",
                "customer_id": "CUST003",
                "amount": "950",
                "txn_type": "UPI_DEBIT",
                "merchant": "Chai Point",
                "upi_id": "rohan.d@ybl",
                "txn_ts": "2026-12-03 17:20:00",
                "remarks": "Evening chai ☕",
            },
            {
                "txn_id": "TXN1004",
                "account_no": "000077778888",
                "customer_id": "CUST004",
                "amount": "310000",
                "txn_type": "WIRE_IN",
                "merchant": "Remittance US",
                "upi_id": "meera.iyer@okhdfcbank",
                "txn_ts": "2026-12-04 06:00:00",
                "remarks": "NRE inward remittance",
            },
        ],
    },
    "loan_applications": {
        "columns": [
            ("loan_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("customer_id", "TEXT", "TEXT"),
            ("declared_income_inr", "REAL", "NUMERIC(14,2)"),
            ("sanctioned_amt_inr", "REAL", "NUMERIC(14,2)"),
            ("outstanding_amt", "REAL", "NUMERIC(14,2)"),
            ("purpose", "TEXT", "TEXT"),
            ("status", "TEXT", "TEXT"),
            ("remarks", "TEXT", "TEXT"),
        ],
        "rows": [
            {
                "loan_id": "LN501",
                "customer_id": "CUST001",
                "declared_income_inr": "1800000",
                "sanctioned_amt_inr": "1200000",
                "outstanding_amt": "840000",
                "purpose": "HOME_RENOVATION",
                "status": "DISBURSED",
                "remarks": "PAN ABCDE0000F verified; call +91-9000012345 if EMI bounce.",
            },
            {
                "loan_id": "LN502",
                "customer_id": "CUST003",
                "declared_income_inr": "750000",
                "sanctioned_amt_inr": "300000",
                "outstanding_amt": "290000",
                "purpose": "PERSONAL",
                "status": "UNDER_REVIEW",
                "remarks": "Bhaiya ne Aadhaar 4567-8901-2345 bheja hai 🙏",
            },
        ],
    },
    "support_tickets": {
        "columns": [
            ("ticket_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("customer_id", "TEXT", "TEXT"),
            ("agent_id", "TEXT", "TEXT"),
            ("channel", "TEXT", "TEXT"),
            ("ticket_text", "TEXT", "TEXT"),
            ("notes", "TEXT", "TEXT"),
            ("created_at", "TEXT", "TIMESTAMP"),
            ("status", "TEXT", "TEXT"),
        ],
        "rows": [
            {
                "ticket_id": "TKT901",
                "customer_id": "CUST001",
                "agent_id": "SUP_ANITA",
                "channel": "WHATSAPP",
                "ticket_text": "Sir mera card 4111-1111-1111-4242 block ho gaya 💳\nPlease check PAN ABCDE0000F and call 9000012345 🙏",
                "notes": "Customer shared Aadhaar 1234 5678 9012 on chat; escalate to card ops.",
                "created_at": "2026-12-05 11:10:00",
                "status": "OPEN",
            },
            {
                "ticket_id": "TKT902",
                "customer_id": "CUST002",
                "agent_id": "SUP_RAHUL",
                "channel": "EMAIL",
                "ticket_text": "UPI priya.nair@okicici failed for SAFF0004567, alternate phone 9999900001.",
                "notes": "Verified last-4; no raw PAN needed.",
                "created_at": "2026-12-06 15:30:00",
                "status": "RESOLVED",
            },
            {
                "ticket_id": "TKT903",
                "customer_id": "CUST004",
                "agent_id": "SUP_ANITA",
                "channel": "VOICE",
                "ticket_text": "NRI KYC update: SSN 912-45-6789 and US phone +1-415-555-0199 🔐",
                "notes": "Send W-8BEN form to meera.iyer@nri-us.com",
                "created_at": "2026-12-07 08:45:00",
                "status": "OPEN",
            },
        ],
    },
    "international_customers": {
        "columns": [
            ("intl_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("customer_id", "TEXT", "TEXT"),
            ("ssn", "TEXT", "TEXT"),
            ("us_addr", "TEXT", "TEXT"),
            ("us_phone", "TEXT", "TEXT"),
            ("fatca_flag", "TEXT", "TEXT"),
            ("tax_form", "TEXT", "TEXT"),
            ("passport_no", "TEXT", "TEXT"),
            ("country", "TEXT", "TEXT"),
        ],
        "rows": [
            {
                "intl_id": "INTL01",
                "customer_id": "CUST004",
                "ssn": "912-45-6789",
                "us_addr": "742 Evergreen Terrace, San Jose, CA 95112",
                "us_phone": "+1-415-555-0199",
                "fatca_flag": "Y",
                "tax_form": "W-8BEN",
                "passport_no": "Z1234567",
                "country": "USA",
            },
            {
                "intl_id": "INTL02",
                "customer_id": "CUST005",
                "ssn": "999-00-1234",
                "us_addr": "221B Baker St Apt 4, New York, NY 10001",
                "us_phone": "+1-212-555-0144",
                "fatca_flag": "Y",
                "tax_form": "W-9",
                "passport_no": "M9876543",
                "country": "USA",
            },
        ],
    },
    "kyc_documents": {
        "columns": [
            ("doc_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("customer_id", "TEXT", "TEXT"),
            ("doc_type", "TEXT", "TEXT"),
            ("doc_number", "TEXT", "TEXT"),
            ("verified_by", "TEXT", "TEXT"),
            ("metadata_json", "TEXT", "JSONB"),
            ("uploaded_at", "TEXT", "TIMESTAMP"),
        ],
        "rows": [
            {
                "doc_id": "DOC01",
                "customer_id": "CUST001",
                "doc_type": "PAN_CARD",
                "doc_number": "ABCDE0000F",
                "verified_by": "CKYC_AUTO",
                "metadata_json": '{"ocr_pan":"ABCDE0000F","source":"digilocker","confidence":0.99}',
                "uploaded_at": "2026-11-01 10:00:00",
            },
            {
                "doc_id": "DOC02",
                "customer_id": "CUST004",
                "doc_type": "FATCA_W8BEN",
                "doc_number": "912-45-6789",
                "verified_by": "NRI_DESK",
                "metadata_json": '{"ssn":"912-45-6789","jurisdiction":"US","status":"VALID"}',
                "uploaded_at": "2026-11-15 12:30:00",
            },
        ],
    },
    "beneficiaries": {
        "columns": [
            ("beneficiary_id", "TEXT PRIMARY KEY", "TEXT PRIMARY KEY"),
            ("customer_id", "TEXT", "TEXT"),
            ("beneficiary_name", "TEXT", "TEXT"),
            ("beneficiary_account", "TEXT", "TEXT"),
            ("ifsc", "TEXT", "TEXT"),
            ("upi_handle", "TEXT", "TEXT"),
            ("added_at", "TEXT", "TIMESTAMP"),
        ],
        "rows": [
            {
                "beneficiary_id": "BEN01",
                "customer_id": "CUST001",
                "beneficiary_name": "Kavita Sharma",
                "beneficiary_account": "000044441111",
                "ifsc": "SAFF0001234",
                "upi_handle": "kavita.s@oksbi",
                "added_at": "2025-05-10 09:00:00",
            },
            {
                "beneficiary_id": "BEN02",
                "customer_id": "CUST002",
                "beneficiary_name": "Suresh Menon",
                "beneficiary_account": "000088882222",
                "ifsc": "SAFF0004567",
                "upi_handle": "suresh.m@okaxis",
                "added_at": "2025-07-22 18:15:00",
            },
        ],
    },
}


def write_csvs(csv_dir: Path) -> None:
    """Write all 9 synthetic Saffron Bank tables to UTF-8 CSVs (multiline safe)."""
    csv_dir.mkdir(parents=True, exist_ok=True)
    for table_name, spec in SCHEMA_DEFINITIONS.items():
        col_names = [c[0].strip('"') for c in spec["columns"]]
        out_path = csv_dir / f"{table_name}.csv"
        with out_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=col_names, quoting=csv.QUOTE_MINIMAL)
            writer.writeheader()
            for row in spec["rows"]:
                writer.writerow(row)


def load_csv_strict(csv_path: Path) -> list[dict[str, str]]:
    """Load CSV preserving every value as str (dtype=str, keep_default_na=False)."""
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        return [{k: (v if v is not None else "") for k, v in row.items()} for row in reader]


def seed_sqlite(csv_dir: Path, db_path: Path) -> None:
    """Create and populate all 9 tables in SQLite from CSVs."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    try:
        for table_name, spec in SCHEMA_DEFINITIONS.items():
            cols_sql = ", ".join(f"{col_def[0]} {col_def[1]}" for col_def in spec["columns"])
            conn.execute(f'CREATE TABLE "{table_name}" ({cols_sql});')

            rows = load_csv_strict(csv_dir / f"{table_name}.csv")
            col_names = [c[0] for c in spec["columns"]]
            placeholders = ", ".join("?" for _ in col_names)
            insert_sql = f'INSERT INTO "{table_name}" ({", ".join(col_names)}) VALUES ({placeholders});'
            for row in rows:
                vals = [row[c.strip('"')] for c in col_names]
                conn.execute(insert_sql, vals)
        conn.commit()
    finally:
        conn.close()


def seed_postgres(csv_dir: Path, dsn: str) -> None:
    """Create and populate all 9 tables in PostgreSQL from CSVs."""
    if psycopg2 is None:
        raise RuntimeError("psycopg2 is not installed.")
    conn = psycopg2.connect(dsn)
    try:
        with conn.cursor() as cur:
            for table_name, spec in SCHEMA_DEFINITIONS.items():
                cur.execute(f'DROP TABLE IF EXISTS "{table_name}" CASCADE;')
                cols_sql = ", ".join(f"{col_def[0]} {col_def[2]}" for col_def in spec["columns"])
                cur.execute(f'CREATE TABLE "{table_name}" ({cols_sql});')

                rows = load_csv_strict(csv_dir / f"{table_name}.csv")
                col_names = [c[0] for c in spec["columns"]]
                placeholders = ", ".join("%s" for _ in col_names)
                insert_sql = (
                    f'INSERT INTO "{table_name}" ({", ".join(col_names)}) VALUES ({placeholders});'
                )
                for row in rows:
                    vals = [row[c.strip('"')] for c in col_names]
                    cur.execute(insert_sql, vals)
        conn.commit()
    finally:
        conn.close()


def seed_all(base_dir: Path, pg_dsn: str | None = None) -> dict[str, str]:
    csv_dir = base_dir / "data" / "csv"
    db_path = base_dir / "data" / "saffron_bank.db"
    write_csvs(csv_dir)
    seed_sqlite(csv_dir, db_path)
    result = {"csv_dir": str(csv_dir), "sqlite_db": str(db_path)}
    if pg_dsn:
        seed_postgres(csv_dir, pg_dsn)
        result["postgres_dsn"] = "seeded"
    return result
