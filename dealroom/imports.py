from __future__ import annotations

import csv
from io import StringIO
from datetime import datetime, timezone
import sqlite3

from . import audit
from .app_state import DemoState


REQUIRED_HEADERS = {"name", "email", "account_name", "role"}


def parse_contacts_csv(csv_text: str, row_limit: int = 1000) -> tuple[list[dict], list[dict]]:
    reader = csv.DictReader(StringIO(csv_text))
    headers = set(reader.fieldnames or [])
    errors: list[dict] = []
    contacts: list[dict] = []
    if not REQUIRED_HEADERS.issubset(headers):
        missing = sorted(REQUIRED_HEADERS - headers)
        return [], [{"row": 0, "error": "missing_headers", "missing": missing}]
    for index, row in enumerate(reader, start=2):
        if len(contacts) >= row_limit:
            errors.append({"row": index, "error": "row_limit_exceeded"})
            break
        name = (row.get("name") or "").strip()
        email = (row.get("email") or "").strip()
        account_name = (row.get("account_name") or "").strip()
        role = (row.get("role") or "").strip() or "Unknown"
        if not name or not email or "@" not in email:
            errors.append({"row": index, "error": "invalid_contact"})
            continue
        contacts.append(
            {
                "name": name,
                "email": email,
                "account_name": account_name or "Unspecified",
                "role": role,
            }
        )
    return contacts, errors


def import_contacts(conn: sqlite3.Connection, state: DemoState, csv_text: str, actor_user: str) -> dict:
    contacts, errors = parse_contacts_csv(csv_text, row_limit=state.config.import_row_limit)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for contact in contacts:
        conn.execute(
            """
            INSERT INTO contacts (id, name, email, account_name, role, imported_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (f"ct_{abs(hash((contact['email'], now)))}", contact["name"], contact["email"], contact["account_name"], contact["role"], now),
        )
    conn.commit()
    audit.record_event(
        conn,
        actor_user,
        "csv.import.contacts",
        "import",
        "contacts",
        {"imported": len(contacts), "errors": len(errors)},
    )
    return {
        "imported": len(contacts),
        "errors": errors,
        "error_report_csv": error_report_csv(errors),
    }


def error_report_csv(errors: list[dict]) -> str:
    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=["row", "error", "missing"])
    writer.writeheader()
    for error in errors:
        writer.writerow(
            {
                "row": error.get("row", ""),
                "error": error.get("error", ""),
                "missing": ",".join(error.get("missing", [])) if isinstance(error.get("missing"), list) else error.get("missing", ""),
            }
        )
    return buffer.getvalue()

