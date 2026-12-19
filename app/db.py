import csv
import json
import os
import sqlite3
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def db_path() -> Path:
    return Path(os.getenv("DB_PATH", str(ROOT / "runtime" / "copilot.db")))


@contextmanager
def connect():
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS inventory(sku TEXT PRIMARY KEY, name TEXT, stock INTEGER);
        CREATE TABLE IF NOT EXISTS suppliers(sku TEXT, supplier TEXT, unit_cents INTEGER, lead_days INTEGER, capacity INTEGER, approved INTEGER, PRIMARY KEY(sku,supplier));
        CREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, title TEXT NOT NULL, text TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, owner TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, request_id TEXT, actor TEXT, event TEXT, timestamp TEXT, detail TEXT);
        """)
        for filename, sql in [
            ("inventory.csv", "INSERT OR IGNORE INTO inventory VALUES(:sku,:name,:stock)"),
            ("suppliers.csv", "INSERT OR IGNORE INTO suppliers VALUES(:sku,:supplier,:unit_cents,:lead_days,:capacity,:approved)"),
        ]:
            with (DATA / filename).open() as f:
                c.executemany(sql, csv.DictReader(f))
        policies = json.loads((DATA / "policies.json").read_text())
        c.executemany(
            "INSERT OR IGNORE INTO policies(id,title,text) VALUES(:id,:title,:text)",
            policies,
        )


def inventory(sku):
    with connect() as c:
        row = c.execute("SELECT * FROM inventory WHERE sku=?", (sku,)).fetchone()
        return dict(row) if row else None


def all_inventory():
    with connect() as c:
        return [
            dict(r)
            for r in c.execute("SELECT sku, name, stock FROM inventory ORDER BY sku")
        ]


def suppliers(sku):
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                "SELECT * FROM suppliers WHERE sku=? ORDER BY supplier", (sku,)
            )
        ]


def all_suppliers():
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                "SELECT sku, supplier, unit_cents, lead_days, capacity, approved FROM suppliers ORDER BY sku, supplier"
            )
        ]


def all_policies():
    with connect() as c:
        return [
            dict(r)
            for r in c.execute("SELECT id, title, text FROM policies ORDER BY id")
        ]


def audit(c, rid, actor, event, detail):
    c.execute(
        "INSERT INTO audit(request_id,actor,event,timestamp,detail) VALUES(?,?,?,?,?)",
        (rid, actor, event, datetime.now(timezone.utc).isoformat(), json.dumps(detail)),
    )


def admin_audit(limit: int = 100):
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                "SELECT id, request_id, actor, event, timestamp, detail FROM audit WHERE actor='admin' ORDER BY id DESC LIMIT ?",
                (limit,),
            )
        ]


def save(rid, owner, result):
    with connect() as c:
        c.execute(
            "INSERT INTO requests VALUES(?,?,?,?)",
            (rid, owner, result["status"], json.dumps(result)),
        )
        audit(
            c,
            rid,
            owner,
            "recommendation_created",
            {"status": result["status"], "trace": result["trace"]},
        )


def get(rid, actor, buyer=False):
    with connect() as c:
        row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        if not row or (not buyer and row["owner"] != actor):
            return None
        result = json.loads(row["payload"])
        result.update(id=rid, status=row["status"])
        result["audit"] = [
            dict(r)
            for r in c.execute(
                "SELECT actor,event,timestamp,detail FROM audit WHERE request_id=? ORDER BY id",
                (rid,),
            )
        ]
        return result


def decide(rid, actor, action, reason):
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT status FROM requests WHERE id=?", (rid,)).fetchone()
        if not row:
            return None
        if row["status"] != "pending_approval":
            raise ValueError("Request is not pending approval")
        status = "approved" if action == "approve" else "rejected"
        c.execute("UPDATE requests SET status=? WHERE id=?", (status, rid))
        audit(c, rid, actor, status, {"reason": reason, "order_created": False})
    return get(rid, actor, True)


def create_product(sku: str, name: str, stock: int, actor: str) -> dict:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM inventory WHERE sku=?", (sku,)).fetchone():
            raise ValueError(f"Product SKU {sku} already exists")
        c.execute("INSERT INTO inventory(sku,name,stock) VALUES(?,?,?)", (sku, name, stock))
        after = {"sku": sku, "name": name, "stock": stock}
        audit(c, f"inventory:{sku}", actor, "product_created", {"after": after})
        return after


def update_product(sku: str, name: str, stock: int, actor: str) -> dict | None:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute("SELECT sku, name, stock FROM inventory WHERE sku=?", (sku,)).fetchone()
        if not existing:
            return None
        before = dict(existing)
        c.execute("UPDATE inventory SET name=?, stock=? WHERE sku=?", (name, stock, sku))
        after = {"sku": sku, "name": name, "stock": stock}
        audit(c, f"inventory:{sku}", actor, "product_updated", {"before": before, "after": after})
        return after


def delete_product(sku: str, actor: str) -> bool:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute("SELECT sku, name, stock FROM inventory WHERE sku=?", (sku,)).fetchone()
        if not existing:
            return False
        count = c.execute("SELECT COUNT(*) FROM suppliers WHERE sku=?", (sku,)).fetchone()[0]
        if count > 0:
            raise ValueError(f"Cannot delete SKU {sku}: {count} supplier offer(s) reference it")
        c.execute("DELETE FROM inventory WHERE sku=?", (sku,))
        audit(c, f"inventory:{sku}", actor, "product_deleted", {"before": dict(existing)})
        return True


def create_supplier(
    sku: str,
    supplier: str,
    unit_cents: int,
    lead_days: int,
    capacity: int,
    approved: bool,
    actor: str,
) -> dict:
    approved_int = 1 if approved else 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if not c.execute("SELECT 1 FROM inventory WHERE sku=?", (sku,)).fetchone():
            raise KeyError(f"Unknown product SKU {sku}")
        if c.execute(
            "SELECT 1 FROM suppliers WHERE sku=? AND supplier=?", (sku, supplier)
        ).fetchone():
            raise ValueError(f"Supplier '{supplier}' for SKU {sku} already exists")
        c.execute(
            "INSERT INTO suppliers(sku,supplier,unit_cents,lead_days,capacity,approved) VALUES(?,?,?,?,?,?)",
            (sku, supplier, unit_cents, lead_days, capacity, approved_int),
        )
        after = {
            "sku": sku,
            "supplier": supplier,
            "unit_cents": unit_cents,
            "lead_days": lead_days,
            "capacity": capacity,
            "approved": approved_int,
        }
        audit(c, f"supplier:{sku}:{supplier}", actor, "supplier_created", {"after": after})
        return after


def update_supplier(
    sku: str,
    supplier: str,
    unit_cents: int,
    lead_days: int,
    capacity: int,
    approved: bool,
    actor: str,
) -> dict | None:
    approved_int = 1 if approved else 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT sku, supplier, unit_cents, lead_days, capacity, approved FROM suppliers WHERE sku=? AND supplier=?",
            (sku, supplier),
        ).fetchone()
        if not existing:
            return None
        before = dict(existing)
        c.execute(
            "UPDATE suppliers SET unit_cents=?, lead_days=?, capacity=?, approved=? WHERE sku=? AND supplier=?",
            (unit_cents, lead_days, capacity, approved_int, sku, supplier),
        )
        after = {
            "sku": sku,
            "supplier": supplier,
            "unit_cents": unit_cents,
            "lead_days": lead_days,
            "capacity": capacity,
            "approved": approved_int,
        }
        audit(
            c,
            f"supplier:{sku}:{supplier}",
            actor,
            "supplier_updated",
            {"before": before, "after": after},
        )
        return after


def delete_supplier(sku: str, supplier: str, actor: str) -> bool:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT sku, supplier, unit_cents, lead_days, capacity, approved FROM suppliers WHERE sku=? AND supplier=?",
            (sku, supplier),
        ).fetchone()
        if not existing:
            return False
        c.execute("DELETE FROM suppliers WHERE sku=? AND supplier=?", (sku, supplier))
        audit(c, f"supplier:{sku}:{supplier}", actor, "supplier_deleted", {"before": dict(existing)})
        return True


def create_policy(pid: str, title: str, text: str, actor: str) -> dict:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM policies WHERE id=?", (pid,)).fetchone():
            raise ValueError(f"Policy ID {pid} already exists")
        c.execute("INSERT INTO policies(id,title,text) VALUES(?,?,?)", (pid, title, text))
        after = {"id": pid, "title": title, "text": text}
        audit(c, f"policy:{pid}", actor, "policy_created", {"after": after})
        return after


def update_policy(pid: str, title: str, text: str, actor: str) -> dict | None:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute("SELECT id, title, text FROM policies WHERE id=?", (pid,)).fetchone()
        if not existing:
            return None
        before = dict(existing)
        c.execute("UPDATE policies SET title=?, text=? WHERE id=?", (title, text, pid))
        after = {"id": pid, "title": title, "text": text}
        audit(c, f"policy:{pid}", actor, "policy_updated", {"before": before, "after": after})
        return after


def delete_policy(pid: str, actor: str) -> bool:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute("SELECT id, title, text FROM policies WHERE id=?", (pid,)).fetchone()
        if not existing:
            return False
        c.execute("DELETE FROM policies WHERE id=?", (pid,))
        audit(c, f"policy:{pid}", actor, "policy_deleted", {"before": dict(existing)})
        return True


def import_inventory_rows(rows: list[dict], mode: str, actor: str) -> dict:
    inserted = updated = skipped = 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        for r in rows:
            exists = c.execute("SELECT 1 FROM inventory WHERE sku=?", (r["sku"],)).fetchone()
            if exists:
                if mode == "upsert":
                    c.execute(
                        "UPDATE inventory SET name=?, stock=? WHERE sku=?",
                        (r["name"], r["stock"], r["sku"]),
                    )
                    updated += 1
                else:
                    skipped += 1
            else:
                c.execute(
                    "INSERT INTO inventory(sku,name,stock) VALUES(?,?,?)",
                    (r["sku"], r["name"], r["stock"]),
                )
                inserted += 1
        summary = {"mode": mode, "inserted": inserted, "updated": updated, "skipped": skipped, "total": len(rows)}
        audit(c, "import:inventory", actor, "inventory_csv_imported", summary)
    return summary


def import_supplier_rows(rows: list[dict], mode: str, actor: str) -> dict:
    inserted = updated = skipped = 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        missing_skus = sorted({
            r["sku"]
            for r in rows
            if not c.execute("SELECT 1 FROM inventory WHERE sku=?", (r["sku"],)).fetchone()
        })
        if missing_skus:
            raise ValueError("Unknown product SKU(s): " + ", ".join(missing_skus))
        for r in rows:
            approved_int = 1 if r["approved"] else 0
            exists = c.execute(
                "SELECT 1 FROM suppliers WHERE sku=? AND supplier=?",
                (r["sku"], r["supplier"]),
            ).fetchone()
            if exists:
                if mode == "upsert":
                    c.execute(
                        "UPDATE suppliers SET unit_cents=?, lead_days=?, capacity=?, approved=? WHERE sku=? AND supplier=?",
                        (r["unit_cents"], r["lead_days"], r["capacity"], approved_int, r["sku"], r["supplier"]),
                    )
                    updated += 1
                else:
                    skipped += 1
            else:
                c.execute(
                    "INSERT INTO suppliers(sku,supplier,unit_cents,lead_days,capacity,approved) VALUES(?,?,?,?,?,?)",
                    (r["sku"], r["supplier"], r["unit_cents"], r["lead_days"], r["capacity"], approved_int),
                )
                inserted += 1
        summary = {"mode": mode, "inserted": inserted, "updated": updated, "skipped": skipped, "total": len(rows)}
        audit(c, "import:suppliers", actor, "suppliers_csv_imported", summary)
    return summary
