import csv, json, os, sqlite3
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

@contextmanager
def connect():
    path = Path(os.getenv("DB_PATH", str(ROOT / "runtime" / "copilot.db")))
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
        CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, owner TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, request_id TEXT, actor TEXT, event TEXT, timestamp TEXT, detail TEXT);
        """)
        for table, filename, sql in [
            ("inventory","inventory.csv","INSERT OR IGNORE INTO inventory VALUES(:sku,:name,:stock)"),
            ("suppliers","suppliers.csv","INSERT OR IGNORE INTO suppliers VALUES(:sku,:supplier,:unit_cents,:lead_days,:capacity,:approved)")]:
            with (DATA / filename).open() as f:
                c.executemany(sql, csv.DictReader(f))

def inventory(sku):
    with connect() as c:
        row = c.execute("SELECT * FROM inventory WHERE sku=?", (sku,)).fetchone()
        return dict(row) if row else None

def suppliers(sku):
    with connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM suppliers WHERE sku=? ORDER BY supplier",(sku,))]

def audit(c, rid, actor, event, detail):
    c.execute("INSERT INTO audit(request_id,actor,event,timestamp,detail) VALUES(?,?,?,?,?)",
              (rid, actor, event, datetime.now(timezone.utc).isoformat(), json.dumps(detail)))

def save(rid, owner, result):
    with connect() as c:
        c.execute("INSERT INTO requests VALUES(?,?,?,?)",(rid,owner,result["status"],json.dumps(result)))
        audit(c,rid,owner,"recommendation_created",{"status":result["status"],"trace":result["trace"]})

def get(rid, actor, buyer=False):
    with connect() as c:
        row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        if not row or (not buyer and row["owner"] != actor):
            return None
        result = json.loads(row["payload"])
        result.update(id=rid,status=row["status"])
        result["audit"] = [dict(r) for r in c.execute("SELECT actor,event,timestamp,detail FROM audit WHERE request_id=? ORDER BY id",(rid,))]
        return result

def decide(rid, actor, action, reason):
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT status FROM requests WHERE id=?",(rid,)).fetchone()
        if not row:
            return None
        if row["status"] != "pending_approval":
            raise ValueError("Request is not pending approval")
        status = "approved" if action == "approve" else "rejected"
        c.execute("UPDATE requests SET status=? WHERE id=?",(status,rid))
        audit(c,rid,actor,status,{"reason":reason,"order_created":False})
    return get(rid,actor,True)
