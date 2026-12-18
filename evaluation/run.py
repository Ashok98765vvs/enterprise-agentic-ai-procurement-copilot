import json, os, tempfile, time, statistics
from pathlib import Path
from app import db
from app.graph import run
from app.models import Request
from app.rag import retrieve

def main():
    cases=json.loads(Path(__file__).with_name("cases.json").read_text())
    times=[]; passed=0; rows=[]
    with tempfile.TemporaryDirectory() as temp:
        previous=os.environ.get("DB_PATH")
        os.environ["DB_PATH"]=str(Path(temp)/"eval.db")
        try:
            db.init()
            for c in cases:
                t=time.perf_counter()
                d=run(Request(**c["request"]))
                times.append((time.perf_counter()-t)*1000)
                offer=d.get("recommendation") or {}
                ok=d["status"]==c["status"] and offer.get("supplier")==c.get("supplier") and offer.get("total_cents")==c.get("cost")
                passed+=ok
                rows.append({"case":c["id"],"pass":ok})
        finally:
            if previous is None: os.environ.pop("DB_PATH",None)
            else: os.environ["DB_PATH"]=previous
    queries=[("supplier eligibility","PROC-01"),("budget approval","PROC-02"),("inventory first","PROC-03"),("data access","SEC-01")]
    hits=sum(any(d["id"]==expected for d in retrieve(q,2)) for q,expected in queries)
    report={"cases":rows,"business_pass":f"{passed}/{len(cases)}","retrieval_hit_at_2":f"{hits}/{len(queries)}","median_ms":round(statistics.median(times),2),"note":"Synthetic smoke benchmark; not LLM accuracy or production SLA."}
    print(json.dumps(report,indent=2))
    return 0 if passed==len(cases) and hits==len(queries) else 1

if __name__=="__main__": raise SystemExit(main())
