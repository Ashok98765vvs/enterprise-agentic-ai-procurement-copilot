"""Small local sparse-vector retriever (token cosine). No external embedding service."""
import json, re, math
from collections import Counter
from app.db import DATA

def vector(text):
    return Counter(re.findall(r"[a-z0-9]+",text.lower()))

def cosine(a,b):
    den = math.sqrt(sum(x*x for x in a.values()) * sum(x*x for x in b.values()))
    return sum(v*b.get(k,0) for k,v in a.items()) / den if den else 0.0

def retrieve(query, top_k=3):
    docs = json.loads((DATA / "policies.json").read_text())
    q = vector(query)
    ranked = sorted(((cosine(q,vector(d["title"]+" "+d["text"])),d) for d in docs),
                    key=lambda x:(-x[0],x[1]["id"]))
    return [{**d,"score":round(score,4)} for score,d in ranked if score>0][:top_k]

def policy_answer(query):
    sources=retrieve(query,2)
    return {"answer":" ".join(f'{d["text"]} [{d["id"]}]' for d in sources) if sources else
            "No relevant policy found; ask the procurement team.",
            "sources":sources,"mode":"extractive_offline"}
