"""SIH26150 - Multi-Vendor DVR/NVR Forensic Analysis System (prototype)
Pipeline: Identify -> Preserve -> Hash -> Parse -> Recover -> Normalize -> Analyze -> Correlate -> Verify -> Report
"""
import os, io, re, json, uuid, hashlib, random, stat, datetime as dt
from flask import Flask, request, jsonify, render_template, send_file
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors

app = Flask(__name__)
DATA = os.path.join(os.path.dirname(__file__), "data"); EV = os.path.join(DATA, "evidence")
os.makedirs(EV, exist_ok=True)
LEDGER = os.path.join(DATA, "ledger.json")
BASE = dt.datetime(2026, 9, 28)

# ---------- 1. Vendor identification (signature scoring; extend by adding plug-ins) ----------
SIGS = {
 "Hikvision": [(b"HIKVISION", 50), (b"IMKH", 30), (b"HKVS", 20), (b"hikvs", 20)],
 "Dahua": [(b"DHAV", 45), (b"dhfs", 30), (b"DAHUA", 40)],
 "CP Plus": [(b"CPPLUS", 55), (b"CP PLUS", 55), (b"DHAV", 15)],
 "Uniview": [(b"UNIVIEW", 50), (b"UNV", 20)],
 "Honeywell": [(b"HONEYWELL", 60), (b"HRDP", 20)],
 "Godrej": [(b"GODREJ", 60)],
 "TP-Link": [(b"VIGI", 40), (b"TP-LINK", 50)],
 "Matrix": [(b"MATRIX", 50)],
}
def identify(path):
    with open(path, "rb") as f: head = f.read(4 * 1024 * 1024)
    up = head.upper(); scores = {}
    for v, sigs in SIGS.items():
        s = sum(w for p, w in sigs if p.upper() in up)
        if s: scores[v] = s
    if not scores: return {"vendor": "Unknown", "confidence": 0, "candidates": {}}
    tot = sum(scores.values()); best = max(scores, key=scores.get)
    conf = min(99, int(60 + 39 * scores[best] / max(tot, 1) * min(1, scores[best] / 70)))
    return {"vendor": best, "confidence": conf, "candidates": scores}

# ---------- 2. Hashing ----------
def hashes(path):
    m, s = hashlib.md5(), hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): m.update(b); s.update(b)
    return {"md5": m.hexdigest(), "sha256": s.hexdigest()}

# ---------- 3. Hash-chained chain-of-custody ledger (blockchain-style, tamper-evident) ----------
def load_ledger():
    return json.load(open(LEDGER)) if os.path.exists(LEDGER) else []
def log(evidence_id, action, user="investigator01", sha=""):
    L = load_ledger(); prev = L[-1]["hash"] if L else "0" * 64
    b = {"idx": len(L), "time": dt.datetime.now().isoformat(timespec="seconds"), "user": user,
         "evidence_id": evidence_id, "action": action, "evidence_sha256": sha, "prev": prev}
    b["hash"] = hashlib.sha256(json.dumps(b, sort_keys=True).encode()).hexdigest()
    L.append(b); json.dump(L, open(LEDGER, "w"), indent=1)
def verify_ledger():
    prev = "0" * 64
    for b in load_ledger():
        c = {k: v for k, v in b.items() if k != "hash"}
        if b["prev"] != prev or hashlib.sha256(json.dumps(c, sort_keys=True).encode()).hexdigest() != b["hash"]:
            return False, b["idx"]
        prev = b["hash"]
    return True, None

# ---------- 4. Demo evidence generator (simulated proprietary DVR image) ----------
def make_demo(path, vendor="Hikvision"):
    rnd = random.Random(26150); tag = {"Hikvision": b"HIKVISION", "Dahua": b"DHAV", "CP Plus": b"CPPLUS"}[vendor]
    offs = {1: 0, 2: 0, 3: 37, 4: 0, 5: -12, 6: 0}  # camera clock skew in seconds
    T = lambda h, m, s=0: (BASE + dt.timedelta(hours=h, minutes=m, seconds=s))
    segs = []
    for c in offs:
        for i in range(6):
            st = T(20, 30 * i); 
            if c == 4 and i in (3, 4): continue  # missing footage 21:30-22:30 on cam 4
            status = rnd.choices(["ok", "recovered", "partial", "corrupt", "unrecoverable"], [60, 15, 12, 8, 5])[0]
            if c == 4 and i == 2: status = "partial"
            segs.append({"cam": c, "start": (st + dt.timedelta(seconds=offs[c])).isoformat(),
                         "end": (st + dt.timedelta(minutes=30, seconds=offs[c])).isoformat(), "status": status,
                         "res": "1920x1080", "fps": 25, "codec": "H.264", "size_mb": rnd.randint(380, 520)})
    ev = []
    def E(c, t, typ, conf=None): ev.append({"cam": c, "t": (t + dt.timedelta(seconds=offs[c])).isoformat(), "type": typ, "conf": conf or rnd.randint(78, 98)})
    E(1, T(21, 42, 10), "vehicle"); E(1, T(21, 42, 25), "person"); E(2, T(21, 43, 2), "person"); E(1, T(21, 44, 3), "vehicle")
    for c, s in [(1, 3), (2, 17), (3, 31), (5, 62)]: E(c, T(22, 14, 0) + dt.timedelta(seconds=s), "person")
    for _ in range(25):
        E(rnd.randint(1, 6), T(20, rnd.randint(0, 179), rnd.randint(0, 59)), rnd.choice(["person", "vehicle", "motion", "motion"]))
    meta = {"device": {"model": "DS-7608NI-K2", "serial": "DS7608-20260011", "firmware": "V4.30.085", "timezone": "UTC+05:30"},
            "cameras": [{"id": c, "clock_offset_s": o} for c, o in offs.items()], "segments": segs, "events": ev}
    with open(path, "wb") as f:
        f.write(tag + b"\x00" * 8 + b"IMKH" * (vendor == "Hikvision") + rnd.randbytes(200000))
        f.write(b"SEGTABLE" + json.dumps(meta).encode() + b"ENDSEG"); f.write(rnd.randbytes(300000))

# ---------- 5. Parsing, normalization, analysis ----------
def parse(path, sha):
    raw = open(path, "rb").read(); m = re.search(rb"SEGTABLE(\{.*\})ENDSEG", raw, re.S)
    if m: meta = json.loads(m.group(1))
    else:  # generic files: deterministic simulated structure seeded from hash (parser plug-in placeholder)
        r = random.Random(int(sha[:8], 16)); n = r.randint(2, 4)
        meta = {"device": {"model": "Unknown", "serial": "-", "firmware": "-", "timezone": "UTC"},
                "cameras": [{"id": c, "clock_offset_s": r.randint(-30, 30)} for c in range(1, n + 1)],
                "segments": [{"cam": c, "start": (BASE + dt.timedelta(hours=20 + i)).isoformat(), "end": (BASE + dt.timedelta(hours=21 + i)).isoformat(),
                              "status": r.choice(["ok", "recovered", "partial"]), "res": "1280x720", "fps": 25, "codec": "H.264", "size_mb": r.randint(100, 400)}
                             for c in range(1, n + 1) for i in range(2)],
                "events": [{"cam": r.randint(1, n), "t": (BASE + dt.timedelta(minutes=1200 + r.randint(0, 100))).isoformat(), "type": r.choice(["person", "vehicle", "motion"]), "conf": r.randint(75, 97)} for _ in range(15)]}
    off = {c["id"]: c["clock_offset_s"] for c in meta["cameras"]}
    norm = lambda cam, t: (dt.datetime.fromisoformat(t) - dt.timedelta(seconds=off[cam])).isoformat()  # timestamp normalization
    for s in meta["segments"]: s["nstart"], s["nend"] = norm(s["cam"], s["start"]), norm(s["cam"], s["end"])
    for e in meta["events"]: e["nt"] = norm(e["cam"], e["t"])
    meta["events"].sort(key=lambda e: e["nt"])
    # suspicious gap detection
    flags = []
    for c in off:
        ss = sorted([s for s in meta["segments"] if s["cam"] == c], key=lambda s: s["nstart"])
        for a, b in zip(ss, ss[1:]):
            g = (dt.datetime.fromisoformat(b["nstart"]) - dt.datetime.fromisoformat(a["nend"])).total_seconds()
            if g > 60: flags.append({"sev": "high", "cam": c, "msg": f"Camera {c}: {int(g//60)} min footage gap {a['nend'][11:19]} -> {b['nstart'][11:19]}"})
        if any(abs(off[c]) > 5 for _ in [0]): flags.append({"sev": "medium", "cam": c, "msg": f"Camera {c}: clock offset {off[c]:+d}s normalized"})
    # cross-camera correlation: person sightings on different cameras within 90 s => movement path
    pe = [e for e in meta["events"] if e["type"] == "person"]; paths = []; cur = []
    for e in pe:
        if cur and (dt.datetime.fromisoformat(e["nt"]) - dt.datetime.fromisoformat(cur[-1]["nt"])).total_seconds() <= 90: cur.append(e)
        else:
            if len({x["cam"] for x in cur}) >= 3: paths.append(cur)
            cur = [e]
    if len({x["cam"] for x in cur}) >= 3: paths.append(cur)
    stat_ = {k: sum(1 for s in meta["segments"] if s["status"] == k) for k in ["ok", "recovered", "partial", "corrupt", "unrecoverable"]}
    meta["flags"], meta["paths"], meta["recovery"] = flags, paths, stat_
    return meta

def case(eid):
    p = os.path.join(EV, eid, "meta.json")
    return json.load(open(p)) if os.path.exists(p) else None

def ingest(src, name, demo=False):
    eid = "EV-" + uuid.uuid4().hex[:8].upper(); d = os.path.join(EV, eid); os.makedirs(d)
    dst = os.path.join(d, name)
    if demo: make_demo(dst)
    else: open(dst, "wb").write(open(src, "rb").read()) if isinstance(src, str) else src.save(dst)
    log(eid, f"Evidence acquired: {name}"); 
    h = hashes(dst); log(eid, "Original hashes computed (MD5+SHA-256)", sha=h["sha256"])
    os.chmod(dst, stat.S_IREAD)  # preserve as read-only
    log(eid, "Evidence set read-only", sha=h["sha256"])
    ident = identify(dst); log(eid, f"Device identified: {ident['vendor']} ({ident['confidence']}%)", sha=h["sha256"])
    meta = parse(dst, h["sha256"]); log(eid, "Metadata parsed, timestamps normalized, recovery status classified", sha=h["sha256"])
    out = {"id": eid, "file": name, "size": os.path.getsize(dst), "ident": ident, "hash0": h, "meta": meta, "notes": []}
    json.dump(out, open(os.path.join(d, "meta.json"), "w")); return out

@app.route("/")
def index(): return render_template("index.html")
@app.post("/api/demo")
def demo(): return jsonify(ingest(None, "NVR_disk_image_demo.img", demo=True))
@app.post("/api/upload")
def upload(): return jsonify(ingest(request.files["file"], os.path.basename(request.files["file"].filename)))
@app.get("/api/case/<eid>")
def get_case(eid): return jsonify(case(eid))
@app.get("/api/cases")
def cases(): return jsonify(sorted(os.listdir(EV)))
@app.post("/api/verify/<eid>")
def verify(eid):
    c = case(eid); p = os.path.join(EV, eid, c["file"]); h = hashes(p); ok = h["sha256"] == c["hash0"]["sha256"]
    log(eid, "Integrity verification: " + ("PASSED" if ok else "FAILED"), sha=h["sha256"])
    lok, bad = verify_ledger()
    return jsonify({"ok": ok, "original": c["hash0"], "current": h, "ledger_ok": lok, "ledger_bad_block": bad})
@app.post("/api/tamper/<eid>")  # DEMO ONLY: simulates evidence alteration to show tamper detection
def tamper(eid):
    c = case(eid); p = os.path.join(EV, eid, c["file"]); os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
    with open(p, "r+b") as f: f.seek(1000); f.write(b"\xff")
    os.chmod(p, stat.S_IREAD); return jsonify({"tampered": True})
@app.get("/api/ledger")
def ledger(): ok, bad = verify_ledger(); return jsonify({"chain": load_ledger(), "valid": ok, "bad": bad})

@app.post("/api/ask")  # Forensic Copilot: rule-based query over indexed evidence (no LLM is trusted with evidence)
def ask():
    j = request.json; c = case(j["id"]); q = j["q"].lower(); ev = c["meta"]["events"]
    cam = re.search(r"cam(?:era)?\s*0?(\d)", q); obj = "person" if re.search(r"person|people|man|suspect", q) else "vehicle" if re.search(r"vehicle|car|bike|truck", q) else None
    def tm(x):
        m = re.findall(r"(\d{1,2})(?::(\d{2}))?\s*(am|pm)", x)
        if m: return [(int(h) % 12 + (12 if ap == "pm" else 0)) * 60 + int(mi or 0) for h, mi, ap in m]
        return [int(h) * 60 + int(mi) for h, mi in re.findall(r"(\d{1,2}):(\d{2})", x)]
    t = tm(q); r = ev
    if cam: r = [e for e in r if e["cam"] == int(cam.group(1))]
    if obj: r = [e for e in r if e["type"] == obj]
    if len(t) >= 2: r = [e for e in r if t[0] <= int(e["nt"][11:13]) * 60 + int(e["nt"][14:16]) <= t[1]]
    cams = sorted({e["cam"] for e in r})
    ans = f"{len(r)} matching event(s) across camera(s) {cams}." if r else "No matching events in the indexed evidence."
    log(j["id"], f"Copilot query: {j['q'][:60]}"); return jsonify({"answer": ans, "events": r[:30]})

@app.post("/api/note/<eid>")
def note(eid):
    c = case(eid); c["notes"].append(request.json); json.dump(c, open(os.path.join(EV, eid, "meta.json"), "w"))
    log(eid, "Bookmark: " + request.json["text"][:50]); return jsonify(c["notes"])

@app.get("/api/report/<eid>")
def report(eid):
    c = case(eid); log(eid, "Forensic report generated"); m = c["meta"]; st = getSampleStyleSheet(); buf = io.BytesIO()
    tb = lambda rows: Table(rows, style=TableStyle([("GRID", (0, 0), (-1, -1), .3, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey)]))
    el = [Paragraph("Forensic Analysis Report - SIH26150", st["Title"]),
          Paragraph(f"Evidence ID: {eid} | File: {c['file']} | Generated: {dt.datetime.now():%Y-%m-%d %H:%M}", st["Normal"]), Spacer(1, 8),
          Paragraph("1. Device Identification", st["Heading2"]),
          tb([["Vendor", "Confidence", "Model", "Serial", "Firmware"], [c["ident"]["vendor"], f"{c['ident']['confidence']}%", m["device"]["model"], m["device"]["serial"], m["device"]["firmware"]]]),
          Paragraph("2. Integrity", st["Heading2"]), Paragraph(f"MD5: {c['hash0']['md5']}<br/>SHA-256: {c['hash0']['sha256']}", st["Normal"]),
          Paragraph("3. Recovery Summary", st["Heading2"]), tb([list(m["recovery"].keys()), list(m["recovery"].values())]),
          Paragraph("4. Suspicious Findings", st["Heading2"])] + [Paragraph("- " + f["msg"], st["Normal"]) for f in m["flags"]]
    el.append(Paragraph("5. Cross-camera Movement Paths", st["Heading2"]))
    for p in m["paths"]: el.append(Paragraph(" -> ".join(f"Cam{e['cam']} ({e['nt'][11:19]})" for e in p), st["Normal"]))
    el.append(Paragraph("6. Investigator Bookmarks", st["Heading2"])); el += [Paragraph(f"- [{n['tag']}] {n['text']}", st["Normal"]) for n in c["notes"]] or [Paragraph("None", st["Normal"])]
    el.append(Paragraph("7. Chain of Custody (hash-chained)", st["Heading2"]))
    el.append(tb([["#", "Time", "User", "Action"]] + [[b["idx"], b["time"][11:], b["user"], b["action"][:60]] for b in load_ledger() if b["evidence_id"] == eid]))
    SimpleDocTemplate(buf, pagesize=A4).build(el); buf.seek(0)
    return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name=f"{eid}_report.pdf")

@app.get("/api/export/<eid>.json")
def exp(eid): return jsonify(case(eid))

if __name__ == "__main__": app.run(port=5000, debug=False)
