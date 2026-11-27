# SIH26150 – Multi-Vendor DVR/NVR Forensic Analysis System (Prototype)

## Run
    pip install -r requirements.txt
    python app.py        # open http://localhost:5000
Click **Load demo evidence** (generates a simulated Hikvision NVR image) or upload any file.

## Workflow implemented
Identify vendor (signature scoring + confidence) → Preserve (read-only copy) → MD5/SHA-256 →
Parse metadata → Recovery status (ok/recovered/partial/corrupt/unrecoverable) → Timestamp normalization
(per-camera clock skew) → Gap/suspicious detection → Cross-camera correlation → Copilot search →
Bookmarks → Tamper detection → Hash-chained chain-of-custody ledger → PDF/JSON report.

## Honest scope
Real: hashing, read-only preservation, signature ID, hash-chained ledger, tamper detection, normalization, gap detection, correlation, reports.
Simulated: proprietary filesystem parsing, carving/recovery and AI detections (demo image embeds a segment/event table).
Extend: add a parser plug-in per vendor in `identify()`/`parse()`; plug YOLO into the events list.
Note: `/api/tamper` is a demo-only endpoint; remove it in production.
