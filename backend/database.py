"""SQLite persistence layer for LureLens scan history, settings, organization telemetry, and PII masking."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from privacy import mask_object_pii, mask_sensitive_text


def _default_db_path() -> str:
    if getattr(sys, "frozen", False):
        app_dir = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LureLens"
        app_dir.mkdir(parents=True, exist_ok=True)
        return str(app_dir / "lurelens.db")
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "lurelens.db")


DB_PATH = _default_db_path()

DEFAULT_SETTINGS: dict[str, Any] = {
    "language": "en",
    "mask_pii": True,
    "offline_only": True,
    "animations_enabled": True,
    "org_mode": False,
    "api_token_enabled": False,
    "api_token": "",
    "theme": "dark",
}


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                module TEXT NOT NULL,
                department TEXT NOT NULL DEFAULT 'General',
                input_summary TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                mitre_ids_json TEXT NOT NULL,
                integrity_sha256 TEXT NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        # Safe migration for existing DBs created before department column
        cols = [row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()]
        if "department" not in cols:
            conn.execute("ALTER TABLE scans ADD COLUMN department TEXT NOT NULL DEFAULT 'General'")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_module ON scans(module)")
        conn.commit()


def get_settings() -> dict[str, Any]:
    init_db()
    settings = dict(DEFAULT_SETTINGS)
    with _get_conn() as conn:
        rows = conn.execute("SELECT key, value_json FROM settings").fetchall()
    for r in rows:
        try:
            settings[r["key"]] = json.loads(r["value_json"])
        except Exception:
            pass
    return settings


def update_settings(patch: dict[str, Any]) -> dict[str, Any]:
    init_db()
    current = get_settings()
    for k, v in patch.items():
        if k in DEFAULT_SETTINGS:
            current[k] = v
    if current.get("api_token_enabled") and not current.get("api_token"):
        current["api_token"] = secrets.token_hex(16)

    with _get_conn() as conn:
        for k, v in current.items():
            conn.execute(
                "INSERT INTO settings (key, value_json) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                (k, json.dumps(v)),
            )
        conn.commit()
    return current


def _canonical_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def save_scan(
    module: str,
    input_summary: str,
    result: dict[str, Any],
    department: str = "General",
) -> dict[str, Any]:
    init_db()
    cfg = get_settings()
    mask_pii = bool(cfg.get("mask_pii", True))

    stored_result = mask_object_pii(result, mask_emails=True) if mask_pii else dict(result)
    if isinstance(stored_result.get("layers"), dict) and isinstance(stored_result["layers"].get("detection"), dict):
        stored_result["layers"]["detection"]["pii_masked"] = mask_pii

    stored_summary = mask_sensitive_text(input_summary, mask_emails=True) if mask_pii else input_summary
    stored_summary = stored_summary[:240]

    scan_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    case_id = f"LL-{now.strftime('%Y%m%d')}-{scan_id[:6].upper()}"
    created_at = now.isoformat()
    risk_score = int(stored_result.get("risk_score", 0))
    verdict = str(stored_result.get("verdict", "CLEAN"))
    mitre_ids = [m["id"] for m in stored_result.get("mitre_techniques", []) if "id" in m]
    dept = (department or "General").strip()[:64] or "General"

    integrity_payload = {
        "case_id": case_id,
        "module": module,
        "department": dept,
        "created_at": created_at,
        "risk_score": risk_score,
        "verdict": verdict,
        "result": stored_result,
    }
    integrity_sha256 = _canonical_sha256(integrity_payload)

    with _get_conn() as conn:
        conn.execute(
            """
            INSERT INTO scans (
                id, case_id, module, department, input_summary, risk_score, verdict,
                mitre_ids_json, integrity_sha256, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                case_id,
                module,
                dept,
                stored_summary,
                risk_score,
                verdict,
                json.dumps(mitre_ids),
                integrity_sha256,
                json.dumps(stored_result, ensure_ascii=False),
                created_at,
            ),
        )
        conn.commit()

    return {
        "scan_id": scan_id,
        "case_id": case_id,
        "module": module,
        "department": dept,
        "input_summary": stored_summary,
        "risk_score": risk_score,
        "verdict": verdict,
        "mitre_ids": mitre_ids,
        "integrity_sha256": integrity_sha256,
        "created_at": created_at,
        "result": stored_result,
    }


def list_scans(limit: int = 100, module: str | None = None) -> list[dict[str, Any]]:
    init_db()
    with _get_conn() as conn:
        if module and module != "all":
            rows = conn.execute(
                """
                SELECT id, case_id, module, department, input_summary, risk_score, verdict,
                       mitre_ids_json, integrity_sha256, created_at
                FROM scans
                WHERE module = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (module, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, case_id, module, department, input_summary, risk_score, verdict,
                       mitre_ids_json, integrity_sha256, created_at
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    return [
        {
            "scan_id": r["id"],
            "case_id": r["case_id"],
            "module": r["module"],
            "department": r["department"],
            "input_summary": r["input_summary"],
            "risk_score": r["risk_score"],
            "verdict": r["verdict"],
            "mitre_ids": json.loads(r["mitre_ids_json"]),
            "integrity_sha256": r["integrity_sha256"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def list_full_scans(limit: int = 200) -> list[dict[str, Any]]:
    init_db()
    with _get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, case_id, module, department, input_summary, risk_score, verdict,
                   mitre_ids_json, integrity_sha256, result_json, created_at
            FROM scans
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "scan_id": r["id"],
            "case_id": r["case_id"],
            "module": r["module"],
            "department": r["department"],
            "input_summary": r["input_summary"],
            "risk_score": r["risk_score"],
            "verdict": r["verdict"],
            "mitre_ids": json.loads(r["mitre_ids_json"]),
            "integrity_sha256": r["integrity_sha256"],
            "created_at": r["created_at"],
            "result": json.loads(r["result_json"]),
        }
        for r in rows
    ]


def get_scan(scan_id: str) -> dict[str, Any] | None:
    init_db()
    with _get_conn() as conn:
        row = conn.execute(
            """
            SELECT id, case_id, module, department, input_summary, risk_score, verdict,
                   mitre_ids_json, integrity_sha256, result_json, created_at
            FROM scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
    if not row:
        return None
    return {
        "scan_id": row["id"],
        "case_id": row["case_id"],
        "module": row["module"],
        "department": row["department"],
        "input_summary": row["input_summary"],
        "risk_score": row["risk_score"],
        "verdict": row["verdict"],
        "mitre_ids": json.loads(row["mitre_ids_json"]),
        "integrity_sha256": row["integrity_sha256"],
        "created_at": row["created_at"],
        "result": json.loads(row["result_json"]),
    }


def delete_scan(scan_id: str) -> bool:
    init_db()
    with _get_conn() as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
        return cur.rowcount > 0


def export_all_cases() -> dict[str, Any]:
    cases = list_full_scans(limit=1000)
    return {
        "platform": "LureLens by CaspCore",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "cases": cases,
    }


def import_cases(payload: dict[str, Any]) -> int:
    init_db()
    cases = payload.get("cases", [])
    imported = 0
    with _get_conn() as conn:
        for c in cases:
            sid = c.get("scan_id") or str(uuid.uuid4())
            exists = conn.execute("SELECT 1 FROM scans WHERE id = ?", (sid,)).fetchone()
            if exists:
                continue
            conn.execute(
                """
                INSERT INTO scans (
                    id, case_id, module, department, input_summary, risk_score, verdict,
                    mitre_ids_json, integrity_sha256, result_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    c.get("case_id", f"LL-IMP-{sid[:6].upper()}"),
                    c.get("module", "email"),
                    c.get("department", "General"),
                    str(c.get("input_summary", ""))[:240],
                    int(c.get("risk_score", 0)),
                    str(c.get("verdict", "CLEAN")),
                    json.dumps(c.get("mitre_ids", [])),
                    str(c.get("integrity_sha256", "")),
                    json.dumps(c.get("result", {}), ensure_ascii=False),
                    c.get("created_at", datetime.now(timezone.utc).isoformat()),
                ),
            )
            imported += 1
        conn.commit()
    return imported


def get_analytics_overview() -> dict[str, Any]:
    init_db()
    with _get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, case_id, module, department, input_summary, risk_score, verdict,
                   mitre_ids_json, integrity_sha256, result_json, created_at
            FROM scans
            ORDER BY created_at DESC
            """
        ).fetchall()

    total_scans = len(rows)
    verdict_counts = {"CRITICAL": 0, "HIGH RISK": 0, "SUSPICIOUS": 0, "CLEAN": 0}
    module_counts: dict[str, int] = {}
    mitre_counts: dict[str, int] = {}
    dept_stats: dict[str, dict[str, Any]] = {}
    tactic_counts: dict[str, int] = {}
    day_counts: dict[str, dict[str, int]] = {}
    score_sum = 0

    for r in rows:
        v = r["verdict"]
        if v in verdict_counts:
            verdict_counts[v] += 1
        m = r["module"]
        module_counts[m] = module_counts.get(m, 0) + 1
        sc = int(r["risk_score"])
        score_sum += sc

        dept = r["department"] or "General"
        if dept not in dept_stats:
            dept_stats[dept] = {"department": dept, "cases": 0, "flagged": 0, "risk_sum": 0}
        dept_stats[dept]["cases"] += 1
        dept_stats[dept]["risk_sum"] += sc
        if sc >= 25:
            dept_stats[dept]["flagged"] += 1

        day = (r["created_at"] or "")[:10]
        if day:
            if day not in day_counts:
                day_counts[day] = {"date": day, "total": 0, "flagged": 0}  # type: ignore[assignment]
            day_counts[day]["total"] += 1
            if sc >= 25:
                day_counts[day]["flagged"] += 1

        for tid in json.loads(r["mitre_ids_json"]):
            mitre_counts[tid] = mitre_counts.get(tid, 0) + 1

        try:
            res_obj = json.loads(r["result_json"])
            top_p = res_obj.get("layers", {}).get("manipulation_map", {}).get("top_principles", [])
            for p in top_p:
                tactic_counts[p] = tactic_counts.get(p, 0) + 1
        except Exception:
            pass

    avg_score = round(score_sum / total_scans, 1) if total_scans else 0.0
    flagged_count = verdict_counts["CRITICAL"] + verdict_counts["HIGH RISK"] + verdict_counts["SUSPICIOUS"]

    dept_list = [
        {
            "department": d["department"],
            "cases": d["cases"],
            "flagged": d["flagged"],
            "avg_risk": round(d["risk_sum"] / d["cases"], 1) if d["cases"] else 0.0,
        }
        for d in sorted(dept_stats.values(), key=lambda x: (-x["flagged"], -x["cases"]))
    ]

    recent = [
        {
            "scan_id": r["id"],
            "case_id": r["case_id"],
            "module": r["module"],
            "department": r["department"],
            "input_summary": r["input_summary"],
            "risk_score": r["risk_score"],
            "verdict": r["verdict"],
            "mitre_ids": json.loads(r["mitre_ids_json"]),
            "integrity_sha256": r["integrity_sha256"],
            "created_at": r["created_at"],
        }
        for r in rows[:10]
    ]

    return {
        "total_scans": total_scans,
        "flagged_count": flagged_count,
        "critical_count": verdict_counts["CRITICAL"],
        "avg_risk_score": avg_score,
        "verdict_breakdown": verdict_counts,
        "module_breakdown": module_counts,
        "mitre_distribution": [
            {"id": k, "count": v}
            for k, v in sorted(mitre_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "tactic_distribution": [
            {"id": k, "count": v}
            for k, v in sorted(tactic_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "department_breakdown": dept_list,
        "timeline": sorted(day_counts.values(), key=lambda x: x["date"])[-14:],  # type: ignore[index]
        "recent_scans": recent,
    }
