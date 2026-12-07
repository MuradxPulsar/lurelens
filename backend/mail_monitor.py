"""LureLens Live Mail Defense — Real IMAP Inbox Monitor & Local .eml Folder Watcher."""

from __future__ import annotations

import email
import imaplib
import ssl
import threading
import time
from datetime import datetime, timezone
from email.header import decode_header
from pathlib import Path
from typing import Any

from database import save_scan
from email_forensics import analyze_email

IMAP_PRESETS: dict[str, dict[str, Any]] = {
    "gmail": {"label": "Gmail (App Password)", "host": "imap.gmail.com", "port": 993},
    "outlook": {"label": "Outlook / Microsoft 365", "host": "outlook.office365.com", "port": 993},
    "yandex": {"label": "Yandex Mail", "host": "imap.yandex.com", "port": 993},
    "mailru": {"label": "Mail.ru", "host": "imap.mail.ru", "port": 993},
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _decode_hdr(value: str | None) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for raw_part, charset in decode_header(value):
        if isinstance(raw_part, bytes):
            try:
                parts.append(raw_part.decode(charset or "utf-8", errors="replace"))
            except LookupError:
                parts.append(raw_part.decode("utf-8", errors="replace"))
        else:
            parts.append(str(raw_part))
    return "".join(parts).strip()


def _connect_imap(host: str, port: int, email_addr: str, password: str, timeout: int = 15) -> imaplib.IMAP4:
    ctx = ssl.create_default_context()
    if int(port) == 143:
        conn: imaplib.IMAP4 = imaplib.IMAP4(host, int(port), timeout=timeout)
        conn.starttls(ssl_context=ctx)
    else:
        conn = imaplib.IMAP4_SSL(host, int(port), ssl_context=ctx, timeout=timeout)
    conn.login(email_addr.strip(), password)
    return conn


def _parse_uid_list(search_data: list[Any]) -> list[int]:
    if not search_data or not search_data[0]:
        return []
    raw = search_data[0]
    if isinstance(raw, bytes):
        raw = raw.decode("ascii", errors="ignore")
    uids: list[int] = []
    for tok in str(raw).split():
        try:
            uids.append(int(tok))
        except ValueError:
            continue
    return sorted(uids)


def _fetch_raw_by_uid(conn: imaplib.IMAP4, uid: int) -> bytes | None:
    status, msg_data = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
    if status != "OK" or not msg_data:
        return None
    for part in msg_data:
        if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
            return bytes(part[1])
    return None


def _analyze_and_record(raw_bytes: bytes, source_label: str, department: str = "General") -> dict[str, Any]:
    result = analyze_email(raw_bytes=raw_bytes)
    subject = _decode_hdr(result.get("subject")) or "(no subject)"
    from_addr = result.get("headers", {}).get("from", {}).get("address") or "unknown"
    summary = f"[{source_label}] {subject} ({from_addr})"
    record = save_scan("email", summary, result, department=department)
    return {
        "scan_id": record["scan_id"],
        "case_id": record["case_id"],
        "subject": subject,
        "from_addr": from_addr,
        "verdict": record["verdict"],
        "risk_score": record["risk_score"],
        "created_at": record["created_at"],
    }


def test_imap_connection(
    host: str,
    port: int,
    email_addr: str,
    password: str,
    folder: str = "INBOX",
) -> dict[str, Any]:
    """Verify IMAP credentials and return mailbox counts without mutating any messages."""
    conn = _connect_imap(host.strip(), int(port), email_addr, password)
    try:
        typ, data = conn.select(folder or "INBOX", readonly=True)
        if typ != "OK":
            raise RuntimeError(f"Could not select folder '{folder}'.")
        total = int(data[0].decode("ascii", errors="ignore")) if data and data[0] else 0
        typ_u, unseen_data = conn.uid("SEARCH", None, "UNSEEN")
        unseen_uids = _parse_uid_list(unseen_data) if typ_u == "OK" else []
        return {
            "ok": True,
            "host": host.strip(),
            "port": int(port),
            "folder": folder or "INBOX",
            "total_messages": total,
            "unseen_messages": len(unseen_uids),
        }
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def scan_imap_inbox(
    host: str,
    port: int,
    email_addr: str,
    password: str,
    folder: str = "INBOX",
    limit: int = 10,
    unseen_only: bool = False,
    department: str = "General",
    seen_keys: set[str] | None = None,
) -> dict[str, Any]:
    """Fetch up to `limit` latest real emails via BODY.PEEK[] and analyze each via 5-layer engine."""
    conn = _connect_imap(host.strip(), int(port), email_addr, password)
    scanned_items: list[dict[str, Any]] = []
    max_uid = 0
    try:
        typ, _ = conn.select(folder or "INBOX", readonly=True)
        if typ != "OK":
            raise RuntimeError(f"Could not select folder '{folder}'.")

        criteria = "UNSEEN" if unseen_only else "ALL"
        typ_s, search_data = conn.uid("SEARCH", None, criteria)
        if typ_s != "OK":
            raise RuntimeError("IMAP UID SEARCH failed.")
        uids = _parse_uid_list(search_data)
        if uids:
            max_uid = uids[-1]
        target_uids = uids[-max(1, min(int(limit), 50)) :]
        target_uids.reverse()  # newest first

        for uid in target_uids:
            uid_key = f"{host.strip()}:{folder}:{uid}"
            if seen_keys is not None and uid_key in seen_keys:
                continue
            raw_bytes = _fetch_raw_by_uid(conn, uid)
            if not raw_bytes:
                continue
            parsed = email.message_from_bytes(raw_bytes)
            msg_id = (parsed.get("Message-ID") or "").strip()
            if seen_keys is not None:
                seen_keys.add(uid_key)
                if msg_id and msg_id in seen_keys:
                    continue
                if msg_id:
                    seen_keys.add(msg_id)
            item = _analyze_and_record(raw_bytes, f"IMAP {host.strip()}", department=department)
            item["uid"] = uid
            scanned_items.append(item)

        alert_count = sum(1 for it in scanned_items if it["risk_score"] >= 50)
        return {
            "scanned_count": len(scanned_items),
            "alert_count": alert_count,
            "max_uid": max_uid,
            "items": scanned_items,
        }
    finally:
        try:
            conn.logout()
        except Exception:
            pass


class LiveImapMonitor:
    """Background daemon polling an IMAP mailbox for newly arriving emails (passwords never persisted)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._host = ""
        self._port = 993
        self._email_addr = ""
        self._password = ""
        self._folder = "INBOX"
        self._department = "General"
        self._interval_sec = 30
        self._last_uid = 0
        self._seen_keys: set[str] = set()
        self._total_scanned = 0
        self._total_alerts = 0
        self._last_checked: str | None = None
        self._last_error: str | None = None
        self._recent_items: list[dict[str, Any]] = []

    def start(
        self,
        host: str,
        port: int,
        email_addr: str,
        password: str,
        folder: str = "INBOX",
        interval_sec: int = 30,
        department: str = "General",
        initial_limit: int = 5,
    ) -> dict[str, Any]:
        self.stop()
        # Validate credentials eagerly before starting background loop
        initial = scan_imap_inbox(
            host=host,
            port=port,
            email_addr=email_addr,
            password=password,
            folder=folder,
            limit=initial_limit,
            unseen_only=False,
            department=department,
            seen_keys=self._seen_keys,
        )
        with self._lock:
            self._host = host.strip()
            self._port = int(port)
            self._email_addr = email_addr.strip()
            self._password = password
            self._folder = folder or "INBOX"
            self._department = department or "General"
            self._interval_sec = max(15, min(int(interval_sec), 3600))
            self._last_uid = int(initial.get("max_uid") or 0)
            self._total_scanned += initial["scanned_count"]
            self._total_alerts += initial["alert_count"]
            self._recent_items = (initial["items"] + self._recent_items)[:30]
            self._last_checked = _now_iso()
            self._last_error = None
            self._stop_event.clear()
            self._running = True
            self._thread = threading.Thread(target=self._poll_loop, daemon=True, name="lurelens-imap-monitor")
            self._thread.start()
        return self.status()

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(self._interval_sec):
            with self._lock:
                if not self._running:
                    break
                host = self._host
                port = self._port
                email_addr = self._email_addr
                password = self._password
                folder = self._folder
                department = self._department
                last_uid = self._last_uid

            try:
                conn = _connect_imap(host, port, email_addr, password)
                new_items: list[dict[str, Any]] = []
                max_uid = last_uid
                try:
                    typ, _ = conn.select(folder, readonly=True)
                    if typ == "OK":
                        search_expr = f"UID {last_uid + 1}:*" if last_uid > 0 else "UNSEEN"
                        typ_s, search_data = conn.uid("SEARCH", None, search_expr)
                        if typ_s == "OK":
                            uids = [u for u in _parse_uid_list(search_data) if u > last_uid]
                            for uid in uids[-20:]:
                                max_uid = max(max_uid, uid)
                                uid_key = f"{host}:{folder}:{uid}"
                                if uid_key in self._seen_keys:
                                    continue
                                raw_bytes = _fetch_raw_by_uid(conn, uid)
                                if not raw_bytes:
                                    continue
                                self._seen_keys.add(uid_key)
                                item = _analyze_and_record(raw_bytes, f"LIVE IMAP {host}", department=department)
                                item["uid"] = uid
                                new_items.append(item)
                finally:
                    try:
                        conn.logout()
                    except Exception:
                        pass

                with self._lock:
                    self._last_uid = max_uid
                    self._last_checked = _now_iso()
                    self._last_error = None
                    if new_items:
                        new_items.reverse()
                        self._total_scanned += len(new_items)
                        self._total_alerts += sum(1 for x in new_items if x["risk_score"] >= 50)
                        self._recent_items = (new_items + self._recent_items)[:30]
            except Exception as exc:
                with self._lock:
                    self._last_checked = _now_iso()
                    self._last_error = str(exc)

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        t: threading.Thread | None
        with self._lock:
            self._running = False
            self._password = ""
            t = self._thread
            self._thread = None
        if t and t.is_alive():
            t.join(timeout=2.0)
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "host": self._host,
                "port": self._port,
                "email_masked": (self._email_addr[:2] + "***@" + self._email_addr.split("@", 1)[1])
                if "@" in self._email_addr
                else self._email_addr,
                "folder": self._folder,
                "interval_sec": self._interval_sec,
                "total_scanned": self._total_scanned,
                "total_alerts": self._total_alerts,
                "last_checked": self._last_checked,
                "last_error": self._last_error,
                "recent_items": list(self._recent_items),
            }


class LocalFolderWatcher:
    """Watches a local folder (e.g., exported mail dropbox) and auto-analyzes arriving .eml files."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._folder_path = ""
        self._department = "General"
        self._interval_sec = 5
        self._seen_files: dict[str, tuple[int, int]] = {}
        self._total_scanned = 0
        self._total_alerts = 0
        self._last_checked: str | None = None
        self._last_error: str | None = None
        self._recent_items: list[dict[str, Any]] = []

    def scan_once(self) -> list[dict[str, Any]]:
        with self._lock:
            folder_str = self._folder_path
            department = self._department
        if not folder_str:
            return []
        folder = Path(folder_str)
        if not folder.exists() or not folder.is_dir():
            raise FileNotFoundError(f"Folder does not exist: {folder_str}")

        new_items: list[dict[str, Any]] = []
        eml_files = sorted(
            [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".eml"],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for fpath in eml_files[:50]:
            st = fpath.stat()
            sig = (int(st.st_size), int(st.st_mtime_ns))
            key = str(fpath.resolve())
            if self._seen_files.get(key) == sig:
                continue
            raw_bytes = fpath.read_bytes()
            self._seen_files[key] = sig
            item = _analyze_and_record(raw_bytes, f"FOLDER {fpath.name}", department=department)
            item["filename"] = fpath.name
            new_items.append(item)

        with self._lock:
            self._last_checked = _now_iso()
            self._last_error = None
            if new_items:
                self._total_scanned += len(new_items)
                self._total_alerts += sum(1 for x in new_items if x["risk_score"] >= 50)
                self._recent_items = (new_items + self._recent_items)[:30]
        return new_items

    def start(self, folder_path: str, department: str = "General", interval_sec: int = 5) -> dict[str, Any]:
        self.stop()
        target = Path(folder_path.strip())
        if not target.exists() or not target.is_dir():
            raise FileNotFoundError(f"Watched directory not found: {folder_path}")

        with self._lock:
            self._folder_path = str(target.resolve())
            self._department = department or "General"
            self._interval_sec = max(2, min(int(interval_sec), 300))
            self._seen_files = {}
            self._stop_event.clear()
            self._running = True

        self.scan_once()
        with self._lock:
            self._thread = threading.Thread(target=self._watch_loop, daemon=True, name="lurelens-folder-watcher")
            self._thread.start()
        return self.status()

    def _watch_loop(self) -> None:
        while not self._stop_event.wait(self._interval_sec):
            with self._lock:
                if not self._running:
                    break
            try:
                self.scan_once()
            except Exception as exc:
                with self._lock:
                    self._last_checked = _now_iso()
                    self._last_error = str(exc)

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        t: threading.Thread | None
        with self._lock:
            self._running = False
            t = self._thread
            self._thread = None
        if t and t.is_alive():
            t.join(timeout=2.0)
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "folder_path": self._folder_path,
                "interval_sec": self._interval_sec,
                "total_scanned": self._total_scanned,
                "total_alerts": self._total_alerts,
                "last_checked": self._last_checked,
                "last_error": self._last_error,
                "recent_items": list(self._recent_items),
            }


imap_monitor = LiveImapMonitor()
folder_watcher = LocalFolderWatcher()
