"""LureLens by CaspCore — Local Command-Line Interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from attachment_triage import analyze_attachment  # noqa: E402
from database import list_scans, get_scan  # noqa: E402
from email_forensics import analyze_email  # noqa: E402
from intelligence import export_iocs_bundle  # noqa: E402
from social_eng_engine import analyze_pretext  # noqa: E402
from url_analyzer import analyze_url  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="lurelens-cli",
        description="LureLens by CaspCore local offline social engineering & phishing CLI.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_email = sub.add_parser("analyze-email", help="Analyze an .eml file")
    p_email.add_argument("path", help="Path to .eml file")

    p_text = sub.add_parser("analyze-text", help="Analyze suspicious text (AZ/RU/EN)")
    p_text.add_argument("text", help="Message text to analyze")
    p_text.add_argument("--channel", default="sms", help="Channel: email, sms, whatsapp, telegram")

    p_url = sub.add_parser("analyze-url", help="Deconstruct a URL statically")
    p_url.add_argument("url", help="URL to inspect")
    p_url.add_argument("--live", action="store_true", help="Enable SSRF-guarded live DNS/TLS check")

    p_file = sub.add_parser("analyze-file", help="Inspect an attachment statically")
    p_file.add_argument("path", help="Path to file")

    p_ioc = sub.add_parser("export-iocs", help="Export IOCs from stored cases")
    p_ioc.add_argument("--format", choices=["stix2", "csv", "json", "blocklist"], default="stix2")

    args = parser.parse_args()

    if args.cmd == "analyze-email":
        raw = Path(args.path).read_bytes()
        res = analyze_email(raw_bytes=raw)
        print(json.dumps(res["layers"], indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "analyze-text":
        res = analyze_pretext(args.text, channel=args.channel)
        print(json.dumps(res["layers"], indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "analyze-url":
        res = analyze_url(args.url, live_check=args.live)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "analyze-file":
        p = Path(args.path)
        res = analyze_attachment(p.name, p.read_bytes())
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "export-iocs":
        summaries = list_scans(limit=500)
        full = [get_scan(s["scan_id"]) for s in summaries if s.get("scan_id")]
        content, _, _ = export_iocs_bundle([x for x in full if x], fmt=args.format)
        print(content)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
