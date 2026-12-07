"""Configurable brand watchlist, Punycode/IDN homograph, and Levenshtein typosquatting engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class WatchlistBrand:
    id: str
    name: str
    region: str  # "AZ" or "GLOBAL"
    canonical_domains: tuple[str, ...]
    aliases: tuple[str, ...]


WATCHLIST_BRANDS: tuple[WatchlistBrand, ...] = (
    # Azerbaijani Institutions & Ecosystem
    WatchlistBrand(
        id="kapital_bank",
        name="Kapital Bank / Birbank",
        region="AZ",
        canonical_domains=("kapitalbank.az", "birbank.az"),
        aliases=("kapital bank", "kapitalbank", "birbank", "kapital"),
    ),
    WatchlistBrand(
        id="abb",
        name="ABB (International Bank of Azerbaijan)",
        region="AZ",
        canonical_domains=("abb-bank.az", "ibar.az"),
        aliases=("abb bank", "abb-bank", "ibar", "azerbaycan beynelxalq banki"),
    ),
    WatchlistBrand(
        id="pasha_bank",
        name="PASHA Bank",
        region="AZ",
        canonical_domains=("pashabank.az",),
        aliases=("pasha bank", "pashabank", "pasa bank"),
    ),
    WatchlistBrand(
        id="leobank",
        name="Leobank",
        region="AZ",
        canonical_domains=("leobank.az",),
        aliases=("leobank", "leo bank"),
    ),
    WatchlistBrand(
        id="egov_az",
        name="e-Gov Azerbaijan / myGov",
        region="AZ",
        canonical_domains=("e-gov.az", "mygov.az", "digital.login.gov.az", "gov.az"),
        aliases=("e-gov", "egov", "mygov", "digital login", "asan login"),
    ),
    WatchlistBrand(
        id="asan_imza",
        name="ASAN Imza / ASAN Xidmət",
        region="AZ",
        canonical_domains=("asanimza.az", "asan.gov.az"),
        aliases=("asan imza", "asanimza", "asan xidmet", "asan"),
    ),
    WatchlistBrand(
        id="dgk_customs",
        name="State Customs Committee (DGK)",
        region="AZ",
        canonical_domains=("customs.gov.az", "dgk.gov.az", "smartcustoms.gov.az"),
        aliases=("dgk", "smartcustoms", "gomruk", "dovlet gomruk", "customs.gov.az", "таможня"),
    ),
    WatchlistBrand(
        id="azerpoct",
        name="Azərpoçt",
        region="AZ",
        canonical_domains=("azerpost.az",),
        aliases=("azerpoct", "azerpost", "azerpocht", "азерпочт"),
    ),
    WatchlistBrand(
        id="azercell",
        name="Azercell",
        region="AZ",
        canonical_domains=("azercell.com",),
        aliases=("azercell",),
    ),
    WatchlistBrand(
        id="bakcell",
        name="Bakcell",
        region="AZ",
        canonical_domains=("bakcell.com",),
        aliases=("bakcell",),
    ),
    WatchlistBrand(
        id="nar",
        name="Nar Mobile",
        region="AZ",
        canonical_domains=("nar.az",),
        aliases=("nar mobile", "nar.az"),
    ),
    WatchlistBrand(
        id="taxes_az",
        name="State Tax Service (Taxes.gov.az)",
        region="AZ",
        canonical_domains=("taxes.gov.az", "e-taxes.gov.az"),
        aliases=("taxes.gov.az", "vergi", "dovlet vergi xidmeti"),
    ),
    WatchlistBrand(
        id="bolt",
        name="Bolt",
        region="AZ",
        canonical_domains=("bolt.eu",),
        aliases=("bolt", "bolt courier", "bolt food"),
    ),
    WatchlistBrand(
        id="wolt",
        name="Wolt",
        region="AZ",
        canonical_domains=("wolt.com",),
        aliases=("wolt", "wolt courier"),
    ),
    # Global Brands
    WatchlistBrand(
        id="microsoft",
        name="Microsoft",
        region="GLOBAL",
        canonical_domains=("microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com"),
        aliases=("microsoft", "microsoftonline", "office 365", "office365", "outlook", "onedrive", "sharepoint"),
    ),
    WatchlistBrand(
        id="google",
        name="Google",
        region="GLOBAL",
        canonical_domains=("google.com", "gmail.com", "accounts.google.com"),
        aliases=("google", "gmail", "google workspace"),
    ),
    WatchlistBrand(
        id="paypal",
        name="PayPal",
        region="GLOBAL",
        canonical_domains=("paypal.com",),
        aliases=("paypal",),
    ),
    WatchlistBrand(
        id="apple",
        name="Apple",
        region="GLOBAL",
        canonical_domains=("apple.com", "icloud.com"),
        aliases=("apple", "icloud", "apple id"),
    ),
    WatchlistBrand(
        id="meta",
        name="Meta / WhatsApp",
        region="GLOBAL",
        canonical_domains=("meta.com", "facebook.com", "instagram.com", "whatsapp.com"),
        aliases=("meta", "facebook", "instagram", "whatsapp"),
    ),
    WatchlistBrand(
        id="telegram",
        name="Telegram",
        region="GLOBAL",
        canonical_domains=("telegram.org", "t.me"),
        aliases=("telegram", "telegram security"),
    ),
    WatchlistBrand(
        id="dhl",
        name="DHL",
        region="GLOBAL",
        canonical_domains=("dhl.com", "dhl.de"),
        aliases=("dhl", "dhl express"),
    ),
    WatchlistBrand(
        id="amazon",
        name="Amazon",
        region="GLOBAL",
        canonical_domains=("amazon.com", "aws.amazon.com"),
        aliases=("amazon", "aws"),
    ),
    WatchlistBrand(
        id="github",
        name="GitHub",
        region="GLOBAL",
        canonical_domains=("github.com", "github.io"),
        aliases=("github",),
    ),
)

# Map Cyrillic, Greek, Azerbaijani diacritics, and digit/leet homoglyphs to canonical ASCII
CONFUSABLE_MAP: dict[str, str] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0455": "s",  # ѕ
    "\u04bb": "h",  # һ
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u0442": "t",  # т
    "\u0432": "b",  # в
    "\u043d": "h",  # н
    "\u04cf": "l",  # ӏ
    # Cyrillic uppercase
    "\u0410": "a",
    "\u0412": "b",
    "\u0415": "e",
    "\u041a": "k",
    "\u041c": "m",
    "\u041d": "h",
    "\u041e": "o",
    "\u0420": "p",
    "\u0421": "c",
    "\u0422": "t",
    "\u0425": "x",
    "\u0406": "i",
    # Greek lowercase
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c5": "u",
    "\u03ba": "k",
    "\u03bd": "v",
    # Azerbaijani / Turkish letters
    "\u0259": "e",  # ə
    "\u018f": "e",  # Ə
    "\u0131": "i",  # ı
    "\u0130": "i",  # İ
    "\u015f": "s",  # ş
    "\u015e": "s",  # Ş
    "\u011f": "g",  # ğ
    "\u011e": "g",  # Ğ
    "\u00e7": "c",  # ç
    "\u00c7": "c",  # Ç
    "\u00f6": "o",  # ö
    "\u00d6": "o",  # Ö
    "\u00fc": "u",  # ü
    "\u00dc": "u",  # Ü
}

MULTI_PART_SUFFIXES = {
    "gov.az", "edu.az", "org.az", "com.az", "net.az",
    "co.uk", "org.uk", "ac.uk", "com.tr", "org.tr", "gov.tr",
    "com.au", "co.jp",
}


def levenshtein_distance(a: str, b: str) -> int:
    """Compute iterative Wagner-Fischer Levenshtein edit distance."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    previous_row = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        current_row = [i + 1]
        for j, cb in enumerate(b):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (ca != cb)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def normalize_confusables(text: str) -> str:
    """Replace Cyrillic/Greek/AZ-diacritic/digit confusables with ASCII equivalents."""
    lowered = text.lower()
    out = [CONFUSABLE_MAP.get(ch, ch) for ch in lowered]
    normalized = "".join(out)
    return normalized.replace("rn", "m").replace("vv", "w")


def has_non_ascii(text: str) -> bool:
    return any(ord(ch) > 127 for ch in text)


def decode_punycode(domain: str) -> tuple[str, bool]:
    """Decode xn-- punycode labels if present. Returns (decoded_domain, is_punycode)."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return "", False
    labels = clean.split(".")
    is_puny = any(lbl.startswith("xn--") for lbl in labels)
    decoded_labels: list[str] = []
    for lbl in labels:
        if lbl.startswith("xn--"):
            try:
                decoded_labels.append(lbl.encode("ascii").decode("idna"))
            except Exception:
                decoded_labels.append(lbl)
        else:
            decoded_labels.append(lbl)
    return ".".join(decoded_labels), is_puny


def extract_registrable_domain(host: str) -> str:
    """Extract approximate eTLD+1 registrable domain from a hostname."""
    clean = (host or "").strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return clean
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_canonical_domain_match(host: str, canonical: str) -> bool:
    h = host.lower().rstrip(".")
    c = canonical.lower().rstrip(".")
    return h == c or h.endswith("." + c)


def check_brand_impersonation(domain: str, display_name: str = "") -> dict[str, Any]:
    """Evaluate a domain (and optional display name) against the watched brand list."""
    raw_host = (domain or "").strip().lower().rstrip(".")
    decoded_host, is_punycode = decode_punycode(raw_host)
    non_ascii_host = has_non_ascii(decoded_host) or has_non_ascii(raw_host)
    reg_domain = extract_registrable_domain(decoded_host)
    reg_label = reg_domain.split(".")[0] if reg_domain else ""
    norm_host = normalize_confusables(decoded_host)
    norm_reg_domain = extract_registrable_domain(norm_host)
    norm_reg_label = norm_reg_domain.split(".")[0] if norm_reg_domain else ""

    matches: list[dict[str, Any]] = []
    is_legitimate_brand = False
    matched_brand_name = None

    for brand in WATCHLIST_BRANDS:
        for canon in brand.canonical_domains:
            if is_canonical_domain_match(raw_host, canon):
                is_legitimate_brand = True
                matched_brand_name = brand.name
                break
        if is_legitimate_brand:
            break

    if not is_legitimate_brand and raw_host:
        for brand in WATCHLIST_BRANDS:
            for canon in brand.canonical_domains:
                canon_label = canon.split(".")[0]

                if (is_punycode or non_ascii_host or norm_reg_domain != reg_domain) and (
                    norm_reg_domain == canon or norm_reg_label == canon_label
                ):
                    matches.append({
                        "type": "HOMOGRAPH_IMPERSONATION",
                        "brand_id": brand.id,
                        "brand_name": brand.name,
                        "region": brand.region,
                        "canonical_domain": canon,
                        "observed_domain": raw_host,
                        "decoded_domain": decoded_host,
                        "distance": 0,
                        "severity": "CRITICAL",
                        "detail": (
                            f"IDN/confusable homograph impersonating {brand.name} "
                            f"({raw_host} -> {decoded_host} mimics {canon})."
                        ),
                    })
                    break

                host_parts = decoded_host.split(".")
                reg_parts_count = len(reg_domain.split("."))
                subdomain_prefix = ".".join(host_parts[:-reg_parts_count]) if len(host_parts) > reg_parts_count else ""
                compact_brand = canon_label.replace("-", "")
                compact_norm_label = norm_reg_label.replace("-", "")

                if canon in subdomain_prefix or (len(canon_label) >= 4 and (canon_label in subdomain_prefix or compact_brand in subdomain_prefix.replace("-", ""))):
                    matches.append({
                        "type": "BRAND_IN_SUBDOMAIN",
                        "brand_id": brand.id,
                        "brand_name": brand.name,
                        "region": brand.region,
                        "canonical_domain": canon,
                        "observed_domain": raw_host,
                        "decoded_domain": decoded_host,
                        "distance": 0,
                        "severity": "CRITICAL",
                        "detail": (
                            f"Watched brand '{brand.name}' appears in subdomain of unrelated "
                            f"registrable domain '{reg_domain}'."
                        ),
                    })
                    break

                if len(canon_label) >= 4 and (
                    (canon_label in norm_reg_label and norm_reg_domain != canon)
                    or (compact_brand in compact_norm_label and norm_reg_domain != canon)
                ):
                    matches.append({
                        "type": "BRAND_COMPOUND_DOMAIN",
                        "brand_id": brand.id,
                        "brand_name": brand.name,
                        "region": brand.region,
                        "canonical_domain": canon,
                        "observed_domain": raw_host,
                        "decoded_domain": decoded_host,
                        "distance": levenshtein_distance(norm_reg_label, canon_label),
                        "severity": "HIGH",
                        "detail": (
                            f"Domain '{reg_domain}' embeds brand token '{canon_label}' "
                            f"outside official {brand.name} infrastructure ({canon})."
                        ),
                    })
                    break

                dist_domain = levenshtein_distance(norm_reg_domain, canon)
                dist_label = levenshtein_distance(norm_reg_label, canon_label)
                max_label_dist = 1 if len(canon_label) <= 5 else 2
                if (1 <= dist_domain <= 2) or (len(canon_label) >= 4 and 1 <= dist_label <= max_label_dist):
                    matches.append({
                        "type": "TYPOSQUATTING",
                        "brand_id": brand.id,
                        "brand_name": brand.name,
                        "region": brand.region,
                        "canonical_domain": canon,
                        "observed_domain": raw_host,
                        "decoded_domain": decoded_host,
                        "distance": min(dist_domain, dist_label),
                        "severity": "HIGH" if min(dist_domain, dist_label) == 1 else "MEDIUM",
                        "detail": (
                            f"Typosquatting similarity to {brand.name} ({canon}): "
                            f"'{reg_domain}' has edit distance {min(dist_domain, dist_label)}."
                        ),
                    })
                    break

    if display_name:
        dn_norm = normalize_confusables(re.sub(r"[^a-zA-Z0-9\s\-\.\u0080-\uffff]", " ", display_name)).strip()
        for brand in WATCHLIST_BRANDS:
            alias_hit = any(alias in dn_norm for alias in brand.aliases if len(alias) >= 4)
            if alias_hit:
                authorized = any(is_canonical_domain_match(raw_host, c) for c in brand.canonical_domains)
                if not authorized:
                    matches.append({
                        "type": "DISPLAY_NAME_SPOOFING",
                        "brand_id": brand.id,
                        "brand_name": brand.name,
                        "region": brand.region,
                        "canonical_domain": brand.canonical_domains[0],
                        "observed_domain": raw_host,
                        "decoded_domain": decoded_host,
                        "distance": 0,
                        "severity": "CRITICAL",
                        "detail": (
                            f"Display name references '{brand.name}' ('{display_name}') "
                            f"but sender domain '{raw_host}' does not belong to {brand.canonical_domains}."
                        ),
                    })
                break

    return {
        "domain": raw_host,
        "decoded_domain": decoded_host,
        "registrable_domain": reg_domain,
        "is_punycode": is_punycode,
        "has_non_ascii": non_ascii_host,
        "is_legitimate_brand": is_legitimate_brand,
        "matched_brand_name": matched_brand_name,
        "matches": matches,
    }


def get_watchlist_summary() -> list[dict[str, Any]]:
    return [
        {
            "id": b.id,
            "name": b.name,
            "region": b.region,
            "canonical_domains": list(b.canonical_domains),
            "aliases": list(b.aliases),
        }
        for b in WATCHLIST_BRANDS
    ]
