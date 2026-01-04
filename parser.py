from dataclasses import dataclass, asdict
import mailparser
import re

@dataclass
class PhishResult:
    subject: str
    from_addr: str
    reply_to: str | None
    return_path: str | None
    received_ips: list[str]
    urls: list[str]
    spf: str | None
    dkim: str | None
    dmarc: str | None
    notes: list[str]

def _extract_ips(received_headers: list[str]) -> list[str]:
    ips = []
    for h in received_headers:
        ips.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", h))
    seen = set()
    out = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out

def _extract_urls(text: str) -> list[str]:
    url_re = r"https?://[^\s<>()]+"
    found = re.findall(url_re, text or "")
    seen = set()
    out = []
    for u in found:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out

def _auth_results(headers: dict) -> tuple[str|None, str|None, str|None]:
    ar = headers.get("Authentication-Results")
    if not ar:
        return None, None, None
    ar_text = " ".join(ar) if isinstance(ar, list) else str(ar)

    def pick(key: str):
        m = re.search(rf"{key}=(pass|fail|neutral|softfail|none|permerror|temperror)", ar_text, re.IGNORECASE)
        return m.group(1).lower() if m else None

    return pick("spf"), pick("dkim"), pick("dmarc")

def analyze_eml(path: str) -> dict:
    m = mailparser.parse_from_file(path)
    headers = m.headers or {}

    received = headers.get("Received", [])
    received_list = received if isinstance(received, list) else [received]

    body = (m.body or "")
    if m.text_plain:
        body += "\n" + m.text_plain[0]

    urls = _extract_urls(body)
    spf, dkim, dmarc = _auth_results(headers)

    notes = []
    if spf in ("fail", "softfail"):
        notes.append("SPF indicates potential sender spoofing.")
    if dkim == "fail":
        notes.append("DKIM failed: message integrity/domain alignment may be compromised.")
    if dmarc == "fail":
        notes.append("DMARC failed: message may be spoofed or misaligned.")
    if any("login" in u.lower() for u in urls):
        notes.append("URL contains 'login' keyword (common phishing indicator).")

    result = PhishResult(
        subject=m.subject or "",
        from_addr=m.from_[0][1] if m.from_ else "",
        reply_to=headers.get("Reply-To"),
        return_path=headers.get("Return-Path"),
        received_ips=_extract_ips(received_list),
        urls=urls,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        notes=notes
    )
    return asdict(result)
