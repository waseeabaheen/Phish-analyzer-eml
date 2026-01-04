def to_markdown(r: dict) -> str:
    urls = "\n".join([f"- {u}" for u in r.get("urls", [])]) or "- (none)"
    ips = "\n".join([f"- {i}" for i in r.get("received_ips", [])]) or "- (none)"
    notes = "\n".join([f"- {n}" for n in r.get("notes", [])]) or "- (none)"

    return f"""# Phishing Triage Report

## Message Summary
- **Subject:** {r.get('subject')}
- **From:** {r.get('from_addr')}
- **Reply-To:** {r.get('reply_to')}
- **Return-Path:** {r.get('return_path')}

## Auth Results
- **SPF:** {r.get('spf')}
- **DKIM:** {r.get('dkim')}
- **DMARC:** {r.get('dmarc')}

## Received IPs
{ips}

## Extracted URLs
{urls}

## Analyst Notes
{notes}
"""
