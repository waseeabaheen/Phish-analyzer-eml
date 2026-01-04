# Phishing Triage Report

## Message Summary
- **Subject:** Action Required: Verify your account
- **From:** it-support@examp1e.com

## Auth Results
- **SPF:** fail
- **DKIM:** fail
- **DMARC:** fail

## Analyst Notes
- SPF indicates potential sender spoofing.
- DKIM failed: message integrity/domain alignment may be compromised.
- DMARC failed: message may be spoofed or misaligned.
- URL contains 'login' keyword (common phishing indicator).
