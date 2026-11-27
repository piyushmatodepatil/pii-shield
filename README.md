# PII Shield — Enterprise Client-Side PII Data Sanitization & Safety Guard

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fpiyushmatodepatil%2Fpii-shield)
[![Air-Gapped Verified](https://img.shields.io/badge/Security-100%25%20Client--Side-00F0FF?style=for-the-badge&logo=shield)](.)
[![Zero Server Upload](https://img.shields.io/badge/Privacy-Zero%20Data%20Exfiltration-00FF9D?style=for-the-badge&logo=lock)](.)
[![Luhn Checksum](https://img.shields.io/badge/Validation-Luhn%20Algorithm%20Verified-FF0055?style=for-the-badge&logo=credit-card)](.)

> **Defense-Grade PII Sanitization Engine with a Futuristic Cyber Security HUD Aesthetic.**  
> Completely standalone and air-gapped. Zero bytes of sensitive data ever leave your local browser environment.

---

## ⚡ Quick Start

1. Open `index.html` directly in any modern web browser (double-click `index.html` or open via Chrome, Edge, Brave, Firefox, or Safari).
2. No installation, npm setup, build step, or server configuration required.
3. Test immediately by clicking **"LOAD SAMPLE DATA"** on the top HUD console.

---

## 🛡️ Core Security Architecture & Features

### 1. 100% Client-Side & Zero-Exfiltration Guarantee
- **Air-Gapped Execution**: All regex matching, Luhn checksum calculations, and token transformations run strictly in local browser memory (V8 / JavaScript Engine).
- **Zero Network Traffic**: No external APIs, telemetry, trackers, or webhooks. Even UI audio feedback is synthesized in real-time via the Web Audio API without fetching external sound files.
- **Cryptographic Audit Certificate**: Computes local **SHA-256 integrity hashes** of raw vs. sanitized text via the browser's native `window.crypto.subtle` API.

### 2. High-Precision Pattern Detection & Smart Validation
- **Credit Cards + Luhn Algorithm**: Detects 13–19 digit cards (Visa, Mastercard, Amex, Discover, RuPay). Every potential match is validated using the **Modulo 10 Luhn algorithm**. Only numbers that pass Luhn are flagged and redacted; random 16-digit numeric sequences that fail Luhn are ignored and left intact.
- **Indian PAN (Permanent Account Number)**: Detects 10-character alphanumeric ITD format (`[A-Z]{5}[0-9]{4}[A-Z]{1}`) with entity categorization.
- **Indian Aadhaar UID**: Detects 12-digit UIDAI format (`[2-9]XXX XXXX XXXX`) with support for spaced, hyphenated, or continuous formats without zero or one prefixes.
- **Email Addresses**: RFC 5322 standard regex matching corporate, personal, and sub-domain emails.
- **Phone Numbers**: Indian mobile numbers (`+91`, 10-digit mobile starting with 6-9) and international formats (E.164, standard parentheses, spaces, and hyphens).
- **IPv4 Addresses**: Strict 4-octet bounds (`0.0.0.0` to `255.255.255.255`), preventing false positives on invalid IP strings.
- **Custom Blacklist / Keywords**: Add proprietary terms, employee names, or internal API tokens dynamically.

### 3. Three Interactive Redaction Modes
| Mode | Description | Example Output |
| :--- | :--- | :--- |
| **Full Mask** | Replaces detected PII with standardized category blocks | `[REDACTED_EMAIL]`, `[REDACTED_CC]`, `[REDACTED_PAN]` |
| **Partial Mask** | Preserves verification context while masking sensitive digits | `j***@domain.com`, `XXXX-XXXX-XXXX-9281`, `ABCXX1234X` |
| **Consistent Pseudonymization** | Deterministically maps recurring entities to identical unique tokens | `EMAIL_01`, `EMAIL_02`, `CARD_01`, `PAN_01` |

- **Pseudonym Cipher Key Export**: View and export the deterministic pseudonymization lookup dictionary as JSON for controlled de-pseudonymization workflows.

### 4. Side-by-Side Diff Console & Audit HUD
- **Real-Time HUD Counters**: Live counts for Total Sanitized, Valid Credit Cards, Indian PAN, Aadhaar, Emails, Phones, IPv4, and Luhn-Ignored Numbers.
- **Synchronized Scrolling**: Dual panels scroll in lockstep for side-by-side verification.
- **Line Numbers & Hover Tooltips**: Line-by-line inspection with glowing cybernetic badges indicating entity type and detection confidence.
- **1-Click Export**:
  - `Copy Sanitized Text` with animated clipboard notification.
  - `Download Sanitized File` (preserves `.txt` or `.csv`).
  - `Download Cryptographic Audit JSON` with SHA-256 hashes and timestamp.

---

## 🎨 Visual Design & Cybersecurity HUD Aesthetic

Inspired by glowing holographic heads-up displays:
- **Palette**: Deep Void Black-Blue (`#030712`, `#050B14`), Glowing Electric Cyan (`#00F0FF`), Neon Emerald (`#00FF9D`), and Crimson Alert (`#FF0055`).
- **Cybernetic Elements**: Ambient circuit-line grid, glowing cyan borders (`border-cyan-500/30`), scanline overlays, holographic HUD header featuring `cyber-security-bg.jpg`.
- **Typography**: Crisp monospace code fonts (`JetBrains Mono`, `Fira Code`) for diff panels paired with `Orbitron` futuristic telemetry headings.

---

## 📁 File Structure

```text
cyber security/
├── cyber-security-bg.jpg   # Cyber security holographic background & HUD asset
├── index.html              # Complete self-contained single-page application
└── README.md               # Documentation and technical specification
```
