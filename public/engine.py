import re
import math
import hashlib
import json

VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
]

VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
]

PAN_HOLDER_TYPES = {
    'P': 'Individual',
    'C': 'Company',
    'H': 'Hindu Undivided Family (HUF)',
    'F': 'Firm / Limited Liability Partnership',
    'A': 'Association of Persons (AOP)',
    'T': 'Trust',
    'B': 'Body of Individuals (BOI)',
    'L': 'Local Authority',
    'J': 'Artificial Juridical Person',
    'G': 'Government Agency'
}

def validate_luhn(card_str):
    clean = re.sub(r'\D', '', card_str)
    if len(clean) < 13 or len(clean) > 19:
        return False
    total = 0
    alternate = False
    for digit_char in reversed(clean):
        digit = int(digit_char)
        if alternate:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        alternate = not alternate
    return total % 10 == 0

def validate_verhoeff(num_str):
    clean = re.sub(r'\D', '', num_str)
    if not clean:
        return False
    c = 0
    for i, ch in enumerate(reversed(clean)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][int(ch)]]
    return c == 0

def validate_aadhaar(aadhaar_str):
    clean = re.sub(r'\D', '', aadhaar_str)
    if len(clean) != 12:
        return False
    if clean[0] in ('0', '1'):
        return False
    return True

def validate_pan(pan_str):
    clean = pan_str.strip().upper()
    if not re.match(r'^[A-Z]{5}[0-9]{4}[A-Z]$', clean):
        return False, None
    holder_code = clean[3]
    holder_desc = PAN_HOLDER_TYPES.get(holder_code, 'Unknown Entity')
    return True, holder_desc

def validate_ipv4(ip_str):
    parts = ip_str.split('.')
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or (len(p) > 1 and p[0] == '0'):
            return False
        val = int(p)
        if val < 0 or val > 255:
            return False
    return True

def calculate_shannon_entropy(data):
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    frequencies = {}
    for char in data:
        frequencies[char] = frequencies.get(char, 0) + 1
    for count in frequencies.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

def detect_pii_and_risks(text, settings=None, whitelist=None):
    if settings is None:
        settings = {}
    if whitelist is None:
        whitelist = set()

    claimed_intervals = []
    entities = []
    ignored_false_positives = []

    def overlaps(s, e):
        for inv_s, inv_e in claimed_intervals:
            if not (e <= inv_s or s >= inv_e):
                return True
        return False

    def claim(s, e, ent_type, val, severity, details=None):
        if val in whitelist:
            return
        claimed_intervals.append((s, e))
        entities.append({
            'start': s,
            'end': e,
            'type': ent_type,
            'text': val,
            'severity': severity,
            'details': details or {}
        })

    if settings.get('passwords', True):
        pwd_regex = r'(?i)\b(?:password|passwd|pwd|passcode|secret|api_token|auth_token)\s*[:=]\s*([^\s,;\'"]+)'
        for m in re.finditer(pwd_regex, text):
            token_val = m.group(1).strip()
            if len(token_val) >= 4 and not overlaps(m.start(1), m.end(1)):
                claim(m.start(1), m.end(1), 'PASSWORD', token_val, 'high', {
                    'description': 'Exposed password or plain credential',
                    'advice': 'Contains an exposed password — avoid transmitting plain credentials over unencrypted channels.'
                })

    if settings.get('high_entropy_keys', True):
        for m in re.finditer(r'\b(?:sk-[a-zA-Z0-9_\-]{20,}|ghp_[a-zA-Z0-9]{36}|AKIA[0-9A-Z]{16}|Bearer\s+[a-zA-Z0-9_\-\.]{25,})\b', text):
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'SECRET_KEY', m.group(0), 'high', {
                    'description': 'High-entropy API key or authentication token',
                    'advice': 'Contains an active API key or bearer token — rotate this credential immediately if shared.'
                })

        for m in re.finditer(r'\b[a-zA-Z0-9_\-\.]{24,}\b', text):
            candidate = m.group(0)
            if not overlaps(m.start(), m.end()) and not candidate.startswith(('http', 'www')):
                entropy = calculate_shannon_entropy(candidate)
                if entropy >= 3.8 and any(c.isdigit() for c in candidate) and any(c.isalpha() for c in candidate):
                    claim(m.start(), m.end(), 'SECRET_KEY', candidate, 'high', {
                        'description': f'High-entropy token (entropy: {entropy:.2f} bits)',
                        'advice': 'Contains a high-entropy secret token.'
                    })

    if settings.get('otps', True):
        otp_regex = r'(?i)(?:otp|one[\s\-]time[\s\-]password|verification[\s\-]code|security[\s\-]code|pin|cvv|auth[\s\-]code|passcode)\b[^\n\r\d]{0,24}\b(\d{4,8})\b|\b(\d{4,8})\b[^\n\r\d]{0,24}\b(?:is\s+your\s+otp|is\s+your\s+verification\s+code|is\s+your\s+pin)\b'
        for m in re.finditer(otp_regex, text):
            val = m.group(1) or m.group(2)
            match_start = m.start(1) if m.group(1) else m.start(2)
            match_end = m.end(1) if m.group(1) else m.end(2)
            if val and not overlaps(match_start, match_end):
                claim(match_start, match_end, 'OTP', val, 'high', {
                    'description': f'{len(val)}-digit OTP / PIN',
                    'advice': 'Contains a one-time verification code (OTP) — banks and services never ask for OTPs in chat.'
                })

    if settings.get('credit_cards', True):
        cc_regex = r'\b(?:\d[ -]*?){13,19}\b'
        for m in re.finditer(cc_regex, text):
            raw_match = m.group(0)
            digits = re.sub(r'\D', '', raw_match)
            if 13 <= len(digits) <= 19:
                if validate_luhn(raw_match):
                    if not overlaps(m.start(), m.end()):
                        card_brand = 'Card'
                        if digits.startswith('4'):
                            card_brand = 'Visa'
                        elif digits.startswith(('51', '52', '53', '54', '55')) or (2221 <= int(digits[:4]) <= 2720):
                            card_brand = 'Mastercard'
                        elif digits.startswith(('34', '37')):
                            card_brand = 'American Express'
                        elif digits.startswith(('60', '6521', '6522')):
                            card_brand = 'RuPay'
                        claim(m.start(), m.end(), 'CREDIT_CARD', raw_match, 'high', {
                            'description': f'{card_brand} (Luhn verified)',
                            'advice': 'Contains a verified payment card number — credit card details must not be transmitted in plain text.'
                        })
                else:
                    ignored_false_positives.append({
                        'text': raw_match,
                        'reason': 'Failed Luhn checksum (safe non-card sequence)',
                        'type': 'CREDIT_CARD_TRAP'
                    })
                    claimed_intervals.append((m.start(), m.end()))

    if settings.get('aadhaar', True):
        aadhaar_regex = r'\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b'
        for m in re.finditer(aadhaar_regex, text):
            raw_match = m.group(0)
            if not overlaps(m.start(), m.end()):
                if validate_aadhaar(raw_match):
                    claim(m.start(), m.end(), 'AADHAAR', raw_match, 'high', {
                        'description': 'Indian Aadhaar UID (12-digit format)',
                        'advice': 'Contains an Indian Aadhaar number — masking or tokenization is recommended.'
                    })

    if settings.get('pan', True):
        pan_regex = r'\b[A-Z]{5}[0-9]{4}[A-Z]\b'
        for m in re.finditer(pan_regex, text, re.IGNORECASE):
            raw_match = m.group(0)
            if not overlaps(m.start(), m.end()):
                is_valid, holder_desc = validate_pan(raw_match)
                if is_valid:
                    claim(m.start(), m.end(), 'PAN', raw_match, 'high', {
                        'description': f'Indian PAN ({holder_desc})',
                        'advice': f'Contains an Indian Income Tax PAN registered to an {holder_desc}.'
                    })

    if settings.get('financial', True):
        upi_regex = r'\b[a-zA-Z0-9.\-_]{2,64}@(okaxis|okhdfcbank|okicici|oksbi|upi|paytm|ybl|apl|axl|ibl|barodampay|federal|kotak|postbank)\b'
        for m in re.finditer(upi_regex, text, re.IGNORECASE):
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'UPI_ID', m.group(0), 'medium', {
                    'description': 'Indian UPI Virtual Payment Address',
                    'advice': 'Contains a UPI payment address — verify recipient details before sending funds.'
                })

        ifsc_regex = r'\b[A-Z]{4}0[A-Z0-9]{6}\b'
        for m in re.finditer(ifsc_regex, text):
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'IFSC', m.group(0), 'medium', {
                    'description': 'Indian Financial System Code (IFSC)',
                    'advice': 'Contains an Indian banking IFSC branch identifier.'
                })

    if settings.get('suspicious_links', True):
        shortened_regex = r'\b(?:https?:\/\/)?(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|cutt\.ly|rb\.gy)\/[a-zA-Z0-9_\-]+\b'
        for m in re.finditer(shortened_regex, text, re.IGNORECASE):
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'SUSPICIOUS_LINK', m.group(0), 'medium', {
                    'description': 'Shortened URL (masked destination)',
                    'advice': 'Contains a shortened link — shortened URLs can conceal phishing or malicious destinations.'
                })

        raw_ip_url_regex = r'\bhttps?:\/\/(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?(?:\/[^\s]*)?\b'
        for m in re.finditer(raw_ip_url_regex, text, re.IGNORECASE):
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'SUSPICIOUS_LINK', m.group(0), 'medium', {
                    'description': 'Direct IP address URL',
                    'advice': 'Contains a link pointing directly to a numeric IP address.'
                })

        insecure_login_regex = r'\bhttp:\/\/[^\s]*?(?:login|signin|account|auth|password)[^\s]*\b'
        for m in re.finditer(insecure_login_regex, text, re.IGNORECASE):
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'SUSPICIOUS_LINK', m.group(0), 'high', {
                    'description': 'Insecure HTTP authentication link',
                    'advice': 'Contains an unencrypted HTTP link leading to an authentication portal.'
                })

    if settings.get('ipv4', True):
        ip_regex = r'\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\b'
        for m in re.finditer(ip_regex, text):
            raw_match = m.group(0)
            if not overlaps(m.start(), m.end()):
                if validate_ipv4(raw_match):
                    claim(m.start(), m.end(), 'IPV4', raw_match, 'medium', {
                        'description': 'IPv4 network node',
                        'advice': 'Contains an internal or public IPv4 network address.'
                    })

    if settings.get('emails', True):
        email_regex = r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'
        for m in re.finditer(email_regex, text):
            raw_match = m.group(0)
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'EMAIL', raw_match, 'medium', {
                    'description': 'Email address',
                    'advice': 'Contains a personal or corporate email address.'
                })

    if settings.get('phones', True):
        phone_regex = r'(?:\+91[ -]?|\b91[ -]?|\b0)?[6-9]\d{4}[ -]?\d{5}\b|\+(?:[1-9]\d{0,2})[ -]?(?:\(?\d{1,4}\)?[ -]?)\d{3,4}[ -]?\d{3,4}\b'
        for m in re.finditer(phone_regex, text):
            raw_match = m.group(0).strip()
            if not overlaps(m.start(), m.end()):
                claim(m.start(), m.end(), 'PHONE', raw_match, 'medium', {
                    'description': 'Telephone number',
                    'advice': 'Contains an Indian or international phone number.'
                })

    custom_words = settings.get('custom_words', [])
    for word in custom_words:
        if word and word.strip():
            escaped = re.escape(word.strip())
            for m in re.finditer(r'\b' + escaped + r'\b', text, re.IGNORECASE):
                if not overlaps(m.start(), m.end()):
                    claim(m.start(), m.end(), 'CUSTOM', m.group(0), 'medium', {
                        'description': 'Custom sensitive rule match',
                        'advice': 'Matches user-configured sensitive keyword rule.'
                    })

    entities.sort(key=lambda x: x['start'])
    return entities, ignored_false_positives

def calculate_safety_verdict(entities):
    if not entities:
        return {
            'verdict': 'safe',
            'label': 'Safe to Send',
            'color': 'emerald',
            'summary': 'No confidential PII, exposed credentials, OTPs, or suspicious links were detected. Your message is safe to share.',
            'risk_score': 0,
            'advisories': []
        }

    high_count = sum(1 for e in entities if e['severity'] == 'high')
    medium_count = sum(1 for e in entities if e['severity'] == 'medium')

    risk_score = min(100, (high_count * 30) + (medium_count * 12))

    advisories = []
    seen_types = set()
    for e in entities:
        t = e['type']
        if t not in seen_types:
            seen_types.add(t)
            advice_text = e.get('details', {}).get('advice')
            if advice_text:
                advisories.append({
                    'type': t,
                    'severity': e['severity'],
                    'message': advice_text
                })

    if high_count > 0:
        verdict = 'unsafe'
        label = 'Unsafe to Send'
        color = 'rose'
        summary = f'Critical security risks detected ({high_count} high-severity items). Avoid sharing until sanitized.'
    else:
        verdict = 'review'
        label = 'Review Recommended'
        color = 'amber'
        summary = f'Contains {len(entities)} sensitive items. Review highlighted details before transmitting.'

    return {
        'verdict': verdict,
        'label': label,
        'color': color,
        'summary': summary,
        'risk_score': risk_score,
        'advisories': advisories
    }

def transform_token(entity, mode, pseudonym_map, category_counters):
    ent_type = entity['type']
    val = entity['text']

    if mode == 'full':
        return f'[REDACTED_{ent_type}]'

    if mode == 'partial':
        if ent_type == 'EMAIL':
            parts = val.split('@')
            if len(parts) == 2:
                user, dom = parts
                visible = user[0] if user else ''
                return f'{visible}***@{dom}'
            return '[PARTIAL_EMAIL]'
        elif ent_type in ('CREDIT_CARD', 'AADHAAR'):
            digits = re.sub(r'\D', '', val)
            last4 = digits[-4:] if len(digits) >= 4 else 'XXXX'
            return f'XXXX-XXXX-XXXX-{last4}' if ent_type == 'CREDIT_CARD' else f'XXXX-XXXX-{last4}'
        elif ent_type == 'PAN':
            clean = val.strip().upper()
            if len(clean) == 10:
                return f'{clean[:3]}XX{clean[5:9]}{clean[9]}'
            return 'ABCXXXXXX'
        elif ent_type == 'PHONE':
            digits = re.sub(r'\D', '', val)
            last4 = digits[-4:] if len(digits) >= 4 else 'XXXX'
            prefix = '+91-XXXXX-' if '+91' in val else 'XXXXXX'
            return f'{prefix}{last4}'
        elif ent_type == 'IPV4':
            parts = val.split('.')
            if len(parts) == 4:
                return f'{parts[0]}.{parts[1]}.X.X'
            return 'XXX.XXX.X.X'
        elif ent_type in ('PASSWORD', 'SECRET_KEY'):
            return '[PROTECTED_CREDENTIAL]'
        elif ent_type == 'OTP':
            return '[VERIFICATION_CODE_PROTECTED]'
        elif ent_type == 'UPI_ID':
            parts = val.split('@')
            if len(parts) == 2:
                return f'{parts[0][:2]}***@{parts[1]}'
            return '[PROTECTED_UPI]'
        elif ent_type == 'SUSPICIOUS_LINK':
            return '[LINK_REDACTED_FOR_SAFETY]'
        else:
            if len(val) <= 2:
                return '**'
            return val[0] + ('*' * (len(val) - 2)) + val[-1]

    if mode == 'pseudo':
        key = f'{ent_type}::{val.strip().lower()}'
        if key not in pseudonym_map:
            category_counters[ent_type] = category_counters.get(ent_type, 0) + 1
            idx_str = str(category_counters[ent_type]).zfill(2)
            prefix_map = {
                'EMAIL': 'EMAIL',
                'PHONE': 'PHONE',
                'IPV4': 'IP',
                'PAN': 'PAN',
                'AADHAAR': 'AADHAAR',
                'CREDIT_CARD': 'CARD',
                'PASSWORD': 'CREDENTIAL',
                'SECRET_KEY': 'TOKEN',
                'OTP': 'OTP',
                'UPI_ID': 'UPI',
                'IFSC': 'IFSC',
                'SUSPICIOUS_LINK': 'LINK',
                'CUSTOM': 'CUSTOM'
            }
            prefix = prefix_map.get(ent_type, 'ENTITY')
            token = f'{prefix}_{idx_str}'
            pseudonym_map[key] = {
                'token': token,
                'category': ent_type,
                'raw': val,
                'count': 1
            }
        else:
            pseudonym_map[key]['count'] += 1
        return pseudonym_map[key]['token']

    return '[REDACTED]'

def sanitize_document(text, mode='full', settings=None, whitelist=None):
    if not text:
        return {
            'original_text': '',
            'sanitized_text': '',
            'entities': [],
            'ignored_false_positives': [],
            'safety_verdict': calculate_safety_verdict([]),
            'pseudonym_map': {},
            'raw_sha256': hashlib.sha256(b'').hexdigest(),
            'sanitized_sha256': hashlib.sha256(b'').hexdigest()
        }

    entities, ignored_fp = detect_pii_and_risks(text, settings, whitelist)

    pseudonym_map = {}
    category_counters = {}

    sanitized_parts = []
    last_idx = 0

    for ent in entities:
        sanitized_parts.append(text[last_idx:ent['start']])
        token = transform_token(ent, mode, pseudonym_map, category_counters)
        sanitized_parts.append(token)
        ent['replacement'] = token
        last_idx = ent['end']

    sanitized_parts.append(text[last_idx:])
    sanitized_text = ''.join(sanitized_parts)

    safety = calculate_safety_verdict(entities)

    raw_hash = hashlib.sha256(text.encode('utf-8')).hexdigest()
    sanitized_hash = hashlib.sha256(sanitized_text.encode('utf-8')).hexdigest()

    return {
        'original_text': text,
        'sanitized_text': sanitized_text,
        'entities': entities,
        'ignored_false_positives': ignored_fp,
        'safety_verdict': safety,
        'pseudonym_map': pseudonym_map,
        'raw_sha256': raw_hash,
        'sanitized_sha256': sanitized_hash
    }

def run_engine_json(input_json_str):
    try:
        data = json.loads(input_json_str)
        text = data.get('text', '')
        mode = data.get('mode', 'full')
        settings = data.get('settings', {})
        whitelist = set(data.get('whitelist', []))
        result = sanitize_document(text, mode, settings, whitelist)
        return json.dumps(result)
    except Exception as exc:
        return json.dumps({'error': str(exc)})
