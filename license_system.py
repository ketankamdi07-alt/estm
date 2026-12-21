"""
license_system.py — ESTIMSTOR License & Activation System
===========================================================
HMAC-SHA256 based key generation & validation.
Keys are machine-bound on activation to prevent sharing.

Key format: ESTM-XXXX-XXXX-XXXX-XXXX
"""

import hmac
import hashlib
import json
import os
import platform
from datetime import datetime

# ── Secret key (assembled at runtime for basic obfuscation) ──
_K = [chr(c) for c in [51, 115, 84, 49, 109, 53, 116, 48, 82,
                         95, 80, 114, 48, 68, 95, 107, 51, 89, 50, 48]]
_SECRET = "".join(_K).encode()

# ── Activation file path ──
_APP_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")),
                        "ESTIMSTOR")
_ACTIVATION_FILE = os.path.join(_APP_DIR, ".activation")

# ── Base36 charset ──
_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _base36_encode(num):
    if num == 0:
        return "0"
    result = []
    while num:
        result.append(_CHARS[num % 36])
        num //= 36
    return "".join(reversed(result))


def _get_machine_id():
    """Generate a stable machine fingerprint from hardware/OS info."""
    raw = (f"{platform.node()}|{os.environ.get('USERNAME', '')}|"
           f"{platform.machine()}|{platform.system()}")
    return hashlib.sha256(raw.encode()).hexdigest()[:16].upper()


# ──────────────────────────────────────────────────────────────────────────────
# KEY GENERATION & VALIDATION
# ──────────────────────────────────────────────────────────────────────────────

def generate_key(serial_no):
    """Generate a valid license key for a given serial number.

    Returns: str in format ESTM-XXXX-XXXX-XXXX-XXXX
    """
    payload = _base36_encode(serial_no).upper().zfill(8)
    sig = hmac.new(_SECRET, payload.encode(), hashlib.sha256
                   ).hexdigest()[:8].upper()
    key_raw = payload + sig
    return f"ESTM-{key_raw[:4]}-{key_raw[4:8]}-{key_raw[8:12]}-{key_raw[12:16]}"


def validate_key(key):
    """Validate a license key. O(1) — no brute-force needed.

    Returns: True if the key is structurally valid.
    """
    key_clean = key.strip().replace("ESTM-", "").replace("-", "").upper()
    if len(key_clean) != 16:
        return False
    if not all(c in _CHARS for c in key_clean):
        return False
    payload = key_clean[:8]
    sig = key_clean[8:16]
    expected = hmac.new(_SECRET, payload.encode(), hashlib.sha256
                        ).hexdigest()[:8].upper()
    return hmac.compare_digest(sig, expected)


# ──────────────────────────────────────────────────────────────────────────────
# ACTIVATION (Machine-bound)
# ──────────────────────────────────────────────────────────────────────────────

def activate(key):
    """Activate the app with a license key. Binds to this machine.

    Returns: (bool success, str message)
    """
    if not validate_key(key):
        return False, "Invalid license key."

    machine_id = _get_machine_id()
    activation_data = {
        "key": key.strip().upper(),
        "machine_id": machine_id,
        "activated_at": datetime.now().isoformat(),
        "app": "ESTIMSTOR",
    }

    # Sign the activation data so it can't be tampered with
    data_str = json.dumps(activation_data, sort_keys=True)
    signature = hmac.new(_SECRET, data_str.encode(),
                         hashlib.sha256).hexdigest()

    os.makedirs(_APP_DIR, exist_ok=True)
    with open(_ACTIVATION_FILE, "w") as f:
        json.dump({"data": activation_data, "sig": signature}, f)

    return True, "Activation successful!"


def is_activated():
    """Check if the app is activated on this machine.

    Verifies: file exists, signature is valid, machine matches, key is valid.
    """
    if not os.path.exists(_ACTIVATION_FILE):
        return False

    try:
        with open(_ACTIVATION_FILE, "r") as f:
            stored = json.load(f)

        data = stored["data"]
        sig = stored["sig"]

        # Verify signature integrity
        data_str = json.dumps(data, sort_keys=True)
        expected = hmac.new(_SECRET, data_str.encode(),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False

        # Verify same machine
        if data["machine_id"] != _get_machine_id():
            return False

        # Verify key structure
        if not validate_key(data["key"]):
            return False

        return True
    except Exception:
        return False


def get_activation_info():
    """Return activation details dict, or None."""
    if not os.path.exists(_ACTIVATION_FILE):
        return None
    try:
        with open(_ACTIVATION_FILE, "r") as f:
            return json.load(f).get("data")
    except Exception:
        return None


def deactivate():
    """Remove activation data from this machine."""
    if os.path.exists(_ACTIVATION_FILE):
        os.remove(_ACTIVATION_FILE)
