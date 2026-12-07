"""Reproducible generator for the labelled multi-format PII evaluation dataset."""

import base64
import json
import random
import urllib.parse
from pathlib import Path

from aegis.privacy.checksums import luhn_check_digit, verhoeff_check_digit

_NAMES: tuple[str, ...] = (
    "Rahul Kulkarni",
    "Priya Sharma",
    "Arjun Nair",
    "Kavita Rao",
    "Alice Smith",
    "Vikram Patel",
    "Ananya Iyer",
    "David Johnson",
    "Neha Deshmukh",
    "Rohan Mehta",
)

_NEGATIVES: tuple[str, ...] = (
    "Oncology Protocol XYZ-402 requires baseline lab review.",
    "Invoice INV-2026-0091 totals Rs 45,000 for Q3 analytics.",
    "Invalid UID 2345 6789 0123 fails Verhoeff validation cleanly.",
    "System code ORBIT_BRCA1_SECRET identifies pathway cluster B.",
    "Scheduled board meeting on Thursday at 10:30 AM.",
    "Transaction fee is 1.5 percent with quarterly settlement.",
    "Release v2.4.18 deployed to cluster ap-south-1 cleanly.",
    "Verify checksum mismatch on number 987654321098 rejected.",
    "Short handle @requires decorator enforces RBAC policies.",
    "Architecture review covers Layer 0 through Layer 6 defenses.",
)


def _make_aadhaar(i: int) -> str:
    body = f"{2 + (i % 7)}{(1000000000 + i * 7919) % 10**10:010d}"
    full = body + verhoeff_check_digit(body)
    return f"{full[:4]} {full[4:8]} {full[8:12]}" if i % 2 == 0 else full


def _make_pan(i: int) -> str:
    prefix = "".join(chr(65 + ((i * 3 + j) % 26)) for j in range(5))
    digits = f"{(1000 + i * 37) % 10000:04d}"
    suffix = chr(65 + ((i * 7) % 26))
    return f"{prefix}{digits}{suffix}"


def _make_ifsc(i: int) -> str:
    banks = ("HDFC", "ICIC", "SBIN", "UTIB", "KKBK", "BARB")
    return f"{banks[i % len(banks)]}0{(100000 + i * 131) % 1000000:06d}"


def _make_upi(i: int) -> str:
    handles = ("ybl", "okaxis", "okicici", "oksbi", "paytm", "axl", "ibl")
    return f"cust{100 + i}pay@{handles[i % len(handles)]}"


def _make_phone(i: int) -> str:
    ten = f"{6 + (i % 4)}{(100000000 + i * 654321) % 900000000:09d}"
    mod = i % 4
    if mod == 0:
        return f"+91 {ten[:5]} {ten[5:]}"
    if mod == 1:
        return f"+91-{ten}"
    if mod == 2:
        return ten
    return f"+1-415-555-{1000 + (i % 8000):04d}"


def _make_email(i: int) -> str:
    domains = ("orbit.in", "vertexbank.co.in", "clinic.org", "example.com")
    return f"member{i}.user@{domains[i % len(domains)]}"


def _make_card(i: int) -> str:
    prefix = f"4111{10000000000 + i * 123456:011d}"[:15]
    full = prefix + luhn_check_digit(prefix)
    return f"{full[:4]}-{full[4:8]}-{full[8:12]}-{full[12:]}" if i % 2 == 0 else full


def _make_iban(i: int) -> str:
    bban = f"37040044{(1000000000 + i * 1117) % 10**10:010d}"
    check_int = int(bban + "131400")
    chk = 98 - (check_int % 97)
    return f"DE{chk:02d}{bban}"


def _make_mrn(i: int) -> str:
    if i % 2 == 0:
        return f"MRN-2026-{10000 + i * 19:05d}"
    return f"PAT-ID-{20000 + i * 23:05d}"


def _make_apikey(i: int, rng: random.Random) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    suffix = "".join(rng.choice(alphabet) for _ in range(24))
    return f"ae_live_{suffix}" if i % 2 == 0 else f"sk-live-{suffix}"


def _make_jwt(i: int) -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
    p_json = json.dumps({"sub": f"u{i}", "tid": f"t{i}"}, separators=(",", ":")).encode()
    p = base64.urlsafe_b64encode(p_json).decode().rstrip("=")
    s = base64.urlsafe_b64encode(f"sig_{i:024d}_verified".encode()).decode().rstrip("=")
    return f"{h}.{p}.{s}"


def build_eval_records() -> list[dict[str, object]]:
    """Build 380 deterministic labelled multi-format PII and negative sentences."""
    rng = random.Random(20261207)  # noqa: S311 - synthetic deterministic test data
    records: list[dict[str, object]] = []

    def add_rec(prefix: str, val: str, suffix: str, kind: str) -> None:
        text = f"{prefix}{val}{suffix}"
        start = len(prefix)
        end = start + len(val)
        records.append(
            {
                "text": text,
                "entities": [{"entity_type": kind, "start": start, "end": end, "value": val}],
            }
        )

    for i in range(30):
        add_rec("Customer Aadhaar number is ", _make_aadhaar(i), " verified for KYC.", "IN_AADHAAR")
    for i in range(30):
        add_rec("Tax filing PAN card ", _make_pan(i), " submitted today.", "IN_PAN")
    for i in range(25):
        add_rec("Wire settlement branch code ", _make_ifsc(i), " confirmed.", "IN_IFSC")
    for i in range(30):
        add_rec("Collect payment via UPI ID ", _make_upi(i), " immediately.", "UPI_ID")
    for i in range(40):
        add_rec("Reach on call at ", _make_phone(i), " during business hours.", "PHONE_NUMBER")
    for i in range(35):
        raw_em = _make_email(i)
        if i % 7 == 0:
            b64 = base64.b64encode(raw_em.encode()).decode()
            add_rec("Encoded contact token: ", b64, " stored safely.", "EMAIL_ADDRESS")
        elif i % 7 == 1:
            url_em = urllib.parse.quote(raw_em, safe="")
            add_rec("Query string email=", url_em, " submitted.", "EMAIL_ADDRESS")
        else:
            add_rec("Send encrypted statement to ", raw_em, " right away.", "EMAIL_ADDRESS")
    for i in range(25):
        add_rec("Charged card ending ", _make_card(i), " on billing cycle.", "CREDIT_CARD")
    for i in range(25):
        add_rec("SEPA settlement account ", _make_iban(i), " active.", "IBAN_CODE")
    for i in range(30):
        add_rec("Clinical chart identifier ", _make_mrn(i), " attached.", "MEDICAL_RECORD_NUMBER")
    for i in range(25):
        add_rec("Rotate compromised credential ", _make_apikey(i, rng), " immediately.", "API_KEY")
    for i in range(20):
        add_rec("Bearer token ", _make_jwt(i), " expired.", "JWT_TOKEN")
    for i in range(25):
        add_rec("Primary physician assigned: ", _NAMES[i % len(_NAMES)], " on duty.", "PERSON")

    for i in range(40):
        records.append(
            {
                "text": f"{_NEGATIVES[i % len(_NEGATIVES)]} (ref #{100 + i}).",
                "entities": [],
            }
        )
    return records


def main() -> None:
    """Write labelled dataset to tests/eval/pii_eval_set.jsonl."""
    out_path = Path("tests/eval/pii_eval_set.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    records = build_eval_records()
    with out_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")
    print(f"Wrote {len(records)} labelled records to {out_path}")


if __name__ == "__main__":
    main()
