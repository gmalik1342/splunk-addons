"""Every pattern on positive and negative samples, plus prefilter coverage, masking and redaction.

Samples are assembled at runtime from fragments (J(...)) so that no secret-shaped string is
stored in the repository: secret scanners and push protection would rightly object.
"""

import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import generate  # noqa: E402

PATTERNS = {p["pattern_id"]: p for p in generate.load()}


def J(*parts):
    return "".join(parts)


A36 = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
B64 = "Zm9vYmFyYmF6cXV4" * 6  # 96 base64 chars

POSITIVE = {
    "private_key": [J("-----BEGIN ", "RSA PRIVATE KEY-----\nMIIE..."), J("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
                    J("key=-----BEGIN ", "PRIVATE KEY-----")],
    "aws_access_key": [J("aws_access_key_id=", "AKIA", "IOSFODNN7EXAMPLE"), J("creds ", "ASIA", "Y34FZKBOKMUTVV7A", " used")],
    "github_token": [J("token gh", "p_", A36), J("Authorization: token gh", "s_", A36, "xy")],
    "slack_token": [J("xo", "xb-", "1234567890-0987654321-", "AbCdEfGhIjKl"), J("SLACK=xo", "xp-", "11111-22222-abcdefabcdef")],
    "slack_webhook": [J("https://hooks.slack.com/services/", "T0ABCDEF1/", "B0ABCDEF2/", "abcdefghijklmnopqrstuvwx")],
    "google_api_key": [J("key=AI", "za", "SyA1234567890abcdefghijklmnopqrstuv")],
    "stripe_live_key": [J("sk_", "live_", "51ABCDEFghijklmnopqrstuv"), J("rk_", "live_", "abcdefghijklmnopqrstuvwxyz")],
    "azure_storage_key": [J("DefaultEndpointsProtocol=https;AccountName=x;Account", "Key=", B64, "==;")],
    "jwt": [J("Bearer ey", "JhbGciOiJIUzI1NiJ9", ".ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N")],
    "url_credentials": [J("https://admin:", "S3cretPw", "@db.example.com/x"), J("mongodb+srv://app:", "hunter22", "@cluster0.example.net"),
                        J("ldap://cn=svc:", "pa55word", "@dc01.example.com")],
    "auth_header": [J('Authorization: Bearer ', "abcdefghijklmnop1234"), J('"authorization":"Basic ', "dXNlcjpwYXNzd29yZA==", '"'),
                    J("authorization=Splunk ", "0123456789abcdef0123")],
    "password_assignment": [J("| curl uri=https://h user=admin pass=", "changeme123"), J('{"password": "', "Winter2026!", '"}'),
                            J("api_key=", "f3a9c2d7e8b1"), J("client_secret: ", "Q7x!pLm2Zr"), J("PWD=", "hunter2hunter2")],
}

NEGATIVE = {
    "private_key": ["-----BEGIN PUBLIC KEY-----", "-----BEGIN CERTIFICATE-----"],
    "aws_access_key": ["AKIA too short AKIA1234", "xAKIA" + "IOSFODNN7EXAMPLE1"],
    "github_token": ["ghp_short", "github personal token"],
    "slack_token": ["xoxb-short", "xox"],
    "slack_webhook": ["https://hooks.slack.com/services/", "hooks.slack.com/apps"],
    "google_api_key": ["AIza short", "AIzaSyShort"],
    "stripe_live_key": ["sk_test_" + "a" * 24, "sk_live_short"],
    "azure_storage_key": ["AccountKey=short==", "AccountName=abc"],
    "jwt": ["eyJhbGciOiJIUzI1NiJ9", "eyJ.eyJ.sig"],
    "url_credentials": ["https://db.example.com/x", "https://user@example.com", "https://admin:***@db",
                        "mailto:user@example.com", "https://admin:********@db.example.com"],
    "auth_header": ["Authorization: Bearer ********", "authorization required", "Authorization: Bearer short"],
    "password_assignment": ["password=********", "password: <your-password>", "password=$PASSWORD",
                            "password=%PASS%", "password expired for user bob", "pass=REDACTED", "token=null",
                            "password=xxxxxxxx", "token = true", "passed=12345678", "password=abc"],
}


def compiled(pid):
    return re.compile(PATTERNS[pid]["regex"])


def test_every_pattern_has_samples():
    assert set(POSITIVE) == set(PATTERNS) == set(NEGATIVE)


@pytest.mark.parametrize("pid,text", [(p, t) for p, ts in POSITIVE.items() for t in ts])
def test_positive(pid, text):
    assert compiled(pid).search(text), (pid, text)


@pytest.mark.parametrize("pid,text", [(p, t) for p, ts in NEGATIVE.items() for t in ts])
def test_negative(pid, text):
    assert not compiled(pid).search(text), (pid, text)


# ---- prefilter: every positive sample must contain the pattern's index terms ----

def tokens(text):
    """Rough Splunk segmentation: lowercase, split on major and minor breakers."""
    t = text.lower()
    return set(re.split(r"[\s\[\]<>(){}|!;,'\"*\n\r\t&?+=:/@.\-$#%\\_]+", t)) | set(re.split(r"[\s\[\]<>(){}|!;,'\"\n\r\t&?+]+", t))


def prefilter_matches(prefilter, text):
    toks = tokens(text)
    for term in re.split(r"\s+OR\s+", prefilter):
        term = term.strip()
        if term.startswith('"'):
            words = term.strip('"').lower().split()
            if all(any(tok == w for tok in toks) for w in words):
                return True
        elif term.endswith("*"):
            stem = term[:-1].lower()
            if any(tok.startswith(stem) for tok in toks):
                return True
        elif term.lower() in toks or term.lower() in text.lower():
            return True
    return False


@pytest.mark.parametrize("pid,text", [(p, t) for p, ts in POSITIVE.items() for t in ts])
def test_prefilter_finds_every_positive(pid, text):
    assert prefilter_matches(PATTERNS[pid]["prefilter"], text), (pid, text)


# ---- masking and redaction, mirrored from the generated macros ----

def mask(pid, match):
    return "{}: {}... ({} chars)".format(pid, match[:4], len(match))


def redact(text):
    for pid, p in PATTERNS.items():
        text = re.sub(p["regex"], "[REDACTED:{}]".format(pid), text)
    return text


@pytest.mark.parametrize("pid,text", [(p, t) for p, ts in POSITIVE.items() for t in ts])
def test_masked_value_never_reveals_the_secret(pid, text):
    m = compiled(pid).search(text).group(0)
    shown = mask(pid, m)
    assert m not in shown and len(m) > 8
    assert "[REDACTED:" in redact(text) and m not in redact(text)


def test_macros_mirror_this_logic():
    macros = open(os.path.join(ROOT, "package", "default", "macros.conf")).read()
    assert '"{0}: ".substr(shs_hit_{0}, 1, 4)."... ("' .format("jwt") in macros
    for pid, p in PATTERNS.items():
        assert '(?<shs_hit_{}>{})'.format(pid, p["regex"]) in macros
        assert 's/{}/[REDACTED:{}]/g'.format(p["regex"], pid) in macros
        assert "({})".format(p["prefilter"]) in macros


def test_narrow_prefilter_excludes_broad_terms():
    macros = open(os.path.join(ROOT, "package", "default", "macros.conf")).read()
    narrow = re.search(r"^\[shs_prefilter_narrow\]\ndefinition = (.*)$", macros, re.M).group(1)
    assert "password" not in narrow and "http" not in narrow and "AKIA*" in narrow
