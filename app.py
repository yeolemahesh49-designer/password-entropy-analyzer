import math
import re
import secrets
import string
import pandas as pd
import streamlit as st

# --- 1. Common Weak Patterns & Dictionary Lists ---
COMMON_WORDS = {
    "password", "admin", "welcome", "india", "maharashtra", "college",
    "student", "login", "user", "guest", "master", "secret", "iloveyou",
    "qwerty", "asdfgh", "zxcvbn", "abcdef", "123456", "12345678", "111111"
}

KEYBOARD_SEQUENCES = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "0987654321", "abcdefghijklmnopqrstuvwxyz"
]

# --- 2. Core Entropy & Vulnerability Analysis Engine ---
def analyze_password(pwd: str) -> dict:
    length = len(pwd)
    if length == 0:
        return {}

    # Determine character pool size (N)
    has_lower = bool(re.search(r"[a-z]", pwd))
    has_upper = bool(re.search(r"[A-Z]", pwd))
    has_digit = bool(re.search(r"[0-9]", pwd))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", pwd))

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32

    # Base Shannon Entropy: H = L * log2(N)
    raw_entropy = length * math.log2(pool_size) if pool_size > 0 else 0.0

    # Pattern & Vulnerability Detection (Penalties)
    vulnerabilities = []
    penalty_bits = 0.0
    lower_pwd = pwd.lower()

    # Check 1: Dictionary / Common Words
    for word in COMMON_WORDS:
        if word in lower_pwd:
            vulnerabilities.append(f"Contains predictable dictionary/common term: '{word}'")
            penalty_bits += 18.0
            break

    # Check 2: Keyboard / Sequential Walks (length >= 4)
    for seq in KEYBOARD_SEQUENCES:
        for i in range(len(seq) - 3):
            sub = seq[i:i + 4]
            if sub in lower_pwd:
                vulnerabilities.append(f"Contains sequential or keyboard pattern: '{sub}'")
                penalty_bits += 15.0
                break
        if any("sequential" in v for v in vulnerabilities):
            break

    # Check 3: Year / Date Pattern (e.g., 1990-2029)
    if re.search(r"(19\d{2}|20[0-2]\d)", pwd):
        vulnerabilities.append("Contains a calendar year pattern (e.g., birth/current year)")
        penalty_bits += 10.0

    # Check 4: Repeated Characters (e.g., 'aaa', '111')
    if re.search(r"(.)\1{2,}", pwd):
        vulnerabilities.append("Contains 3 or more repeated consecutive characters")
        penalty_bits += 10.0

    # Check 5: Short Length Warning
    if length < 8:
        vulnerabilities.append("Password length is below the minimum 8-character threshold")
        penalty_bits += 12.0

    effective_entropy = max(0.0, raw_entropy - penalty_bits)

    # Estimate Brute-Force Crack Time (assuming high-speed GPU cluster: ~10^10 guesses/sec)
    guesses_per_sec = 1e10
    possible_combinations = 2 ** effective_entropy
    seconds_to_crack = possible_combinations / guesses_per_sec

    # Strength Classification
    if effective_entropy < 36:
        rating = "Very Weak"
        color = "red"
    elif effective_entropy < 60:
        rating = "Weak / Moderate"
        color = "orange"
    elif effective_entropy < 80:
        rating = "Strong"
        color = "blue"
    else:
        rating = "Very Strong (Cryptographically Resilient)"
        color = "green"

    return {
        "length": length,
        "pool_size": pool_size,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "raw_entropy": round(raw_entropy, 2),
        "penalty_bits": round(penalty_bits, 2),
        "effective_entropy": round(effective_entropy, 2),
        "crack_time_human": format_duration(seconds_to_crack),
        "rating": rating,
        "color": color,
        "vulnerabilities": vulnerabilities
    }

def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "Instant (< 1 second)"
    minute = 60
    hour = 3600
    day = 86400
    year = 31536000
    if seconds < minute:
        return f"{seconds:.1f} seconds"
    elif seconds < hour:
        return f"{seconds / minute:.1f} minutes"
    elif seconds < day:
        return f"{seconds / hour:.1f} hours"
    elif seconds < year:
        return f"{seconds / day:.1f} days"
    elif seconds < year * 1e6:
        return f"{seconds / year:,.1f} years"
    else:
        return "Millions+ of years (Practically Uncrackable)"

# --- 3. Cryptographically Secure Password Generator ---
def generate_secure_password(length: int, use_upper: bool, use_digits: bool, use_symbols: bool) -> str:
    alphabet = string.ascii_lowercase
    required = [secrets.choice(string.ascii_lowercase)]

    if use_upper:
        alphabet += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        alphabet += string.digits
        required.append(secrets.choice(string.digits))
    if use_symbols:
        symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        alphabet += symbols
        required.append(secrets.choice(symbols))

    remaining_len = max(0, length - len(required))
    pwd_chars = required + [secrets.choice(alphabet) for _ in range(remaining_len)]
    secrets.SystemRandom().shuffle(pwd_chars)
    return "".join(pwd_chars)

# --- 4. Streamlit Web Dashboard ---
st.set_page_config(page_title="Password Entropy & Risk Analyzer", layout="centered")

st.title("Smart Password Strength Analyzer & Breach Risk Estimator")
st.caption("B.Sc. III (Semester V) Computer Science Research Project | Course Code: 112293")

st.sidebar.header("Mathematical Model")
st.sidebar.latex(r"H = L \times \log_2(N)")
st.sidebar.markdown("""
- **$H$**: Information Entropy (bits)
- **$L$**: Password Length
- **$N$**: Character Pool Size (26–94)
- **Attack Benchmark**: $10^{10}$ guesses/sec (Offline GPU Hashcat Attack)
""")

tab1, tab2 = st.tabs(["Password Strength Analyzer", "Secure Password Generator"])

with tab1:
    st.subheader("Evaluate Password Information Entropy")
    show_pwd = st.checkbox("Show Password Characters", value=True)
    user_pwd = st.text_input(
        "Enter a test password to analyze:",
        value="Mahesh@2026",
        type="default" if show_pwd else "password"
    )

    if user_pwd:
        res = analyze_password(user_pwd)

        # Top KPI Metrics
        col1, col2, col3 = st.columns(3)
        col1.metric("Effective Entropy", f"{res['effective_entropy']} bits", f"-{res['penalty_bits']} penalty")
        col2.metric("Character Pool (N)", f"{res['pool_size']} chars", f"Length: {res['length']}")
        col3.metric("Est. Crack Time", res["crack_time_human"])

        # Verdict Banner
        if res["color"] == "red":
            st.error(f"Security Rating: **{res['rating']}**")
        elif res["color"] == "orange":
            st.warning(f"Security Rating: **{res['rating']}**")
        elif res["color"] == "blue":
            st.info(f"Security Rating: **{res['rating']}**")
        else:
            st.success(f"Security Rating: **{res['rating']}**")

        # Entropy Progress Gauge (capped at 100 bits for visual scale)
        st.progress(min(1.0, res["effective_entropy"] / 100.0))

        # Character Set Breakdown Table
        st.subheader("Character Class Composition")
        composition_df = pd.DataFrame([
            {"Character Class": "Lowercase Letters (a–z)", "Pool Contribution": 26, "Present": "Yes" if res["has_lower"] else "No"},
            {"Character Class": "Uppercase Letters (A–Z)", "Pool Contribution": 26, "Present": "Yes" if res["has_upper"] else "No"},
            {"Character Class": "Numeric Digits (0–9)", "Pool Contribution": 10, "Present": "Yes" if res["has_digit"] else "No"},
            {"Character Class": "Special Symbols (!@#...)", "Pool Contribution": 32, "Present": "Yes" if res["has_symbol"] else "No"},
        ])
        st.table(composition_df)

        # Heuristic Vulnerability Audit
        st.subheader("Pattern & Heuristic Vulnerability Audit")
        if res["vulnerabilities"]:
            for v in res["vulnerabilities"]:
                st.warning(f"Detected Risk: {v}")
        else:
            st.success("No predictable dictionary words, keyboard sequences, years, or repeated patterns detected.")

with tab2:
    st.subheader("CSPRNG Password Generator (`secrets` Module)")
    gen_len = st.slider("Select Password Length (L)", min_value=8, max_value=32, value=16)
    c1, c2, c3 = st.columns(3)
    inc_upper = c1.checkbox("Uppercase (A–Z)", value=True)
    inc_digits = c2.checkbox("Digits (0–9)", value=True)
    inc_symbols = c3.checkbox("Symbols (!@#$)", value=True)

    if st.button("Generate High-Entropy Password"):
        new_pwd = generate_secure_password(gen_len, inc_upper, inc_digits, inc_symbols)
        st.code(new_pwd, language="text")
        gen_res = analyze_password(new_pwd)
        st.success(f"Generated Entropy: **{gen_res['effective_entropy']} bits** | Estimated Crack Time: **{gen_res['crack_time_human']}**")
