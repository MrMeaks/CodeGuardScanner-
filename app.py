# app.py
import os
from flask import Flask, render_template_string, request, jsonify
import re

app = Flask(__name__)

# =============== HTML + CSS + JS Frontend ===============
HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>🛡️ CodeGuardScanner</title>
<style>
    body {font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; margin:0; padding:0;}
    .container {max-width: 900px; margin: 40px auto; padding: 20px; background: #161b22; border-radius: 16px; box-shadow: 0 0 20px #000;}
    h1 {text-align:center; color:#58a6ff;}
    textarea {width: 100%; height: 220px; background: #0d1117; color: #f0f6fc; border: 1px solid #30363d; border-radius: 8px; padding:10px; font-family: Consolas, monospace;}
    input[type=file] {margin-top: 10px;}
    button {margin-top: 15px; padding: 10px 20px; background:#238636; color:white; border:none; border-radius:8px; cursor:pointer; font-size:15px;}
    button:hover {background:#2ea043;}
    .result-box {margin-top:25px; padding:20px; border-radius:10px;}
    .safe {background:#2ecc71; color:black;}
    .partial {background:#f1c40f; color:black;}
    .warning {background:#e67e22; color:white;}
    .malicious {background:#e74c3c; color:white;}
    .footer {text-align:center; margin-top:20px; color:#8b949e;}
</style>
</head>
<body>
<div class="container">
    <h1>🛡️ CodeGuardScanner</h1>
    <p style="text-align:center;">Scan your code for malicious or unsafe patterns using AI-powered analysis.</p>

    <form id="scan-form">
        <label>📋 Paste Code Here:</label>
        <textarea id="codeInput" placeholder="Paste your source code here..."></textarea>
        <br>
        <label>📁 Or Upload a File:</label><br>
        <input type="file" id="fileInput" accept=".py,.js,.html,.php,.java,.c,.cpp,.txt">
        <br>
        <button type="submit">🔍 Scan Code</button>
    </form>

    <div id="result" class="result-box" style="display:none;"></div>
</div>
<div class="footer">Made with ❤️ using Flask + AI | CodeGuardScanner v1.0</div>

<script>
document.getElementById('scan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const code = document.getElementById('codeInput').value.trim();
    const fileInput = document.getElementById('fileInput').files[0];
    let data = new FormData();

    if (fileInput) {
        data.append('file', fileInput);
    } else if (code) {
        data.append('code', code);
    } else {
        alert('Please paste code or upload a file first.');
        return;
    }

    const res = await fetch('/scan', { method: 'POST', body: data });
    const result = await res.json();

    const box = document.getElementById('result');
    box.style.display = 'block';
    box.innerHTML = `<h3>Result: ${result.verdict}</h3><pre>${result.details}</pre>`;

    box.className = 'result-box ' + result.class;
});
</script>
</body>
</html>
"""

# =============== Simple AI-like Scan Logic ===============
def analyze_code(code: str):
    findings = []
    score = 0

    # Example pattern-based scanning (expand as needed)
    patterns = {
        r"(eval\(|exec\()": ("Use of eval/exec - can execute arbitrary code.", 3),
        r"os\.system|subprocess\.": ("System command execution found.", 2),
        r"base64\.b64decode": ("Possible hidden payload decoding.", 2),
        r"requests\.get|urllib\.": ("External network request - check if safe.", 1),
        r"open\(.+\)": ("File I/O detected, check file handling.", 1),
        r"import\s+socket": ("Socket usage - could indicate network activity.", 2),
        r"while\s+True": ("Infinite loop detected - may cause hang.", 1),
        r"input\(": ("User input capture detected.", 1),
        r"execfile|pickle\.loads": ("Dangerous code loading or execution.", 3)
    }

    for pattern, (desc, weight) in patterns.items():
        if re.search(pattern, code):
            findings.append(f"⚠️ {desc}")
            score += weight

    if not findings:
        findings.append("✅ No suspicious patterns detected.")

    # Verdict determination
    if score == 0:
        verdict, css_class = "SAFE ✅", "safe"
    elif score <= 2:
        verdict, css_class = "PARTIALLY SAFE ⚠️", "partial"
    elif score <= 4:
        verdict, css_class = "WARNING ⚠️", "warning"
    else:
        verdict, css_class = "MALICIOUS 🚨", "malicious"

    return {
        "verdict": verdict,
        "class": css_class,
        "details": "\n".join(findings)
    }

# =============== Flask Routes ===============
@app.route('/')
def home():
    return render_template_string(HTML)

@app.route('/scan', methods=['POST'])
def scan():
    if 'file' in request.files:
        file = request.files['file']
        code = file.read().decode('utf-8', errors='ignore')
    else:
        code = request.form.get('code', '')

    result = analyze_code(code)
    return jsonify(result)

# =============== Run App ===============
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
