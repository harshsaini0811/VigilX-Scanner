from flask import Flask, render_template, request
import requests
import socket
import concurrent.futures
import whois  # Nayi library ownership details ke liye
from urllib.parse import urlparse

app = Flask(__name__)

COMMON_SUBDOMAINS = ['admin', 'api', 'dev', 'test', 'login', 'mail', 'secure']
TARGET_PORTS = [21, 22, 80, 443, 3306, 8080]

def scan_single_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.4)
            if s.connect_ex((ip, port)) == 0:
                services = {21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 3306: "MySQL", 8080: "HTTP-ALT"}
                return {"port": port, "status": "OPEN 🔓", "service": services.get(port, "Unknown")}
    except:
        pass
    return None

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def execute_cyber_audit():
    target_input = request.form.get('url').strip()
    
    if not target_input.startswith('http://') and not target_input.startswith('https://'):
        target_url = 'https://' + target_input
    else:
        target_url = target_input

    parsed_url = urlparse(target_url)
    domain = parsed_url.netloc if parsed_url.netloc else parsed_url.path
    if ":" in domain:
        domain = domain.split(":")[0]

    # 1. Core DNS Map
    try:
        resolved_ip = socket.gethostbyname(domain)
    except:
        return "🛑 ERROR: Target domain or IP host unreachable."

    # 2. ADVANCED: WHOIS Domain Ownership Info Lookup
    owner_info = {
        'registrar': 'Unknown Registrar',
        'creation_date': 'Unknown Date',
        'country': 'Protected/Hidden'
    }
    try:
        w = whois.whois(domain)
        # Check if record exists
        if w.domain_name:
            owner_info['registrar'] = w.registrar if w.registrar else 'Private/Hidden'
            
            # Dates list bhi ho sakti hain, isliye first index fetch karna fallback ke sath
            if isinstance(w.creation_date, list):
                owner_info['creation_date'] = str(w.creation_date[0].strftime('%Y-%m-%d'))
            elif w.creation_date:
                owner_info['creation_date'] = str(w.creation_date.strftime('%Y-%m-%d'))
                
            owner_info['country'] = w.country if w.country else 'Protected/Hidden'
    except:
        pass # Fallback agar domain registry records private cloud proxy ke piche ho

    # 3. Multi-Threaded Port Scanner Engine
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        futures = [executor.submit(scan_single_port, resolved_ip, port) for port in TARGET_PORTS]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res: open_ports.append(res)

    # 4. OSINT Subdomain Crawler
    discovered_subs = []
    for sub in COMMON_SUBDOMAINS:
        sub_domain = f"{sub}.{domain}"
        try:
            socket.gethostbyname(sub_domain)
            discovered_subs.append(f"🔗 {sub_domain}")
        except socket.gaierror:
            continue

    # 5. Robots.txt Hidden Directory Scraper
    hidden_directories = []
    try:
        robots_url = f"https://{domain}/robots.txt"
        robots_res = requests.get(robots_url, timeout=4, verify=False)
        if robots_res.status_code == 200:
            lines = robots_res.text.split('\n')
            for line in lines[:8]:
                if line.startswith('Disallow:') or line.startswith('Allow:'):
                    hidden_directories.append(line.strip())
    except:
        pass
    if not hidden_directories:
        hidden_directories.append("No public robots.txt directives exposed.")

    # 6. Dynamic Security Scoring & Headers Analyzer
    vuln_payloads = {
        'ssl': '🔴 VULNERABLE (HTTP Unencrypted)', 'ssl_status': False,
        'x_frame': '🔴 VULNERABLE (Clickjacking Risk)', 'x_frame_status': False,
        'xss': '🔴 VULNERABLE (XSS Target)', 'xss_status': False,
        'csp': '🔴 MISSING (Content Security Policy)', 'csp_status': False,
        'hsts': '🔴 MISSING (Strict-Transport-Security)', 'hsts_status': False
    }
    
    server_tech = "Unknown (Hidden Server Banner)"
    score = 0

    try:
        mask = {'User-Agent': 'Mozilla/5.0'}
        response = requests.get(target_url, headers=mask, timeout=5, verify=False)
        headers = response.headers

        if 'Server' in headers:
            server_tech = headers['Server']

        if response.url.startswith('https://') or target_url.startswith('https://'):
            vuln_payloads['ssl'] = '🟢 SECURE (HTTPS Protocol Enabled)'
            vuln_payloads['ssl_status'] = True
            score += 20
            
        if 'X-Frame-Options' in headers or 'frame-ancestors' in headers.get('Content-Security-Policy', ''):
            vuln_payloads['x_frame'] = '🟢 SECURE (Clickjacking Shield On)'
            vuln_payloads['x_frame_status'] = True
            score += 20
            
        if 'X-XSS-Protection' in headers:
            vuln_payloads['xss'] = '🟢 SECURE (XSS Attack Filter Active)'
            vuln_payloads['xss_status'] = True
            score += 20

        if 'Content-Security-Policy' in headers:
            vuln_payloads['csp'] = '🟢 SECURE (CSP Enforcement Active)'
            vuln_payloads['csp_status'] = True
            score += 20

        if 'Strict-Transport-Security' in headers:
            vuln_payloads['hsts'] = '🟢 SECURE (HSTS Enforced)'
            vuln_payloads['hsts_status'] = True
            score += 20
    except:
        pass

    if score >= 90: grade, grade_color = "A+", "#39ff14"
    elif score >= 60: grade, grade_color = "B", "#ffaa00"
    elif score >= 40: grade, grade_color = "C", "#ffaa00"
    else: grade, grade_color = "F (CRITICAL RISK)", "#ff3131"

    manifest_report = {
        'domain': domain,
        'ip': resolved_ip,
        'server': server_tech,
        'owner': owner_info, # Embedded newly tracked metrics
        'ports': open_ports if open_ports else [{"port": "None", "status": "SECURE", "service": "All Target Ports Closed"}],
        'subdomains': discovered_subs if discovered_subs else ["No active subdomains mapped."],
        'hidden_paths': hidden_directories,
        'vulns': vuln_payloads,
        'score': score,
        'grade': grade,
        'grade_color': grade_color
    }

    return render_template('result.html', report=manifest_report)

if __name__ == '__main__':
    app.run(debug=True)