import sec_utils
import csv


def parse_vector(vector):
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Invalid CVSS vector")

    parts = vector.split("/")[1:]

    result = {}

    for part in parts:
        key, value = part.split(":", 1)
        result[key] = value

    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

    for key in required:
        if key not in result:
            raise ValueError(f"Missing metric: {key}")

    return result

def cvss31_base_score(vector):
    m = parse_vector(vector)

    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac = {"L": 0.77, "H": 0.44}
    pr_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    ui = {"N": 0.85, "R": 0.62}
    cia = {"N": 0.00, "L": 0.22, "H": 0.56}

    exploitability = (
        8.22
        * av[m["AV"]]
        * ac[m["AC"]]
        * (pr_c if m["S"] == "C" else pr_u)[m["PR"]]
        * ui[m["UI"]]
    )

    iss = 1 - (
        (1 - cia[m["C"]])
        * (1 - cia[m["I"]])
        * (1 - cia[m["A"]])
    )

    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    if impact <= 0:
        return 0.0

    if m["S"] == "U":
        score = min(impact + exploitability, 10)
    else:
        score = min(1.08 * (impact + exploitability), 10)

    return sec_utils.roundup(score)

def parse_sshd_config(text):
    result = {}

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split(None, 1)

        if len(parts) != 2:
            continue

        key = parts[0].lower()
        value = parts[1].strip()

        if key not in result:
            result[key] = value

    return result

def nginx_directives(text):
    results = []

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()

        if not line.endswith(";"):
            continue

        line = line[:-1].strip()

        parts = line.split(None, 1)

        if len(parts) == 2:
            name = parts[0]
            value = parts[1].strip()
            results.append((name, value))

    return results

def audit_sshd(text):
    cfg = parse_sshd_config(text)
    findings = []

    checks = [
        (
            "SSH-1",
            "permitrootlogin",
            "no",
            "no",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "no / prohibit-password",
        ),
        (
            "SSH-2",
            "passwordauthentication",
            "no",
            "no (keys only)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "no",
        ),
        (
            "SSH-3",
            "maxauthtries",
            "4",
            "4 or less",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "more than 4",
        ),
        (
            "SSH-5",
            "x11forwarding",
            "no",
            "no",
            "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
            "not no",
        ),
        (
            "SSH-6",
            "allowusers",
            None,
            "AllowUsers with the named admin accounts",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
            "not set",
        ),
    ]

    for finding_id, setting, expected, recommended, vector, weak_condition in checks:
        found = cfg.get(setting)

        weak = False

        if finding_id == "SSH-1":
            weak = found is not None and found.lower() not in ("no", "prohibit-password")

        elif finding_id == "SSH-2":
            weak = found is not None and found.lower() != "no"

        elif finding_id == "SSH-3":
            if found is None:
                found = "6"
            try:
                weak = int(found) > 4
            except ValueError:
                weak = True

        elif finding_id == "SSH-5":
            if found is None:
                found = "no"
            weak = found.lower() != "no"

        elif finding_id == "SSH-6":
            weak = found is None

        if weak:
            score = cvss31_base_score(vector)

            findings.append({
                "id": finding_id,
                "asset": "sshd",
                "setting": setting,
                "found": found if found is not None else "(not set)",
                "recommended": recommended,
                "vector": vector,
                "score": score,
                "severity": sec_utils.cvss_severity(score),
            })

    return findings

def audit_nginx(text):
    directives = nginx_directives(text)
    findings = []

    def first_value(name):
        for directive_name, value in directives:
            if directive_name == name:
                return value
        return None

    def has_directive(name):
        return any(directive_name == name for directive_name, value in directives)

    # WEB-1: autoindex
    autoindex = first_value("autoindex")
    if autoindex and autoindex.lower() == "on":
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        findings.append({
            "id": "WEB-1",
            "asset": "nginx",
            "setting": "autoindex",
            "found": autoindex,
            "recommended": "off (never list folders)",
            "vector": vector,
            "score": cvss31_base_score(vector),
            "severity": sec_utils.cvss_severity(cvss31_base_score(vector)),
        })

    # WEB-2: server_tokens
    server_tokens = first_value("server_tokens")
    if server_tokens is None:
        server_tokens = "(not set = on)"

    if server_tokens.lower() != "off":
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        findings.append({
            "id": "WEB-2",
            "asset": "nginx",
            "setting": "server_tokens",
            "found": server_tokens,
            "recommended": "off",
            "vector": vector,
            "score": cvss31_base_score(vector),
            "severity": sec_utils.cvss_severity(cvss31_base_score(vector)),
        })

    # WEB-3: limit_req
    if not has_directive("limit_req"):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
        findings.append({
            "id": "WEB-3",
            "asset": "nginx",
            "setting": "limit_req",
            "found": "(not set)",
            "recommended": "limit_req on /api/login",
            "vector": vector,
            "score": cvss31_base_score(vector),
            "severity": sec_utils.cvss_severity(cvss31_base_score(vector)),
        })

    # WEB-4: old TLS protocols
    ssl_protocols = first_value("ssl_protocols")
    if ssl_protocols:
        protocols = ssl_protocols.split()

        if "TLSv1" in protocols or "TLSv1.1" in protocols:
            vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
            findings.append({
                "id": "WEB-4",
                "asset": "nginx",
                "setting": "ssl_protocols",
                "found": ssl_protocols,
                "recommended": "TLSv1.2 TLSv1.3",
                "vector": vector,
                "score": cvss31_base_score(vector),
                "severity": sec_utils.cvss_severity(cvss31_base_score(vector)),
            })

    # WEB-5: Strict-Transport-Security
    hsts_found = False

    for name, value in directives:
        if name == "add_header" and value.startswith("Strict-Transport-Security"):
            hsts_found = True
            break

    if not hsts_found:
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
        findings.append({
            "id": "WEB-5",
            "asset": "nginx",
            "setting": "add_header Strict-Transport-Security",
            "found": "(not set)",
            "recommended": "max-age=31536000",
            "vector": vector,
            "score": cvss31_base_score(vector),
            "severity": sec_utils.cvss_severity(cvss31_base_score(vector)),
        })

    return findings

def risk_register(sshd_text, nginx_text):
    findings = []

    # Add SSH findings
    findings.extend(audit_sshd(sshd_text))

    # Add Nginx findings
    findings.extend(audit_nginx(nginx_text))

    # APP-1: Reflected XSS
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    score = cvss31_base_score(vector)

    findings.append({
        "id": "APP-1",
        "asset": "application",
        "setting": "/search?q=",
        "found": "reflected <script> in 200 response",
        "recommended": "encode output + CSP",
        "vector": vector,
        "score": score,
        "severity": sec_utils.cvss_severity(score),
    })

    # APP-2: SQL Injection
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    score = cvss31_base_score(vector)

    findings.append({
        "id": "APP-2",
        "asset": "application",
        "setting": "/product?id=",
        "found": "SQL text in id gives HTTP 500",
        "recommended": "parameterized SQL + validate id",
        "vector": vector,
        "score": score,
        "severity": sec_utils.cvss_severity(score),
    })

    # Sort by score descending, then finding ID
    findings.sort(key=lambda x: (-x["score"], x["id"]))

    return findings

def write_register(rows, path):
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)

        writer.writerow([
            "id",
            "asset",
            "setting",
            "found",
            "recommended",
            "vector",
            "score",
            "severity",
        ])

        for row in rows:
            writer.writerow([
                row["id"],
                row["asset"],
                row["setting"],
                row["found"],
                row["recommended"],
                row["vector"],
                row["score"],
                row["severity"],
            ])

def main():
    sshd_text = open("config/sshd_config", encoding="utf-8").read()
    nginx_text = open("config/nginx.conf", encoding="utf-8").read()

    rows = risk_register(sshd_text, nginx_text)

    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for row in rows:
        counts[row["severity"]] += 1

    print(
        f"Findings: {len(rows)} "
        f"(Critical {counts['Critical']}, "
        f"High {counts['High']}, "
        f"Medium {counts['Medium']}, "
        f"Low {counts['Low']})"
    )

    for row in rows[:3]:
        print(
            f"  {row['id']} {row['setting']} = "
            f"{row['found']}: {row['score']} {row['severity']}"
        )

    write_register(rows, "out/risk_register.csv")
    print("Saved out/risk_register.csv")


if __name__ == "__main__":
    main()