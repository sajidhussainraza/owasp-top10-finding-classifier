"""Core logic: OWASP Top 10 Finding Classifier."""
RULES=[
 ("A01:2021 Broken Access Control",["idor","broken access","access control","privilege escalation","forced browsing","cors misconfig"]),
 ("A02:2021 Cryptographic Failures",["weak encryption","plaintext","md5","sha1","weak tls","cleartext","sensitive data exposure"]),
 ("A03:2021 Injection",["sql injection","sqli","xss","cross-site scripting","command injection","ldap injection","ssti","xxe"]),
 ("A04:2021 Insecure Design",["insecure design","missing rate limit","business logic","no threat model"]),
 ("A05:2021 Security Misconfiguration",["directory listing","verbose error","default credentials","misconfiguration","debug mode","open bucket","unnecessary service"]),
 ("A06:2021 Vulnerable and Outdated Components",["outdated","end of life","vulnerable component","unpatched","known cve"]),
 ("A07:2021 Identification and Authentication Failures",["weak password","no mfa","credential stuffing","session fixation","authentication bypass","brute force"]),
 ("A08:2021 Software and Data Integrity Failures",["unsigned update","deserialization","ci/cd integrity","supply chain"]),
 ("A09:2021 Security Logging and Monitoring Failures",["no logging","missing audit log","no alerting","log injection"]),
 ("A10:2021 Server-Side Request Forgery",["ssrf","server-side request forgery","server side request forgery"]),
]
def classify(finding):
    text=(str(finding.get("title",""))+" "+str(finding.get("description",""))).lower()
    for cat,keys in RULES:
        hit=[k for k in keys if k in text]
        if hit: return {"id":finding.get("id",""),"title":finding.get("title",""),"category":cat,"matched":hit}
    return {"id":finding.get("id",""),"title":finding.get("title",""),"category":"Unclassified - manual review","matched":[]}
def analyze(findings):
    rows=[classify(f) for f in findings]
    dist={}
    for r in rows: dist[r["category"]]=dist.get(r["category"],0)+1
    return {"total":len(rows),"classified":sum(1 for r in rows if not r["category"].startswith("Unclassified")),
            "distribution":dist,"findings":rows}
