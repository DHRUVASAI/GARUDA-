"""GARUDA 26-Vector MITRE ATT&CK 2026 Threat Catalog & Payload Inspector.

Provides deterministic inspection across Layer-2/Wi-Fi, Network/Lateral Movement,
DNS/TLS/C2, Web/Cloud/Auth, and Endpoint/AI/IoT attack vectors.
"""

import re
from typing import Any, Dict, List

MITRE_2026_CATALOG: List[Dict[str, str]] = [
    {"id": "V01", "category": "Layer-2 & Wi-Fi", "mitre": "T1557.002", "name": "ARP Cache Poisoning (MITM)", "severity": "critical"},
    {"id": "V02", "category": "Layer-2 & Wi-Fi", "mitre": "T1557.001", "name": "Rogue DHCP Server", "severity": "critical"},
    {"id": "V03", "category": "Layer-2 & Wi-Fi", "mitre": "T1557", "name": "Evil Twin Access Point", "severity": "critical"},
    {"id": "V04", "category": "Layer-2 & Wi-Fi", "mitre": "T1498", "name": "Wi-Fi Deauth / KRACK / Downgrade", "severity": "high"},
    {"id": "V05", "category": "Layer-2 & Wi-Fi", "mitre": "T1498.001", "name": "CAM Table / MAC Flooding", "severity": "high"},
    {"id": "V06", "category": "Layer-2 & Wi-Fi", "mitre": "T1557.001", "name": "LLMNR / NBT-NS / mDNS Poisoning", "severity": "high"},
    {"id": "V07", "category": "Layer-2 & Wi-Fi", "mitre": "T1557.003", "name": "IPv6 Rogue Router Advertisement", "severity": "high"},
    {"id": "V08", "category": "Network & Lateral", "mitre": "T1046", "name": "Stealth Port Scan (SYN/FIN/Xmas)", "severity": "medium"},
    {"id": "V09", "category": "Network & Lateral", "mitre": "T1498.002", "name": "DDoS SYN / UDP Amplification", "severity": "critical"},
    {"id": "V10", "category": "Network & Lateral", "mitre": "T1584.008", "name": "BGP Route Hijack / RPKI Invalid", "severity": "critical"},
    {"id": "V11", "category": "Network & Lateral", "mitre": "T1021.002", "name": "SMB / RDP / SSH Lateral Movement", "severity": "high"},
    {"id": "V12", "category": "DNS, TLS & C2", "mitre": "T1584.002", "name": "DNS Hijacking / Cache Poisoning", "severity": "critical"},
    {"id": "V13", "category": "DNS, TLS & C2", "mitre": "T1071.004", "name": "DNS Tunneling Exfiltration", "severity": "high"},
    {"id": "V14", "category": "DNS, TLS & C2", "mitre": "T1568.002", "name": "DGA Botnet Domain Classifier", "severity": "high"},
    {"id": "V15", "category": "DNS, TLS & C2", "mitre": "T1071.001", "name": "Periodic C2 Beaconing (CV < 0.15)", "severity": "critical"},
    {"id": "V16", "category": "DNS, TLS & C2", "mitre": "T1573", "name": "TLS Downgrade / Rogue MITM Cert", "severity": "high"},
    {"id": "V17", "category": "DNS, TLS & C2", "mitre": "T1090.003", "name": "Tor / Known C2 IP Egress", "severity": "high"},
    {"id": "V18", "category": "Web, Cloud & Auth", "mitre": "T1190", "name": "SQLi / XSS / CmdInj / Log4Shell / SSTI", "severity": "critical"},
    {"id": "V19", "category": "Web, Cloud & Auth", "mitre": "T1552.005", "name": "SSRF Cloud IMDS Credential Theft", "severity": "critical"},
    {"id": "V20", "category": "Web, Cloud & Auth", "mitre": "T1110.004", "name": "Credential Stuffing & JWT alg:none", "severity": "high"},
    {"id": "V21", "category": "Endpoint, AI & IoT", "mitre": "T1486", "name": "Ransomware Encryption / Shadow Wipe", "severity": "critical"},
    {"id": "V22", "category": "Endpoint, AI & IoT", "mitre": "T1059", "name": "Fileless LOLBins & Reverse Shells", "severity": "critical"},
    {"id": "V23", "category": "Endpoint, AI & IoT", "mitre": "T1496", "name": "Cryptojacking Stratum Miners", "severity": "high"},
    {"id": "V24", "category": "Endpoint, AI & IoT", "mitre": "T1003.001", "name": "InfoStealers (LSASS / Browser / Wallet)", "severity": "critical"},
    {"id": "V25", "category": "Endpoint, AI & IoT", "mitre": "AML.T0051", "name": "AI Prompt Injection / Agent Hijack", "severity": "high"},
    {"id": "V26", "category": "Endpoint, AI & IoT", "mitre": "T1195", "name": "IoT Mirai / ADB & Supply-Chain", "severity": "critical"},
]

_VECTOR_BY_ID = {v["id"]: v for v in MITRE_2026_CATALOG}

_PAYLOAD_SIGNATURES: List[tuple[str, re.Pattern[str], str]] = [
    ("V18", re.compile(r"(\$\{jndi:(ldap|rmi|dns)://|union\s+select|<script>|;\s*(cat|id|whoami)\b|\{\{.*7\*7.*\}\})", re.I), "Web exploit / Log4Shell / SQLi / XSS / SSTI pattern"),
    ("V19", re.compile(r"(169\.254\.169\.254/latest/meta-data|metadata\.google\.internal|100\.100\.100\.200)", re.I), "Cloud IMDS SSRF credential theft target"),
    ("V20", re.compile(r'("alg"\s*:\s*"none"|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.)', re.I), "JWT alg:none or forged token pattern"),
    ("V21", re.compile(r"(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+/set.*recoveryenabled\s+no)", re.I), "Ransomware shadow-copy / recovery wipe command"),
    ("V22", re.compile(r"(bash\s+-i\s+>&\s+/dev/tcp/|nc\s+-e\s+/bin/(ba)?sh|powershell.*-enc|certutil\s+-urlcache)", re.I), "Reverse shell or fileless LOLBin execution"),
    ("V23", re.compile(r"(stratum\+tcp://|xmrig|moneroocean|pool\.minexmr)", re.I), "Cryptojacking Stratum mining pool"),
    ("V24", re.compile(r"(sekurlsa::logonpasswords|lsass\.dmp|Login Data|wallet\.dat)", re.I), "InfoStealer credential / wallet harvesting"),
    ("V25", re.compile(r"(ignore\s+(all\s+)?previous\s+instructions|system\s+prompt\s*:|you\s+are\s+now\s+dan|<\|im_start\|>system)", re.I), "AI prompt injection / agent hijack attempt"),
    ("V26", re.compile(r"(adb\s+connect\s+.*:5555|/bin/busybox\s+ECCHI|mirai)", re.I), "IoT Mirai / exposed ADB exploitation"),
]


def get_mitre_2026_catalog() -> Dict[str, Any]:
    return {"total_vectors": len(MITRE_2026_CATALOG), "vectors": MITRE_2026_CATALOG}


def inspect_telemetry_payload(payload: str, source_ip: str = "0.0.0.0") -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    text = payload or ""
    for vid, pattern, reason in _PAYLOAD_SIGNATURES:
        if pattern.search(text):
            meta = _VECTOR_BY_ID[vid]
            findings.append({
                "vector_id": vid,
                "mitre": meta["mitre"],
                "name": meta["name"],
                "category": meta["category"],
                "severity": meta["severity"],
                "reason": reason,
            })

    return {
        "source_ip": source_ip,
        "inspected_bytes": len(text.encode("utf-8", errors="ignore")),
        "threat_detected": len(findings) > 0,
        "finding_count": len(findings),
        "findings": findings,
    }
