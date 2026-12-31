"""What did they want? Rules that read the recorded sessions. No model decides here, so every finding points at a line."""
import hashlib
import re
from collections import Counter, defaultdict
from urllib.parse import urlsplit

SEVERE = {"T1496", "T1105", "T1098.004", "T1053.003", "T1021.004", "T1003.008", "T1552.001", "T1486", "T1562.004", "T1078"}
TECHNIQUES = [  # (MITRE ATT&CK, name, pattern)
    ("T1105", "Download of tools", r"\b(?:wget|curl|tftp|ftpget)\b.*(?:https?://|ftp://|\d+\.\d+\.\d+\.\d+)"),
    ("T1496", "Crypto mining", r"xmrig|minerd|stratum\+|cryptonight|\bkinsing\b|--donate-level"),
    ("T1098.004", "Own SSH key added", r"(?:>|tee|cp|mv).*authorized_keys"),
    ("T1053.003", "Cron job", r"crontab\s+(?!-l)|(?:>|tee).*/etc/cron"),
    ("T1543.002", "System service", r"systemctl\s+enable|(?:>|tee).*/systemd/system"),
    ("T1136.001", "New user account", r"\b(?:useradd|adduser)\b"),
    ("T1098", "Password changed", r"(?:^|[;&|]\s*)passwd\b|\bchpasswd\b"),
    ("T1003.008", "Password hashes read", r"/etc/shadow"),
    ("T1552.001", "Secrets in files", r"\.env\b|backup\.sh|\.aws/credentials|config\.php|(?:grep|find).*passw"),
    ("T1552.003", "Secrets in shell history", r"\bcat\b.*_history"),
    ("T1552.004", "Private keys", r"id_rsa|id_ed25519|\*?\.pem\b"),
    ("T1021.004", "Moving on over SSH", r"\b(?:ssh|scp|sshpass)\s+(?!-V)[^|;]*@?\d+\.\d+\.\d+\.\d+|\bssh\s+\w+@"),
    ("T1046", "Port scan", r"\b(?:nmap|masscan|zmap)\b|/dev/tcp/"),
    ("T1070.003", "Shell history hidden", r"history\s+-c|HISTFILE|HISTSIZE=0|rm\b.*_history"),
    ("T1070.002", "Logs deleted", r"(?:rm\b|>|truncate|shred).*(?:/var/log|wtmp|lastlog)"),
    ("T1070.004", "Files deleted", r"\brm\s+-\w*[rf]"),
    ("T1222.002", "File made executable", r"\bchmod\s+(?:\+x|[0-7]*[1357][0-7]*)\b"),
    ("T1562.004", "Firewall switched off", r"iptables\s+-F|ufw\s+disable|systemctl\s+(?:stop|disable)\s+(?:ufw|firewalld)"),
    ("T1562.001", "Protection switched off", r"setenforce\s+0|(?:pkill|kill|systemctl\s+stop).*(?:auditd|falcon|clamav|aliyun)"),
    ("T1140", "Hidden commands decoded", r"base64\s+(?:-d|--decode)|echo\s+-\w*e\w*\s+.*\\x"),
    ("T1497.001", "Looks for a trap", r"busybox\s+[A-Z]{4,}|dmidecode|systemd-detect-virt|cowrie|honeypot"),
    ("T1082", "System information", r"\buname\b|/proc/(?:cpuinfo|version|meminfo)|\blscpu\b|\bnproc\b|os-release|\bdf\b|\bfree\b"),
    ("T1033", "Who is logged in", r"(?:^|[;&|]\s*)(?:whoami|id|w|who|last)\b"),
    ("T1057", "Process list", r"(?:^|[;&|]\s*)(?:ps|top)\b"),
    ("T1016", "Network settings", r"\bifconfig\b|\bip\s+(?:a|addr|r|route)\b|/etc/(?:hosts|resolv\.conf)"),
    ("T1049", "Network connections", r"\bnetstat\b|(?:^|[;&|]\s*)ss\b"),
    ("T1083", "Files and folders", r"(?:^|[;&|]\s*)(?:ls|find)\b"),
    ("T1087.001", "User list", r"/etc/passwd"),
]
COMPILED = [(i, n, re.compile(p)) for i, n, p in TECHNIQUES]
ADDRESS = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)")
LINK = re.compile(r"(?:https?|ftp)://[^\s'\"|;&<>)`]+")
OURS = ("10.20.0.", "127.", "0.0.0.0")


def techniques(session, tries=None):
    """[{"id", "name", "proof"}], each with the first line that shows it. `tries` counts all logins from the address: many bots connect again for each password."""
    found = {}
    tries = tries or len(session["logins"])
    if session["logins"] and tries >= 3:
        found["T1110.001"] = ("Password guessing", f"{tries} logins from this address")
    for entry in session["logins"]:
        if entry["bait_of"]:
            found["T1078"] = ("Stolen password used", f"{entry['user']}: planted for {entry['bait_of']}")
    for c in session["commands"]:
        for tid, name, pattern in COMPILED:
            if tid not in found and pattern.search(c["line"]):
                found[tid] = (name, c["line"][:200])
    return [{"id": i, "name": n, "proof": p} for i, (n, p) in found.items()]


def indicators(session):
    """Addresses worth blocking or looking up. Our own made-up hosts are left out."""
    lines = "\n".join(c["line"] for c in session["commands"])
    links = sorted({u.rstrip(".,") for u in LINK.findall(lines)})
    hosts = set()
    for u in links:
        try:
            hosts.add(urlsplit(u).hostname or "")
        except ValueError:
            pass
    hosts |= {a for a in ADDRESS.findall(lines) if all(int(n) < 256 for n in a.split("."))}
    return {"urls": links, "hosts": sorted(h for h in hosts if h and not h.startswith(OURS) and h != session["ip"])}


def pattern_of(session):
    """The same script from another address gives the same value: numbers, addresses and random names are taken out."""
    steps = [re.sub(r"\b[A-Z]{4,}\b|\d+", "#", LINK.sub("URL", c["line"])).strip() for c in session["commands"]]
    return hashlib.sha256("\n".join(steps).encode()).hexdigest()[:10] if len(steps) >= 2 else None


def kind(session, found):
    ids = {t["id"] for t in found}
    if not session["commands"]:
        return "scan" if not session["logins"] else "password guessing"
    if "T1496" in ids:
        return "crypto miner"
    if "T1078" in ids or "T1021.004" in ids:
        return "moves on"
    if {"T1552.001", "T1003.008", "T1552.004"} & ids:
        return "data thief"
    if "T1105" in ids:
        return "malware dropper"
    if {"T1098.004", "T1053.003", "T1136.001"} & ids:
        return "stays for later"
    return "looks around"


def hands(session):
    """A guess: people pause and mistype, scripts do not."""
    times = [c["at"] for c in session["commands"]]
    gaps = sorted(b - a for a, b in zip(times, times[1:]))
    if len(gaps) < 3:
        return "unknown"
    return "person" if gaps[len(gaps) // 2] > 1.5 else "script"


def study(session, tries=None):
    found = techniques(session, tries)
    score = min(100, sum(20 if t["id"] in SEVERE else 5 for t in found))
    return {**session, "techniques": found, **indicators(session), "pattern": pattern_of(session), "kind": kind(session, found), "hands": hands(session), "score": score}


def study_all(sessions):
    tries = Counter()
    for s in sessions:
        tries[s["ip"]] += len(s["logins"])
    return [study(s, tries[s["ip"]]) for s in sessions]


def summary(studied):
    groups = defaultdict(set)
    for s in studied:
        if s["pattern"]:
            groups[s["pattern"]].add(s["ip"])
    sources = Counter(c["source"] for s in studied for c in s["commands"])
    return {
        "visits": len(studied), "addresses": len({s["ip"] for s in studied}), "inside": sum(bool(s["commands"]) for s in studied),
        "logins": sum(len(s["logins"]) for s in studied), "commands": sources.total(), "answered_by": dict(sources),
        "kinds": dict(Counter(s["kind"] for s in studied).most_common()),
        "techniques": [{"id": i, "name": n, "visits": v} for (i, n), v in Counter((t["id"], t["name"]) for s in studied for t in s["techniques"]).most_common()],
        "passwords": Counter(f"{entry['user']} / {entry['password']}" for s in studied for entry in s["logins"]).most_common(10),
        "campaigns": sorted(({"pattern": p, "addresses": sorted(a)} for p, a in groups.items() if len(a) > 1), key=lambda g: -len(g["addresses"])),
        "stolen": [{"ip": s["ip"], "from": entry["bait_of"], "user": entry["user"]} for s in studied for entry in s["logins"] if entry["bait_of"]],
    }


def blocklist(studied, least=20):
    """Addresses that did more than knock."""
    return sorted({s["ip"] for s in studied if s["score"] >= least})
