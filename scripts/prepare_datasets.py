"""Prepare clean, deduplicated real-world URL datasets for LlamaShield benchmarking.

Sources (stored in llamaShield/data/):
  - Tranco Top 1M (top-1m.csv): ranked benign domains
  - OpenPhish (openphish.txt): active phishing URLs
  - URLhaus (urlhaus_hostfile.txt): active malware distribution domains
  - Phishing Army Extended (phishing_army.txt): phishing domains
  - StevenBlack Unified Hosts (stevenblack_hosts.txt): malware/adware hosts
  - OISD Big (oisd_big.txt): large-scale internet blocklist
"""

import os
import csv

DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data"))


def parse_domain_or_url(line: str) -> str:
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("!"):
        return ""
    # Strip inline comments
    if "#" in s and "://" not in s:
        s = s.split("#", 1)[0].strip()
    # Handle hosts-file format: "0.0.0.0 evil.com" or "127.0.0.1 evil.com"
    parts = s.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1", "255.255.255.255") or (
        len(parts) >= 2 and (parts[0].startswith("fe80::") or parts[0].startswith("ff0"))
    ):
        s = parts[1].strip()
    elif len(parts) > 1:
        s = parts[0].strip()
    # Strip wildcard prefix from OISD ("*.example.com" -> "example.com")
    if s.startswith("*."):
        s = s[2:]
    s = s.strip().lower()
    if s in (
        "localhost", "localhost.localdomain", "local", "broadcasthost",
        "0.0.0.0", "ip6-localhost", "ip6-loopback", "ip6-localnet",
        "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "",
    ):
        return ""
    return s


def extract_host(entry: str) -> str:
    s = entry
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if ":" in s and not s.startswith("["):
        s = s.rsplit(":", 1)[0]
    return s.rstrip(".").lower()


def load_feed(filename: str):
    path = os.path.join(DATA_DIR, filename)
    entries = []
    if not os.path.exists(path):
        print(f"  [WARN] Missing {filename}")
        return entries
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            item = parse_domain_or_url(line)
            if item:
                entries.append(item)
    print(f"  Loaded {filename:24s}: {len(entries):>9,d} raw entries")
    return entries


def main():
    print("=== Preparing Real-World Datasets ===")
    feed_order = [
        ("openphish.txt", "OpenPhish"),
        ("urlhaus_hostfile.txt", "URLhaus"),
        ("phishing_army.txt", "Phishing Army"),
        ("stevenblack_hosts.txt", "StevenBlack"),
        ("oisd_big.txt", "OISD Big"),
    ]

    threats_ordered = []
    threat_seen = set()
    threat_hosts = set()

    for fname, label in feed_order:
        items = load_feed(fname)
        added = 0
        for it in items:
            if it not in threat_seen:
                threat_seen.add(it)
                threats_ordered.append(it)
                threat_hosts.add(extract_host(it))
                added += 1
        print(f"    -> {label:16s}: +{added:,d} unique (total={len(threats_ordered):,d})")

    # Load Tranco Top 1M benign domains
    tranco_path = os.path.join(DATA_DIR, "top-1m.csv")
    benign_ordered = []
    overlap_removed = 0
    with open(tranco_path, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 2:
                continue
            dom = row[1].strip().lower()
            if not dom:
                continue
            if dom in threat_hosts or dom in threat_seen:
                overlap_removed += 1
                continue
            benign_ordered.append(dom)

    print(f"  Loaded top-1m.csv (Tranco): {len(benign_ordered):>9,d} clean benign domains (removed {overlap_removed:,d} overlapping with blocklists)")

    # Split benign: Top 4,000 -> L0 Allowlist, remaining -> Unseen Benign Evaluation Set
    l0_allowlist = benign_ordered[:4000]
    benign_unseen = benign_ordered[4000:]

    # Split threats across L1 (hot), L2 (warm), L3 (cold)
    l1_threats = threats_ordered[:20000]
    l2_threats = threats_ordered[20000:120000]
    l3_threats = threats_ordered[120000:]

    outputs = {
        "prep_l0_allowlist.txt": l0_allowlist,
        "prep_benign_unseen.txt": benign_unseen,
        "prep_l1_threats.txt": l1_threats,
        "prep_l2_threats.txt": l2_threats,
        "prep_l3_threats.txt": l3_threats,
    }
    for fname, data in outputs.items():
        out_path = os.path.join(DATA_DIR, fname)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(data) + "\n")
        print(f"  Wrote {fname:24s}: {len(data):>9,d} entries")


if __name__ == "__main__":
    main()
