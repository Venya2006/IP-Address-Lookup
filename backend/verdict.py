"""Block / Investigate / Ignore, always with reasons. Change the thresholds to suit your team."""

VT_BLOCK = 5            # this many VirusTotal vendors saying "malicious" means Block
ABUSE_BLOCK = 75        # AbuseIPDB confidence (%) that means Block
ABUSE_INVESTIGATE = 25  # AbuseIPDB confidence (%) that means Investigate

# The risk level shown on screen for each verdict.
RISK_LEVELS = {"Ignore": "Low", "Investigate": "Medium", "Block": "High"}


def decide(report):
    """Returns the verdict, reasons, cautions and risk (Low, Medium, High or Critical)."""
    result = _choose_verdict(report)
    risk = RISK_LEVELS[result["verdict"]]
    # Two or more signals that would each justify a block on their own make it Critical.
    if result.pop("block_signal_count", 0) >= 2:
        risk = "Critical"
    return {**result, "risk": risk}


def _choose_verdict(report):
    if not report["is_global"]:
        return {"verdict": "Ignore", "reasons": ["Not a public address: nothing to block at the perimeter. "
                "If it is part of an alert, check the device in your own logs."], "cautions": []}

    block_reasons = []        # strong signals: any one of them means Block
    investigate_reasons = []  # weaker signals: worth a closer look
    cautions = []             # things to keep in mind before acting

    list_hits = report["lists"]["hits"]
    unavailable_lists = report["lists"]["unavailable"]
    virustotal = report["sources"].get("virustotal")
    abuseipdb = report["sources"].get("abuseipdb")
    # The newest note that marked this address safe or malicious, if there is one.
    team_mark = next((note for note in report["notes"] if note["mark"] in ("safe", "malicious")), None)

    # --- Collect the evidence ---
    if "feodo" in list_hits:
        botnet = list_hits["feodo"]
        reason = (f"Feodo Tracker lists it as a botnet server "
                  f"({botnet.get('malware') or 'unknown'}, {botnet.get('status') or 'unknown'})")
        # A server that is still online is more urgent than an old one.
        (block_reasons if botnet.get("status") == "online" else investigate_reasons).append(reason)

    if "spamhaus" in list_hits:
        block_reasons.append(f"In a Spamhaus DROP range ({list_hits['spamhaus'].get('ref') or 'no reference'})")

    if virustotal and virustotal.get("found") and virustotal["flagged"]:
        reason = (f"VirusTotal: {len(virustotal['flagged'])}/{virustotal['total']} vendors flag it "
                  f"({virustotal['malicious']} malicious)")
        (block_reasons if virustotal["malicious"] >= VT_BLOCK else investigate_reasons).append(reason)

    abuse_score = (abuseipdb or {}).get("abuseConfidenceScore") or 0
    if abuse_score >= ABUSE_INVESTIGATE:
        reason = f"AbuseIPDB confidence {abuse_score}% from {abuseipdb.get('totalReports')} reports"
        (block_reasons if abuse_score >= ABUSE_BLOCK else investigate_reasons).append(reason)

    if "tor" in list_hits or (abuseipdb and abuseipdb.get("isTor")):
        investigate_reasons.append("Tor exit node")

    if team_mark and team_mark["mark"] == "malicious":
        block_reasons.insert(0, f"Your team marked it malicious: {team_mark['text']}")

    # --- Collect the cautions ---
    if unavailable_lists:
        cautions.append("Lists not checked: " + ", ".join(unavailable_lists))
    if report["lists"]["stale"]:
        cautions.append("Lists more than two days old: " + ", ".join(report["lists"]["stale"]))

    # --- Choose the verdict, most important rule first ---
    if team_mark and team_mark["mark"] == "safe":
        # Trusted by the team, but still show what others reported.
        cautions += [f"Still reported: {reason}" for reason in block_reasons + investigate_reasons]
        return {"verdict": "Ignore", "reasons": [f"Your team marked it safe: {team_mark['text']}"],
                "cautions": cautions}
    if block_reasons:
        return {"verdict": "Block", "reasons": block_reasons + investigate_reasons, "cautions": cautions,
                "block_signal_count": len(block_reasons)}
    if investigate_reasons:
        return {"verdict": "Investigate", "reasons": investigate_reasons, "cautions": cautions}

    # Never call something clean when it was not really checked.
    missing_data = []
    if not (abuseipdb or (virustotal and virustotal.get("found"))):
        missing_data.append("neither AbuseIPDB nor VirusTotal gave a result")
    if {"Spamhaus DROP", "Feodo Tracker"} & set(unavailable_lists):
        missing_data.append("a blocklist could not be loaded")
    if missing_data:
        return {"verdict": "Investigate", "reasons": ["Not enough data: " + " and ".join(missing_data)],
                "cautions": cautions}
    return {"verdict": "Ignore",
            "reasons": ["No sign of abuse in the sources that answered."],
            "cautions": cautions}
