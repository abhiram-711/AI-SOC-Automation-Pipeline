<div align="center">

# 🛡️ AI-SOC Automation Pipeline

### Automated Tier-1 alert triage with Wazuh, n8n and an LLM agent

*A free, self-hosted pipeline that turns a raw Wazuh alert into an enriched, scored, AI-triaged and routed incident, with no manual steps.*

[![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-3DDC97?style=flat-square)](https://wazuh.com)
[![n8n](https://img.shields.io/badge/Automation-n8n-EA4B71?style=flat-square)](https://n8n.io)
[![Groq](https://img.shields.io/badge/LLM-Llama%203.3%2070B-FFB84D?style=flat-square)](https://groq.com)
[![MITRE ATT&CK](https://img.shields.io/badge/Mapped%20to-MITRE%20ATT%26CK-C0392B?style=flat-square)](https://attack.mitre.org)
[![Atomic Red Team](https://img.shields.io/badge/Tested%20with-Atomic%20Red%20Team-FF6B35?style=flat-square)](https://atomicredteam.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)](./LICENSE)

[How it works](#-how-it-works) · [Results](#-results) · [Quick start](#-quick-start) · [Security notes](#-security-notes) · [Roadmap](#%EF%B8%8F-roadmap)

</div>

---

<div align="center">

![The complete n8n workflow](./docs/images/n8n_workflow.png)

<sub>The 31-node n8n workflow: webhook → normalize → fingerprint and de-duplicate → enrich → score → AI triage → Slack and Jira</sub>

</div>

---

## 📊 At a glance

| | |
|---|---|
| ⚡ **5.24 s** | From webhook to Jira ticket on a live LSASS credential-dump attack (n8n execution #1200) |
| 🧩 **31 nodes** | One n8n workflow, from ingestion to routing |
| 🎯 **13 signals** | Weighted, explainable 0–100 threat score with a reason for every point |
| 🔇 **≈89% fewer** | Alerts processed during a burst test (27 raised → 3 processed) |
| 💸 **₹0 licence cost** | Open-source tools plus free-tier APIs |

## 📌 The problem

Every SOC drowns in alerts. Most are noise, a few are real, and each one needs the same Tier-1 checks before anyone knows which is which:

- Is this IP known to be malicious?
- Is this file hash malware?
- How important is this machine?
- Which MITRE ATT&CK technique is this?
- Should this be escalated?

Almost all of these are lookups a machine can do in seconds. Only the final judgement needs reasoning. This project automates the lookups and boxes the judgement into one tightly constrained AI step.

## ⚙️ How it works

| # | Stage | What happens |
|---|---|---|
| 1 | **Ingest** | Wazuh forwards every alert at rule level **7+** to an n8n webhook through a custom integration script (10 s timeout, 3 retries). |
| 2 | **Normalize** | Nested Linux and Windows/Sysmon alert JSON is flattened into one schema; missing fields default to `"N/A"`. |
| 3 | **De-duplicate** | Seven fields (rule ID, agent ID, decoder, location, source user, destination user, command) are hashed with **SHA-256** and looked up in a cache. **New** → insert; **Expired** (5+ min) → reset; **Duplicate** (< 5 min) → count +1 and stop. |
| 4 | **Enrich** | Parallel branches add **asset criticality**, **AbuseIPDB** 90-day abuse confidence, **VirusTotal** IP votes and **VirusTotal** file analysis, then a 5-input merge. |
| 5 | **Score** | Weighted signals produce a **0–100** score with human-readable reasons. |
| 6 | **AI triage** | **Llama 3.3 70B** on Groq returns a schema-validated verdict: True Positive, False Positive or Needs Human Review. |
| 7 | **Route** | True Positive → Slack `#soc-ticket` (+ Jira ticket when required); Needs Human Review → Slack `#need-to-review-log`; False Positive → dropped. |

### 🏗️ Architecture

<div align="center">
<img src="./docs/images/architecture.png" alt="Five-layer architecture" width="420">
</div>

```mermaid
flowchart LR
    A[Wazuh Agents<br/>Sysmon · Event Log · auditd] --> B[Wazuh Manager<br/>rules · MITRE mapping]
    B -->|level 7+| C[custom-n8n.py<br/>integration]
    C -->|POST JSON| D[n8n Webhook]
    D --> E[Normalize]
    E --> F[SHA-256 fingerprint<br/>+ cache lookup]
    F -->|Duplicate| X[Count +1, stop]
    F -->|New / Expired| G[Asset criticality]
    G --> H[AbuseIPDB + VirusTotal IP]
    G --> I[VirusTotal file hash]
    H --> J[Merge]
    I --> J
    J --> K[Threat score 0–100]
    K --> L[AI SOC Triage Agent<br/>Llama 3.3 70B]
    L -->|True Positive| M[Slack #soc-ticket]
    M -->|required| N[Jira ticket]
    L -->|Needs Review| O[Slack #need-to-review-log]
    L -->|False Positive| P[Dropped]
```

### 🎯 Threat scoring

<img src="./docs/images/score_weights.png" alt="Maximum points per scoring signal" width="520">

| Signal | Condition | Points |
|---|---|---|
| Wazuh rule level | 12+ / 9–11 / 6–8 | +40 / +25 / +10 |
| AbuseIPDB confidence | >80 / 51–80 / 21–50 | +40 / +25 / +10 |
| VirusTotal file score | file risk × 0.55 | up to +50 |
| VirusTotal IP votes | per malicious vote | +5 (max +30) |
| Command pattern | regex match (e.g. `curl \| sh`, `-EncodedCommand`, `nc -e`) | +25 |
| Asset criticality | critical or high / medium | +20 / +10 |
| High-risk Windows Event ID | 4688, 1102, 4720, 7045, … | +20 |
| Repetition | pattern seen more than 5 times | +15 |

**Verdict bands:** `81–100` Critical · `51–80` Likely True Positive · `21–50` Needs Review · `0–20` Likely False Positive.
No single signal can push an alert into the True Positive band on its own; it always takes at least two.

### 🤖 The AI analyst

The agent acts as a SOC Level-1 analyst under strict rules: use only the evidence provided, never invent details, lower confidence when evidence is thin, and prefer **Needs Human Review** over a confident guess. A structured output parser enforces this schema:

```json
{
  "verdict": "True Positive | False Positive | Needs Human Review",
  "confidence": "High | Medium | Low",
  "justification": "cites the score, IPs, hashes and rule match",
  "attack_summary": "one-line title, reused for the Jira ticket",
  "suggested_action": "...",
  "log_source": "...",
  "investigation_window": "±30 min (2 h for lateral movement, persistence, exfiltration)",
  "search_queries": ["ready-to-run Wazuh queries"],
  "indicators_of_compromise": ["..."],
  "recommended_severity": "P1 | P2 | P3 | P4",
  "jira_ticket_required": true,
  "mitre_tactic": "...",
  "mitre_technique": "..."
}
```

**Prompt-injection safety:** alert text (an attacker controls command lines, log lines and file names) is passed as data, and the agent has **no tools**. It cannot run commands or call APIs, so a manipulated alert can at worst produce a wrong verdict, and uncertain verdicts still land in front of a human.

## 📈 Results

### Live attack: LSASS credential dump (T1003.001)

Atomic Red Team ran PowerShell reading LSASS memory on a monitored Windows endpoint.

| Stage | Observed |
|---|---|
| Detection | Sysmon Event ID 10 (process access), Wazuh rule level Critical |
| Asset | `DESKTOP-MK7I4VP` (criticality: high) |
| MITRE | Credential Access · T1003.001 LSASS Memory |
| Score | **60** = asset +20, rule level +40 → Likely True Positive |
| AI verdict | **True Positive**, citing the score, the Sysmon rule match and the asset |
| Response | Slack alert + Jira ticket **KAN-12**, priority **Highest** |
| End to end | **5.24 s** (n8n execution #1200) |

<table>
<tr>
<td width="50%"><img src="./docs/images/slack_alert.png" alt="Slack alert"><br><sub>Slack alert with justification, IOCs and a search query</sub></td>
<td width="50%"><img src="./docs/images/jira_ticket.png" alt="Jira ticket"><br><sub>Jira ticket created automatically</sub></td>
</tr>
</table>

### Alert-storm suppression

A rule firing every 20 s for 3 minutes, then quiet for 7, over 30 minutes: Wazuh raised **27** alerts and the pipeline processed **3**. Repeats are still counted and can add to the score.

<img src="./docs/images/dedup_effect.png" alt="Alerts raised vs processed" width="560">

### Scoring scenarios

| Scenario | Score | Band |
|---|---|---|
| **S1 LSASS access (observed live)** | **60** | Likely True Positive |
| S2 Encoded PowerShell on a critical host | 100 (capped) | Critical |
| S3 Linux `curl \| sh` from `/tmp` | 60 | Likely True Positive |
| S4 Brute force from a known-bad IP | 100 (capped) | Critical |
| S5 Known-malware file hash | 99 | Critical |
| S6 Noisy rule repeating ×8 | 35 | Needs Review |
| S7 Routine admin event, low-value asset | 10 | Likely False Positive |

## 🧰 Tech stack

| Layer | Tools |
|---|---|
| SIEM / XDR | [Wazuh](https://wazuh.com) Manager, Indexer, Dashboard and Agents |
| Telemetry | Sysmon, Windows Event Log, auditd |
| Orchestration | [n8n](https://n8n.io) community edition in Docker, n8n Data Tables |
| LLM | [Groq](https://groq.com) · `llama-3.3-70b-versatile`, n8n AI Agent + Structured Output Parser |
| Threat intel | [AbuseIPDB](https://www.abuseipdb.com), [VirusTotal](https://www.virustotal.com) |
| Alerting / ticketing | Slack, Jira Cloud |
| Validation | [Atomic Red Team](https://atomicredteam.io), [MITRE ATT&CK](https://attack.mitre.org) |

## 📂 Repository structure

```
.
├── workflow/
│   └── EDR_detection_AI.json        # n8n workflow export (API keys replaced with placeholders)
├── tables/
│   ├── aler_cache.csv               # De-duplication cache schema
│   ├── asset_criticality.csv        # Agent ID → criticality lookup
│   └── ip_tables.csv
├── docs/
│   ├── Wazuh_n8n_Workflow_Documentation.docx   # Full step-by-step build guide
│   └── n8n_workflow
├── LICENSE
└── README.md
```

## 🚀 Quick start

> The complete, node-by-node build guide is in [`docs/Wazuh_n8n_Workflow_Documentation.docx`](./docs/Wazuh_n8n_Workflow_Documentation.docx). This is the short version.

### Prerequisites

- Docker (host for n8n)
- An Ubuntu 22.04/24.04 VM for the Wazuh Manager, with a static IP
- One or more Windows/Linux endpoints for Wazuh Agents (Sysmon recommended on Windows)
- Accounts/keys: AbuseIPDB, VirusTotal, Groq, a Slack bot token, Jira Cloud API access

### 1. Run n8n

```bash
docker volume create n8n_data

docker run -d --name n8n \
  -p 5678:5678 \
  -v n8n_data:/home/node/.n8n \
  -e GENERIC_TIMEZONE="Asia/Kolkata" \
  -e TZ="Asia/Kolkata" \
  n8nio/n8n
```

Open `http://localhost:5678` and finish first-run setup.

### 2. Install Wazuh and enroll agents

```bash
# Wazuh Manager (all-in-one, single node)
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

```powershell
# Windows agent (PowerShell as Administrator)
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-<version>.msi -OutFile $env:tmp\wazuh-agent.msi
msiexec.exe /i $env:tmp\wazuh-agent.msi /q WAZUH_MANAGER='<WAZUH_MANAGER_IP>'
NET START WazuhSvc
```

### 3. Install the integration on the Wazuh Manager

```bash
sudo cp integration/custom-n8n.py integration/custom-n8n /var/ossec/integrations/
sudo chmod 750 /var/ossec/integrations/custom-n8n /var/ossec/integrations/custom-n8n.py
sudo chown root:wazuh /var/ossec/integrations/custom-n8n /var/ossec/integrations/custom-n8n.py
```

Add the block from [`integration/ossec-integration.xml`](./integration/ossec-integration.xml) inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`, set `<N8N_HOST_IP>`, then:

```bash
sudo systemctl restart wazuh-manager
grep -i integration /var/ossec/logs/ossec.log
```

> While testing, use n8n's `.../webhook-test/wazuh-alert` URL with **Listen for test event**. Switch to `.../webhook/wazuh-alert` and activate the workflow for production.

### 4. Create the n8n Data Tables

Create `aler_cache` and `asset_criticality` in n8n using the columns in [`tables/`](./tables). Add one `asset_criticality` row per Wazuh agent ID (`critical`, `high`, `medium` or `low`).

### 5. Import and configure the workflow

1. In n8n, **Import from File** → [`workflow/EDR_detection_AI.json`](./workflow/EDR_detection_AI.json).
2. Create credentials for **Groq**, **Slack**, **Jira Cloud** and **VirusTotal**, and attach them to their nodes.
3. In **Check AbuseIPDB Reputation** and **Check VirusTotal IP Reputation**, replace `YOUR_ABUSEIPDB_API_KEY` and `YOUR_VIRUSTOTAL_API_KEY`. Better still, move them into an n8n **Header Auth** credential so the keys never appear in an export.
4. Point the Slack nodes at your channels and the Jira node at your project.
5. Activate the workflow.

### 6. Test with Atomic Red Team

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics

Invoke-AtomicTest T1003.001 -PathToAtomicsFolder .\atomics -GetPrereqs
Invoke-AtomicTest T1003.001 -PathToAtomicsFolder .\atomics
Invoke-AtomicTest T1003.001 -PathToAtomicsFolder .\atomics -Cleanup
```

Only run attack simulations on lab machines you own. You should see the alert in Wazuh, a successful n8n execution, a Slack message and (for True Positives that need one) a Jira ticket.

## 🔐 Security notes

- **Never commit API keys.** Keep every key in the n8n credential store and check exports before pushing.
- The integration script runs as `root:wazuh` with mode `750` and logs to `/tmp/custom-n8n.log`.
- Use a hard-to-guess webhook path in production, and keep n8n off the public internet.
- The AI agent has no tools and only advises; routing reads only the parsed schema fields.

## ⚠️ Limitations

- Tested in a lab with a few endpoints and a limited set of ATT&CK techniques, not at enterprise alert volume.
- AI verdicts were reviewed qualitatively; there is no labelled dataset yet for false-positive/false-negative rates.
- Free-tier limits on AbuseIPDB, VirusTotal and Groq cap throughput.
- Because each duplicate refreshes `last_seen`, a continuous storm is reported once until it pauses for 5 minutes.

## 🗺️ Roadmap

- [ ] Feedback loop that learns from analyst overrides
- [ ] "Still occurring" notifications when a suppressed pattern crosses a threshold
- [ ] Approval-gated response (host isolation, IP blocking) via Wazuh active response
- [ ] Cloud and identity log sources
- [ ] Broader Atomic Red Team coverage and a measured accuracy benchmark
- [ ] Retrieval-augmented triage over runbooks and past incidents

## 🎓 About

Built as a B.Tech CSE (Cybersecurity) capstone project at **SR University**, Warangal.

## 🤝 Contributing

Issues and pull requests are welcome, especially on scoring weights, new enrichment sources and additional attack-technique coverage.

## 📄 License

[MIT](./LICENSE)

## 📬 Contact

Built by **Fazal Shaik** · [LinkedIn](https://www.linkedin.com/in/fazal-shaikk)

---

<div align="center">
<sub>If this saved you time, a ⭐ on the repo goes a long way.</sub>
</div>
