# Splunk Brute Force Attack Detection Lab

## Overview
This project showcases a home lab simulation of Windows authentication brute force activity generated from a Kali Linux attacker machine and detected using Splunk. A custom Splunk dashboard visualizes:
- Top failed logon event codes
- Failed logons by account / workstation
- Source distribution
- Event timeline spikes during attack waves

| Screenshot (Overview) | Screenshot (Detail) |
|-----------------------|---------------------|
| ![Dashboard Overview](images/dashboard_overview.png) | ![Dashboard Detail](images/dashboard_detail.png) |

## Lab Architecture
```
+-------------+        SSH/RDP/SMB/WinRM Attempts        +------------------+
|  Kali Box   |  -->  Brute Force Auth Against Windows   |  Windows Target  |
| (Attacker)  |                                         /|\ (WinEvent Logs) |
+------+------+                                          |
       |                                                  | WinEventLog:Security
       | Forwarded via Splunk Universal Forwarder         |
       v                                                  v
+----------------+        Index + Search        +------------------------------+
|  Splunk UF     |  --->  Splunk Indexer        |  Splunk Search Head / UI     |
+----------------+                              +------------------------------+
```

## Data Sources
| Source | Description |
|--------|-------------|
| Windows Security Event Log | EventCodes 4624 (successful logon), 4625 (failed logon), 5379, 4672, etc. |
| Splunk Index | Custom index (e.g., `winevent_security`) storing forwarded security logs |
| Attack Traffic | Hydra / custom scripts from Kali generating repeated bad credentials |

## Attack Simulation
Example Hydra command (RDP brute force as illustration):
```bash
hydra -l administrator -P /usr/share/wordlists/rockyou.txt rdp://TARGET_IP
```
(Use only inside your legal lab.)

## Core Detection Logic (SPL)

### 1. Failed Logon Volume & Top Accounts
```spl
index=winevent_security sourcetype=WinEventLog:Security EventCode=4625
| stats count by Account_Name Workstation_Name
| sort - count
| head 20
```

### 2. Brute Force Burst (Threshold-Based)
```spl
index=winevent_security EventCode=4625
| bin _time span=5m
| stats count dc(src_ip) values(src_ip) as src_ips by _time Account_Name
| where count >= 15
| sort - _time
```

### 3. Distinguish Success After Failures (Potential Compromise)
```spl
index=winevent_security (EventCode=4625 OR EventCode=4624)
| eval status=case(EventCode=4625,"fail", EventCode=4624,"success")
| transaction Account_Name maxspan=15m
| search eventcount>1 status="success" duration>0
| table _time Account_Name duration eventcount
```

### 4. Failed Logons by EventCode
```spl
index=winevent_security EventCode IN (4625,4624,4672,5379,4799,5061,5058,4616,5382,4798)
| stats count by EventCode
| sort - count
```

### 5. Timeline (Per-Hour)
```spl
index=winevent_security EventCode=4625
| timechart span=1h count
```

## Dashboard
The included dashboard XML (`splunk/password_attack_dashboard.xml`) assembles:
- Time range picker
- Single Value / Bar (Top EventCodes)
- Pie: Events by Source / Workstation
- Bar: Top Failed Accounts
- Line: Event Over Time

## File Structure
```
splunk-bruteforce-detection-lab/
├── README.md
├── LICENSE
├── .gitignore
├── images/
│   ├── dashboard_overview.png
│   └── dashboard_detail.png
└── splunk/
    ├── password_attack_dashboard.xml
    └── detections/
        └── bruteforce_detection.spl
```

## How to Reproduce
1. Spin up:
   - Windows VM (enable Security Audit Policies for Logon Events).
   - Kali Linux VM (attacker).
   - Splunk Enterprise / Free or Splunk Free Trial (Indexer/Search Head) + Universal Forwarder on Windows.
2. Configure Windows Event Forwarding or Splunk UF:
   - inputs.conf example:
     ```
     [WinEventLog://Security]
     disabled = 0
     index = winevent_security
     renderXml = false
     checkpointInterval = 5
     ```
3. Run brute force attempts (short & controlled).
4. Validate events appear in Splunk:
   ```
   index=winevent_security EventCode=4625 | head 5
   ```
5. Import / create dashboard:
   - Apps > Search & Reporting > Dashboards > Create
   - Switch to Source, paste XML, Save.
6. Populate visuals with SPL panels above.

## Hardening / Enhancements
- Add risk-based alerting (RBA) tags.
- Integrate correlation search to send email / webhook on threshold triggers.
- Add GeoIP enrichment for external brute-force (in perimeter scenarios).
- Extend to Linux auth logs (sshd) for cross-platform detection.
- Add MITRE ATT&CK tagging: Technique T1110 (Brute Force).

## Ethical Notice
All actions conducted in an isolated home lab with systems you own or have explicit permission to test. Never run brute force tooling against unauthorized targets.

## Future Work
- Add detection for password spraying (low-and-slow failures across many accounts).
- Add statistical baselining (e.g., average failed logons per user).
- Containerized deployment with Docker Compose for Splunk + scripted traffic generator.
- Integration with SIEM correlation → automatic enrichment in ticketing system.

## License
See [LICENSE](LICENSE).

## Author
Kutkarsh (GitHub: @Kutkarsh24)

Happy analyzing! Contributions (dashboards, new detections) are welcome via pull request.
