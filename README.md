# Wazuh SIEM & Sysmon Home Lab

I have constructed a home SOC environment which allows me to build my own SIEM, monitor a Windows device and analyse and eliminate false positives. I am also able to detect simulated attacks and relate them to the MITRE ATT&CK framework.

## Lab Setup
- **Host Machine:** Zorin OS (added a 4 GB swap file to keep the VMs from running out of RAM)
- **Hypervisor:** VirtualBox using Host-Only networking
- **SIEM Server:** `wazuh-server` (Ubuntu Server, `192.168.56.10`) running Wazuh Manager, Indexer, Filebeat, and Dashboard
- **Monitored Endpoint:** `win10-victim` (Windows 10, `192.168.56.103`, Agent ID `001`) running the Wazuh Agent and Sysmon64

All four core Wazuh services running on Ubuntu:

<img width="812" height="103" alt="Pasted image" src="https://github.com/user-attachments/assets/6036c3c0-221a-4447-9a88-d13eeba6e8ce" />

`win10-victim` enrolled and showing active in the dashboard:

<img width="1362" height="493" alt="Screenshot from 2026-11-22 22-30-02" src="https://github.com/user-attachments/assets/77c83e85-44d6-462a-b04a-75c30be5d68e" />

---

## Things That Broke (and How I Fixed Them)
A SIEM setup never goes smoothly on the first try. Here are a couple of real hiccups I ran into along the way:
- **Filebeat `401 Unauthorized`:** Alerts were writing to alerts.json on the Ubuntu server, yet the dashboard stayed completely empty. Running sudo filebeat test output pointed right to a 401 Unauthorized error. Once I updated the Filebeat keystore credentials to match my Wazuh Indexer admin password and restarted filebeat, everything started flowing again.
- **Windows Service Timeouts & XML Typos:** PowerShell kept timing out when I tried restarting WazuhSvc, so I fell back to NET STOP WazuhSvc / NET START WazuhSvc. I also accidentally killed the agent connection with a stray closing tag typo (</localformat> instead of </localfile>) in ossec.conf before spotting and fixing it.

---

## 1. Real-Time File Integrity Monitoring (FIM)
To monitor for unauthorized file changes, I added a test folder (`C:\LabTest`) to `C:\Program Files (x86)\ossec-agent\ossec.conf` with real-time monitoring enabled:

```xml
<directories check_all="yes" realtime="yes">C:\LabTest</directories>
```

<img width="941" height="472" alt="Screenshot from 2026-11-26 18-37-40" src="https://github.com/user-attachments/assets/f273de38-66c0-4c5d-9366-64659ab24d9f" />

I tested it by creating, editing, and deleting `secret.txt.txt` inside `C:\LabTest`. Wazuh picked up all 6 events right away:
- **Rule `554` (Level 5):** File added
- **Rule `550` (Level 7):** Integrity checksum changed (modified)
- **Rule `553` (Level 7):** File deleted

<img width="1347" height="283" alt="Pasted image (2)" src="https://github.com/user-attachments/assets/99088a81-c280-4082-9a60-379596dcd1c5" />

---

## 2. Sysmon Integration & False-Positive Triage
Default Windows logs don't show full command-line arguments or process trees, so I installed `Sysmon64.exe` on `win10-victim` using the SwiftOnSecurity config (`sysmonconfig-export.xml`) and forwarded `Microsoft-Windows-Sysmon/Operational` in `ossec.conf`.

<img width="292" height="122" alt="Screenshot from 2026-11-26 19-44-30" src="https://github.com/user-attachments/assets/c7e62f35-471f-477c-8b2e-bf52025da3b9" />

Once Sysmon logs started coming in under `rule.groups: sysmon`, alerts immediately populated in Threat Hunting:

<img width="1356" height="595" alt="Screenshot from 2026-11-26 20-35-56" src="https://github.com/user-attachments/assets/db109f04-9988-4881-b2bb-ba2a7445132d" />

### Investigating a Level 15 False Positive
One alert jumped straight to **Level 15 (Rule `92213`)**: *Executable file dropped in folder commonly used by malware* (mapped to `T1105` Ingress Tool Transfer).

<img width="641" height="355" alt="Screenshot from 2026-11-27 20-46-59" src="https://github.com/user-attachments/assets/a0887e5a-1890-4477-90f2-fd48e5a8e280" />

The dropped file was `C:\Users\vboxuser\AppData\Local\Temp\__PSScriptPolicyTest_rukdgvf0.szt.ps1`. Whenever PowerShell starts up on Windows, it creates and deletes a temporary `__PSScriptPolicyTest_*.ps1` file to check AppLocker/Device Guard policy. Confirming this as a benign false positive was a good reminder not to rely on severity scores alone.

---

## 3. Attack Simulation & Detection
Next, I ran a few safe post-exploitation commands on `win10-victim` to test how well Wazuh and Sysmon caught them:

1. **Base64 Encoded PowerShell** (simply runs `whoami`):
   ```powershell
   powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA
   ```
   <img width="495" height="54" alt="Pasted image (3)" src="https://github.com/user-attachments/assets/1b974d1f-4167-4376-9299-1b42103c6031" />

2. **Account & System Reconnaissance:**
   ```powershell
   whoami /all
   net user
   net localgroup administrators
   ipconfig /all
   ```
   <img width="643" height="290" alt="Screenshot from 2026-11-27 20-29-56" src="https://github.com/user-attachments/assets/084dc392-5fcb-4942-8fb7-0a2b2d4d8e0a" />

3. **Scheduled Task Persistence** (created and cleaned up after 5 seconds):
   ```powershell
   schtasks /create /tn "LabPersistenceTest" /tr "calc.exe" /sc onlogon /f
   Start-Sleep -Seconds 5
   schtasks /delete /tn "\LabPersistenceTest" /f
   ```
   <img width="685" height="151" alt="Screenshot from 2026-11-27 20-33-15" src="https://github.com/user-attachments/assets/16a9a2d9-435d-4eda-b03d-4ee76fcf2b5b" />

### Detection Results
The reconnaissance commands triggered **Rule `92033` (Level 3)** — *Discovery activity spawned via powershell execution*, mapped to `T1087` (Account Discovery) and `T1059.001` (PowerShell):

<img width="616" height="334" alt="Screenshot from 2026-11-27 20-44-08" src="https://github.com/user-attachments/assets/724a221f-951b-40ec-80b7-897665e74fef" />

I also wrote a custom detection rule (`100100`, Level 12) in `/var/ossec/etc/rules/local_rules.xml` on `wazuh-server` to practice detection engineering for `-EncodedCommand`:

<img width="862" height="614" alt="Screenshot from 2026-11-28 15-21-31" src="https://github.com/user-attachments/assets/dbd2315d-20f1-4969-95c0-2c695921cf9b" />

When re-running the encoded PowerShell command, Wazuh's built-in **Rule `92057` (Level 12)** matched first and flagged it as high severity: *Powershell.exe spawned a powershell process which executed a base64 encoded command*.

<img width="1365" height="506" alt="Screenshot from 2026-11-28 15-44-51" src="https://github.com/user-attachments/assets/509947b4-e465-4b41-b6b4-fec280ddd888" />

Expanding the alert confirmed Sysmon captured the exact command line and mapped it to MITRE ATT&CK `T1059.001` (Execution / PowerShell):

<img width="661" height="40" alt="Screenshot from 2026-11-28 15-46-17" src="https://github.com/user-attachments/assets/91a476f3-b974-4f74-a1fc-25fea0e4cec3" />

<img width="661" height="336" alt="Screenshot from 2026-11-28 15-47-00" src="https://github.com/user-attachments/assets/85fb345d-ef00-4831-8b05-47f9a4dd5d91" />

### MITRE ATT&CK Dashboard
Here is the overall MITRE ATT&CK breakdown for `win10-victim` after the tests:

<img width="1354" height="627" alt="Screenshot from 2026-11-27 20-51-32" src="https://github.com/user-attachments/assets/3a3743e0-8587-4164-8411-2fe6eeb51c36" />

---

## What I Learned
- **FIM + Sysmon together** cover both file changes and process/command-line behavior.
- **Pipeline troubleshooting matters:** Knowing how to trace logs from the endpoint to `alerts.json` and through Filebeat saves hours when a dashboard goes blank.
- **Alert triage is key:** Even a Level 15 alert can be normal Windows behavior (`__PSScriptPolicyTest`), so checking the raw fields (`targetFilename`, `commandLine`, `user`) is always necessary.
