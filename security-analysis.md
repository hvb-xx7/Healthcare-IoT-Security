# Security analysis: implanted cardiac device ecosystem (2026 update)

The 2021 report is a literature review. This page revisits it the way I work today, as a defender:
where the trust boundaries are, what each component exposes, how an attack maps to MITRE ATT&CK for ICS,
and what a hospital security team can actually monitor and do.

## 1. Architecture and trust boundaries

Components as described in the report (section 6): the implant, the bedside home monitor, the clinic
programmer, and the manufacturer's patient care network and software distribution network (SDN).

```mermaid
flowchart LR
    subgraph Patient["Patient (body and home)"]
        IMD["Pacemaker / ICD<br/>firmware + therapy parameters"]
        HM["Home monitor<br/>(bedside, transmits at night)"]
    end
    subgraph Clinic["Hospital / clinic"]
        PRG["Programmer<br/>(general-purpose OS)"]
        CLN["Clinician workstation / EHR"]
    end
    subgraph Vendor["Manufacturer cloud"]
        PCN["Patient care network<br/>(telemetry, reports)"]
        SDN["Software distribution network<br/>(updates)"]
    end
    IMD <-- "RF telemetry (TB1)" --> HM
    IMD <-- "RF / inductive (TB1)" --> PRG
    HM -- "Internet / cellular (TB2)" --> PCN
    PRG -- "Internet updates or USB (TB3)" --> SDN
    SDN -- "software updates" --> HM
    PCN -- "reports" --> CLN
```

| Boundary | Between | Why it matters |
| --- | --- | --- |
| TB1 | Implant ↔ monitor / programmer (radio) | Anyone with a compatible radio in range can listen or transmit unless messages are authenticated and encrypted |
| TB2 | Home monitor ↔ manufacturer (internet) | The monitor sits in an uncontrolled home network and can be physically handled by anyone |
| TB3 | Programmer ↔ SDN or USB | Whoever controls programmer software controls therapy and implant firmware for every patient seen with it |

## 2. Attack surface and blast radius

The report's key point, restated as a table: the further from the patient, the more patients one compromise reaches.

| Entry point | Attacker needs | Patients affected | Worst outcome |
| --- | --- | --- | --- |
| RF link to one implant | Radio near the patient | One | Changed therapy, battery drain, data exposure |
| One home monitor | Physical or local network access to the home | One | Commands relayed to the implant, false telemetry |
| One clinic programmer | Access to the programmer (unpatched OS, USB, network) | Every patient programmed with it | Malicious therapy or implant firmware, persistent across visits |
| Manufacturer SDN | Compromise of the update chain | All patients with that device family | Malicious software pushed to programmers and monitors at scale |

## 3. STRIDE per component

| Component | S Spoofing | T Tampering | R Repudiation | I Information disclosure | D Denial of service | E Elevation of privilege |
| --- | --- | --- | --- | --- | --- | --- |
| Implant | Rogue transmitter poses as programmer | Therapy parameters or firmware changed | No audit trail on the implant | Telemetry readable in clear | Battery depletion by repeated wake-ups | Programmer-level commands without authentication |
| Home monitor | Fake monitor sends false readings | Local firmware or config changed | Weak device logging | Stored patient data, credentials | Monitor stops reporting; clinician loses visibility | Monitor used to send programming commands |
| Programmer | Unauthorised user operates it | Malicious software via USB or update | Shared accounts, no user logging | Stored PHI on the device | Unusable programmer during a procedure | Legacy OS exploits give full control |
| SDN / cloud | Fake update server | Unsigned or unverified updates | Missing release integrity records | Bulk patient telemetry | Updates unavailable | Build or signing infrastructure compromise |

## 4. MITRE ATT&CK for ICS mapping

ATT&CK for ICS fits better than Enterprise ATT&CK here: the impact is on a physical process (the heart's
rhythm), not on data. IDs checked against the ICS matrix in December 2026.

| Step in the scenario | Technique | ID |
| --- | --- | --- |
| Capture implant telemetry with a software-defined radio | Wireless Sniffing | T0887 |
| Transmit on the implant's frequency to start a session | Wireless Compromise | T0860 |
| Replay or modify messages between implant and monitor | Adversary-in-the-Middle | T0830 |
| Send programming commands without authorisation | Unauthorized Command Message | T1692.001 |
| Change pacing or shock parameters | Modify Parameter | T0836 |
| Exploit the programmer's unpatched operating system | Exploitation of Remote Services | T0866 |
| Infect the programmer with a USB update | Replication Through Removable Media | T0847 |
| Push malicious software through the update chain | Supply Chain Compromise | T0862 |
| Install malicious implant firmware | Modify Firmware: System Firmware | T1693.001 |
| Read stored patient and device data | Theft of Operational Information | T0882 |
| Patient harm | Loss of Safety | T0880 |

## 5. What happened after the research the report cites

Three public cases show the report's threat model was realistic. None reported patient harm.

| Year | Case | Which part of the model |
| --- | --- | --- |
| 2017 | FDA-approved firmware update, handled as a recall, for about 465,000 Abbott (formerly St. Jude Medical) RF-enabled pacemakers | RF link to the implant (TB1) |
| 2018 | Medtronic CareLink 2090 and Encore 29901 programmers: vulnerabilities in the SDN download process; internet updates were disabled for a period and USB updates used instead (ICSMA-18-058-01, ICSMA-18-347-01) | Programmer and SDN (TB3) |
| 2019 | Medtronic Conexus telemetry protocol: no authentication or authorisation on the radio protocol for many ICDs, CRT-Ds, monitors and the 2090 programmer (ICSMA-19-080-01, CVE-2019-6538) | RF link and home monitor (TB1, TB2) |

## 6. What a hospital security team can monitor

The implant itself produces no logs a SOC can collect. Detection has to happen around it.

| Where | What to collect | What to alert on |
| --- | --- | --- |
| Asset inventory | Every programmer and monitor: model, software version, location, owner | Versions listed in a vendor bulletin or CISA ICS medical advisory (ICSMA) |
| Network (firewall, NAC) | Traffic from the medical-device VLAN | A programmer talking to anything other than the vendor's documented update servers; new devices joining the medical VLAN |
| Programmer host (where the vendor allows logging or EDR) | Logons, USB insertions, software installs | USB storage outside a scheduled update; logons outside clinic hours; unknown executables |
| Change management | Planned update windows from clinical engineering | Software version changes with no matching change ticket |
| Vendor and patient-care portal | Vendor notifications, unusual telemetry gaps | Many monitors going silent at once (possible outage or attack on the vendor side) |

Example Splunk search for the network row (field names depend on your firewall add-on):

```spl
index=firewall src_ip IN ("10.20.30.0/24")   ``` medical-device VLAN ```
| lookup vendor_update_allowlist dest_ip OUTPUT approved
| where isnull(approved) AND action="allowed"
| stats count values(dest_port) as ports earliest(_time) as first latest(_time) as last by src_ip dest_ip
| convert ctime(first) ctime(last)
```

## 7. Incident response: what changes with medical devices

- **Patient safety comes before evidence.** Never power off, isolate or reconfigure a device in clinical use
  without clinical engineering and the treating physician.
- **The vendor is part of the response.** Programmers and monitors are regulated devices; forensic imaging,
  patching and reinstallation are done with the manufacturer.
- **Preserve what you can around the device:** firewall and NAC logs, programmer images taken with the vendor,
  change records, the vendor's own telemetry.
- **Scope by blast radius (section 2):** one patient, every patient seen with one programmer, or a whole device family.

## 8. The report's controls, then and now

| 2021 recommendation | Still valid? | What I would add today |
| --- | --- | --- |
| Patch the systems | Yes | Asset inventory first: you cannot patch what you do not know you have. Track vendor bulletins and ICSMA advisories |
| Secure devices by design | Yes | Signed updates verified on the device, SBOMs from vendors, authenticated RF sessions |
| Secure RF communications (lightweight cryptography, OTP) | Yes | Mutual authentication of implant and programmer, not only encryption |
| Work with security experts | Yes | Joint IR plan between security, clinical engineering and the vendor |
| Bug bounty programmes | Yes | A published coordinated vulnerability disclosure policy |
| (not covered) | | Network segmentation of medical devices and SOC monitoring around them (section 6) |

## Sources

- CISA ICS medical advisories ICSMA-18-058-01, ICSMA-18-347-01, ICSMA-19-080-01
- NVD, CVE-2019-6538
- Medtronic security bulletins for the CareLink 2090 and Encore 29901 programmers
- FDA safety communication on Abbott (St. Jude Medical) pacemaker firmware, August 2017
- MITRE ATT&CK for ICS matrix, https://attack.mitre.org/matrices/ics/
- The 2021 report and its references
