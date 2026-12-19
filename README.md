# Healthcare IoT security: implanted medical device risks (2021 research report)

A literature review I wrote in June 2021 for a university information-security module.

📄 [Report (PDF, 26 pages)](Healthcare%20IoT%20Security.pdf)

## Summary

Connected medical devices let clinicians monitor patients closely, but they are small computers
with long lifetimes, slow patching and wireless interfaces. The report looks at implanted cardiac
devices (pacemakers and ICDs) as a worst case: how the device, home monitor and clinic programmer
form one ecosystem, how attacks on the radio link and on unpatched components could happen, and
what reduces the risk.

## Contents

1. IoT and where it is used (5G/6G, electrical grid, vehicles, smart cities, healthcare)
2. Benefits of IoT in healthcare, and why medical IoT risk is different
3. The HIPAA Security Rule and the HHS Security Risk Assessment tool
4. Pacemaker and ICD ecosystem: components, communication, attack paths
5. Technical controls: patching, secure-by-design devices, securing RF links (lightweight
   cryptography, one-time-password authentication)
6. Organisational controls: working with security experts, bug bounty programmes

## Security analysis (2026 update)

[security-analysis.md](security-analysis.md) revisits the report from a defender's point of view:

- architecture diagram with trust boundaries (implant, home monitor, programmer, manufacturer cloud)
- attack surface and blast radius: one patient, every patient of one programmer, or a whole device family
- STRIDE threat model per component
- attack scenario mapped to MITRE ATT&CK for ICS
- public cases since then (Abbott/St. Jude 2017, Medtronic CareLink 2018, Medtronic Conexus 2019)
- what a hospital SOC can monitor around devices that produce no logs, with an example Splunk search
- incident response considerations when the asset is a medical device

## Context

Student work from 2021, kept as a record of my early research. The security analysis above is how I
would approach the same system today, from SOC operations, incident response and detection engineering.
