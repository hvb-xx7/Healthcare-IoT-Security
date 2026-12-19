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

## Context

Student work from 2021, kept as a record of my early research. My current work is in SOC operations,
incident response and detection engineering.
