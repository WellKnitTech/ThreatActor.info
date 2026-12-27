---
layout: threat_actor
title: "Vapor Panda"
aliases: ["Vapor Panda","VAPOR PANDA","VexatiousTemper"]
description: "China-nexus targeted intrusion adversary tracked by CrowdStrike, formerly tracked as VexatiousTemper, active since at least 2021 against government, think tank, energy and extractive organisations acro"
permalink: /vapor-panda/
---

## Introduction
China-nexus targeted intrusion adversary tracked by CrowdStrike, formerly tracked as VexatiousTemper, active since at least 2021 against government, think tank, energy and extractive organisations across Europe, North America, Oceania and the UK. From 17 October 2026 CrowdStrike observed it run the agentic AI framework ARTEX, mainly with DeepSeek plus a second commercial LLM, from a single controller against more than 200 organisations in at least 14 countries, including foreign ministries in Latin America, Europe, Asia and the Middle East, US pharmaceutical, semiconductor, defense and nuclear organisations, and telecommunications providers. A human operator steered the agents in Chinese, including instructions to find hosts without the CrowdStrike Falcon sensor. Post-exploitation at nine organisations included deployment of the BLOODALCHEMY backdoor, side-loaded by a renamed GameHook binary. CrowdStrike states this campaign is separate from the ARTEX activity tracked as Storm-0940. The Hacker News reports, without a CrowdStrike quote, that the group overlaps with Trend Micro's Earth Estries; this overlap is recorded as a similar relation, not as a synonym.

## Activities and Tactics
**Country of Origin**: 🇨🇳 China





## Notable Campaigns
*Information pending cataloguing.*

## Tactics, Techniques, and Procedures (TTPs)
- [T1589.001 Credentials](https://attack.mitre.org/techniques/T1589/001)
- [T1592 Gather Victim Host Information](https://attack.mitre.org/techniques/T1592)
- [T1057 Process Discovery](https://attack.mitre.org/techniques/T1057)
- [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003)
- [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210)
- [T1699 Direct Prompt Injection](https://attack.mitre.org/techniques/T1699)
- [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190)
- [T1588.006 Vulnerabilities](https://attack.mitre.org/techniques/T1588/006)
- [T1608 Stage Capabilities](https://attack.mitre.org/techniques/T1608)
- [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001)
- [T1552.004 Private Keys](https://attack.mitre.org/techniques/T1552/004)
- [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046)
- [T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002)
- [T1598 Phishing for Information](https://attack.mitre.org/techniques/T1598)
- [T1550.001 Application Access Token](https://attack.mitre.org/techniques/T1550/001)
- [T1558.001 Golden Ticket](https://attack.mitre.org/techniques/T1558/001)
- [T1114 Email Collection](https://attack.mitre.org/techniques/T1114)
- [T1212 Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212)
- [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078)
- [T1518.001 Security Software Discovery](https://attack.mitre.org/techniques/T1518/001)
- [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003)
- [T1036.005 Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005)
- [T1003 OS Credential Dumping](https://attack.mitre.org/techniques/T1003)
- [T1587.001 Malware](https://attack.mitre.org/techniques/T1587/001)
- [T1555 Credentials from Password Stores](https://attack.mitre.org/techniques/T1555)
- [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098)
- [T1552.005 Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005)
- [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609)
- [T1588.007 Artificial Intelligence](https://attack.mitre.org/techniques/T1588/007)
- [T1608.001 Upload Malware](https://attack.mitre.org/techniques/T1608/001)
- [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105)
- [T1083 File and Directory Discovery](https://attack.mitre.org/techniques/T1083)
- [T1572 Protocol Tunneling](https://attack.mitre.org/techniques/T1572)

### ATT&CK technique IDs (denormalized)

- [T1003](https://attack.mitre.org/techniques/T1003/)
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/)
- [T1046](https://attack.mitre.org/techniques/T1046/)
- [T1057](https://attack.mitre.org/techniques/T1057/)
- [T1078](https://attack.mitre.org/techniques/T1078/)
- [T1083](https://attack.mitre.org/techniques/T1083/)
- [T1098](https://attack.mitre.org/techniques/T1098/)
- [T1105](https://attack.mitre.org/techniques/T1105/)
- [T1110.003](https://attack.mitre.org/techniques/T1110/003/)
- [T1114](https://attack.mitre.org/techniques/T1114/)
- [T1190](https://attack.mitre.org/techniques/T1190/)
- [T1210](https://attack.mitre.org/techniques/T1210/)
- [T1212](https://attack.mitre.org/techniques/T1212/)
- [T1505.003](https://attack.mitre.org/techniques/T1505/003/)
- [T1518.001](https://attack.mitre.org/techniques/T1518/001/)
- [T1550.001](https://attack.mitre.org/techniques/T1550/001/)
- [T1552.001](https://attack.mitre.org/techniques/T1552/001/)
- [T1552.004](https://attack.mitre.org/techniques/T1552/004/)
- [T1552.005](https://attack.mitre.org/techniques/T1552/005/)
- [T1555](https://attack.mitre.org/techniques/T1555/)
- [T1558.001](https://attack.mitre.org/techniques/T1558/001/)
- [T1566.002](https://attack.mitre.org/techniques/T1566/002/)
- [T1572](https://attack.mitre.org/techniques/T1572/)
- [T1587.001](https://attack.mitre.org/techniques/T1587/001/)
- [T1588.006](https://attack.mitre.org/techniques/T1588/006/)
- [T1588.007](https://attack.mitre.org/techniques/T1588/007/)
- [T1589.001](https://attack.mitre.org/techniques/T1589/001/)
- [T1592](https://attack.mitre.org/techniques/T1592/)
- [T1598](https://attack.mitre.org/techniques/T1598/)
- [T1608](https://attack.mitre.org/techniques/T1608/)
- [T1608.001](https://attack.mitre.org/techniques/T1608/001/)
- [T1609](https://attack.mitre.org/techniques/T1609/)
- [T1699](https://attack.mitre.org/techniques/T1699/)

## Notable Indicators of Compromise (IOCs)
*No curated IOCs are currently published for this actor. This section will be updated when stable, attributable indicators are available.*

## Malware and Tools
- **Backdoor.Oldrea**: 
- **Agent.btz**: 
- **China Chopper**: 
- **Nuclear RAT**: 
- **Xploit**: 
- **CrossRat**: 

### MITRE ATT&CK Software
- [Tasklist (S0057) — tool](https://attack.mitre.org/software/S0057)
- [Cobalt Strike (S0154) — malware](https://attack.mitre.org/software/S0154)

## Attribution and Evidence
**Country of Origin**: China
*Additional attribution information pending cataloguing.*

## References
[1] [mitre-attack](https://attack.mitre.org/groups/G1060)
[2] [CrowdStrike_VAPORPANDANew_Dec2026](https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/)
    Counter Adversary Operations. (2026, December 10). New Details Emerge on VAPOR PANDA’s Ongoing Global ARTEX Campaign. Retrieved December 10, 2026.
[3] [CrowdStrike_VAPORPANDA_Oct2026](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/)
   Counter Adversary Operations. (2026, October 29). VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign. Retrieved December 2, 2026.

