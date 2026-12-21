# Scoring Rubric

This is the rubric for the 15 threats x 16 OWASP sub-factors (240 scores) of
the paper "Non-Standalone versus Standalone 5G: A Deployment-Aware,
Evidence-Graded PASTA Threat Model with FiGHT- and ATT&CK-Mapped Kill
Chains".

The anchors are those of the OWASP Risk Rating Methodology
(owasp.org/www-community/OWASP_Risk_Rating_Methodology), given with OWASP's
wording and scores; the two Size anchors that OWASP places at 2 share a line. The common scenario, the rule for intermediate values and the
"Reading for 5G" notes are the authors'. They are not part of the OWASP text.
They were written down in this form for the independent raters of the revised
paper, who received the same rubric in Turkish.

## Common scenario

- Organisation: a nationwide commercial mobile operator that also serves
  critical infrastructure.
- Deployment: the mode named for the threat (NSA: 5G radio on a 4G core; SA:
  5G core). The threat is scored for a network running in that mode.
- Defence level (pre-mitigation): the network does not implement, or does not
  effectively enforce, the 3GPP control that corresponds to the threat. Where
  no control corresponds, the network is scored as it is.
- Threat agent: the worst-case agent that can realistically carry out the
  threat, as OWASP recommends.
- Time: the present state of tools, publications and deployment practice. No
  forecast.
- Scope: the realistic worst case, as OWASP recommends: the gravest outcome
  the agent can realistically reach. Theoretically possible but unrealistic
  extremes are not used.

## Scoring rules

- Each sub-factor takes an integer from 0 to 9. A higher score always means
  higher risk (more likely, or more severe).
- OWASP does not define every integer. Intermediate value: when the case lies
  between two anchors, an integer between them is given, nearer to the closer
  anchor. Above the highest anchor: when the case is graver than the highest
  anchor, the values above it are used (for Non-compliance the highest anchor
  is 7; 8 and 9 mean a still graver violation). Below the lowest anchor: when
  the factor contributes little, the lowest values are used, and 0 when it
  does not apply at all.
- Two factors read in the reverse direction: for Intrusion detection and Loss
  of accountability a high score means that the attack is not noticed or
  cannot be traced.

## Aggregation

Likelihood is the mean of the Threat Agent and Vulnerability group averages,
Impact the mean of the Technical and Business Impact group averages. Each is
banded as Low (below 3), Medium (3 to below 6) or High (6 to 9), and the
severity class is read from the OWASP overall risk severity matrix
(`../owasp_perturbation.py` implements it).

## Sub-factors

### Skill level (Threat Agent Factors, Likelihood)

Column in `owasp_scoring.csv`: `skill_level`. How technically skilled is this group of threat agents?

| Score | OWASP anchor |
|---|---|
| 1 | No technical skills |
| 3 | Some technical skills |
| 5 | Advanced computer user |
| 6 | Network and programming skills |
| 9 | Security penetration skills |

Reading for 5G: Two kinds of skill are meant: knowledge of the radio link between handset and base station together with the use of software-defined radio (SDR) hardware, or knowledge of how the network functions of the operator's core talk to each other. Rate this expertise between "network and programming skills" and "security penetration skills", or above.

### Motive (Threat Agent Factors, Likelihood)

Column in `owasp_scoring.csv`: `motive`. How motivated is this group to find and exploit the vulnerability?

| Score | OWASP anchor |
|---|---|
| 1 | Low or no reward |
| 4 | Possible reward |
| 9 | High reward |

Reading for 5G: The reward need not be money; intelligence, surveillance, competitive advantage and disruption of service also count.

### Opportunity (Threat Agent Factors, Likelihood)

Column in `owasp_scoring.csv`: `opportunity`. What access and resources are required to find and exploit the vulnerability?

| Score | OWASP anchor |
|---|---|
| 0 | Full access or expensive resources required |
| 4 | Special access or resources required |
| 7 | Some access or resources required |
| 9 | No access or resources required |

Reading for 5G: Consider three things together: the cost of the equipment (for example SDR hardware costing a few thousand dollars), the need to be physically close to the victim, and the need to be inside the operator's internal network. An attack that only needs proximity and one that needs access to the operator's data centre do not require the same opportunity.

### Size (Threat Agent Factors, Likelihood)

Column in `owasp_scoring.csv`: `size`. How large is the group of agents in a position to carry out the attack?

| Score | OWASP anchor |
|---|---|
| 2 | Developers / System administrators |
| 4 | Intranet users |
| 5 | Partners |
| 6 | Authenticated users |
| 9 | Anonymous Internet users |

Reading for 5G: "Authenticated users": anyone with a subscription at that operator. "Partners": companies that rent a network slice, companies that run applications on the operator's edge (MEC) servers, and suppliers. "Anonymous": anyone within radio range or on the Internet.

### Ease of discovery (Vulnerability Factors, Likelihood)

Column in `owasp_scoring.csv`: `ease_of_discovery`. How easy is it for this group to discover the vulnerability?

| Score | OWASP anchor |
|---|---|
| 1 | Practically impossible |
| 3 | Difficult |
| 7 | Easy |
| 9 | Automated tools available |

### Ease of exploit (Vulnerability Factors, Likelihood)

Column in `owasp_scoring.csv`: `ease_of_exploit`. How easy is it to exploit the vulnerability once found?

| Score | OWASP anchor |
|---|---|
| 1 | Theoretical |
| 3 | Difficult |
| 5 | Easy |
| 9 | Automated tools available |

Reading for 5G: Use the evidence for the threat. Attacks shown only on paper (theoretical or formal analysis) sit at the low end, attacks shown in a laboratory or test network in the middle, and attacks with a ready open-source or commercial tool at the high end.

### Awareness (Vulnerability Factors, Likelihood)

Column in `owasp_scoring.csv`: `awareness`. How well known is the vulnerability to this group?

| Score | OWASP anchor |
|---|---|
| 1 | Unknown |
| 4 | Hidden |
| 6 | Obvious |
| 9 | Public knowledge |

Reading for 5G: Peer-reviewed publications, documents of the standards body (3GPP), conference talks and open-source tools move a vulnerability towards "public knowledge".

### Intrusion detection (Vulnerability Factors, Likelihood)

Column in `owasp_scoring.csv`: `intrusion_detection`. How unlikely is the attack to be detected?

| Score | OWASP anchor |
|---|---|
| 1 | Active detection in application |
| 3 | Logged and reviewed |
| 8 | Logged without review |
| 9 | Not logged |

Reading for 5G: An attack that takes place where the operator cannot see it is near the high end. Example: an exchange over the air between a handset and a false base station never reaches the operator's logs. Something that happens in the operator's own data centre may be logged.

Reverse reading: a high score means less detection or less traceability.

### Loss of confidentiality (Technical Impact, Impact)

Column in `owasp_scoring.csv`: `loss_confidentiality`. How much data could be disclosed, and how sensitive is it?

| Score | OWASP anchor |
|---|---|
| 2 | Minimal non-sensitive data disclosed |
| 6 | Minimal critical data disclosed |
| 6 | Extensive non-sensitive data disclosed |
| 7 | Extensive critical data disclosed |
| 9 | All data disclosed |

Reading for 5G: Critical data: the permanent subscriber identity on the SIM (IMSI in 4G, SUPI in 5G), the subscriber's location, call and message content, and the secret keys used in authentication.

### Loss of integrity (Technical Impact, Impact)

Column in `owasp_scoring.csv`: `loss_integrity`. How much data could be corrupted, and how badly?

| Score | OWASP anchor |
|---|---|
| 1 | Minimal slightly corrupt data |
| 3 | Minimal seriously corrupt data |
| 5 | Extensive slightly corrupt data |
| 7 | Extensive seriously corrupt data |
| 9 | All data totally corrupt |

Reading for 5G: "Data" is not only subscriber data; the network's own records are data too: which network functions are registered in the core, where traffic is routed, who is authorised for what, subscriber information and open sessions.

### Loss of availability (Technical Impact, Impact)

Column in `owasp_scoring.csv`: `loss_availability`. How much service could be lost, and how vital is it?

| Score | OWASP anchor |
|---|---|
| 1 | Minimal secondary services interrupted |
| 5 | Minimal primary services interrupted |
| 5 | Extensive secondary services interrupted |
| 7 | Extensive primary services interrupted |
| 9 | All services completely lost |

Reading for 5G: Primary services: registration to the network, connection set-up and Internet access. Consider together how many subscribers or how many customer networks (slices) are affected and for how long.

### Loss of accountability (Technical Impact, Impact)

Column in `owasp_scoring.csv`: `loss_accountability`. Can the attacker's actions be traced to an individual?

| Score | OWASP anchor |
|---|---|
| 1 | Fully traceable |
| 7 | Possibly traceable |
| 9 | Completely anonymous |

Reverse reading: a high score means less detection or less traceability.

### Financial damage (Business Impact, Impact)

Column in `owasp_scoring.csv`: `financial_damage`. How much financial damage does the attack cause to the operator?

| Score | OWASP anchor |
|---|---|
| 1 | Less than the cost to fix the vulnerability |
| 3 | Minor effect on annual profit |
| 7 | Significant effect on annual profit |
| 9 | Bankruptcy |

Reading for 5G: Consider together the direct loss, contractual penalties for missed service levels (SLA), administrative fines and loss of customers.

### Reputation damage (Business Impact, Impact)

Column in `owasp_scoring.csv`: `reputation_damage`. How much does the attack damage the operator's reputation?

| Score | OWASP anchor |
|---|---|
| 1 | Minimal damage |
| 4 | Loss of major accounts |
| 5 | Loss of goodwill |
| 9 | Brand damage |

### Non-compliance (Business Impact, Impact)

Column in `owasp_scoring.csv`: `non_compliance`. How far does the attack put the operator in breach of regulation?

| Score | OWASP anchor |
|---|---|
| 2 | Minor violation |
| 5 | Clear violation |
| 7 | High profile violation |

Reading for 5G: Relevant rules: protection of personal data (GDPR in the EU), electronic communications law and cybersecurity obligations (NIS2 in the EU, the rules of the national regulator). Violations that threaten the licence or the business are above 7.

### Privacy violation (Business Impact, Impact)

Column in `owasp_scoring.csv`: `privacy_violation`. How many people's personal data could be disclosed?

| Score | OWASP anchor |
|---|---|
| 3 | One individual |
| 5 | Hundreds of people |
| 7 | Thousands of people |
| 9 | Millions of people |

Reading for 5G: Consider the number of subscribers the attack can reach: an attack on the handsets around one base station and access to the operator's subscriber database are not on the same scale. If no personal data is affected, give 0.
