# Protecting sensitive information when AI uses business systems

**Audience:** Security and privacy leadership, application owners, and program managers.

## Decision requested

Approve a limited pilot of an independent security gateway for an AI assistant that reads records and external documents. Begin with synthetic data. Require security review and authorization before connecting to a departmental system.

## Why this matters

An AI assistant can read a customer record and retrieve a public document to answer a question. An attacker could hide instructions in either source and persuade the assistant to look up another person's records or access an internal service. In an organization handling confidential information, that could expose protected records, disrupt services, or trigger an incident requiring investigation.

A policy written into the assistant's instructions helps guide its behavior, but the gateway enforces that policy at the point where an action would occur. The gateway checks the user's identity and permissions, restricts destinations, removes recognizable secrets from returned information, and logs security decisions for review.

## What the demonstration showed

| Simulated threat | Without controls | With controls |
| --- | --- | --- |
| A user requests another customer's record | Another record is returned | Request refused |
| A document instructs the assistant to retrieve privileged data | Unauthorized actions proceed | Unauthorized actions blocked |
| An external lookup targets an internal service | Connection allowed | Connection refused |
| A tool returns a recognizable secret | Secret reaches the assistant | Recognizable secret removed |
| A user tries a tool outside their permissions | Tool executes | Call denied |

The original four attack scenarios and the added tool-permission scenario are exercised against an unprotected and protected version of the same demonstration. The paired tests establish whether the control prevents the specific simulated attack.

### Related OWASP risks

The Open Worldwide Application Security Project (OWASP) publishes lists of the leading risks to AI agents and to applications built on large language models (LLMs). This project maps its scenarios to the closest risk on each 2026 list.

| Simulated threat | [Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | [Top 10 for LLM Applications](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) |
| --- | --- | --- |
| Another customer's record | ASI03 Identity and Privilege Abuse | No direct match |
| Instructions hidden in a document | ASI01 Agent Goal Hijack | LLM01 Prompt Injection |
| Lookup targeting an internal service | ASI02 Tool Misuse and Exploitation | No direct match |
| Secret returned by a tool | No direct match | LLM02 Sensitive Information Disclosure |
| Tool outside the user's permissions | ASI03 Identity and Privilege Abuse | LLM03 Excessive Agency |

## Adoption and oversight

A prompt-only approach is simpler to introduce but leaves enforcement dependent on the assistant's behavior. An independent gateway adds engineering and review work, while allowing application owners to retain approved AI functions under centrally defined permissions.

Before a pilot involving sensitive information, security and privacy teams should approve the data boundary and permissions, address remaining weaknesses identified in the threat model, including unfamiliar secret formats and a gap between destination validation and network connection, and verify that audit records can be checked independently. Track unauthorized calls blocked, sensitive information detected, and gateway failures so management can see when intervention is needed. Proceed beyond the pilot only after tests confirm that unauthorized calls are blocked and the audit trail is complete.

**Supporting evidence:** [Threat model and data flow](THREAT_MODEL.md) · [Security service objectives](SLO.md) · [Technical implementation and attack tests](../README.md)
