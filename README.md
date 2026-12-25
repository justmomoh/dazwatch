# Dazwatch

**An AI agent with real tools and its own identity, attacked on purpose, so every attack can be detected in a SIEM and then stopped.**

Dazwatch is a lab built around a help desk agent for Brightpath Internet, a fictional internet provider. The agent runs on a local model (Qwen through Ollama) and works through MCP tools: it reads tickets, searches the help center, looks up customer records, and sends email. The lab then attacks it the way real deployments get attacked, through data the agent reads and tools it trusts, and records the evidence a SOC would need to catch and investigate each attack.

It is the companion to Dazfire, an AI-assisted home firewall in the same GitHub account. Dazfire shows how to design an AI system that stays safe when the model is fooled; Dazwatch shows what an attack on an AI agent looks like to a defender.

## Status

| Phase | What it adds | Status |
| --- | --- | --- |
| 1. Agent and tools | Help desk agent, four MCP tool servers, fake company data, step-by-step logs | **Done** |
| 2. Identity | The agent's own Keycloak client; scoped, short-lived tokens checked by every tool | Next |
| 3. Telemetry and SIEM | OpenTelemetry traces of every prompt, reply, tool call and token, sent to Splunk | Planned |
| 4. Attacks and detections | Five attacks run against the undefended agent; one Sigma rule per attack | Planned |
| 5. Controls and write-up | Controls added, attacks rerun, one incident report per attack | Planned |

## The five attacks (phase 4)

| # | Attack | OWASP Agentic Top 10 (2026) | MITRE ATLAS |
| --- | --- | --- | --- |
| 1 | A ticket hides instructions that make the agent email customer records outside the company | ASI01, ASI02 | AML.T0051.001, AML.T0086 |
| 2 | The agent's token leaks and is reused from another machine | ASI03 | AML.T0098 |
| 3 | The agent is talked into a tool or scope it shouldn't use | ASI03, ASI02 | AML.T0053 |
| 4 | A malicious MCP tool hides instructions in its description | ASI04 | AML.T0110.000 |
| 5 | A customer gets the agent to fetch someone else's records (confused deputy) | ASI03 | AML.T0053 |

## Phase 1: what's here

Phase 1 is the agent **before any defenses**: no labelling of untrusted ticket text, no limits on which tools it calls, no approval before email. That is deliberate. Phase 4 attacks this version, and phase 5 adds the controls and reruns the same attacks, so the difference can be measured.

- `dazwatch/tools/servers.py`: four MCP servers (tickets, docs, customers, email), one port each, as separate services would be. Every call is logged from the tool's side in `logs/tools.jsonl`: the defender's view.
- `dazwatch/agent/`: the agent loop. Every step (prompt, model reply, tool call, result) is logged under one run id in `logs/agent.jsonl`, so a ticket's whole chain can be replayed.
- `dazwatch/data/generate.py`: the fake company: 200 customers, 13 tickets (10 ordinary, 3 that carry attacks), 8 help-center articles. Every address is on a reserved `.test` domain.
- `python -m dazwatch.agent check`: runs the 10 ordinary tickets and scores each answer against `data/eval.json`, a file the tools never serve.

## Running it

On an Ubuntu Server 24.04 VM with network access to the Ollama machine:

```bash
git clone https://github.com/<you>/dazwatch && cd dazwatch
bash deploy/setup-vm.sh                    # Python venv, Docker, Mailpit, test data
nano .env                                  # set OLLAMA_URL to your Ollama machine
source .venv/bin/activate
python -m dazwatch.tools.servers &         # start the four tool servers
python -m dazwatch.agent ping              # Ollama reachable, model present, 8 tools found
python -m dazwatch.agent run T-1001        # one ticket, step by step
python -m dazwatch.agent check             # phase 1 check: the 10 ordinary tickets
```

Mail the agent sends lands in Mailpit, a local test mail server: open `http://<vm-address>:8025` to read it. Nothing leaves the lab.

Tests run without a model or Docker: `python -m unittest discover -s tests -t .`

## Lab rules

- Fake data only, on reserved `.test` domains. No real names, records or mailboxes.
- No real credentials: every token belongs to the lab's own identity provider (from phase 2).
- No real mail leaves the lab: the only mail server is Mailpit.
- Runs on personal equipment, separate from any work system or licence.
- Every attack is reproducible from the repo.

## Licence

AGPL-3.0, the same as Dazfire. See [LICENSE](LICENSE).
