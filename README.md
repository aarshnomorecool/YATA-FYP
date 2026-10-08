# YATA

### Yet Another Threat Antagonist

[![MIT License](https://img.shields.io/badge/License-MIT-yellow.svg?logo=opensourceinitiative&logoColor=white)](LICENSE-MIT)
[![Apache 2.0 License](https://img.shields.io/badge/License-Apache%202.0-blue.svg?logo=apache&logoColor=white)](LICENSE-APACHE)
[![GNU GPL v3 License](https://img.shields.io/badge/License-GPLv3-blue.svg?logo=gnu&logoColor=white)](LICENSE-GPL-3.0)
![Static Badge](https://img.shields.io/badge/nVIDIA-LLMs-green)

> The Cybersecurity Ouroboros

An autonomous security agent that attacks a codebase, heals the vulnerabilities it proves, attacks its own remediations, and learns from every assessment.

Most security tools stop at detection.

YATA refuses to trust detection alone.

***A vulnerability is not accepted until YATA successfully exploits it.***

A patch is not accepted until YATA fails to break it.

**Attack. Heal. Attack Again. Learn.**

---

# Why YATA?

Traditional security workflows are fragmented.

```text
Scanner
   ↓
Find Vulnerability
   ↓
Developer Investigates
   ↓
Developer Creates Patch
   ↓
Developer Tests Patch
   ↓
Developer Validates Security
```

The remediation process remains largely manual.




YATA automates the complete offensive-to-defensive cycle.

```text
Repository
    ↓
HUNTER attacks
    ↓
Exploit succeeds
    ↓
HEALER repairs
    ↓
VALIDATOR attacks again
    ↓
Patch survives
    ↓
LEARNER remembers
```




Every remediation must survive an attack from YATA's own offensive engine before it is accepted.

---

# Core Agents

## HUNTER

Offensive security agent.

Responsibilities:

* Build attack paths
* Execute payloads
* Prove exploitability
* Confirm vulnerabilities

---

## HEALER

Defensive remediation agent.

Responsibilities:

* Generate secure patches
* Preserve functionality
* Apply minimal changes
* Produce validated fixes

---

## VALIDATOR

Adversarial validation agent.

Responsibilities:

* Re-run exploit chains
* Attack generated patches
* Verify exploit prevention
* Confirm remediation success

---

## LEARNER

Repository memory agent.

Responsibilities:

* Track assessment history
* Record vulnerability trends
* Track patch success rates
* Maintain repository knowledge

---

# Supported Vulnerabilities

| Vulnerability             | Exploit | Patch | Validate | Languages         |
| ------------------------- | ------- | ----- | -------- | ------------------ |
| SQL Injection             | ✓       | ✓     | ✓        | Python, JS/TS       |
| Hardcoded Secret Exposure | ✓       | ✓     | ✓        | Python              |
| Command Injection         | ✓       | ✓     | ✓        | Python, JS/TS       |
| Path Traversal            | ✓       | ✓     | ✓        | Python, JS/TS       |
| Cross Site Scripting (XSS)| ✓       | ✓     | ✓        | Python, JS/TS       |
| SSRF                      | ✓       | ✓     | ✓        | Python, JS/TS       |
| Open Redirect             | ✓       | ✓     | ✓        | Python, JS/TS       |
| Server-Side Template Injection | ✓  | ✓     | ✓        | Python              |
| Insecure Deserialization  | ✓       | ✓     | ✓        | Python              |

---

# Supported Languages

| Language              | Detect | Patch | Runtime Validation                          |
| ---------------------- | ------ | ----- | -------------------------------------------- |
| Python (Flask)          | ✓      | ✓     | In-process (Flask `test_client`)             |
| JavaScript (Node/Express) | ✓    | ✓     | Real subprocess over HTTP (`node`)           |
| TypeScript (`ts-node`)  | ✓      | ✓     | Real subprocess over HTTP (`ts-node --transpile-only`) |

JavaScript/TypeScript detection and patching work directly on source text
(no AST dependency); runtime exploitation and validation start the target
app as a real Node process on a loopback port and issue real HTTP requests
against it -- the same "prove it happened" standard as the Flask path, just
over a socket instead of an in-process test client.

Running or assessing a JS/TS repository requires the Node-side runtime
dependencies once:

```bash
npm install
```

This installs `express`, `axios`, `typescript`, and `ts-node` into
`node_modules/` at the project root (gitignored, same as `.venv/`) -- it does
not affect the Python CLI itself, only the ability to execute/verify
JavaScript and TypeScript target repositories.

---

# Quick Start

## Clone Repository

```bash
git clone https://github.com/aarshnomorecool/YATA-FYP.git
cd YATA-FYP
```

## Create Virtual Environment

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Linux / macOS

```bash
python -m venv .venv
source .venv/bin/activate
```

## Install YATA

```bash
pip install -e .
```

## Verify Installation

```bash
yata version
```

Expected:

```text
YATA v0.9.9
```

---

# First Assessment

Run the demo:

```bash
yata --demo
```

Run against a repository:

```bash
yata assess test_repositories/repo5_mixed --safe
```

---

# Execution Modes

## SAFE

```bash
yata assess <repository> --safe
```

Creates validated patches without modifying original files.

Recommended mode.

---

## APPLY

```bash
yata assess <repository> --apply
```

Automatically applies validated remediations directly to the target repository.

---

## INTERACTIVE

```bash
yata assess <repository> --interactive
```

Requests user approval before patch application.

---

# Native CLI Commands

```bash
yata help
```

Show available commands.

```bash
yata assess <repository> --safe
```

Assess repository.

```bash
yata discover <path>
```

Discover repositories.

```bash
yata memory <repository>
```

View repository memory.

```bash
yata history <repository>
```

View assessment history.

```bash
yata report <repository>
```

Open latest report.

```bash
yata status
```

View platform statistics.

```bash
yata version
```

Display version information.

```bash
yata recon <base_url>
```

Reconnaissance against a running web application.

```bash
yata tui [repository]
```

Launch the interactive terminal console: target, scope and mode selection,
live execution, human review, and a post-mission chat.

```bash
yata chat <repository>
```

Chat with YATA about a repository. Runs a quick read-only scan for context,
then opens a conversational Q&A loop grounded in what was found -- no
patching or exploitation happens here. The assistant has two read-only tools
it can call itself, mid-conversation: `rescan()` (re-runs HUNTER's discovery
live) and `read_file("relative/path")` (reads a file from the target
repository, sandboxed to that repository and capped at 20KB). Tool calls use
a simple text protocol rather than the model's native function-calling, so
it works reliably regardless of the underlying model's function-calling
support. Requires `NVIDIA_API_KEY` in `.env`; there's no offline fallback for
open-ended conversation. The same chat is also reachable from the TUI's
mission-complete screen, grounded in the assessment that just ran instead of
a fresh scan.

---

# Repository Memory

Every repository develops persistent security knowledge.

Stored under:

```text
.yata/memory/<repository>/memory.json
```

Tracked information:

* Assessment history
* Security scores
* Vulnerability trends
* Patch success rates
* Repository statistics

YATA does not simply assess repositories.

It remembers them.

---

# Evidence Gate

Every round in a report carries a structured proof bundle: a proof ID, the
payload, and the response captured before and after the patch. A round is
marked `PROVEN` only when the exploit actually reproduced at runtime *and*
the payload, evidence string, and captured response are all present.
Anything missing is listed explicitly as `UNPROVEN`, never quietly accepted.

---

# Reports

YATA generates:

### Terminal Reports

Rich CLI summaries.

### HTML Reports

Containing:

* Executive Summary
* Security Score Evolution
* Proven Exploits
* Generated Patches
* Validation Results
* Repository History
* Agent Metrics

---

# NVIDIA Assisted Mode

Default model:

```text
meta/llama-3.2-11b-vision-instruct
```

Configure:

```bash
cp .env.example .env
```

Add:

```text
NVIDIA_API_KEY=<your-key>
```

---

# Autonomous Fallback Mode

If no API key is available:

```text
LLM Requests = 0
```

YATA automatically switches to deterministic local engines.

No functionality is lost.

---

# Roadmap

### Completed

* SQL Injection
* Hardcoded Secret Exposure
* Command Injection
* Path Traversal
* Cross Site Scripting (XSS)
* SSRF
* Server-Side Template Injection (SSTI)
* Open Redirect
* Insecure Deserialization
* Adversarial Validation
* Repository Memory
* Native CLI Installation
* HTML Reporting
* Multi Repository Assessment
* Multi-Language Support (JavaScript / Node.js, TypeScript)
* Mission-Grounded Chat (CLI + TUI, read-only Q&A)
* Agentic Chat Tools v1 (live `rescan()` and sandboxed `read_file()`, text-protocol tool calling, bounded output)
* Evidence Gate (every reported exploit carries a structured proof bundle: PROVEN only if reproduced with payload, evidence, and captured response)

### Planned

* Repository Discovery v2
* GitHub Pull Request Automation
* CI/CD Integration
* Watch Mode
* Broader JS framework coverage (NestJS, Fastify, Koa) and additional sinks (`eval`, deserialization)
* Additional languages (Java, Go, PHP, Ruby)
* Further agentic chat tools (real exploitation tooling like nmap, behind a sandboxed exec layer -- v1 only covers read-only rescan/read_file)

---

# License

This project is multi-licensed under:

* MIT ([LICENSE-MIT](LICENSE-MIT))
* Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* GNU GPL v3 ([LICENSE-GPL-3.0](LICENSE-GPL-3.0))

You may choose any one of these licenses.

---

# FAR AWAY 2026

Submitted under:

```text
Agentic & Autonomous Systems
```

YATA's core principle:

> A security agent is only as trustworthy as its ability to defeat itself.

Inspired by the Ouroboros, YATA attacks repositories, heals proven weaknesses, attacks its own remediations, and learns from every assessment.

**Attack. Heal. Attack Again. Learn.**

---

Built by Team Seasaw.
