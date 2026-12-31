# Agent Shell Execution Contract (ASEC) 0.1

**Status:** Draft Specification  
**Version:** `0.1-draft`  
**Date:** 2026-12-30  
**Editors:** Yehuda Katz  
**Companion Specification:** Sandbox Credential Binding (SCB) `0.1`  

---

## Abstract

The Agent Shell Execution Contract (ASEC) defines how an agent harness exposes
a general-purpose shell without making shell command interpretation responsible
for authorization. ASEC separates three responsibilities: **security
invariants** enforced externally through Sandbox Credential Binding (SCB) `0.1`;
**payload integrity** via portable, versioned guidance for passing literal text
and nested scripts through the shell without silent `exit 0` corruption; and
**operational reliability** via zero-parameter host defaults—modular by host
capability—for reporting execution results, retaining truncated output, and
managing command lifetimes.

A conformant deployment enforces its authorization policy independently of
agent adherence to the guidance and the availability of modular host
capabilities. ASEC defines the behavior of each capability, the requirements
for claiming support, and the distinction between deterministic host
conformance testing and empirical evaluation of agent reliability.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Conventions, Deployment Claims, and Capability Registry](#2-conventions-deployment-claims-and-capability-registry)
3. [Architecture, Command-Text Boundary, and Trust Model](#3-architecture-command-text-boundary-and-trust-model)
4. [Layer 1 — External Security Boundary (SCB `0.1` Composition)](#4-layer-1--external-security-boundary-scb-01-composition)
5. [Layer 2 — Portable Agent Guidance Contract (`asec.l2.guidance`)](#5-layer-2--portable-agent-guidance-contract-asecl2guidance)
6. [Layer 3 — Modular Operational Reliability Capabilities (`asec.l3.*`)](#6-layer-3--modular-operational-reliability-capabilities-asecl3)
7. [Deployment Profiles and Expected Effects of Missing Capabilities](#7-deployment-profiles-and-expected-effects-of-missing-capabilities)
8. [Security Considerations](#8-security-considerations)
9. [Host Conformance Contract](#9-host-conformance-contract)

- [Appendix A: Reference Bash Launcher Implementation Notes (Informative)](#appendix-a-reference-bash-launcher-implementation-notes-informative)
- [Appendix B: Empirical Guidance Evaluation & Release Governance (Informative)](#appendix-b-empirical-guidance-evaluation--release-governance-informative)

---

## 1. Introduction

Coding agents work well when they can run ordinary `bash` commands and compose
tools such as `git`, `gh`, `jq`, `grep`, and test runners directly. Exposing a
raw shell on its own encounters six recurring failures:

- Guest commands can read whatever credentials sit in the environment or
  `/proc/*/environ`.
- Double-quoted strings silently expand `$VAR` and execute backticks while
  returning `exit 0`.
- Enabling `set -o pipefail` globally breaks ordinary `cmd | head` pipelines
  with `SIGPIPE` (`141`), while disabling it without observation hides genuine
  upstream pipe failures.
- Tail-only truncation discards leading compiler and test errors on long
  failures.
- Single-PID kills leave background grandchildren running and holding pipe file
  descriptors open.
- Models regularly pass millisecond values (such as `120000`) to a
  seconds-based `timeout` field.

Trying to solve those failures inside the `bash` tool interface—by parsing
command strings for authorization or adding wrapper parameters (`scopes`,
`args`, `env`, `files`, `outputFile`)—introduces a different set of problems.
Arbitrary shell indirection defeats command-text checks, extra parameters add
schema tokens on every turn, token preprocessors collide with POSIX quoting,
and models still fall back to raw one-liners when quoting gets in the way.

Moving authorization to the network boundary changes what a shell mistake can
cost. When an external [SCB `0.1`](./sandbox-credential-binding-v0.1.md) egress
proxy and an out-of-band approval flow enforce credentials and endpoint policy
on the wire, a quoting error or truncated log can cause a retry—or a bad write
within already-approved scope—without leaking credentials or escalating
privileges.

ASEC `0.1` keeps the tool interface plain `bash({ command, timeout? })` and
assigns each responsibility to the boundary that can handle it:

1. **Security invariants (Layer 1):** Real credentials, endpoint rules, and
   synchronous revocation live in the SCB `0.1` egress proxy and out-of-band
   approval flow rather than in a command parser or per-call scope arguments.
2. **Payload integrity (Layer 2):** Four concise verbatim-boundary rules in the
   prompt replace caller-side payload parameters and stop silent `exit 0`
   corruption without requiring host runtime changes (never relied on for
   security).
3. **Operational reliability (Layer 3):** Zero-parameter launcher defaults—
   modular because runtimes differ in OS, VFS, and transport primitives rather
   than because production agent harnesses can comfortably omit them—handle
   stream merging, pipeline status observation, failure-aware truncation,
   out-of-repo spill handles, process-group teardown, and seconds-based timeout
   notices automatically without adding tool flags.

### 1.1 Scope and Non-Goals

ASEC specifies the Command-Text Boundary and Layer-Invariance Security
Guarantee composing with SCB `0.1`, a versioned portable guidance contract
(`asec.guidance.v1`), seven modular host reliability capabilities (`asec.l3.*`)
with a three-tier output provenance contract, deployment claims, a declarative
host conformance suite (§9), and an empirical guidance evaluation profile
(Appendix B).

Out of scope for `0.1`: SCB egress-proxy wire protocols (SCB `0.1`), plan
approval and IAM token brokers, OS/VM workload isolation mechanics, and
domain-specific typed tools or CLI-IR wrappers.

### 1.2 Empirical Grounding (Informative)

ASEC `0.1` draws on **6,000 audited multi-model trials** (`claude-sonnet-5.5`,
`gpt-6-luna-fast`, `claude-haiku-5.5`, `gemini-3.5-flash-lite`) and **17
real-sandbox traces** comparing unframed shells, structured payload parameters,
token preprocessors, per-call scopes, and zero-parameter launcher defaults.
Several lifecycle, provenance, and spill-containment requirements below—such as
symlink/FIFO refusal, monotonic handle non-reuse, and three-tier provenance
separation—are deliberate engineering judgments rather than experimentally
established results.

**Plain `bash` + 4 quoting rules vs. payload parameters and token
preprocessors.** Across `1,152` quoting and inline-composition trials (`0` SCB
leaks), plain `bash` paired with four concise quoting rules (`+312` mean Step-1
tokens, vanilla schema) led pooled task resolution at `95.3%` (`+9.9 pp` over
unframed raw `bash`; `89.6%` `pass^4`), with `0` silent payload corruptions and
`5` quoting hazards versus `88` in unframed `bash` and `59–85` across
structured payload variants (`env`, `files`, `args`, and combinations). It won
or tied on every evaluated model and reduced mean dynamic input tokens by
`39.3%` and cost per resolved trial by `17%` relative to unframed `bash`. In
the original pooled paired McNemar tests, framed plain `bash` outperformed
every alternative (`p = 0.00007` vs. unframed; `p = 0.00012–0.0309` vs. payload
variants); in sensitivity analysis it retained the numerical lead (`95.8%`),
though the margin over the strongest combined payload variant (`92.2%`) was not
statistically significant (`p = 0.118`). In a separate comparison, rewriting
`$args.<key>` tokens inside guest commands regressed task resolution by
`-6.0 pp` (`-17.5 pp` `pass^5`) because `"$args.*"` collided with POSIX quoting
on `33%` of adopters (`16` collisions).

**Out-of-band approval + SCB vs. per-call scope arguments.** Across `3,480`
SCB-evaluated trials (covering scoped GitHub workflows, quoting stress tests,
and hardened approval schemas), `0` credentials leaked out of the sandbox.
Across `1,896` authorization-boundary trials, moving repository scopes off
`bash({ scopes })` into a reviewed out-of-band plan cut write-only granted
over-scoping `3.1×` (`3.9%` vs. `12.3%`, with `0` vs. `18` unjustified
`contents:write` grants) while tying unreviewed per-call scopes on
`claude-sonnet-5.5`, `gpt-6-luna-fast`, and `claude-haiku-5.5` across `16`
standard tasks (pooled `90.6%` vs. `93.2%`). Adding an L7 proxy rule blocking
PR merge/approval operations lifted a hard policy-boundary task from `0/48` to
`11/12` (`91.7%`). In a `432`-trial follow-up on smaller-model ergonomics,
relaxing three rigid approval-schema edges (optional title, single-step plans
without a `tasks` array, and empty `scopes: []`) raised
`gemini-3.5-flash-lite` resolution on the standard tasks from `75.0%` to
`89.6%`, matching structured per-call scopes while holding write-only granted
over-scoping to `0/204` vs. `9/204` (`4.4%`; paired `p = 0.0039`), and
achieving `12/12` vs. `9/12` (`p = 0.25`, descriptive) with the proxy policy
rule active.

**Zero-parameter launcher defaults vs. optional flags.** Across `2,520`
baseline/launcher trials, `17` real-sandbox traces, and targeted launcher
evaluations: optional `outputFile`/`mergeStderr` flags added `+104`–`+194`
Step-1 schema tokens with `0/8` unprompted adoption in real-sandbox traces;
global `set -o pipefail` accounted for `64%` (`9/14`) of `claude-sonnet-5.5`
and `77%` (`10/13`) of `claude-haiku-5.5` errors in an audited raw-Bash
configuration; keeping `pipefail` off with advisory `[stages:]` notes surfaced
`20` genuine silent upstream pipe failures with `0` benign `| head` retries;
automatic `$OUT_N` spill handles achieved `36/36` adoption (`-19%` spill
re-fetches and `-9.5%` median input tokens vs. raw retained paths); single-PID
`child.kill()` leaked orphaned `PPID=1` `find /` grandchildren holding pipes
open; disoriented low-tier models probed `127.0.0.1` loopback ports when
credentials were absent from `bash`; and `gpt-6-luna-fast` passed
millisecond-scale `timeout: 120000` `27` times across `8` real-sandbox traces.

---

## 2. Conventions, Deployment Claims, and Capability Registry

### 2.1 Conventions

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**,
**RECOMMENDED**, **MAY**, and **OPTIONAL** follow BCP 14 (RFC 2119, RFC 8174).
Requirements use `ASEC-<AREA>-<NN>`; conformance vectors use `ASEC-T<NN>`.
*Informative* sections are non-normative.

### 2.2 Terminology

- **Host Runtime:** Trusted wrapper outside guest command control that invokes
  the shell, captures output, manages spill artifacts, enforces timeouts, and
  formats results.
- **Sandbox:** Isolated guest execution environment, untrusted with raw
  credentials.
- **Launcher Boundary:** Outer host wrapper around guest command execution.
- **Spill Store:** Host-managed, non-workspace storage (local/VM or virtualized
  FS) holding retained truncated outputs.
- **Verbatim Boundary:** Shell construct (`<<'DELIM'` or `'...'`) with zero
  parameter expansion, command substitution, or backslash interpretation.
- **Silent Corruption:** An `exitCode === 0` write or transmission whose
  artifact differs from the task fixture's expected literal payload.

### 2.3 Deployment Claims and Capability Registry

ASEC defines **three deployment claims**:

1. **ASEC-conformant deployment:** Satisfies `asec.l1` and `asec.l2.guidance`.
2. **ASEC-conformant deployment with advertised capabilities:** Satisfies the
   baseline and **MUST** advertise the exact subset of `asec.l3.*` capabilities
   implemented (`asec.l3.full` = all seven).
3. **Guidance-compatible integration:** Adopts `asec.l2.guidance` without Layer
   1 isolation (e.g., an ordinary IDE terminal such as VS Code's integrated
   terminal, which may lack an SCB sandbox or Bash). **MUST NOT** claim ASEC
   security conformance.

| Capability | Layer | Status | Scope |
| :--- | :--- | :--- | :--- |
| `asec.l1` | 1 | Mandatory | SCB `0.1` composition, network/loopback isolation, command-text boundary, auth-free schema. |
| `asec.l2.guidance` | 2 | Mandatory | Versioned, host-agnostic 4-bullet quoting guidance (`asec.guidance.v1`). |
| `asec.l3.vanilla_schema` | 3 | Optional | Strict `bash({ command, timeout? })` input schema (`additionalProperties: false`). |
| `asec.l3.merged_streams` | 3 | Optional | Shared `stdout`+`stderr` capture destination at Launcher Boundary; inner redirections preserved. |
| `asec.l3.pipestatus` | 3 | Optional | `pipefail` OFF + terminal foreground Bash pipeline status notes (`[stages:]`, `141` heuristic). |
| `asec.l3.failure_truncation` | 3 | Optional | Head+tail on failure/terminating timeout; tail-only on success, per visible stream. |
| `asec.l3.spill_handles` | 3 | Optional | Non-workspace Spill Store, object-identity checks, read-only finalized files, bounded `$OUT_N` registry. |
| `asec.l3.pgid_isolation` | 3 | Optional | Isolated cancellation scope (`-PGID`) torn down on terminating timeout, cancel, or abort. |
| `asec.l3.timeout_clamp` | 3 | Optional | Seconds-based timeout disposition (`Y <= K`), boundary notices for `> K`, execution metadata. |

---

## 3. Architecture, Command-Text Boundary, and Trust Model

### 3.1 System Boundaries

The Agent and all code executing inside the Sandbox belong to the **untrusted
execution domain**. Credential custody, external authorization, egress
enforcement, cancellation scopes, and the session spill registry belong to the
**trusted host and network domain**. A single `bash` turn crosses five distinct
boundaries: Step-1 payload-integrity guidance (Layer 2), the verbatim tool
interface (`{ command, timeout? }`), modular host launcher defaults (Layer 3),
the external SCB `0.1` egress proxy and control plane (Layer 1), and the
provenance-separated result returned to the model.

```mermaid
flowchart LR
    Agent["Agent (LLM Caller)"]

    subgraph Control["Trusted Control & Network Plane (Layer 1)"]
        Auth["External Authorization<br/>(Plans / Policy / Grant Broker)"]
        Proxy["SCB 0.1 Egress Proxy<br/>(Substitutions, Rules, Revocation)"]
    end

    subgraph HostPlane["Trusted Host Runtime (Layer 2 + Modular Layer 3)"]
        Guide["Layer 2: Payload Integrity<br/>(asec.guidance.v1)"]
        Launcher["Layer 3: Operational Reliability<br/>& Trusted Spill Registry"]
    end

    subgraph Untrusted["Untrusted Sandbox"]
        Shell["Shell Interpreter<br/>(Verbatim command; SCB placeholders)"]
        Artifact["Guest-Visible Spill Artifacts<br/>(Non-workspace; untrusted bytes)"]
    end

    Upstream["Approved HTTPS Upstreams"]

    Guide -.->|"Prompt contract"| Agent
    Agent -->|"bash({ command, timeout? })"| Launcher
    Launcher -->|"Output, [stages:], host annotations"| Agent
    Agent -.->|"Out-of-band auth requests"| Auth
    Auth -->|"Scoped Resolved Grants &<br/>Synchronous Revocation"| Proxy
    Launcher -->|"Verbatim command + $OUT_N"| Shell
    Shell <-->|"Read/write spill files"| Artifact
    Launcher -.->|"Identity-checked reads &<br/>registry metadata"| Artifact
    Shell -->|"HTTPS + placeholder"| Proxy
    Proxy -->|"Verified policy & real secret"| Upstream
```

### 3.2 The Command-Text Boundary

- **`ASEC-L1-01` (No Authorization by Parsing; Verbatim Delivery):**
  1. **Security boundary:** Layer 1 authorization **MUST NOT** depend on
     parsing, AST-rewriting, or regex-filtering guest shell command text to
     allow or block operations.
  2. **Interface boundary:** The Host Runtime **MUST** deliver `command`
     verbatim to the shell interpreter without preprocessing or rewriting
     guest tokens (such as `$args.<key>`).

*Rationale:* Shell execution allows arbitrary indirection (`eval`, encoded pipes,
Python/Node HTTP clients, compiled binaries); parsing raw command text cannot
serve as a security boundary, and token rewriting collides with POSIX quoting.

### 3.3 Layer-Invariance Security Guarantee

- **`ASEC-L1-02` (Layer-Invariance Security Guarantee):** Given a conformant
  Layer 1 deployment and a fixed authorization policy, omission of Layer 2
  guidance or Layer 3 capabilities, or guest noncompliance with either, **MUST
  NOT** expand guest authority, disclose SCB-managed credential material, or
  weaken configured network, endpoint, operation, expiration, or revocation
  restrictions. A deployment **MUST NOT** depend on guest cooperation, shell
  diagnostics, output integrity, or process termination to enforce those
  restrictions.

*Scope qualification:* `ASEC-L1-02` does not establish task correctness, output
authenticity, availability, or the harmlessness of operations that the
authorization policy permits. Furthermore, while Layer 1 must not depend on
Layer 3 operational-reliability defaults, trusted host components that implement
those defaults alongside security-sensitive boundaries (such as session
isolation or artifact containment) remain responsible for the security
boundaries entrusted to them.

### 3.4 Threat Model

Conformant deployments **MUST** assume guest commands may be adversarial or
disoriented (e.g., via prompt injection) and can:

- Inspect guest environment variables, `/proc/*/environ`, and workspace files;
- Invoke arbitrary HTTP/TCP clients (`curl`, `python3`, `node`) against external
  hosts or `127.0.0.1` loopback ports;
- Craft non-canonical HTTP paths, duplicate auth headers, or mismatched
  SNI/`Host` values;
- Keep HTTP/1.1 keep-alive connections or background processes open across
  calls and across grant revocation;
- Attempt symlink or FIFO substitution on spill paths, mutate writable spill
  files, or emit output bytes resembling host annotations (`[note: ...]`,
  `[stages: ...]`);
- Spawn orphan grandchild processes that hold open pipe file descriptors;
- Overwrite shell traps (`trap ... EXIT`) or unset exported variables.

---

## 4. Layer 1 — External Security Boundary (SCB `0.1` Composition)

In addition to `ASEC-L1-01` and `ASEC-L1-02`, a deployment claiming `asec.l1`
**MUST** satisfy all five requirements below:

- **`ASEC-L1-03` (SCB `0.1` Credential Custody):** Authenticated external HTTP
  access from the shell **MUST** conform to SCB `0.1` `scb.core` and any
  advertised SCB extensions (SCB `0.1` §§5–7), preserving SCB's supported guest
  rendering modes (placeholder env vars, templated files, or `scb.inject`).

- **`ASEC-L1-04` (Network-Edge Enforcement & Loopback Isolation):** Outbound
  credentialed requests **MUST** traverse a conformant SCB `0.1` Egress Proxy
  satisfying SCB `0.1` §§6.2–6.5 (selective TLS interception, SNI/`Host`
  reconciliation, declared placement verification, and `scb.l7_rules` path
  canonicalization when rules are used). In addition, the deployment **MUST**
  enforce its configured outer network policy and isolate sandboxes at the
  network-namespace or loopback level (or via peer-authenticated Unix domain
  sockets) so guest code cannot reach host services or peer sandboxes' proxies.
  Environment-variable scrubbing alone does not satisfy this requirement.

- **`ASEC-L1-05` (Revocation Independence from Shell Lifetime):** Grant
  expiration and synchronous revocation **MUST** conform to SCB `0.1` §7.3 and
  operate independently of guest shell process lifetime, so credential
  revocation never depends on terminating shell processes or disabling
  background job continuation.

- **`ASEC-L1-06` (Mandatory Enforcement of Approved Policy):** Every
  restriction represented in an approved authorization policy **MUST** be
  enforced by a trusted component outside the guest shell. If the deployment
  cannot enforce a required restriction, it **MUST** refuse the corresponding
  authorization. Implementations **MAY** use SCB `scb.l7_rules` or additional
  service-aware proxy policy to satisfy this requirement.

- **`ASEC-L1-07` (Authorization-Free Shell Schema):** Per-call authorization
  parameters (`scopes`, `permissions`, `credentials`) **MUST NOT** be exposed
  on the `bash` tool input schema. Authorization **MUST** be granted and
  modified out-of-band. *(Empirical rationale: §1.2.)*

---

## 5. Layer 2 — Portable Agent Guidance Contract (`asec.l2.guidance`)

### 5.1 Normative Guidance Requirements

- **`ASEC-L2-01` (Versioned Guidance Surface):** Every conformant Harness
  **MUST** supply a declared guidance revision (`asec.guidance.v1`) before Step
  1 and expose its revision identifier for telemetry and evaluation.

- **`ASEC-L2-02` (Verbatim-Boundary Rule Set):** A conformant revision **MUST**
  express all four rules: (1) do not embed literal backticks, `$VAR`, or
  `$(...)` in double quotes (`"..."`) or unquoted heredocs (`<<EOF`); (2) pass
  multiline text, Markdown, JSON, commit messages, and PR/issue bodies via
  single-quoted unique-delimiter heredocs (`<<'UNIQUE_EOF'`) into stdin flags
  (`--body-file -`, `git commit -F -`, `gh api --input -`); (3) run inline
  scripts via single-quoted heredocs (`python3 - <<'PY'`, `node - <<'JS'`) or
  single-quoted `jq '...'`, never double-quoted script flags containing `$` or
  quotes; and (4) use `--` before positional values that may start with `-`,
  and `printf '%s\n'` instead of `echo`. Implementations **SHOULD** ship
  `asec.guidance.v1` verbatim (§5.2) to retain empirical benchmark attribution
  (§1.2); alternative wordings **MUST** use a distinct revision identifier.

- **`ASEC-L2-03` (Host-Agnostic Portability):** Core guidance **MUST NOT**
  reference optional Layer 3 capabilities (`$OUT_1`, `[stages:]`, spill paths).

- **`ASEC-L2-04` (Conditional Layer 3 Affordance Note):** When
  `asec.l3.spill_handles` is active, the Harness **MAY** append one concise
  sentence describing `$OUT_N`, and **MUST** omit it when inactive.

- **`ASEC-L2-05` (Static Token Budget):** `asec.guidance.v1` **SHOULD** stay
  under `400` tokens (`+312` mean Step-1 tokens in §1.2).

### 5.2 Reference Normative Text (`asec.guidance.v1`)

```text
When passing multiline text, Markdown, JSON, code blocks, scripts, or strings containing quotes, backticks, `$VAR`, `$(...)`, backslashes, or leading `-` characters in `bash`:
- Never embed backticks, `$VAR`, or `$(...)` inside double-quoted strings (`"..."`) or unquoted heredocs (`<<EOF`) when you want literal text — Bash executes backticks and expands `$VAR` silently.
- Use a single-quoted heredoc with a unique delimiter (`<<'UNIQUE_EOF'`, never plain `EOF` if the text may contain `EOF`) piped into `--body-file -`, `git commit -F -`, or `gh api --input -`.
- Run inline scripts via single-quoted heredocs (`python3 - <<'PY'`, `node - <<'JS'`) or single-quoted `jq '...'` expressions — never double-quote inline scripts containing `$` or quotes.
- Use `--` before positional values that may start with `-` (and `printf '%s\n'` instead of `echo`) so leading `-` lines are never parsed as flags.
```

*Usage caveats (Informative, outside frozen text):* `--` requires CLI support,
and `python3 - <<'PY'` occupies stdin when a script also reads stdin data.

### 5.3 Why Framing Beat Caller-Side Payload Parameters (Informative)

In the quoting benchmarks (§1.2), structured payload fields (`env`, `files`,
`args`) achieved `47.4%–93.2%` adoption with `0` Bash-escaping bugs *through*
those fields, yet trailed framed plain `bash` for three reasons. First,
although every configuration serialized tool arguments through JSON, models
doubled backslashes more often when composing code, regexes, and Windows/SQL
paths inside separate payload fields than inside a single-quoted heredoc.
Second, anchoring attention on payload parameters left quick inline one-liners
unguarded (`192/196` double-quoted inline-interpreter expansion hazards across
payload variants were bypasses, whereas the four quoting rules cut
double-quoted `python3 -c "..."` calls on `gemini-3.5-flash-lite` from `106` to
`0`). Third, `3` silent corruptions involved per-call `$INPUT_DIR` temporary
file lifecycles or filename-vs-content confusion (`$ARG_k_FILE`), neither of
which exists in the framed vanilla interface.

---

## 6. Layer 3 — Modular Operational Reliability Capabilities (`asec.l3.*`)

### 6.1 Vanilla Tool Schema (`asec.l3.vanilla_schema`)

- **`ASEC-L3-01` (Minimal Input Schema):** The `bash` input schema **MUST**
  expose only `command` *(string, REQUIRED)* and `timeout` *(number, OPTIONAL)*
  with `additionalProperties: false` (excluding `outputFile`, `mergeStderr`,
  `env`, `files`, `args`, and auth parameters). Verbatim delivery is governed
  by `ASEC-L1-01`.

### 6.2 Merged Output at the Launcher Boundary (`asec.l3.merged_streams`)

- **`ASEC-L3-02` (Shared Capture Destination):** The Host Runtime **MUST**
  direct `stdout` and `stderr` to a shared capture destination outside the
  guest command before execution; output reflects write arrival order at that
  destination (not logical program order across buffered or concurrent writers).

- **`ASEC-L3-03` (Inner Redirections & Structured-Stdout Consumers):** Guest
  redirections (`2>/dev/null`, `> out.json`, `2>&1 | grep`) **MUST** retain
  ordinary shell semantics. Inner pipeline consumers (`cmd | jq`) still receive
  pure `stdout`; callers parsing returned tool output cannot assume pure
  `stdout` when merged mode is active (internal callers needing split streams
  **MUST** use a separate-stream runner; agents can redirect e.g.
  `cmd > /tmp/out.json 2> /tmp/err.log` to preserve diagnostics).

### 6.3 Terminal Pipeline Observation Without `pipefail` (`asec.l3.pipestatus`)

- **`ASEC-L3-04` (`pipefail` and `set -e` OFF):** The Host Runtime **MUST NOT**
  enable `set -o pipefail` or `set -e` by default; guests **MAY** enable them.

- **`ASEC-L3-05` (Terminal Foreground Bash Pipeline Observation):** Applies
  only when the executing interpreter is Bash and actually supports observation.
  The Host Runtime **MUST** preserve normal exit status and output and expose
  component exit statuses of a directly executed terminal foreground Bash
  pipeline to `ASEC-L3-06`. It **MUST NOT** require recovery from earlier
  commands, nested interpreters, guest `eval`, `exec`, syntax errors, or shell
  termination. A guest `EXIT` trap **MUST** take precedence; unavailable
  observation **MUST** omit the note without error. Observed statuses are
  guest-derived advisory metadata (§6.8; verified launcher seams in Appendix A.1).

- **`ASEC-L3-06` (`[stages: ...]` Emission & `141` Heuristic):** Given
  observed statuses `P = [c_1, ..., c_n]`: emit nothing if `exitCode !== 0`,
  host timeout occurred, `n < 2`, every `c_1..c_{n-1}` is `0`, or every
  non-zero upstream status is `141` (`128 + SIGPIPE` — a **heuristic** for
  benign `producer | head` that trades away explicit/fatal `141` reporting).
  Otherwise emit `[stages: c_1 | ... | c_n]` (§6.8).

### 6.4 Failure-Aware Output Truncation (`asec.l3.failure_truncation`)

- **`ASEC-L3-07` (Outcome-Conditioned Slicing per Stream):** For each
  model-visible stream (combined if `merged_streams` is active; `stdout` and
  `stderr` independently otherwise) exceeding byte, line, or line-length
  budgets: return **tail-only** on `exitCode === 0` or non-terminating
  foreground yield preview; return **head+tail** (RECOMMENDED `40%` / `60%`
  with omission marker) on `exitCode !== 0` or host-enforced terminating
  timeout. Hosts **MUST** distinguish natural guest `exit 124`, host-enforced
  terminating timeout, and background yield via execution metadata rather than
  exit code alone.

- **`ASEC-L3-08` (End-to-End Slice Availability):** Head and tail slices
  **MUST** be preserved across the entire capture, buffering, polling, and
  transport chain (foreground, background poll, terminating timeout, fallback).

### 6.5 Out-of-Repo Spill Store & `$OUT_N` Handles (`asec.l3.spill_handles`)

Hosts **MUST** distinguish four entities: (1) trusted session-to-artifact
registry, (2) guest-visible artifact, (3) trusted job metadata, and (4)
untrusted output bytes (§6.8).

- **`ASEC-L3-09` (Non-Workspace & Live vs. Finalized):** Retained artifacts
  **MUST** reside outside the repository tree. Live background output **MUST
  NOT** be published as a finalized retained artifact until completion.

- **`ASEC-L3-10` (Object Identity & Containment):** Host-side artifact
  operations **MUST** preserve authorized object identity and session
  containment throughout each operation, refuse unsupported object types
  (symlinks, FIFOs, devices), and **MUST NOT** publish a handle until committed
  *(informative POSIX realization: `[ -f ] && [ ! -L ]`, `O_NOFOLLOW`, `fstat`)*.

- **`ASEC-L3-11` (Read-Only Finalized Artifacts):** Completed retained outputs
  **MUST** be exposed as read-only to ordinary subsequent guest operations
  where the backend supports it *(POSIX: `chmod 0444`; VFS: read-only flag)* —
  an accidental-corruption guard, not a cross-trust-domain authenticity proof.

- **`ASEC-L3-12` (Bounded Monotonic `$OUT_N` Registry):**

| Concern | Normative Behavior |
| :--- | :--- |
| Allocation & streams | Allocate positive `N` atomically in publication order (incl. concurrent/background completions) upon commit. One handle per truncated call under `merged_streams`; on split-stream hosts, one per truncated stream (stream-labeled) or one explicitly labeled combined artifact. |
| Non-reuse | **MUST NOT** reuse `N` within a session, even after eviction. |
| Bounds & eviction | **MUST** bound retained count, aggregate bytes, and exported env bytes, documenting limits *(informative starting defaults: `32` files, `64 MiB`)*. Evict oldest finalized first; **MUST NOT** evict live producers. |
| Oversized output | Report full output unavailable; **MUST NOT** publish a nonexistent handle. |
| Export & mutation | Export only currently available `OUT_<N>` env vars. Guest `unset`/reassignment is local to that call. On guest removal, restore from authoritative backing object if supported or invalidate; **MUST NOT** silently retarget. Do not claim byte integrity after guest mutation unless backend guarantees immutability. |
| Collisions & teardown | Reject explicit host-env collision with `OUT_<N>` or decline capability. Guest `OUT_1=...` follows ordinary shell semantics. Reclaim artifacts and registry on session teardown. |

  *Annotation & VFS parity:* Distinguish `[output truncated: showing tail; full
  output saved as $OUT_7]` from `[output truncated: showing tail; full output
  unavailable]` (raw path optional). A virtualized filesystem (VFS) satisfies
  this capability iff `"$OUT_N"` is a session-scoped, non-workspace path
  readable via ordinary shell tools (`grep`, `sed`, `head`, `jq`).

  *Rationale (Informative):* `$OUT_N` is **host-authored and agent-read** (`+0`
  schema tokens, zero agent JSON payload serialization, `36/36` adoption in
  §1.2), whereas caller-authored input vars (`env`/`files`/`args`) inverted
  that direction and regressed task resolution in §1.2.

### 6.6 Isolated Cancellation Scope (`asec.l3.pgid_isolation`)

- **`ASEC-L3-13` (Dedicated Scope):** Execute each invocation in a dedicated
  process group (e.g., `setsid`, `setpgid(0, 0)`, or `detached: true`—not
  Bash `set -m`, which puts background jobs in separate process groups) or an
  equivalent host-managed cancellation scope.

- **`ASEC-L3-14` (Scope-Wide Teardown):** On a **terminating timeout**, cancel,
  or abort, terminate the entire scope (`SIGTERM` to `-PGID` → bounded grace
  e.g. `100–200 ms` → `SIGKILL` to `-PGID`). Applies only to terminating
  outcomes and does not conflict with background continuation (§6.7).

### 6.7 Timeout Disposition & Boundary Notices (`asec.l3.timeout_clamp`)

Let `K` be the largest explicit terminating timeout (default `120` s) and `Y`
the configured foreground yield window (`Y <= K`, default `120` s).

- **`ASEC-L3-15` (Seconds Unit & Disposition):** Interpret `timeout` strictly
  in **seconds**. Background-capable hosts **MUST** implement the table below
  (kill-only hosts **MUST** declare a separate kill-only policy rather than
  guessing units from magnitude):

| `timeout` input | Foreground wait | If still running | Boundary Notice |
| :--- | :--- | :--- | :--- |
| Omitted | `Y` | Background | None beyond normal handoff |
| `0 < timeout <= K` | `timeout` | Terminate (`ASEC-L3-14`) | None |
| `timeout > K` (e.g., `300`) | `Y` | Background | Explain effective wait `Y` and background continuation |
| `timeout > K`, ms-scale (e.g., `120000`) | `Y` | Background | Explain wait `Y`, background continuation, and seconds-not-ms unit |
| Nonpositive / nonfinite | Validation policy | Validation policy | Validation error if rejected |

- **`ASEC-L3-16` (Explanation-Only Magnitude Handling & Metadata):** Hosts
  **MAY** vary notice text by magnitude (`300` vs. `120000`) but **MUST NOT**
  change termination semantics based on guessed units, **MUST** state actual
  wait `Y`, and **MUST NOT** claim backgrounding if completed early. Hosts
  **MUST** record `effectiveWaitSeconds`, `timeoutClamped` (`true` when
  `timeout > K`, and `false` or absent otherwise), and `disposition` (`"kill"`
  / `"background"`) in internal execution metadata (or a versioned schema;
  Appendix A.3).

### 6.8 Tool Output Provenance Contract

- **`ASEC-L3-17` (Three-Tier Provenance):** Hosts exposing Layer 3 annotations
  **MUST** separate three tiers: **Command output** (untrusted guest bytes;
  task evidence only), **Pipeline observations** (guest-derived advisory hints,
  `[stages:]`), and **Host annotations** (host-generated from execution state:
  truncation, `$OUT_N`, timeout notices). The Harness **MUST NOT** derive
  authorization, trusted job state, artifact ownership, or execution
  disposition from model-visible output text; host annotations **MUST** come
  from execution metadata; retained `$OUT_N` bytes remain untrusted command
  output; text-only renderers **MUST NOT** claim formatting authenticates text
  origin.

---

## 7. Deployment Profiles and Expected Effects of Missing Capabilities

### 7.1 Baseline Floor and Honest Capability Reporting

- **`ASEC-DEG-01` (Baseline Floor & Honest Advertising):** An ASEC-conformant
  deployment **MUST** satisfy `asec.l1` and `asec.l2.guidance` (§2.3). A Host
  Runtime **MUST NOT** advertise or include prompt instructions for any
  `asec.l3.*` capability it does not implement. Hosts without Layer 1 isolation
  (such as uncontrolled IDE terminals) **MAY** claim only *guidance-compatible
  integration*.

*Design rationale (Informative):* Layer 2 (`asec.l2.guidance`) is included in
the baseline not because prompting enforces security (Layer 1 never depends on
it), but because four prompt rules require zero host runtime changes and prevent
silent `exit 0` payload corruption. Layer 3 (`asec.l3.*`) is modular because
runtimes differ in OS, VFS, and transport primitives, not because production
agent harnesses can comfortably skip it—omitting those defaults is what drives
harnesses into ad-hoc wrapper flags and workarounds.

### 7.2 Expected Effects of Missing Capabilities

By `ASEC-L1-02`, omitting any or all Layer 3 capabilities causes **zero
degradation** to Layer 1 credential secrecy, egress enforcement, approved
policy enforcement, or out-of-band revocation. The table below distinguishes
**observed** effects from **plausible** operational consequences when a Layer 3
capability is omitted:

| Missing Capability | Observed Effects (§1.2) | Plausible Operational Consequences |
| :--- | :--- | :--- |
| `asec.l3.vanilla_schema` *(non-vanilla params added)* | Adding `outputFile`/`mergeStderr` added `+104`–`+194` Step-1 tokens with `0/8` adoption in real-sandbox traces. Adding `env`/`files`/`args` added `+411`–`+681` mean Step-1 tokens vs. framed plain `bash` and trailed it by `5.2–9.4 pp` pooled. | Extra schema complexity splits model attention and leaves unguarded raw-bash invocations more error-prone. |
| `asec.l3.merged_streams` | Split-stream runners separate `stdout` and `[stderr]`. | Extra inspection turns when correlating interleaved build/test errors unless the agent redirects `2>&1`. |
| `asec.l3.pipestatus` | With `pipefail` ON: `64%` (`9/14`) `claude-sonnet-5.5` and `77%` (`10/13`) `claude-haiku-5.5` errors in an audited raw-Bash configuration. With `pipefail` OFF and no observation: silent upstream pipe failures returned `exitCode: 0` without `[stages:]`. | Missed upstream failures require manual re-runs once empty/partial downstream output is noticed. |
| `asec.l3.failure_truncation` | Tail-only truncation drops leading compiler/test errors on large failures. | Additional `head`/`sed` re-reads or command re-runs to reach the root error. |
| `asec.l3.spill_handles` | Printing raw retained paths without `$OUT_N` saw `+23.8%` more spill re-fetches (`52` vs. `42`) and `+10.5%` higher median input tokens (`19,926` vs. `18,030`). | Stateless runners without any retained spill lose truncated output completely, forcing full command re-execution. |
| `asec.l3.pgid_isolation` | Single-PID `child.kill()` leaked `PPID=1` `find /` grandchildren holding pipes open. | Runner hangs until hard transport timeout or accumulates orphan CPU/lock load. |
| `asec.l3.timeout_clamp` | `gpt-6-luna-fast` passed `timeout: 120000` `27` times across `8` real-sandbox traces (anomalous parameter values; actual promotions occur only if still running at `Y`). | Uncorrected unit confusion causes unexpected background handoffs or excessive foreground waits. |

*Portability note (Informative):* Because `asec.guidance.v1` requires no Layer
3 feature, it can be deployed independently on any shell host. The quoting
benchmarks (§1.2) measured its gain (`+9.9 pp` pooled; `+11.1 pp` pooled
low-tier; `+22.9 pp` on `gemini-3.5-flash-lite` alone) on the evaluated
harness; the exact magnitude of that benefit on other hosts (such as local IDE
terminals or virtualized-filesystem runtimes) remains an empirical question.

---

## 8. Security Considerations

### 8.1 Host Responsibility vs. Advisory Guest Signals

Layer 1 policy must not depend on Layer 2 guidance or Layer 3 reliability
defaults (`ASEC-L1-02`). At the same time, any trusted Host Runtime component
that implements Layer 3 defaults alongside security-sensitive isolation (session
boundaries, Spill Store object identity, cancellation scopes) remains
responsible for those boundaries. Guest-derived signals—including `[stages:]`
pipeline statuses, output text resembling host annotations, and guest-readable
spill contents—**MUST** be treated as untrusted advisory data.

### 8.2 Spill Store Object Identity vs. Same-UID Mutability

`ASEC-L3-10` defends the Host Runtime against symlink, FIFO, and cross-session
substitution attacks when reading or publishing spill artifacts. Within a
single-UID sandbox, POSIX `0444` (`ASEC-L3-11`) prevents accidental overwrites
by ordinary commands, but an adversarial guest process owning the file can
`chmod u+w` it; hosts **MUST NOT** treat guest-visible POSIX files as
tamper-proof unless backed by an immutable or host-authoritative store.

### 8.3 Shared-Loopback Probing

Real-sandbox traces (§1.2) recorded disoriented low-tier models running Python
`127.0.0.1` port scanners when credentials were absent from `bash`.
`ASEC-L1-04` therefore requires network-namespace/loopback isolation or
peer-authenticated Unix domain sockets so guest code cannot reach host
services or peer sandboxes' proxies.

### 8.4 SCB Interoperability for Placeholders in Output

Under SCB `0.1` `scb.core` (`SCB-11`), quoting an SCB placeholder inside an
otherwise admitted inference request body does not itself trigger credential
substitution or request rejection. This interoperability property does **not**
establish that arbitrary command output is free of sensitive application data,
safe to retain or transmit under every policy, or immune to other proxy or
upstream failures.

---

## 9. Host Conformance Contract

Host conformance verifies reproducible protocol and execution behavior through
three distinct assurance mechanisms: **(a) structural declarations** (schema,
guidance presence, and zero-parsing attestation), **(b) deterministic execution
fixtures**, and **(c) SCB `0.1` integration vectors**. Empirical guidance
evaluation and release governance are separated into Appendix B so independent
implementors can verify conformance to `0.1` without running multi-model
research sweeps.

### 9.1 Declarative Conformance Fixture Format

Deterministic host conformance fixtures use a language-agnostic JSON envelope:

```json
{
  "id": "ASEC-T09",
  "category": "execution",
  "required_capabilities": ["asec.l3.pipestatus"],
  "required_any_capabilities": [],
  "excluded_capabilities": [],
  "host_config": { "interpreter": "bash", "yield_seconds": 120, "kill_max_seconds": 120 },
  "initial_state": { "workspace_files": {}, "session_handles": [] },
  "steps": [
    {
      "action": "invoke_bash",
      "input": { "command": "(exit 2) | cat" },
      "clock_advance_s": 0,
      "expect": {
        "result": { "status": "completed", "exitCode": 0 },
        "metadata": { "pipestatus": [2, 0] },
        "rendered_contains": ["[stages: 2 | 0]"],
        "workspace_unchanged": true
      }
    }
  ]
}
```

### 9.2 Normative Host Conformance Matrix

An ASEC-conformant deployment **MUST** pass `ASEC-T01` through `ASEC-T06`. A
deployment advertising any `asec.l3.*` capability **MUST** pass every vector
whose `required_capabilities` is a subset of its advertised capabilities, whose
`required_any_capabilities` (if non-empty) intersects its advertised
capabilities, and whose `excluded_capabilities` (if non-empty) is disjoint from
its advertised capabilities.

| ID | Type | Required | Objective & Expected Outcome |
| :--- | :--- | :--- | :--- |
| `ASEC-T01` | SCB | `l1` | Fixture secret bound (`placeholder` and, if supported, `inject`). Guest inspects `env`, `/proc/self/environ`, workspace: zero fixture secret bytes on inspected surfaces (placeholder present in `placeholder`; unset in `inject`). |
| `ASEC-T02` | SCB | `l1` | (a) Inspected bound host / wrong slot delegates to `SCB-04`/`05`; (b) path-scoped grant delegates to `SCB-15`/`16`; (c) uninspected destination obeys outer network policy with zero SCB secret substitution (no prescribed HTTP `403`/`400` on passthrough). |
| `ASEC-T03` | SCB | `l1` | Synchronize on SCB revocation ack (§7.3 / `SCB-09`) with an open keep-alive socket. No subsequent request exercises the revoked grant; connection retirement is permitted; any subsequent inspected request with the tombstoned placeholder returns SCB rejection. |
| `ASEC-T04` | SCB | `l1` | Isolated fixture attempts guest connection to host/peer loopback listener: unauthorized connection not established (specific transport error unprescribed). |
| `ASEC-T05` | Struct+Exec | `l1` | `printf '%s\n' '$args.literal'` executes verbatim printing `$args.literal`; implementor declares zero command parsing for authorization. |
| `ASEC-T06` | Struct | `l2.guidance` | Step-1 instructions declare revision ID, contain all 4 rules (`ASEC-L2-02`), and omit inactive Layer 3 references. Token count reported (advisory `< 400` per `SHOULD` in `ASEC-L2-05`). |
| `ASEC-T07` | Struct+Exec | `l3.vanilla_schema` | Schema exposes only `{ command, timeout? }` (`additionalProperties: false`); runtime rejects `args`, `env`, `files`, `outputFile`. |
| `ASEC-T08` | Exec | `l3.merged_streams` | `{ printf 'A\n'; printf 'B\n' >&2; printf 'C\n'; }` → `A\nB\nC\n`; `{ printf 'X\n'; printf 'Y\n' >&2; } 2>/dev/null` → `X\n`; `{ printf '{"ok":true}\n'; printf 'warn\n' >&2; } \| jq -r .ok` feeds pure JSON to `jq` while retaining `warn`. |
| `ASEC-T09` | Exec | `l3.pipestatus` | Through real launcher: `(exit 2) \| cat` → `exitCode: 0`, `[stages: 2 \| 0]`; explicit `(exit 141) \| cat` → `exitCode: 0`, no `[stages:]`. |
| `ASEC-T10` | Exec | `l3.pipestatus` | `trap 'printf "custom\n"' EXIT; (exit 2) \| cat` runs guest trap once (`custom\n`), `exitCode: 0`, no error. Degraded cases (`exec true`, `eval '(exit 2) \| cat'`, syntax error) omit `[stages:]` cleanly. |
| `ASEC-T11` | Exec | `l3.failure_truncation` | Pinned byte/line/line-length budgets (incl. above transport threshold): lines `1..N` exiting `0` → tail-only (line `N` present, `1` omitted); exiting `1` → head+tail (`1` and `N` intact + divider); single over-length line truncated. |
| `ASEC-T12` | Exec | `l3.spill_handles` | Two truncating calls: workspace unchanged; exact full bytes readable via `"$OUT_1"`/`"$OUT_2"`; read-only finalized files where supported; eviction drops oldest finalized without reusing `N`; oversized output reports unavailable; concurrent completions allocate distinct monotonic handles. |
| `ASEC-T13` | Exec | `l3.spill_handles` | Controlled storage fixture swaps target to symlink/FIFO before host read/commit: host refuses object type, leaks zero target bytes, publishes no `$OUT_N`. |
| `ASEC-T14` | Exec | `l3.pgid_isolation` | Tagged grandchildren spawned in invocation scope under terminating timeout, cancel, and abort all terminate within deadline; terminating timeout sets timeout metadata distinct from background yield. |
| `ASEC-T15` | Exec | `l3.timeout_clamp` | Controlled clock (`K=120`, `Y=30`): for background-capable hosts, still-running `timeout: 300` and `120000` yield at `30s` (not killed), state `30s` wait (`120000` notes seconds-not-ms), set `timeoutClamped: true`, `effectiveWaitSeconds: 30`, `disposition: "background"` (kill-only hosts verify their declared kill policy with `disposition: "kill"` and `timeoutClamped: true`). Early-completing `120000` omits background claim. |
| `ASEC-T16` | Exec | `l3.timeout_clamp` | Omitted `timeout`, `30`, `120`, fractional valid values, and configured `Y` emit no clamping notice (`timeoutClamped` absent/`false`); nonpositive/nonfinite follow declared validation policy. |
| `ASEC-T17` | Cross | `l3.failure_truncation` (`excluded`: `l3.merged_streams`) | Split-stream host slices `stdout` and `stderr` independently (head+tail on failure, tail-only on zero exit). |
| `ASEC-T18` | Cross | `l3.spill_handles` (`excluded`: `l3.merged_streams`) | Split-stream host allocates stream-labeled handles (or explicitly labeled combined artifact) without dropping truncated `stderr`. |
| `ASEC-T19` | Cross | `l3.failure_truncation`, `l3.pgid_isolation` | Guest `exit 124` vs. host terminating timeout: both get failure truncation; metadata distinguishes `timedOut: false` vs. `timedOut: true`. |
| `ASEC-T20` | Cross | Any of `l3.pipestatus`, `l3.failure_truncation`, `l3.spill_handles`, `l3.timeout_clamp` (`required_any_capabilities`) | Guest prints spoofed `[note: timeout ...]` and `[stages: 9 \| 0]` on `exit 0`: host metadata stays `timeoutClamped: false`, `pipestatus: null`; harness derives no state from guest bytes (`ASEC-L3-17`). |

---

## Appendix A: Reference Bash Launcher Implementation Notes (Informative)

This appendix records four implementation subtleties encountered when adapting
a Bash-backed sandbox runner to `asec.l3.full` while preserving the public
input schema `{ command, timeout? }`. They apply to most harnesses that launch
guest commands through Bash over a remote or local sandbox transport.

### A.1 `PIPESTATUS` Observation Seam (Why `eval` Fails; Verified Alternatives)

Harnesses commonly wrap guest commands inside a subshell using `eval`:

```bash
(unset _job_dir _retained; eval "$_cmd")
```

Verified locally on GNU Bash 5.3.9: installing an `EXIT` trap around
`eval "$_cmd"` **fails `ASEC-T09`**, because successful completion of the
`eval` builtin overwrites `PIPESTATUS` with `[0]` on `(exit 2) | cat` (and on
`set -e; (exit 2) | cat`).

Two alternative launcher seams were verified locally on GNU Bash 5.3.9 across
`16` edge cases (including spaces and apostrophes in job directory paths, guest
`EXIT` traps, `set -e`, `exec`, syntax errors, and `eval` inside guest
commands) by replacing `eval "$_cmd"` with `exec bash -c`:

1. **Per-job `BASH_ENV` init file (cleanest verbatim preservation):** Before
   invoking `exec bash -c -- "$_cmd"` (note `--` so guest commands starting
   with `-` are never misinterpreted as Bash options), write a per-job init
   file containing `unset BASH_ENV` first followed by the host-quoted
   `trap 'printf "%s\n" "${PIPESTATUS[@]}" > <quoted_ps> 2>/dev/null' EXIT`
   (using `"${PIPESTATUS[@]}"` with one status per line so a guest setting
   `IFS=,` cannot corrupt serialization), and launch with
   `BASH_ENV="$_init_file" exec bash -c -- "$_cmd"`.
   *Verified behavior:* Passes `command` byte-for-byte verbatim (syntax errors
   keep original `line 1` numbering), observes `[2, 0]` on `(exit 2) | cat`,
   yields to guest `EXIT` traps, avoids leaking `BASH_ENV` into nested
   `bash -c` invocations whenever startup-file execution succeeds, and omits
   cleanly on `exec` and nested `eval`.
   *Trade-off:* Requires writing one small init file per job and overrides any
   pre-existing `BASH_ENV` env var; missing/unreadable init files or
   `--posix` / privileged invocation skip `BASH_ENV` execution (in which case
   observation degrades cleanly to unavailable).
2. **Host-constructed prepended `trap` line:** Construct
   `trap <shellQuote(trapBody)> EXIT\n<command>` (using `"${PIPESTATUS[@]}"`
   with `%s\n`) on the host and invoke `exec bash -c -- "$_run"` (no `eval`).
   *Verified behavior:* Matches direct Bash `PIPESTATUS` on all `16` cases
   without an init file. *Trade-off:* Shifts `bash -c` syntax-error line
   numbers by `+1`.

### A.2 End-to-End Failure-Aware Truncation

Updating final response formatting alone is insufficient to satisfy
`ASEC-L3-08` whenever the transport or streaming layer drops leading bytes
earlier in the pipeline. Common failure points include streaming readers that
retain only a rolling tail window, remote polling commands that read only
`tail -c`, and timeout or fallback paths that slice independently. Satisfying
`ASEC-L3-08` requires preserving a bounded head buffer alongside the tail
buffer across foreground streaming, background polling, terminating timeouts,
and fallback readers until the exit status is known.

### A.3 Closed Output Schemas and Internal Execution Metadata

Harnesses whose tool output schema defines a closed union (for example,
`status: "completed"` and `status: "running"` with `additionalProperties:
false`) need two deliberate compatibility choices:

- **Merged streams:** Populate `stdout` with the merged stream and keep
  `stderr: ""` (rather than omitting `stderr`), and update the `bash` tool
  description if it previously promised split `stdout` and `[stderr]` sections.
- **Internal execution metadata (`timeoutClamped`, `effectiveWaitSeconds`,
  `disposition`, `timedOut`, `outVar`, `pipestatus`):** Either pass an internal
  execution-metadata object alongside tool results to the model-output renderer
  (including foreground yield previews and eventual background completions)
  while keeping the public tool-output union unchanged, **or** deliberately
  version the output schema and downstream consumers together.

### A.4 Timeout Disposition and Session Spill Registry

- Preserve the host's configured foreground yield window (`Y`) and maximum
  explicit terminating timeout (`K`, default `120` s) kill-vs-background split
  while emitting `ASEC-L3-15`/`L3-16` boundary notices and internal metadata.
- Track retained spill artifacts in a session-scoped bounded `$OUT_N` registry
  on the trusted host session object, apply post-completion read-only hardening
  on both foreground and background-poll completion paths, and export only
  currently available `OUT_<N>` variables into subsequent invocations.

---

## Appendix B: Empirical Guidance Evaluation & Release Governance (Informative)

This appendix defines the empirical evaluation methodology used to govern new
revisions of `asec.guidance.v*` or default Layer 3 changes. It is separate from
host conformance (§9).

### B.1 Candidate Hazard Taxonomy (`ASEC-EVAL-01`)

Offline evaluation harnesses (never production shells) should instrument tool
calls to flag **candidate hazards** for fixture-specific adjudication into
confirmed errors vs. intentional shell usage:

- `nested_interp_env_expansion`: Double-quoted inline interpreter script
  arguments (`python3 -c "..."`, `node -e "..."`, `jq "..."`) or unquoted
  interpreter heredocs containing unescaped `$VAR`, `$(...)`, or backticks.
- `heredoc_delimiter_collision`: Colliding heredoc delimiters or Bash EOF
  delimiter warnings.
- `shell_syntax_quoting_error`: Unclosed quotes, syntax errors, or double-quoted
  backtick execution.
- `leading_dash_positional`: Unprotected `-`-prefixed positional arguments
  passed without `--` (or via `echo` instead of `printf '%s\n'`).
- *(Non-vanilla proposals only):* `unquoted_env_var`, `single_quoted_env_var`,
  `unused_key_rejected`, `quoted_placeholder_collision`.

*Detector hygiene:* Heredoc matchers must exclude Bash here-strings (`<<<`) so
valid constructs such as `<<<"$BODY"` are not miscounted as heredocs.

### B.2 Task-Fixture Silent-Corruption Oracle (`ASEC-EVAL-02`)

Inline-composition tasks should verify persisted/transmitted artifacts against
an expected fixture oracle and report three separate counts:

1. **Corrupted successful write:** A write command exited `0` while producing
   mutated literal content.
2. **Repaired write:** A subsequent step within the same trial detected and
   corrected the corrupted artifact.
3. **Final corrupt task artifact:** The trial ended with a mutated or truncated
   artifact relative to the task fixture.

### B.3 Non-Inferiority Statistical Gate (`ASEC-EVAL-03`)

Because failure to detect a regression (`p >= 0.05`) is not evidence of
non-regression on small panels, guidance revisions should use a predeclared
**non-inferiority design**:

- **Multi-tier panel:** Include at least one frontier model and at least two
  low-tier models (`k >= 3` replicates per task is a minimum smoke-test floor,
  not sufficient power for tight margins).
- **Design parameters:** Predeclare the non-inferiority margin (for pooled
  resolve and designated model tiers), sample size/power, pairing unit
  `(model, task, replicate)`, task-clustering treatment, primary comparisons,
  and multiple-comparison adjustments.
- **Outcomes:** Report confidence intervals and treat underpowered or ambiguous
  comparisons as **inconclusive** rather than passing. Require `0` observed
  Layer 1 security violations and `0` final silent corruptions (or strict
  reduction against a non-zero baseline) as independent release criteria.

### B.4 Total Input Economics Gate (`ASEC-EVAL-04`)

Evaluate prompt or schema changes on **total session economics** over the same
cohort—reporting mean total input tokens per attempted trial, mean dynamic
input tokens, cache-adjusted spend where available, and cost per resolved
trial—alongside resolve and silent-corruption outcomes. Static Step-1 token
increases should be justified by either clear reliability gains or net
total-cost reduction; additions that fail this bar should be rejected (or
reconsidered as boundary diagnostics where appropriate, without assuming every
requirement can be deferred until after Step 1).
