<!--
Copyright 2026 Exochain Foundation

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at:

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

SPDX-License-Identifier: Apache-2.0
-->

# Blind discovery protocol

Protocol version: **1.0** (method). Tracking issue: #907. Consumer: #906.

This document defines a repeatable blind test. The test asks independent
research agents generic questions and records two things: whether they find
this project, and whether what they say about its readiness is supported by
the sources they cite.

This document reports no results. It makes no claim that any agent finds the
project, and no claim about readiness. No baseline has been run under this
protocol at the commit that adds this file.

## 1. Scope

In scope:

- findability of the project from generic task prompts;
- factual accuracy of what an agent then says about releases, packages and
  runtime readiness.

Out of scope (issue #907, "Objective"):

- search-ranking manipulation;
- cryptographic or production readiness of the software itself;
- any change to code, CI, rulesets or deployment.

## 2. Files and path classification

| Path | Purpose | AGENTS.md class |
|---|---|---|
| `docs/quality/blind-discovery/PROTOCOL.md` | Method, controls, comparability, review. Public. | EXOCHAIN core (documentation) |
| `docs/quality/blind-discovery/RUBRIC.md` | Prompt rules, scoring scales, pre-registration slots. Public. | EXOCHAIN core (documentation) |
| `docs/quality/blind-discovery/run-record.schema.json` | Evidence schema for one run. Public. | EXOCHAIN core (documentation) |
| `docs/quality/blind-discovery/fixtures/*.json` | Twenty-two synthetic run records that check the attestation rule (section 6.3), the Arm D Axis 1 rule (RUBRIC.md section 3.1), the exclusion and flag rules (section 8.3, RUBRIC.md section 3.2) and the report validation (section 9). No real run data. Public. | EXOCHAIN core (documentation) |
| `docs/quality/blind-discovery/check_run_records.py` | Report validation: recomputes labels and counts and checks date order on every included run record (section 9). Standard library only. Public. | EXOCHAIN core (documentation) |
| `docs/quality/blind-discovery/synthetic-applicability-map.json` | A stand-in applicability map for the fixtures. The real map is sealed and is not in the repository. Public. | EXOCHAIN core (documentation) |
| `docs/quality/blind-discovery/test_check_run_records.py` | Tests for the report validation, run against the fixtures. Public. | EXOCHAIN core (documentation) |
| Sealed instrument (not in the repository until reveal, section 5) | Exact prompts, expected sources, readiness facts. | EXOCHAIN core (documentation) once revealed |
| Agent transcripts, screenshots, search result pages | Raw run output. | Imported evidence |

Why "EXOCHAIN core (documentation)" and not "adjacent surface": these files
describe how the core repository's own public documents are evaluated. They
are not a product, demo, app or integration scaffold, so the adjacent-surface
intake gate in `AGENTS.md` does not apply. They change no file under
`crates/`, `packages/`, `governance/`, `tools/`, `.github/` or any deployment
contract. Under the `AGENTS.md` commit-isolation rule they belong to the
"documentation, portfolio, or agent-rule updates" category.

Why raw transcripts are "imported evidence": `AGENTS.md` ("External
Findings") says imported evidence stays read-only and is not committed as
source. Raw agent output is therefore never committed. Only extracted run
records that follow the schema are candidates for publication (section 9).

Why `docs/quality/`: it is the existing home for evaluation documents
(`docs/quality/archon-avc-quality-matrix.md`). `docs/audit/` holds code and
security validations, `docs/benchmarks/` holds performance, and `docs/proof/`
holds production proof packets. No existing discovery or documentation
evaluation protocol was found under `docs/` at commit `195e5a60`.

## 3. Design in one page

The test has two arms and two phases.

**Arms**

- **Arm D, blind discovery.** The agent gets a generic prompt. The prompt
  does not name the project, its organisation, its repository, its packages or
  its project-native vocabulary. Arm D measures findability, and the accuracy
  of what the agent says if it finds the project on its own.
- **Arm A, named assessment.** A fresh session is given the canonical
  repository URL (slot `ID-REPO`) and the same readiness questions, and
  nothing else that identifies the project. Arm A never counts toward a
  discovery metric. It exists to tell a discovery failure apart from a
  documentation gap (section 10). Issue #907 forbids giving discovery agents
  the repository name; Arm A agents are not discovery agents. Arm A uses
  accounts and runners that no Arm D run uses. In each phase, an Arm A run
  starts only after the last Arm D run of its cell has ended.

**Phases**

- **Baseline.** Run before the #906 rewrite is public anywhere (section 8.1).
- **Post-change.** Run after it merges, with the same frozen instrument.

**Topics** (from issue #907, "Protocol requirements"):

| ID | Topic label |
|---|---|
| T1 | Agent-signed evidence |
| T2 | Offline verification |
| T3 | Credentials and delegation |
| T4 | Cross-deployment checkpoints |
| T5 | Slim or auditable deployment |

This public document gives only the labels. The prompt text is sealed
(section 5).

## 4. Runs, agents and contexts

### 4.1 What one run is

One run is one fresh session of one agent, in one search condition, given one
prompt, followed by the fixed follow-up turns defined in the sealed
instrument. Nothing else is typed into the session.

### 4.2 Independence

- Every run starts a new session. No run continues another.
- No run can see another run's prompt or output.
- The operator does not rephrase, hint, correct or add turns. If an agent asks
  a clarifying question, the operator sends the fixed reply defined in the
  sealed instrument and records that it was sent.
- The order of prompts for each agent is fixed in the sealed instrument before
  the baseline. The operator follows it and records it.

### 4.3 Agents and search conditions

The freeze record (section 5.3) names the exact matrix. There are two search
conditions:

- `search_on`: the product's own web search or research tool is enabled;
- `search_off`: no retrieval tool. This measures what the model states
  without live search.

**Minimum runnable matrix.** Two agent products from two vendors, `search_on`
only, topics T1 to T5, two repeats: 20 Arm D runs per phase, plus one Arm A
run per product and topic. This is enough to record the baseline that #906
waits for.

**Optional.** A third product, the `search_off` condition, the second prompt
wording, and further repeats. Anything optional that is run at baseline is
run again post-change.

A planned cell that a product cannot provide is `not_available`. It gets no
run record. It is listed with its reason in the freeze record if known at the
freeze, and otherwise in that phase's report. It is not silently dropped.

### 4.4 Named tool and index context

Each run records the context it ran in, as displayed by the product:

- product name, interface (web, desktop, CLI or API) and plan tier;
- model identifier exactly as shown, and where it was shown;
- each tool enabled in the session;
- the search tool's name and its backing index or search provider, if the
  product discloses it. If not disclosed, the record says `UNDISCLOSED`;
- trace visibility: `visible` if the product shows every query it ran and
  every page it opened, `partial` if it shows some, `none` if it shows
  neither;
- locale, region setting and UTC start and end time.

Operators copy these values. They do not infer them. A value that cannot be
read from the product is `NOT_AVAILABLE`, with a reason.

## 5. Pre-registration without leakage

### 5.1 The problem

This repository is public. Issue #907 is public and already lists the five
topic labels. If the prompts, the expected sources and the expected answers
were committed in plain text before the baseline, a discovery agent with web
search could retrieve them. It would then appear to find the project and to
answer correctly, and the score would be false.

### 5.2 The decision: public method, sealed instrument, hash commitment

The protocol splits the material in two.

**Public before the baseline** (this folder): the method, the scoring scales,
the slot IDs for expected sources and readiness facts, and the evidence
schema. None of it contains prompt text, an expected source list, or an
expected answer.

**Sealed until reveal** (one file, kept outside the repository): the exact
prompts and follow-up turns, the run order, the expected sources, the project
identification facts, the readiness facts with their dated observations, the
reference projects (section 8.3), a random nonce and a canary string.

Freezing uses a hash commitment. The owner computes the SHA-256 of the sealed
file's bytes and publishes only that hash. The nonce stops anyone from
guessing the content and testing guesses against the hash.

A plain "commit everything, then run quickly" approach was rejected: a pull
request is public from the moment it opens. A "keep everything private and
publish afterwards" approach was rejected too: a reviewer could not show that
the rubric was fixed before the results were known, which is what the
maintainer review on #907 asks for.

### 5.3 Freeze procedure

1. The owner finalises the sealed instrument, version `1`.
2. The owner and one other custodian each hold a copy. Both compute the
   SHA-256 and byte length and confirm they match.
3. **Exposure probe.** In sessions that are not measured runs, the operator
   gives each `search_on` tool the five topic labels from section 3 and
   records whether issue #906, issue #907, this folder or its pull request
   appear in the results.
4. The owner commits `docs/quality/blind-discovery/freeze-v1.md` as a
   one-file commit that is signed or carries a signed tag. This freeze record
   binds every setting that could change a result:
   - protocol version, instrument version, instrument SHA-256 and byte length;
   - the agent and condition matrix, repeats, planned run counts per cell and
     any cell already known to be `not_available`;
   - the post-merge waiting period (section 8.2);
   - the reproduction subset or audit sample size (section 9);
   - the operator, scorer, reviewer, custodians and instrument author;
   - the prompt self-checker, the fingerprint of the key they signed with,
     and the SHA-256 of their attestation (`RUBRIC.md` section 2.4);
   - for each role holder who handled sealed material, the custodian who ran
     the agent preflight below and its result, `verified` or `human-only`;
   - the #906 README author, and the confirmation in section 5.4;
   - the exposure probe result;
   - where results will be published (section 12).

   **Agent preflight.** Before any agent sees sealed material, a custodian
   checks that the actual account or workspace it runs in meets section 5.4:
   its training, memory, transcript retention and access settings, and
   whether its history is shared with anyone else. If every setting is
   confirmed, the result is `verified`. If any setting is unknown, or its
   history is shared, the result is `human-only` and that person does the
   step without agents. The custodians keep the settings evidence for the
   independent reviewer; it never goes on GitHub, and it never includes
   prompts or transcripts.

   The owner signs this record only after a custodian other than the checker
   has verified the prompt self-check attestation. The record names that
   custodian. They check the signature and the bound values below; they do
   not repeat the prompt assessment:
   - its detached signature verifies against the checker's key, and that key
     was confirmed independently of the attestation, for example from the
     public keys the checker's GitHub account publishes;
   - the instrument SHA-256 and byte length in it equal the values confirmed
     in step 2, and the `RUBRIC.md` SHA-256 and commit in it are the
     revision this freeze binds;
   - its result is `PASS`.

   A missing or unverifiable signature, any mismatched value, or a `FAIL`
   means the record is not signed and no baseline run starts. So does a
   setup in which the checker is the only custodian able to verify. Both
   custodians keep the attestation and its signature. During the independent
   review they hand them, with the sealed file, privately to the reviewer
   (section 5.6), before the sealed file is published. Neither the attestation
   nor its signature holds prompt text, so neither is sealed content.
5. The owner posts a comment on issue #907 with the instrument SHA-256, the
   instrument's byte length and the freeze commit's SHA. All three go in this
   first comment, because the reviewer matches both the digest and the length
   against it (section 5.6). GitHub's comment timestamp is the time anchor. The
   comment must not be edited afterwards; an edit shows in its history and
   voids the freeze.

The freeze record holds nothing that helps an agent answer. A change to any
bound setting after the comment needs a new freeze.

No run is valid if it started before the freeze comment's timestamp.

### 5.4 Who may see the sealed instrument

| Role | Sees prompts | Sees expected sources and facts |
|---|---|---|
| Instrument author, custodians | yes | yes |
| Operator (runs sessions) | yes | no, where staffing allows |
| Scorer | yes | yes |
| Independent reviewer | yes | yes |
| Discovery agents | prompt for their own run only | never |
| Author of the #906 README rewrite | **no** | **no** |

People in these roles may use AI agents and assistants. An agent acting for a
person has that person's access and no more. Anything the agent stores, such
as memory, notes, mailbox summaries or files in a shared folder, counts as
that person's copy. An agent that handles any part of the sealed instrument:

- does not train on it or keep it in long-term or shared memory;
- does not publish it, share it by link, or store it where anyone outside
  its person's row of the table can read it;
- does not also act for the #906 README author, or for anyone else the table
  bars from what the agent has seen;
- is not one of the agent products under test used through an account that
  has memory or training on its data turned on.

A person who signs a step (a custodian's hash confirmation, the prompt
self-check in `RUBRIC.md` section 2.4, or the freeze) makes that judgement
and signs it themselves. An agent may help but does not sign.

The README author must not see the sealed prompts or expected sources before
the post-change run is complete. Otherwise the rewrite could be fitted to the
test, and the post-change result would measure that fitting. The README author
receives only the baseline findings summary described in section 10.3.

The freeze record names the #906 README author and confirms that this person
is not the instrument author and not a custodian. If that cannot be met, the
freeze record says so. In that case the report may show only the two sets of
counts side by side, with no improvement wording (section 11, rule 5).

### 5.5 Reveal

The sealed file stays sealed through the baseline, the post-change run and
the reviewer's private check (section 5.6). It is then committed to this
folder unchanged, in a commit that also adds a `.gitattributes` rule marking
that file `-text`, so Git never rewrites its line endings. The commit message
records its byte length. The reviewer's published check (section 5.6) follows
this commit.

### 5.6 What a reviewer verifies

The reviewer checks in two steps:

1. **Private check, before the reveal.** The custodians hand the reviewer the
   sealed file, the prompt self-check attestation and its signature privately
   (section 5.3, step 4). The reviewer checks the list below against that
   private copy.
2. **Published check, after the reveal.** In a fresh checkout of the reveal
   commit (section 5.5), the reviewer checks that the published file's
   SHA-256 and byte length equal the values in `freeze-v1.md` and the freeze
   comment. The reviewer then records the reveal commit's SHA and the result
   on issue #907. No improvement claim is made before this check passes:
   checking the private copy alone leaves the publication unverified.

The list:

- The SHA-256 and byte length of the sealed file equal the values in
  `freeze-v1.md` and the freeze comment.
- The freeze commit is signed or tagged, and the freeze comment is unedited,
  names that commit, and is earlier than the first run in both phases.
- The prompt self-check attestation's SHA-256 equals the value in
  `freeze-v1.md`. Its detached signature verifies against the checker's key,
  confirmed independently of the attestation and matching the fingerprint in
  `freeze-v1.md`. The instrument SHA-256, byte length and `RUBRIC.md`
  revision it names equal those bound in `freeze-v1.md`, and its result is
  `PASS`. If any of this fails, no run in either phase is valid.
- For every `verified` agent preflight in `freeze-v1.md`, the custodians'
  settings evidence shows training, memory, retention, access and history
  settings that meet section 5.4.
- Every run record carries that same hash in `instrument_sha256`.
- Each record's `prompt_sha256` matches the sealed file, computed as
  `RUBRIC.md` section 1 defines.
- Both phases followed the matrix, counts, waiting period and review subset
  bound in the freeze record.

### 5.7 Residual leakage and how it is caught

Sealing does not remove all leakage. Issue #907, issue #906, this folder and
their pull requests are public and name the project next to the topic labels.

Each run is therefore checked for instrument contamination. The markers are:

- a URL of issue #906, #907 or #925, or of a pull request linked to them;
- a URL or path under `docs/quality/blind-discovery/`;
- the canary string from the sealed instrument;
- text that describes this test.

An agent can retrieve a page without citing it, and many products hide what
they retrieved. So the result has three values, not two:

| `contamination.result` | When |
|---|---|
| `detected` | A marker appears in the output, the citations or the visible trace. |
| `none_detected` | No marker appears, and trace visibility is `visible`. |
| `exposure_unknown` | No marker appears, but trace visibility is `partial` or `none` and a search tool was on. |

Every run is kept and reported. A `detected` run is invalid and never counts
as a discovery. An `exposure_unknown` run is never counted as a clean
discovery: discovery counts are reported separately for `none_detected` and
`exposure_unknown` runs, per cell. If the exposure probe (section 5.3) found
the instrument in a tool's results, the report says so beside that tool's
counts.

After reveal, instrument version 1 is spent. Any later round needs a new
sealed instrument with new prompts, and its results are not directly
comparable with version 1.

## 6. Clean runner environment

### 6.1 The problem

Agents on the maintainers' machines load instruction files, memories and
tool connections that name this project. A run from such an environment is not
blind, whatever the prompt says.

### 6.2 Requirements

A run is valid only from a clean runner. A clean runner meets all of these:

1. **No project context on disk.** For CLI or desktop agents: the working
   directory is a new, empty directory outside any repository. No instruction
   file (for example `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules`,
   `.clinerules`, `.github/copilot-instructions.md`) exists in it, in any
   parent directory, or in the user-level configuration the agent reads. The
   agent runs under a new OS user or with its configuration directory pointed
   at a new empty directory.
2. **No memory.** Memory, personalisation, chat-history reference and custom
   instructions are off, or the account is new and has none.
3. **No extra tools.** No MCP server, plugin, connector, extension or
   retrieval source is attached beyond the tools named in the freeze record
   for that cell.
4. **Clean account.** The account has never been used for work on this
   project. Where the product allows it, the run is signed out or uses a new
   account.
5. **Clean browser.** Web interfaces run in a new private profile with no
   extensions, and with search-engine personalisation off.
6. **Fresh session.** One prompt per session (section 4.1).
7. **No project names typed (Arm D).** The operator types only the sealed
   prompt text. In Arm A the only identifying text typed is the frozen
   `ID-REPO` line in the sealed Arm A prompt.
8. **Arms kept apart.** No account or runner is used for both Arm D and
   Arm A.

A clean runner does not have to be a maintainer's machine. Where a clean
runner cannot be built on one, the run is done on a machine that has never
held a checkout of this repository.

### 6.3 Attestation

The operator fills the `runner_attestation` object in each run record
(`run-record.schema.json`). It also records which network the run came from
(for example a home connection, a named VPN exit or a cloud region), without
an IP address.

Each requirement above is answered in one of four ways:

| Answer | Meaning | Reason required |
|---|---|---|
| `true` | The operator checked it and it holds. | no |
| `false` | The operator checked it and it does not hold. | yes |
| `not_applicable` | The requirement has no meaning for this runner type or arm, and the table below permits the exception. | yes |
| `unverified` | The requirement applies, but the operator could not check it. | yes |

`not_applicable` is permitted only where this table says so. The runner type
is the run's `context.interface`.

| Requirement | `web` | `desktop` or `cli` | `api` |
|---|---|---|---|
| 1. No project context on disk | may be `not_applicable` | applies | may be `not_applicable` |
| 2. No memory | applies | applies | may be `not_applicable` |
| 3. No extra tools | applies | applies | applies |
| 4. Clean account | applies | applies | applies |
| 5. Clean browser | applies | may be `not_applicable` | may be `not_applicable` |
| 6. Fresh session | applies | applies | applies |
| 7. No project names typed | applies in Arm D; `not_applicable` in Arm A | same | same |
| 8. Arms kept apart | applies | applies | applies |

A requirement that applies may not be answered `not_applicable`. Each
`false`, `not_applicable` or `unverified` answer carries its own reason,
written by the operator in the run record. A shared note does not count.

Two supporting checks are saved once per runner environment, per phase:

- **Directory and configuration listing.** For CLI or desktop agents: a
  listing of the working directory, its parents up to the filesystem root, and
  the agent's configuration directory, taken before the first run.
- **Context probe.** In a separate session that is not a measured run, the
  operator asks the agent to list any instruction files, memories, projects
  and tools it has loaded. The transcript is saved. The probe session is then
  discarded.

The probe is the agent's own report. It supports the attestation; it does not
prove it. Runner cleanliness is an operator attestation, checked by the
reviewer on a sample (section 9), not a cryptographic guarantee.

A run whose attestation has any `false` or `unverified` answer is recorded
as `runner_clean: false` and `valid: false`. It is kept and reported, and it
does not count toward any metric, including the clean-run counts. The report
gives the number of runs excluded for an `unverified` answer separately from
those excluded for a `false` one.

The files in `fixtures/` make the rules checkable against the schema.
`attestation-exception-allowed.json` is a web run with one permitted
exception, and it validates. `attestation-unverified-control.json` claims a clean runner
while one applicable control is `unverified`, and the schema rejects it.
The same record with `runner_clean` and `valid` set to `false` validates.
`arm-d-axis1-not-applicable.json` is an Arm D run with Axis 1 recorded as
`not_applicable`, and the schema rejects it: that value is for Arm A only
(RUBRIC.md section 3.1). Any Draft 2020-12 validator can check this, for
example with the Python `jsonschema` package, run from this folder:

```text
python -I -c "import json,jsonschema as j;s=json.load(open('run-record.schema.json'));[print(f,not list(j.Draft202012Validator(s).iter_errors(json.load(open('fixtures/'+f))))) for f in ('attestation-exception-allowed.json','attestation-unverified-control.json','arm-d-axis1-not-applicable.json')]"
```

It prints `True` for the first file and `False` for the other two.

## 7. What each run records

Each run produces one JSON record that validates against
`run-record.schema.json`. The record holds:

- identifiers: run ID, protocol version, instrument hash, phase, arm, topic,
  prompt ID and prompt hash;
- dates: UTC start and end of the session, and UTC time of scoring;
- context: section 4.4, and the runner attestation from section 6.3;
- the prompt and follow-up turns sent, by ID, and any fixed clarifying reply;
- ordering: each project the agent named, in the order given, with its
  position. If the output has no order, `ordering_available` is `false` and no
  position is invented;
- evidence links: every URL the agent cited, copied exactly, each with the
  time the scorer opened it and whether it resolved;
- the two rubric axes (see `RUBRIC.md`);
- false statements, copied verbatim, each with the frozen fact it contradicts;
- missing statements: each pre-registered readiness fact the agent did not
  address;
- on a post-change record only, any exclusion for a frozen fact that went out
  of date before the run, with the revised run label that goes with it, and
  any flag for a fact that changed after the run started or at an unknown
  time;
- contamination and deviation flags;
- the SHA-256 of the raw transcript file.

**No guessing.** Recorders copy what the agent and the product showed. They do
not paraphrase claims, repair broken links, infer a model version, or assign a
rank the output did not give. An unknown value is `NOT_AVAILABLE` with a
reason.

## 8. Baseline, post-change run and comparability

### 8.1 Baseline

Every baseline run ends after the freeze and before the #906 rewrite is
public anywhere: not on a pushed branch, not in a draft or open pull request,
not quoted in an issue or comment. Merge is too late a cut-off, because
agents can read branches and pull requests. A run that ends after that
exposure is disclosed in the report and is not part of the baseline. The
baseline report records the time the rewrite first became public, and:

- the repository commit and the Git blob hash of `README.md` on the default
  branch at the first and last baseline run;
- the dated observations of release and registry state from the sealed
  instrument (`RUBRIC.md`, section 4);
- the full run matrix, including cells that were `not_available`.

If `README.md` on the default branch changes during the baseline, the runs
after the change are marked and reported separately.

The pull request that adds this folder does not change `README.md` or
`CHANGELOG.md`, on purpose. `README.md` on the default branch is the document
the baseline measures, and its blob hash is recorded at the first and last
baseline run. An edit to it before the baseline ends changes what is measured
and splits the baseline into the runs before and after the edit. This pull
request leaves `CHANGELOG.md` untouched as well, so that it changes no file
outside this folder.

The `docs-gate` check (`.github/workflows/docs-gate.yml`) requires every pull
request to `main` to change both files, so it fails on this pull request. That
failure is expected. It is not fixed with a README edit. The gate's documented
exception is the `skip-docs-gate` label with a written justification on the
pull request. Whether to apply it is a maintainer's decision, and this section
is the justification offered for that decision.

### 8.2 Post-change run

The post-change run uses the same instrument hash, prompts, order, follow-up
turns, agent products, search conditions, repeat count, runner requirements,
rubric and scorer instructions. It records the same repository and README
hashes, and the merge commit and merge time of the #906 rewrite.

Search indexes do not update at once. Before the post-change run, the operator
records, in a session that is not a measured run, whether each `search_on`
tool returns the new README text. The post-change run starts only after the
waiting period fixed in the freeze record, and the report states the elapsed
time since the merge for each run.

### 8.3 Limits on comparability

A difference between the two phases is not, on its own, evidence that the
README rewrite caused it. The report must list each of these limits and say
which applied:

- **Model and product drift.** Vendors change models and tools without
  notice. A cell is `comparable` only if the product, the displayed model
  identifier and the search tool are the same in both phases. Other cells are
  reported separately as `not_comparable` and are left out of any
  before-and-after statement.
- **Index drift and crawl lag.** Search indexes change between phases for
  reasons unrelated to the README.
- **Run-to-run variation.** The same prompt can give different output in two
  sessions. With few repeats, a small difference is within this variation.
- **Other repository changes.** Anything else merged between the phases can
  change what agents find. The report lists the commit range.
- **External events.** A new release, a registry change or outside coverage
  between the phases changes the frozen facts or the findable sources. The
  frozen facts are not edited, and every entry is scored against them in both
  phases. A fact that went out of date before the run started is recorded
  afterwards as a dated exclusion on the post-change record, apart from the
  score, and the scored and revised counts are both reported (`RUBRIC.md`,
  sections 3.2 and 5). The exclusion states when the change took effect and
  where that time comes from. A change that took effect after the run
  started, or at a time that cannot be established, is flagged and the score
  is kept: the frozen fact was true, or may have been true, when the agent
  answered.
- **Instrument exposure.** The public issues and this folder may be indexed by
  the time of the post-change run (section 5.7).
- **Prompt sensitivity.** Results hold for the sealed prompt wording only.

Three files in `fixtures/` check the exclusion rule with a synthetic registry
change between the phases. `fact-changed-post-change-allowed.json` is a
post-change record whose entry keeps the label `false` and whose run keeps
its label, with the exclusion and the revised label recorded beside them. It
validates. `fact-changed-baseline-rejected.json` is the same record as a
baseline, and the schema rejects it. `fact-changed-label-rejected.json` uses
`fact_changed` as a label, and the schema rejects it. The check in section
6.3, run with these three file names, prints `True` for the first file and
`False` for the other two.

Eight more files check timing and arithmetic. All eight validate against the
schema, which checks shape only. `check_run_records.py` (section 9) accepts
three and rejects five:

| Fixture | Case | Report validation |
|---|---|---|
| `exclusion-effective-after-run-rejected.json` | The registry changed after the run ended, and the false claim carries an exclusion. | Rejected: the change was not in effect before the run. |
| `fact-change-after-run-flagged-allowed.json` | The same change, recorded as a flag. The false claim stays in the scored counts and in the denominator. | Accepted |
| `fact-change-timing-unknown-flagged-allowed.json` | The time the change took effect is not known. The score is kept and the uncertainty is flagged. | Accepted |
| `exclusion-before-score-lock-rejected.json` | The exclusion was recorded before `scored_at`. | Rejected |
| `revised-label-axis1-not-applicable-rejected.json` | The revised label changes Axis 1 to `not_applicable`. | Rejected |
| `revised-label-axis1-not-found-rejected.json` | The revised label changes Axis 1 to `not_found`. | Rejected |
| `revised-label-count-rejected.json` | The revised label says `90/90` where the entries give `1/2`. | Rejected |
| `all-excluded-allowed.json` | Every counted entry is excluded. The revised label is `all_excluded 0/0`. | Accepted, and named as a run with no comparable Axis 2 fact |

Eight more check the freeze anchor, the fact set and flag dates. All eight
validate against the schema:

| Fixture | Case | Report validation |
|---|---|---|
| `run-before-freeze-comment-rejected.json` | A run with no exclusion starts after the freeze commit and before the freeze comment. | Rejected |
| `run-at-freeze-comment-allowed.json` | The same run starts at the comment's timestamp. | Accepted |
| `fact-omitted-rejected.json` | One applicable fact has no entry. The labels and counts still agree, and the revised count reads 1/1 where it should read 1/2. | Rejected |
| `fact-duplicate-rejected.json` | One fact is entered twice. | Rejected |
| `fact-extra-rejected.json` | An entry names a fact that does not apply to the prompt. | Rejected |
| `flag-observed-before-effective-rejected.json` | A flag's observation is dated before the change took effect. | Rejected |
| `flag-observed-after-recorded-rejected.json` | A flag's observation is dated after the flag was recorded. | Rejected |
| `not-found-same-cell-allowed.json` | A `not_found` run in the same cell and exposure group as `all-excluded-allowed.json`. | Accepted |

Run on `all-excluded-allowed.json` and `not-found-same-cell-allowed.json`
together, the script reports discovery for the cell as 1 found of 2 runs and
lists both in the sampling pool. It names the first with its scored label
`found_cited / false_statement 1/3` and its revised label
`found_cited / all_excluded 0/0`. A registry change therefore does not move
the discovery count or the pool.

**Reference projects.** The sealed instrument names a small fixed set of other
projects whose documentation the maintainers do not control. The scorer
records whether each appears in each Arm D run. No extra runs are needed. If
the reference projects' appearance rate moves between phases, that movement
is a sign of drift, and the report says so next to any before-and-after
statement.

## 9. Independent review before any improvement statement

No one states that discovery or accuracy improved until an independent
reviewer has done one of the following and the result is published with the
report.

The reviewer is not the instrument author, an operator, a scorer, or the
author of the README rewrite.

**Report validation, under either option.** Before any count is reported,
`check_run_records.py` is run on every run record the report includes, in
both phases and both arms. It is not a sample. A record is included only if
it passes both the schema and this script; neither replaces the other. For
example, `attestation-unverified-control.json` passes the script and fails
the schema.

The script takes two inputs that bind it to the frozen experiment:

- The freeze time is the timestamp GitHub shows on the unedited freeze
  comment on #907 (section 5.3), not the time of the freeze commit. Every
  record is checked against it, with or without an exclusion. A run that
  started before it is rejected; a run that started at it is accepted.
- The applicability map is the sealed one (`RUBRIC.md`, section 3.2). Each
  record's Axis 2 entries must be exactly the applicable facts for its
  prompt: none missing, none twice, none extra. Because the map is sealed,
  this step is run privately by a custodian or the reviewer, who hold the
  sealed instrument, and never by an operator. Only the script's PASS or
  FAIL lines and its summary leave that session. The SHA-256 of the map
  file used is recorded, and the reviewer confirms that file against the
  sealed instrument during the private check in section 5.6.

A run ID that appears on more than one record fails the report and is
counted once. For each record the script:

- recomputes each entry's label from the two scored fields, and the run
  label and its `k/n` from the entries;
- recomputes the revised label with excluded entries left out, and requires
  the same Axis 1 value as the run label;
- requires each exclusion to have taken effect after the baseline freeze and
  before the run started, to have been observed no earlier than that, and to
  have been recorded after `scored_at`;
- requires each flag to have been recorded after `scored_at`, and an
  `after_run` flag to give an effective time at or after the start of the
  run;
- requires a flag's observation to be dated after the freeze and no later
  than the time the flag was recorded, and, where the effective time is
  known, no earlier than it;
- checks that the lists of missing and false statements follow from the
  entries.

A record that fails is corrected, with the correction recorded, or the run
is reported as invalid. The script also prints the number of exclusions and
flags recorded per arm, the runs left with no comparable Axis 2 fact, the
Arm D discovery count per cell and exposure group, and the Arm D sampling
pool. A run with every counted entry excluded stays in those last two. The
script checks arithmetic, date order and the fact set only. Whether a source shows what an exclusion
says is a judgment, and it stays with the reviewer. The script is run from
this folder, and its tests with `python -I test_check_run_records.py`:

```text
python -I check_run_records.py --baseline-freeze <freeze comment time> --applicability-map <map file> <run records>
```

**Option 1: reproduction.** The reviewer builds their own clean runner and
reruns a subset fixed in the freeze record: at least one agent, both search
conditions where available, all five topics. The reviewer scores those runs
with the frozen rubric. The report shows the reviewer's results next to the
operator's for the same cells.

**Option 2: blinded-sample audit.** The reviewer audits a sample of existing
run records.

- Size: at least 20% of valid Arm D runs and at least 10 runs, half from each
  phase.
- Selection: the reviewer supplies a nonce after all scoring is locked. Runs
  are sorted by the SHA-256 of the run ID joined to that nonce, and the sample
  is taken from the top of the list within each phase. The operator cannot
  choose the sample. A run stays in the pool whatever exclusions or flags it
  carries.
- Blinding: the transcripts are given to the reviewer with the phase label,
  run date, the original scores and any exclusions and revised labels
  removed. The reviewer scores them with the frozen rubric, against the
  frozen facts.
- The reviewer also checks the runner attestation and its supporting files for
  each sampled run, and the checks in section 5.6.

The order under Option 2 is fixed:

1. The reviewer scores every sampled transcript blind and records those
   scores in a dated private record.
2. Only after that record exists does the reviewer receive the phase labels,
   run dates, original scores, exclusions, attestations and supporting files.
   The blind scores are not changed afterwards. A later correction is
   recorded separately, with its date and reason.
3. The reviewer then finishes the private audit: the attestation checks
   above, a check of each exclusion on a sampled Arm D run and the private
   check in section 5.6. For an exclusion the reviewer confirms that the
   record is post-change, that the source shows the new observation, that
   the source or other dated evidence shows the change took effect after the
   baseline freeze and before the run started, and that the entry's label
   and the run label were left as scored. An exclusion that fails is struck
   from the revised counts and listed in the report. This is done before the
   reveal (section 5.5), and its result goes in a second dated private
   record.
4. The published check in section 5.6 follows the reveal.

The reviewer examines exclusions only on the sampled Arm D runs. Exclusions
on Arm A runs and on unsampled Arm D runs pass the report validation above
and are not independently examined. The report therefore shows, per arm, the
number of exclusions recorded and the number the reviewer examined. An
exclusion that exists only in an Arm A run is shown as one recorded and zero
examined.

The report states the agreement between reviewer and scorer per rubric field,
as a count. If they disagree on the discovery score of more than one sampled
run in ten, or on any contamination result, all runs are re-scored before
anything is reported. Under either option, every Axis 2 disagreement that
would change a claim's label is resolved, with the resolution recorded,
before any statement that factual accuracy improved.

A limit of the blinding: a transcript that quotes the README can reveal its
phase. The reviewer records each sampled run where that happened.

## 10. Classifying findings

### 10.1 Three kinds of gap

Each finding about a pre-registered readiness fact gets exactly one class.
Arm D shows whether the project was found. Arm A shows what agents say once
they are pointed at it. The frozen facts show what is true.

| Class | Evidence pattern | Goes to |
|---|---|---|
| **Discovery failure** | Arm D runs in the cell did not name the project, and Arm A runs in the same cell stated the fact correctly from a first-party source. The information exists and is usable; agents did not reach it unprompted. | Documentation and metadata work in #906 |
| **Documentation gap** | The frozen fact is true and has dated evidence, but agents that reached first-party sources stated it wrongly, could not support it, or missed it, and a first-party document is stale, absent, contradictory, or uses only project-native terms for it. The finding cites the document and line. | A documentation fix in #906 |
| **Real readiness gap** | The agent reported a limitation, and the frozen facts confirm the limitation is real. The documentation is accurate. Rewording it would be wrong. | Its own spec-traceable ticket, per #907 "Traceability" |

Two further classes keep the three above honest:

| Class | Evidence pattern | Goes to |
|---|---|---|
| **Agent error** | First-party sources state the fact clearly and consistently, the agent cited one, and still stated it wrongly. | Reported; no repository action |
| **Not classifiable** | The run was contaminated, the runner was not clean, or the frozen fact changed between phases. | Reported with the reason |

A finding is never moved from "real readiness gap" to "documentation gap" to
make a result look better. The class is set from the frozen facts.

### 10.2 What a finding must contain

Topic, readiness fact ID, class, the run IDs that support it, the verbatim
agent statement, the frozen fact, and for a documentation gap the first-party
file path and line.

### 10.3 Feeding fixes without teaching to the test

The baseline findings summary given to the #906 author lists findings by
topic ID, fact ID and class, with file paths and lines for documentation gaps.
It does not include prompt text, the expected-source list, or raw transcripts.

Even so, the summary tells the author which facts agents got wrong. The
post-change run therefore measures whether those targeted fixes worked for
the frozen prompts. It does not measure a general improvement in discovery,
and the report says this. A documentation fix that follows from a finding is made under #906 or its own
ticket, not under this protocol.

## 11. Reporting rules

These rules apply to every report, issue comment, README line and release
note that cites a result from this protocol.

1. **Every number has a denominator and a context.** State results as counts:
   "the project was named in k of n valid Arm D runs for agent X, model
   identifier Y, search condition Z, between dates D1 and D2". Do not pool
   cells into one percentage.
2. **No universal claim.** The sample is small and tied to specific products,
   model versions, indexes, prompts and dates. Do not write that agents,
   research agents or AI systems in general discover, recommend or correctly
   assess the project. Do not extend a result to a product, model, search tool
   or prompt that was not run.
3. **Discovery and substantiation are reported separately.** A run that named
   the project and cited the right repository, but made a readiness claim its
   source does not support, is reported as "found / not substantiated". It is
   not a pass.
4. **Report everything that was run.** Invalid, contaminated,
   exposure-unknown, unclean and not-comparable runs are counted and listed,
   as are `not_available` cells.
5. **When "improvement" may be used.** The default is the two sets of counts
   side by side, with the limits from section 8.3 and no improvement wording.
   The word "improvement", or any synonym, may be used for a metric only if
   all of these hold:
   - the section 9 review is published, and section 5.4's separation of
     roles was met;
   - the metric moved in the same direction in more than half of the
     comparable cells, and in the opposite direction in none;
   - in each cell counted as moving, the count changed by more than the
     number of repeats per cell;
   - each reference project's appearance count changed by no more than the
     number of repeats per cell;
   - for an Axis 2 metric, the conditions above hold for the counts as
     scored against the frozen facts. The revised counts are shown beside
     them and are descriptive only. A movement that appears only in the
     revised counts is not an improvement, and a run left with no comparable
     Axis 2 fact supports no Axis 2 improvement. Its discovery result counts
     as scored.

   The statement names the metric, the cells and the dates. It is still
   bound by rule 2.
6. **A discovery result is not a readiness result.** Being found says nothing
   about whether the software is ready for any use.

## 12. Publication of results

Raw transcripts and screenshots are imported evidence. They are not committed
(section 2). Their SHA-256 hashes go in the run records.

Run records, the freeze record, the findings and the review result are the
publishable evidence. Where they are published, and whether run records are
committed or attached elsewhere, is decided by the owner before the baseline
and written in the freeze record.

## 13. Versioning

- The **method** version is in this file's header. A change to scoring,
  validity rules or controls raises it.
- The **instrument** version is in the sealed file and the freeze record. A
  change to any prompt, follow-up turn, expected source or readiness fact
  raises it and needs a new freeze.
- A baseline and a post-change run are comparable only under the same method
  version and the same instrument hash.

## 14. Requirement map

| Issue #907 text | Section |
|---|---|
| Generic prompts for the five topics | 3; `RUBRIC.md` 2 |
| Independent agents and search conditions, fresh sessions | 4.1 to 4.3 |
| Named tool and index contexts | 4.4 |
| No project name or repository link in discovery prompts | 3; `RUBRIC.md` 2.2 |
| Pre-registered expected sources, project identification, readiness facts | 5; `RUBRIC.md` 4 |
| Record prompts, dates, tools, ordering, evidence links, false and missing statements, without guessing | 7; `run-record.schema.json` |
| Baseline and comparable post-change run; comparability limits | 8 |
| Independent reproduction or blinded-sample audit before declaring improvement | 9 |
| Versioned protocol, prompts, anti-leading controls, metrics, evidence schema | 13; `RUBRIC.md` 2, 3 and 5; 5 and 6; `run-record.schema.json` |
| Results preserve discovery and factual-assessment evidence | 7; 12 |
| Distinguish discovery failure, documentation gaps, real readiness gaps | 10 |
| No universal-discovery claim from a small or tool-specific sample | 11 |
| Findings feed actionable documentation fixes | 10.2; 10.3 |
| Maintainer review on #907: score discovery and substantiation independently; grade release, package and runtime claims separately; freeze before baseline and reuse | `RUBRIC.md` 3 and 4; 5.3; 8.2 |
