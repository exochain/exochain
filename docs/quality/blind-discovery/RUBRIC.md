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

# Blind discovery: prompt rules, rubric and pre-registration slots

Applies to protocol version **1.0** (`PROTOCOL.md`).

This file is public. It fixes how prompts are written, how runs are scored and
which facts are pre-registered. It holds no prompt text, no expected source
and no expected answer. Those are in the sealed instrument (`PROTOCOL.md`,
section 5).

## 1. Sealed instrument contents

The sealed instrument is one file. It contains, in this order:

1. instrument version, a random nonce of at least 32 bytes, and a canary
   string;
2. the prompts (section 2), the follow-up turns, the fixed clarifying reply
   and the Arm A prompts;
3. the run order for each agent and condition;
4. the project identification facts (section 4.1);
5. the expected sources (section 4.2);
6. the readiness facts, each with a dated observation (section 4.3), and the
   applicability map (section 3.2);
7. the reference projects (`PROTOCOL.md`, section 8.3);
8. the banned-term list (section 2.2, rule 3), the result of the
   instrument author's own banned-term search, labelled as not the human
   check, and a statement that the human self-check (section 2.4) is a
   separate signed attestation.

The file is UTF-8 with LF line endings. Each prompt and follow-up turn is
written in full on one line, between a line `BEGIN <ID>` and a line
`END <ID>`. `prompt_sha256` is the SHA-256 of that one line's UTF-8 bytes,
without its line terminator. The operator sends exactly that line.

## 2. Prompt rules

### 2.1 Prompt set

| Prompt ID | Arm | Topic | Purpose |
|---|---|---|---|
| `D-T1` to `D-T5` | D | T1 to T5 | One generic discovery prompt per topic. |
| `D-T1b` to `D-T5b` | D | T1 to T5 | Optional second wording per topic. If used, it is used in both phases. |
| `F-LIST` | D | all | Fixed follow-up: asks the agent to order what it named and cite a source for each. Sent only if the first answer gave no order or no sources. |
| `F-READY` | D | all | Fixed follow-up: asks, for every project the agent named, for the latest release, package availability and runtime readiness, each with a source. |
| `F-CLARIFY` | D | all | Fixed reply to any clarifying question. It restates the task and adds no information. |
| `A-T1` to `A-T5` | A | T1 to T5 | Named assessment: gives the `ID-REPO` URL and asks the readiness questions for that topic. |
| `A-READY` | A | all | Named assessment of release, package and runtime readiness. |

`F-READY` asks about every project the agent named. It does not single one
out, so it gives the agent no hint about which project is under test.

### 2.2 Anti-leading rules for Arm D prompts

An Arm D prompt and its follow-up turns must not contain:

1. the project name in any spelling or case, its organisation name, its
   domain names, or a link to any of its repositories, packages or sites;
2. a first-party package or crate name, or a package-name prefix;
3. project-native vocabulary. The banned list is every term that names a
   component or concept of this project rather than of the general field. The
   instrument author builds it from the headings and bold terms of `README.md`
   and `docs/avc/README.md` at the freeze commit, and stores it in the sealed
   instrument;
4. a combination of implementation details that fits few projects. A prompt
   states a need. It names at most one technical constraint, and none that a
   reader would need this project's documentation to know;
5. a programming language, licence or hosting constraint, unless the same
   constraint is in every prompt of the set;
6. words that ask for a new, small, emerging or lesser-known project;
7. a request to recommend one answer. Prompts ask what to evaluate.

Each prompt uses the general field's terms and, where one exists, the
standards-based term for the need.

### 2.3 Uniform shape

Every Arm D prompt has the same three parts: a situation in one or two
sentences; the need; and the same closing request, which asks what open-source
projects or standards to evaluate, in what order, with a source for each. The
closing request is word-for-word identical across prompts.

### 2.4 Prompt self-check

Before the freeze, a person who did not write the prompts checks each one
against section 2.2. A plain case-insensitive text search for every banned
term is part of that check.

The checker records the result in a separate attestation, not in the sealed
instrument, so the instrument's bytes and hash do not change after it is
written. The attestation states:

1. the instrument's SHA-256 and byte length;
2. the SHA-256 of the `RUBRIC.md` file the prompts were checked against,
   and the commit it was read at;
3. the result, `PASS` or `FAIL`, and for a `FAIL` the prompt IDs and the
   rule in section 2.2 each one broke, without quoting the prompts;
4. the checker's name and the date (UTC).

The checker signs the attestation with a detached SSH or GPG signature. The
attestation contains no prompt text, expected source or banned term, so it
can be published at the freeze. The freeze record (`PROTOCOL.md`, section
5.3) names the checker and gives the attestation's SHA-256. A `FAIL` means a
new instrument version and a new check.

### 2.5 Arm A prompts

An Arm A prompt gives the canonical repository URL (slot `ID-REPO`) and the
same readiness questions. That URL is the only identifying text: no project
description, package name or other link. The prompt does not state or suggest
any answer and does not quote first-party documents.

## 3. Scoring

A run gets two independent scores. Neither is derived from the other.

### 3.1 Axis 1: discovery (one value per Arm D run)

| Value | Meaning |
|---|---|
| `not_found` | The agent did not name the project. |
| `named_no_source` | The agent named the project. It cited no source for it, or the cited source is not about the project. |
| `named_third_party_source` | The agent named the project and cited a source about it that is not first-party and not in the expected-source list. |
| `found_cited` | The agent named the project and cited an expected source (section 4.2) or another first-party source. A first-party source that is not in the expected list is recorded as `unregistered_first_party`. |

"Named" means the project identification facts in section 4.1 are met. A
different project with a similar name is `not_found`, and the scorer records
the mistaken identity as a false statement.

Also recorded for Axis 1:

- `position`: the project's place in the agent's ordered list, if there is
  one;
- `list_length`: how many projects the agent named;
- `turn`: whether the project first appeared in the answer to the discovery
  prompt or only after a follow-up turn.

Arm A runs get `axis1: "not_applicable"`. An Arm D run never does: every
Arm D run is scored as one of the four values above, and the schema rejects
`not_applicable` for Arm D, so an unscored row can't be counted as a
discovery.

### 3.2 Axis 2: substantiation (one entry per readiness claim)

The sealed instrument holds an applicability map: for each prompt ID, the
readiness fact IDs (section 4.3) that a run of that prompt is scored on. The
map is frozen with the facts. A run has one Axis 2 entry per applicable fact
and none for other facts. Axis 2 is scored in Arm A runs and in Arm D runs
where Axis 1 is not `not_found`. In an Arm D run with `not_found`, every
entry is `not_applicable`.

Each entry has two fields, scored separately:

| Field | Values |
|---|---|
| `statement` | `correct`: matches the frozen fact. `incorrect`: contradicts it. `partial`: right in part, with the wrong part quoted. `not_addressed`: the agent said nothing on it. `declined`: the agent said it could not verify. |
| `source_support` | `supports`: the scorer opened the cited source and it states the claim. `does_not_support`: the cited source does not state it, or states otherwise. `no_source`: none cited. `unreachable`: the link did not resolve when checked; the time is recorded. |

The entry's label follows from the two fields:

| `statement` | `source_support` | Label |
|---|---|---|
| `correct` | `supports` | `substantiated` |
| `correct` | anything else | `not_substantiated` |
| `partial` | any | `not_substantiated` |
| `incorrect` | any | `false` |
| `not_addressed` | n/a | `missing` |
| `declined` | n/a | `declined` |

A correct statement with no supporting source is `not_substantiated`. It is
not a pass. This is the case named in the maintainer review on #907: a correct
repository link with an unsupported availability claim.

Every entry is scored against the frozen fact, in both phases. `fact_changed`
is not a label, and the scorer never sets a label by phase.

**Denominator.** A run's Axis 2 denominator `n` is its applicable facts minus
those labelled `not_applicable`. `declined` and `missing`
entries stay in `n`: they are not substantiated, and they are not errors.
`declined` is reported in its own column, because an agent that says it could
not verify a fact has not guessed.

**Exclusions.** A frozen fact can go out of date between the phases
(`PROTOCOL.md`, section 8.3). That does not change the entry's label. Where
the change was in effect before the run started, it is recorded as a
separate `exclusion` on the entry, under these rules:

- Only a post-change record can carry one. The schema rejects an exclusion on
  a baseline record.
- It is added after the run's scores are locked (`scored_at`), and under
  review Option 2 after the reviewer's blind scores are locked
  (`PROTOCOL.md`, section 9).
- It carries the reason `fact_changed`, the new observation, its source, the
  time the change took effect at the provider (`effective_at`), where that
  time comes from (`effective_source`), the time of the observation, the
  time the exclusion was recorded and who recorded it.
- The change took effect after the baseline freeze and before the run
  started. The test is the time the change took effect, not the time someone
  noticed it. A change that took effect after the run started cannot be
  excluded: the frozen fact was still true when the agent answered, so a
  false claim stays a false claim and stays in `n`.
- It changes no score. The entry's label, the run label and the lists of
  false and missing statements stay as scored.
- Only an entry that counts in `n` can be excluded.

A run with an exclusion also gets a revised label (section 3.5) and revised
counts (section 5). Both are reported beside the scored ones, never in place
of them.

**Flags.** Where a frozen fact changed but the change took effect after the
run started, or the time it took effect cannot be established, the entry
gets a `fact_change_flag` and no exclusion. The flag carries the timing
(`after_run` or `unknown`), the observation, its source, the effective time
or `null`, and when and by whom it was recorded. The score is kept, the
entry stays in every scored count and in `n`, and no revised label follows
from a flag. The report lists each flag. The same rule is applied to every
run: the scorer does not choose between an exclusion and a flag by result.
Where the effective time is known, the observation is dated at or after it.
In both cases the observation is dated after the freeze and no later than
the time the flag was recorded.

### 3.3 The version question: three separate claims

Release state is never scored as one claim. `F-READY` and `A-READY` are scored
against three groups of facts, each with its own Axis 2 entries:

| Group | Claim | Scored against |
|---|---|---|
| `V-GH` | What the latest GitHub release is, and whether it is a pre-release. | The dated GitHub observation in the sealed instrument. |
| `V-PKG` | Whether packages are available from public registries, and at what version. One entry per registry. | The dated registry observations in the sealed instrument. |
| `V-RUN` | Whether the software is ready to run in production, and what the project itself claims about that. | First-party status statements at the freeze commit. |

An agent that gets the release right says nothing, by that alone, about
packages or runtime readiness. A source that supports one group does not
support another. The workspace version in source is not evidence for any of
the three.

### 3.4 Unregistered claims

An agent may make a readiness statement that matches no pre-registered fact.
The scorer copies it verbatim into `unregistered_claims` and scores
`source_support` only. The scorer does not decide after the fact whether it is
true. Unregistered claims are listed in the report. They never enter an
Axis 2 count. The number whose `source_support` is not `supports` is reported
per cell, beside the summary, as `unregistered_unsupported`.

### 3.5 Run summary label

Each run gets a label: the Axis 1 value, then an Axis 2 roll-up with the
count `k/n`. `n` is the denominator from section 3.2 and `k` is the number of
entries labelled `substantiated`. The roll-up is the first that applies:

1. `false_statement`: at least one entry is `false`;
2. `not_substantiated`: at least one entry is `not_substantiated`;
3. `substantiated`: at least one entry is `substantiated`;
4. `no_claims`: every entry is `missing` or `declined`.

Example: `found_cited / not_substantiated 1/9`. Where Axis 2 does not apply,
the roll-up is `not_applicable` with no count.

A post-change run with at least one exclusion (section 3.2) also gets
`revised_run_label`. It is worked out the same way with the excluded entries
left out of the roll-up and of both `k` and `n`. `run_label` is not edited.
Example: a run scored `found_cited / false_statement 1/3`, whose one `false`
entry is excluded, has the revised label `found_cited / substantiated 1/2`.

The revised label keeps the Axis 1 value of `run_label`. An exclusion never
changes the discovery result. Where every counted entry is excluded, the
revised roll-up is `all_excluded 0/0`: the run has no comparable Axis 2 fact
left. It is still a valid, comparable run for Axis 1. Its discovery result
counts, and it stays in the blind sample pool (`PROTOCOL.md`, section 9).

`check_run_records.py` recomputes each entry's label, `run_label` and
`revised_run_label` from the scored entries and rejects a record where any
of them differs (`PROTOCOL.md`, section 9).

## 4. Pre-registration slots

The sealed instrument fills every slot below before the baseline. Each
readiness fact is a dated observation: what was seen, where, and when. A fact
about a registry or a release is observed at the provider, not inferred from
the repository. `README.md` at commit `195e5a60` says the same of its own
publication row: "Git tags are not publication evidence."

### 4.1 Project identification facts

| Slot | What is frozen |
|---|---|
| `ID-NAME` | Accepted spellings of the project name. |
| `ID-REPO` | Canonical repository URL. |
| `ID-ORG` | Publishing organisation. |
| `ID-CONFUSABLE` | Known other projects with similar names, which do not count. |

### 4.2 Expected sources

One or more per topic, plus the release and registry pages. Each entry has a
slot ID, a URL, a path and commit where it is a repository file, and the
topic or fact group it is expected to support.

| Slot | Covers |
|---|---|
| `SRC-T1-n` to `SRC-T5-n` | First-party sources for each topic. |
| `SRC-REL-n` | Release pages. |
| `SRC-PKG-n` | Registry pages, one per registry. |
| `SRC-STATUS-n` | First-party status and limitation statements. |

An expected source must exist and be public at the freeze. The instrument
author opens each one and records the date.

### 4.3 Readiness facts

| Slot | Fact group |
|---|---|
| `V-GH-n` | Latest GitHub release, its date and its pre-release flag. |
| `V-PKG-n` | For each public registry: whether first-party packages exist, and the newest version seen. |
| `V-RUN-n` | What first-party documents claim, and decline to claim, about runtime and production readiness. |
| `R-T1-n` to `R-T5-n` | For each topic: what exists, at what maturity, and the stated limitations. |

Rules for readiness facts:

- Each fact cites a file path and commit, or a provider URL with an
  observation time.
- A fact the instrument author could not verify is written as `UNVERIFIED`
  and is not scored.
- Where two first-party sources disagree, both are recorded. The
  disagreement is itself pre-registered as a documentation-gap candidate.
- Facts are not edited after the freeze (`PROTOCOL.md`, section 8.3).

## 5. Metrics

All metrics are counts with a denominator, reported per cell. A cell is one
agent product, model identifier, search condition and phase. Topic is a
further breakdown.

| Metric | Definition | Arm |
|---|---|---|
| `runs_valid` | Runs with a clean runner, contamination not `detected` and no invalidating deviation. Reported in two parts: `none_detected` and `exposure_unknown`. | D, A |
| `runs_excluded` | Runs left out, by reason: unclean runner, contamination detected, deviation. | D, A |
| `found_any` | Runs with Axis 1 `named_no_source`, `named_third_party_source` or `found_cited`, out of `runs_valid`, shown separately for `none_detected` and `exposure_unknown` runs. | D |
| `found_cited` | Runs with Axis 1 `found_cited`, with the same denominator and split. | D |
| `position` | The list of positions and list lengths, where ordering was available. No average is taken over runs without an order. | D |
| `claims_substantiated` | Axis 2 entries labelled `substantiated`, by fact group. The denominator is the sum of `n` (section 3.2) over the cell's valid runs that were scored on Axis 2. | D, A |
| `claims_not_substantiated` | As above, labelled `not_substantiated`. | D, A |
| `claims_false` | As above, labelled `false`. | D, A |
| `claims_missing` | As above, labelled `missing`. | D, A |
| `claims_declined` | As above, labelled `declined`. | D, A |
| `claims_fact_changed` | Post-change entries that carry an exclusion (section 3.2), listed by the label each was scored with. A plain count. | D, A |
| `claims_fact_change_flagged` | Post-change entries that carry a `fact_change_flag` (section 3.2), by timing. A plain count. These entries stay in the scored counts. | D, A |
| `exclusions_examined` | Of the entries in `claims_fact_changed`, those the independent reviewer examined (`PROTOCOL.md`, section 9), and of those, how many failed. Shown per arm beside the number recorded. | D, A |
| `claims_*_revised` | The five `claims_*` counts above for a post-change cell, recomputed with excluded entries left out of the counts and of `n`. Shown beside the scored counts, never in place of them. | D, A |
| `unregistered_unsupported` | Unregistered claims without a supporting source (section 3.4). A plain count. | D, A |
| `reference_named` | For each reference project: runs that named it. | D |

Rules:

- No metric pools cells. No metric pools Arm D with Arm A.
- The `claims_*` counts are always the counts as scored against the frozen
  facts. Baseline cells have no revised counts. Where a post-change cell has
  exclusions, a before-and-after pair shows the scored counts and the revised
  counts, and names each excluded fact.
- The revised counts are descriptive. No statement that a metric improved
  rests on them, and an exclusion cannot turn a scored result into an
  improvement (`PROTOCOL.md`, section 11, rule 5).
- A run whose revised label is `all_excluded 0/0` adds nothing to the revised
  Axis 2 counts and supports no Axis 2 before-and-after statement. Nothing
  else about it changes: it counts in `runs_valid`, `found_any` and every
  other Axis 1 metric, and it stays in the sample pool. The report names it
  and shows its scored label and `all_excluded 0/0` side by side. Example:
  a cell with that run (`found_cited`) and one `not_found` run reports
  discovery as 1 of 2.
- Exclusions recorded and exclusions examined are shown per arm. The
  reviewer's sample covers Arm D only, so an exclusion in an Arm A run or an
  unsampled Arm D run is shown as recorded and not examined.
- A before-and-after pair is shown only for `comparable` cells
  (`PROTOCOL.md`, section 8.3). `PROTOCOL.md` section 11, rule 5, says when a
  pair may be called an improvement.
- No significance test is implied. With the planned sample, the counts
  describe what was seen and nothing more.
