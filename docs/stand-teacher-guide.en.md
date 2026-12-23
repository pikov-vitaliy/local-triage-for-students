---
title: "Training stand: teacher's guide"
type: guide
status: active
date: 2026-12-22
tags: [stand, training, examples, sast, sca, licenses]
related: [README.md, stand-student-guide.en.md, stand-teacher-guide.md]
---

# Local Triage training stand: teacher's guide

[Русская версия](stand-teacher-guide.md)

The stand gives students the work that follows an analyzer run in real development: marking up static analysis findings,
assessing vulnerabilities and licences of third-party components, and writing up defects. This guide explains how to
prepare a group and run the classes, what each class corresponds to in GOST R 56939-2024 and in international practices,
and how to grade the results. The student's own steps are in the [student guide](stand-student-guide.en.md).

## 1. What the stand contains

- Open training applications with deliberate vulnerabilities and the made-up Demo Library. Languages: Java, Python,
  JavaScript, TypeScript, PHP, Ruby, Go, C#, C and C++. The full list with difficulty levels is on the "Examples" page;
  sources and licences are in `examples/catalog/NOTICE.md`.
- An export in the AppSec.Hub format for every example. For the downloadable examples it holds up to 80 SAST findings
  (Semgrep CE with the training rules, Bandit, gosec), up to 60 component vulnerabilities and up to 30 licence findings
  (OSV-Scanner). The "Dropped" line on the example card shows how many findings were left out and why.
- A model verdict for the SAST findings sent for analysis: from Ollama on the student's computer or from an external
  provider with the student's key.
- A finding card with the code, the CWE class and a button that opens the file in VS Code.
- Decisions. For a SAST finding: "False positive", "Confirm defect" or "Postpone". For an SCA finding: "Own decision"
  with the conclusion "update", "false positive" or "uncertain", and also "Risk accepted" and "Postpone"; "Agree with
  agent" can be chosen if the card has an agent conclusion that applies to this finding. If the advice "not applicable"
  conflicts with the research, saving also needs the tick "I accept the agent's advice even though it conflicts with the
  research".
- The "Tasks" page: what the stand is doing now, plus recent triage runs and component research.

The stand works without AppSec.Hub: it has no link to a tracking system and creates no defects there. The decision
"Confirm defect" is stored on the finding card, where the student also copies the ready defect title and text. The
"Defects" list on the stand stays empty.

The interface is in English by default. Russian is switched on in "Settings", section "Interface language", or at start:
`npx local-triage --lang ru`. The option does not change the interface language if one is already saved in Settings.

## 2. Preparing the group

### Checking the computers

A few days before the class, ask every student to run this on their own computer and on the network they will use:

```
npx local-triage --doctor --network
```

The command looks for anything that would stop the stand, then exits. It does not install the stand; npx only downloads
the stand package into its cache. The lines are marked OK, WARN, FAIL and INFO, and each WARN or FAIL says what to do.
Fix the FAIL lines before starting the stand. The FAIL
"Service port …: the port cannot be taken (EACCES)" usually means that Windows has reserved this port for Hyper-V, WSL or
Docker: before the first installation, a different service folder (`--home`) helps. The check does not see everything:
occasionally the start is refused without a FAIL, for example if PowerShell on Windows cannot close the password file
to other users. So ask the students to start the stand itself at least once before the class. A student
who cannot fix the problem should send you the start message and the whole output of the command: it has the versions,
free disk space, ports, folders and the last start phase. The paths may contain the computer user name.

Students usually cannot work out two of the FAIL lines on their own. The password file `secrets/pg.pw` is missing or
damaged: the database is in place, but there is no way to log in – the file has to come from a copy of the stand home
folder; otherwise use `--new-database`, and the student's decisions stay in the previous database in `pg/backups`. The
database directory is missing and the stand cannot put it back: check `pg/backups` and your own backups. A backup may
not exist. `--new-database` creates an empty database and does not recover the missing decisions.

Students start the stand with the same command as the first time, with the same options, and add `--where`, `--doctor`
or `--new-database` to it. At the next start, `--new-database` and `--reinstall` are not repeated. The steps for
removing a stand are in the [package README](../npm/README.md#how-to-remove-the-stand).

With `--network` the command also checks the internet addresses: the npm registry, astral.sh, github.com, pypi.org,
files.pythonhosted.org, codeload.github.com and api.deepseek.com. Your own package index can replace pypi.org. The stand
connects to codeload.github.com (source code of the examples) and api.deepseek.com directly, without a proxy. If either
of these two is unreachable, the line is a WARN: the stand will start, but the examples will not download or DeepSeek
will not answer.

The stand has not been tested on Astra Linux. On any Linux the command prints the WARN line "The stand has not been
tested on this OS".

### First start: before the class

On the first start the stand spends several minutes installing Python and the dependencies. Then it downloads the source
code of all the examples except the built-in Demo Library from GitHub by itself, one at a time. The "Tasks" page shows the downloads in progress, and the
example card shows the result: "Downloaded", or "Download failed" with the reason and a "Retry" button.

If GitHub is unreachable, take the example folder from another computer where the same version of the stand has
downloaded it. Copy the whole folder, including the service file `.local-triage-example.json`, into the `examples`
folder inside the code folder (`npx local-triage --where` shows its path; if the stand was started with `--home`, add
the same option), then press "Refresh" on the "Examples" page. Demo Library needs no download: it comes with the stand.

### Model

Each student needs one of these: Ollama on a computer with a graphics card of 16 GB or more, their own model server, or
a DeepSeek key with a positive balance. To check a saved profile of an external provider, use the buttons on its page.
"Save and check connection" shows the step where the connection breaks and spends no tokens. "Save and test response
(uses tokens)" checks the model itself. Triage does not need "Save and test search (uses a request)": search is used
only for component research.

Students can also work without a model: they make the decisions anyway and only lose the hint. If the class does not
need external providers, start the stand with `--local-only`.

### Feeds

Triage does not need the feeds: requests to the model are the same with and without them. They add information to the
cards and can be loaded at any moment, with no need to run the triage again.

| Feed | What it adds on the examples | Archive |
|---|---|---|
| "CWE catalog" | a description of the weakness class on the SAST card, in English | `cwec_latest.xml.zip`, https://cwe.mitre.org/data/xml/cwec_latest.xml.zip |
| "CAPEC catalog" | the "Related attack patterns" block on the SAST card, names in English | `capec_latest.zip`, https://capec.mitre.org/data/archive/capec_latest.zip |
| "FSTEC BDU (Russian threat database)" | a record for the CVE on the SCA card: severity level and remediation; Russian names of CWE classes on the SAST card. All its texts are in Russian | `vulxml.zip`, the vulnerability export section of https://bdu.fstec.ru/ |

CWE and CAPEC are enough for the SAST classes; the FSTEC BDU helps in the SCA class if the group reads Russian. Not
every vulnerability and not every class has a record.

Give the archives as files to students who cannot open these sites; check the terms of use on the source site first. The
archives stay packed: the student opens "Feeds", drops the `.zip` file onto the card of the matching feed, presses
"Upload" and waits for the line that starts with "Done". Feeds load one at a time. An archive can be up to 50 MB, and
this limit cannot be changed on the stand, so check on your own computer first that `vulxml.zip` loads.

### The C and C++ examples

**Vulnserver** (C) is a network server for Windows. Besides the source code, its folder holds the ready-made
`vulnserver.exe` and `essfunc.dll` with deliberate buffer overflows, and an antivirus may treat them as a threat. The
stand downloads this example together with the others, so a warning may appear on the very first start even if the class
does not use Vulnserver. Warn the group, and in a computer lab also warn whoever manages the antivirus.

- If the antivirus removes a file while the archive is being unpacked, the example will not download: the card will say
  that the tree hash does not match the catalog. The other examples are not affected. Use exploit_me for the class.
- If a file is removed after the download, the project and the findings still work: they refer only to `vulnserver.c`
  and `essfunc.c`.

No task requires running `vulnserver.exe`.

**exploit_me** (C++) is a program for Linux on ARM, a set of levels with different flaws. The example folder contains
the answers: `solution/solutions.txt` names the flaw of each level and shows how to exploit it,
`tests/test_solutions.py` has a ready-made input for each level, `README.md` lists the flaws, and `hints.txt` gives
hints. The level numbers are visible in `src/exploit.cpp`, so the answer is easy to find. The stand does not hide these
files, and they are public on GitHub. For this reason:

- grade the explanation based on the code: which check is missing, where the length or the address comes from, what
  happens on a specific input. Do not accept the name of the flaw alone;
- also assign findings that these files do not cover: memory leaks, secrets in the code;
- if you hand out the example folder yourself, delete `solution` and `tests` from it; to remove the list of flaws and
  the hints as well, also delete `README.md` and `hints.txt`. The project and the findings are not affected: all the
  findings refer to `src/exploit.cpp`. A stand that downloaded the example by itself has these files, and "Download
  again" also makes a full copy.

The examples do not have to be built, so students need no compiler. Neither example has third-party components: the SCA
tab and the licence list are empty.

## 3. Classes

| No. | Class | Example | Student's result |
|---|---|---|---|
| 1 | Introduction: installation, model, first project | Demo Library (default profile; choose another one on the project page) | project created, triage started |
| 2 | SAST markup: injections | DVWA or PyGoat (PyGoat has fewer than twenty of these; take the rest from other classes) | 20 findings marked up with a rationale |
| 3 | SAST markup: paths, deserialization, XXE | WebGoat or VulnerableLightApp | decisions and disagreements with the model |
| 4 | Component vulnerabilities | NodeGoat or Juice Shop | decisions on 15 SCA findings with an applicability assessment |
| 5 | Component licences | Juice Shop or crAPI | a conclusion on the licences with the class and the consequences |
| 6 | Defects and fixes | any | 3 defects, one finding fixed in the code |
| 7 | Several services | crAPI | findings from different codebases of one product triaged |
| 8 | SAST markup: memory and strings in C and C++ | Vulnserver, then exploit_me to continue | 15 findings: where a length check is missing and which input shows it |

Start with the triage run, not with the cards. On the project page, in the step "SAST triage by the model", the student
chooses the scope and presses "Start triage", then opens the cards and decides on their own while the model works. In an
example, the scope "Live in Hub" covers all SAST findings. To spend less time or fewer tokens, use "Urgent only" or tick
several findings in the list.

Progress is on the "Tasks" page: findings triage, component research, feed loading, example downloads. The top bar shows
the number of tasks in progress. If a student hides the progress bar or leaves the page, the task keeps running and can
be found there. "Tasks" covers only the student's own stand; there is no overview of the whole group.

In class 4 the student works on the "SCA" tab, which holds the findings and the decisions on them. Warn the group: if a
component version has several findings, one save by default records the decision for several of them at once. The card
lists them in the "Apply the decision to findings of this version" block, and all of them are ticked from the start,
even those the student has not opened. "Save" and "Next" give the ticked findings the decision, the text of the "Comment
for Hub" field and the "Reviewed" mark, replacing the previous ones. The student has to clear the checkboxes of the
findings they decide on separately before saving. With "Agree with agent", all ticked findings must have the same agent
conclusion, otherwise nothing is saved. So 15 findings with a decision do not mean that the student worked through 15
findings: ask how they assessed applicability.

The "Components" tab answers another question: what is known about a component version and what to do with it. The work
there takes three steps: "Build a task", "Research", "Decide on the version". The research is done by a model provider
or by an external agent that receives a ZIP with the list of components and public vulnerability numbers. Until
something has been researched, the research figures are zero, which does not mean there are no vulnerabilities. Class 4
does not require this tab.

For class 6, set the team name once: "Settings", section "Defect text". Without it the text of a SAST defect is not
prepared.

Disagreements between the student and the model are good material for discussion: who is right, and which part of the
code shows it.

## 4. Mapping to GOST R 56939-2024

GOST R 56939-2024 "Information protection. Secure software development. General requirements" was approved by
Rosstandart order No. 1504-st of 24.10.2024. The standard is in Russian; the quotations below are unofficial
translations made for this guide. Each process in the standard has the headings "Goals" (5.x.1), "Implementation
requirements" (5.x.2) and "Artifacts of requirement implementation" (5.x.3).

| Process | What the standard requires | What the student does on the stand |
|---|---|---|
| 5.2 "Employee training" | 5.2.2.6: "Raise the awareness of the developer's employees about possible typical threats, errors and vulnerabilities in the software being developed, and about the ways to prevent them or minimize the likelihood of their occurrence…" | studies typical vulnerability classes in real code |
| 5.5 "Management of software flaws and change requests" | 5.5.3.3: the artifacts "must contain recorded facts of changes related to flaws, including the following information: a unique identifier of the software flaw; a description of the flaw; the software version…; the priority of actions on the flaw; the current processing status of the changes related to software flaws" | prepares the text of a SAST defect: category, rationale and recommended fix. The identifier and the description are part of the information that 5.5.3.3 requires for changes related to a flaw (the defect text has no priority) |
| 5.9 "Source code review by experts" | note to 5.9.2: analysis of code for which the results of static analysis tools "need confirmation" | checks the finding against the code on the card and in the IDE |
| 5.10 "Static analysis of source code" | 5.10.3.1: the regulations contain "rules for processing the findings of static analysis tools"; 5.10.3.4: the reports include "findings of static analysis tools" and "results of analysis (markup) of the detected errors (findings of the static analyzer)" | marks up the findings as false positive, defect or postponed, with a rationale |
| 5.16 "Use of software composition analysis tools" | 5.16.2.2: "Build a list of software dependencies"; 5.16.3.4: the results contain "information on the presence/absence of known vulnerabilities" and "on the criticality of the detected vulnerabilities"; 5.16.3.5: the results of corrective actions may contain "results of analysis of the applicability and exploitability of the vulnerability" | assesses a component vulnerability: version, fix, applicability; the component list is already built and included in the export |

GOST R 56939-2024 does not mention component licences: the word "licence" does not occur in the text, and subsection
5.16 speaks of vulnerabilities and undeclared capabilities of borrowed code. The licence class relies on the training
policy of the stand (section 6) and on the practice of organizations.

## 5. International practices

**NIST SP 800-218 SSDF, version 1.1** (February 2022, https://csrc.nist.gov/pubs/sp/800/218/final):

| Practice | Wording | On the stand |
|---|---|---|
| PO.2.2 | "Provide role-based training for all personnel with responsibilities that contribute to secure development." | role-based classes: SAST triage, SCA, defects |
| PW.4.4 | "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the organization, throughout their life cycles." | checking component vulnerabilities and licences |
| PW.7.2 | "…record and triage all discovered issues and recommended remediations in the development team’s workflow or issue tracking system." | finding markup and defects |
| PW.7.2, example 4 | "Use a static analysis tool to automatically check code for vulnerabilities … with a human reviewing the issues reported by the tool and remediating them as necessary." | a person checks the model verdict |
| RV.2.1 | "Analyze each vulnerability to gather sufficient information about risk to plan its remediation or other risk response." | assessing whether a component vulnerability applies |
| RV.2.2, example 1 | "Make a risk-based decision as to whether each vulnerability will be remediated or if the risk will be addressed through other means (e.g., risk acceptance, risk transference)…" | a decision with the conclusion "update", and "Risk accepted" |

NIST SP 800-218 has no requirements for component licences: the word "license" occurs only in the patent disclaimer on
the title pages. PW.4.4 speaks of component requirements defined by the organization itself; on the stand, the training
licence policy plays that part.

**OWASP SAMM, version 2** (https://owaspsamm.org/model/):

- Verification / Security Testing, stream A, V-ST-A-2: "You minimize false positives by silencing or automatically
  filtering irrelevant warnings or low-probability findings"
  (https://owaspsamm.org/model/verification/security-testing/stream-a/).
- Implementation / Defect Management, stream A, I-DM-A-1: "Record and track all security defects in a defined location";
  quality criterion: "The process includes a strategy for handling false positives and duplicate entries"
  (https://owaspsamm.org/model/implementation/defect-management/stream-a/).

## 6. Training licence policy

A licence finding is a component whose licence is not on the list of permissive licences in the training policy
(`scripts/examples/sca_step.py`, `ALLOWED_LICENSES`). Classes: strong copyleft is High, weak copyleft is Medium, other
licences and "licence not determined" are Low. Licence data comes from deps.dev as of the export build date (`osv_date`,
section 8). It has no licence data for RubyGems and Packagist, so RailsGoat and DVWA have no licence findings. Among the
downloadable examples only WebGoat has a High one: go through it separately in class 5. The policy is simplified. In
class, discuss how the terms differ for internal software, for a distributed product and for a service.

## 7. Grading

| Criterion | Good | Poor |
|---|---|---|
| Rationale for "False positive" | names the reason in the code: a check, a constant, an unreachable call | "not a vulnerability", "the model said so" |
| Confirmed defect | data path from the source to the operation (if there is one), consequences, fix | only the rule name |
| SCA decision | version, fix, whether the vulnerable function is used | only the CVSS score |
| Licence | class, what the licence requires, what to do with the component | only the licence name |
| Disagreement with the model | explains who was wrong and why | not noticed |

The student's decisions are stored in the database of their own stand. To hand in the work, the student shows the
project in class or sends screenshots of the cards with decisions; for a defect, the title and text copied with "Copy
defect title" and "Copy defect text". SCA decisions can be handed in as a file: on the "SCA" tab open "VEX (CycloneDX)",
then press "Download VEX"; an example without SCA findings does not have the button. The same page shows how many
findings went into the file and how many were skipped. Ask students to sign their work.

A decision with the conclusion "update" goes into the file as `exploitable` only if the refinement "relevant" is chosen
on the card, otherwise as `in_triage`. For a new "update" decision the program preselects "relevant", so `exploitable`
alone does not show that the student assessed applicability. The stand saves "update" even without a comment, so ask
students to write the rationale in the "Comment for Hub" field: the rationale in the file comes from it. For the cases
when the file has no rationale, see the [student guide](stand-student-guide.en.md#export-decisions-to-vex).

The stand does not record a decision on licence findings: the student writes the licence conclusion separately and hands
it in as text.

## 8. Limitations

- Dependency versions are fixed as of 20.11.2026 (`build_date` in `examples/catalog/catalog.json`); vulnerability and
  licence data was collected on 21.11.2026 (`osv_date` of the example). Vulnerabilities published later are not in the
  exports. For Vulnserver and exploit_me `osv_date` is 22.12.2026, but they have no third-party components.
- DVWA, Vulnserver and exploit_me have no SCA findings, so they do not suit class 4.
- The exports do not hold every analyzer finding: the rest were dropped for the reasons given on the example card.
- The training SAST rules are simple on purpose: many of the findings are false, and this is part of the task.
- The model makes mistakes in both directions: it misses vulnerabilities and confirms false positives.

## Sources

Standards:

- GOST R 56939-2024 "Information protection. Secure software development. General requirements" (in Russian). Approved
  by Rosstandart order No. 1504-st of 24.10.2024.

International practices:

- NIST SP 800-218. Secure Software Development Framework (SSDF) Version 1.1. February 2022.
  https://csrc.nist.gov/pubs/sp/800/218/final ;
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf
- OWASP SAMM, version 2: https://owaspsamm.org/model/ ;
  https://owaspsamm.org/model/verification/security-testing/ ;
  https://owaspsamm.org/model/verification/security-testing/stream-a/ ;
  https://owaspsamm.org/model/implementation/defect-management/ ;
  https://owaspsamm.org/model/implementation/defect-management/stream-a/

Reference data:

- CWE: https://cwe.mitre.org ; archive: https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
- CAPEC, archive: https://capec.mitre.org/data/archive/capec_latest.zip
- FSTEC BDU (Russian threat database): https://bdu.fstec.ru/
- OSV: https://osv.dev
- deps.dev: https://deps.dev
