---
title: "Training stand: student guide"
type: guide
status: active
date: 2026-12-22
tags: [stand, training, examples, sast, sca, licenses, vex, linux]
related: [README.md, stand-student-guide.md, local-chat-server.md]
---

# Local Triage training stand: student guide

Русская версия: [stand-student-guide.md](stand-student-guide.md).

The stand is an application for working through the results of code security analysis. You learn what an application
security engineer does after the analyzers have run: tell a real vulnerability from a false positive, assess the
vulnerabilities and licences of third-party components, and write a defect for the development team. The findings come
from open applications with deliberate vulnerabilities and from the made-up Demo Library; every example has a ready
export in the AppSec.Hub format.

The interface is in English by default. To switch to Russian, open **Settings**, choose "Русский" under **Interface
language** and press **Save language**.

## Order of the lesson

1. Connect a model (section 2). You can also work without one: the decisions are yours, just without the hint.
2. On the **Examples** page, press **Create project** (section 3). Demo Library is ready right away; for the other
   examples, press **Refresh** until the card says "Downloaded".
3. On the project page, start **SAST triage by the model** with the scope you need (section 4). Begin with this step
   rather than with single cards: the model goes through the whole list while you read the code.
4. While the run is in progress, open finding cards and make decisions. The **Triage progress** bar and the **Tasks**
   page show how far the run has got.
5. Then go through the component vulnerabilities on the **SCA** tab (section 5) and the licences (section 6).
6. Prepare defect texts for the findings you confirmed (section 8).

If you have neither a key nor a suitable graphics card, skip steps 1 and 3: the example export loads without a model, and
the cards, the code and the decisions are all available.

## 1. Installation and first start

You need Node.js 20 or newer; Docker is not needed. On Windows, Node.js installs with one PowerShell command, no need to
visit the website:

```
winget install OpenJS.NodeJS.LTS
```

If Windows asks for permission to make changes, answer "Yes". After the installation, close the terminal window and open a
new one, otherwise the `node` and `npm` commands will not be found. To check: `node -v` should print v20 or higher. An older
Node.js is updated the same way: `winget upgrade OpenJS.NodeJS.LTS`. If winget is disabled, download the LTS installer from
https://nodejs.org.

Then, in the terminal:

```
npx local-triage
```

The first start takes a few minutes: Python and the application dependencies are installed and a PostgreSQL database is
created. Then the browser opens the stand. Keep the terminal window open while you work: the application runs in it. To
stop the stand, press Ctrl+C in that window. With the `--lang ru` option, both the terminal messages and the interface are in
Russian. If you have already saved a language in **Settings**, the interface keeps it.

Start the stand with the same command as the first time, with the same options; do not repeat `--new-database` and
`--reinstall`. Add `--where` to it to see where things are: the stand home folder (database, logs) and the code folder,
where the examples are downloaded.

The [package README](../npm/README.md#how-to-remove-the-stand) explains how to remove the stand: first make sure the folder
you found belongs to that stand.

### Check before you install

```
npx local-triage --doctor
```

The command looks for anything that would stop the stand on this computer: it checks the system, free space, folder
permissions, Python, PostgreSQL and ports. It changes nothing on disk, so you can run it both before the installation and
when something fails. Each line starts with a label:

| Label | Meaning |
|---|---|
| `OK` | the check passed |
| `INFO` | information, usually nothing to do |
| `WARN` | you can start the stand, but read the line and the advice under it first: sometimes the stand will not start without it |
| `FAIL` | this gets in the way of the stand: fix it before you start |

Under `WARN` and `FAIL` lines the command says what to do. The last line is the total. The check does not see everything:
occasionally the start is refused even without `FAIL` lines. The start message then gives the reason – show it to your
teacher together with the `--doctor` output.

What some `FAIL` lines mean:

| Line | Meaning | What to do |
|---|---|---|
| the password file `pg.pw` is missing or damaged | the stand database is in place, but there is no way to log in to it | restore `secrets/pg.pw` from your copy of the stand home folder. No copy – run `npx local-triage --new-database`: the database starts empty, the previous one with your decisions stays in `pg/backups` of the stand home folder |
| the database password file cannot be read | the file exists, but the stand cannot open it | follow the advice under the line; `--new-database` does not help here |
| the stand package lacks files | the package was not downloaded completely | `npm cache npx rm --force`, then run the check again |
| the database directory is missing and the stand cannot put it back | the stand has already run here, but the `pg/data` folder is gone | check `pg/backups` and your own backups. A backup may not exist. `--new-database` creates an empty database and does not recover the missing decisions |
| the database directory is open to other users (Linux, macOS) | PostgreSQL does not start with such permissions | run the `chmod` command from the advice |
| the code folder cannot be used | the stand cannot write to it | restore access or, if there is no database yet, choose another folder: `npx local-triage --code-dir <folder>` |

If the database directory is missing but the line is a `WARN`, follow the advice under it.

If the installation stops while downloading, add a check of the internet addresses:

```
npx local-triage --doctor --network
```

It checks the npm registry, astral.sh and GitHub (the uv installer and Python builds), PyPI (Python packages), the example
archives on GitHub, and DeepSeek. For each address you see whether it is reachable, whether the request goes directly or
through a proxy, and whether your installation needs that address at all. `--network` does not work without `--doctor`.

### Linux and Astra Linux

The stand has not been tested on Astra Linux. On any Linux, `--doctor` prints the warning "The stand has not been tested on
this OS"; it does not prevent the installation.

You do not need administrator rights. Work as a regular user, without `sudo`: the
stand does not run as root because PostgreSQL does not work as root.

1. Check the versions: `node -v` and `npx -v`. If Node.js 20 or newer is already installed, go to step 4. According to the
   package lists of 17 December 2026, the main repositories of Astra Linux Special Edition have Node.js 10 (edition 1.7) and
   18 (1.8), which is too old (https://wiki.astralinux.ru/pages/viewpage.action?pageId=3276917).
2. Download Node.js 24 from https://nodejs.org/dist/latest-v24.x/ – the file `node-v24.<…>-linux-x64.tar.gz` (`linux-arm64`
   for an ARM processor) – and unpack it into your home folder. Run the commands in the folder with the archive:

   ```
   mkdir -p ~/.local
   tar -xzf node-v24.*-linux-*.tar.gz -C ~/.local
   mv ~/.local/node-v24.*-linux-* ~/.local/node
   ```

3. Add Node.js to PATH and check it:

   ```
   echo 'export PATH="$HOME/.local/node/bin:$PATH"' >> ~/.profile
   . ~/.profile
   node -v
   ```

   Other terminal windows will see Node.js after you log out and log in again. If `node` is still not found then, add the
   same `export` line to `~/.bashrc`.
4. Check the computer: `npx local-triage --doctor --network`. Fix the `FAIL` lines and run `npx local-triage`.

Another way to install Node.js in your home folder is NVM (https://github.com/nvm-sh/nvm): after installing it, run
`nvm install 24`.

The official Node.js 22 and 24 builds need glibc 2.28 and Linux kernel 4.18 or newer
(https://github.com/nodejs/node/blob/v24.x/BUILDING.md). `ldd --version` shows the glibc version, `uname -r` the kernel.

The stand sets up Python and PostgreSQL by itself, in your own folders. You do not need to build Python, install `-dev`
packages, edit `pg_hba.conf` or delete `postmaster.pid`.

If something goes wrong:

- **A certificate error while downloading.** Check the date and time of the computer.
- **The stand home folder is not accessible** (for example, another user created it). `--doctor` prints the command
  that restores the permissions. Without administrator rights, choose a new folder:
  `npx local-triage --home ~/local-triage-stand` – and start the stand with this command from then on.
- **The stand does not start, but there are no `FAIL` lines.** This happens: the check does not see everything. Show your teacher
  the start message and the `--doctor` output. The logs are in the `logs` folder of the stand home folder.

## 2. The model

The model suggests a verdict for the SAST findings you send for analysis. The decision is yours; the model verdict is only a
hint. The app asks the model to answer in the interface language.

There are three options.

**Ollama on your computer.** Suitable if your graphics card has 16 GB of memory or more. The code stays on your computer.

1. Install Ollama (https://ollama.com) and run `ollama pull gpt-oss:20b`.
2. Open **Examples**, the **Getting started** block, and click "the "Ollama on this computer" preset" link.
3. Press **Check**, then **Save**.

**Your own server with a Chat Completions API** (OpenAI-compatible), for example Strata. Suitable if a model already runs in
such a program. The code is analyzed the same way as with Ollama.

1. Start the server and load a model in it.
2. Open **Help**, section **Model**, and click the "preset" link in the sentence about the Chat Completions API server. There is no
   such link in **Getting started**.
3. Check the server address – for Strata it looks like `http://127.0.0.1:<port>/v1` – press **Check**, choose the model and
   press **Save**.

You are responsible for the server running the model itself and not forwarding code elsewhere: the application cannot check
this. Details, in Russian: [local-chat-server.md](local-chat-server.md).

**DeepSeek.** Suitable if you have no powerful graphics card. You need your own API key; requests are paid.

1. Create a key in your DeepSeek account (https://platform.deepseek.com), set a spending limit there and make sure the
   balance is positive: without funds the provider does not serve requests.
2. In **Getting started**, click "the DeepSeek preset" link: the address, the model and the **Advanced** section are already
   filled in. In a profile you created earlier, press **Fill in recommended DeepSeek values**.
3. Paste the key, press **Check**, then **Save**.

The provider processes the data in China (https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html); the prices are
at https://api-docs.deepseek.com/quick_start/pricing.

### Profile for examples

The Ollama and DeepSeek presets make the saved profile the **Profile for examples** right away: a new project created from a
downloadable example gets it, provided the profile exists and is enabled. If the stand is started with `--local-only`, an
external profile such as DeepSeek is not assigned. In the preset for your own server this checkbox is off: tick it yourself,
or choose the profile in **Getting started**, the **Profile for examples** field, and press **Save**. Demo Library gets the
default profile; you can change it on the project page.

Code goes to an external provider only for a project marked "code is not secret". Projects of the training examples get this mark
right away: the downloadable examples have open code, and Demo Library is made up. For your own project you set the mark
yourself in **Project settings** with the **Preview and mark…** button; without it, analysis with DeepSeek is refused with an
explanation. You can remove the mark in the same place.

### If DeepSeek does not respond

Open the profile (**Settings**, **Model providers**) and press **Save and check connection**. The stand goes through four
steps – server name (DNS), connection, secure channel (TLS), model list – and shows where the connection breaks. No tokens are
spent.

| What you see | What to do |
|---|---|
| Broken at the name, the connection or the secure channel | check the internet connection, the VPN, the firewall, an antivirus that inspects HTTPS, the date on the computer |
| The provider refused access (HTTP 401 or 403) | check the key and the "Server requires a key" mark in the profile, and the key permissions in the provider console |
| The account has no funds (HTTP 402) | top up the balance |
| The request limit is exceeded (HTTP 429) | wait a minute and try again |
| A failure on the provider's side (HTTP 5xx) | try again later |

The application does not use the system or browser proxy: it connects to DeepSeek directly. For the profile
chosen in the **Profile for examples** field, **Getting started** shows the result of the last connection check and of the last
triage request or question to the model.

## 3. Examples

The **Examples** page is a catalog of open vulnerable applications plus the made-up Demo Library, which is a good place to start.

| No. | Example | Language |
|---|---|---|
| 1 | OWASP Juice Shop | TypeScript, JavaScript |
| 2 | OWASP WebGoat | Java, JavaScript |
| 3 | PyGoat | Python (Django) |
| 4 | OWASP NodeGoat | JavaScript (Node.js) |
| 5 | DVWA | PHP |
| 6 | OWASP RailsGoat | Ruby (Rails) |
| 7 | Damn Vulnerable GraphQL Application (DVGA) | Python (GraphQL) |
| 8 | go-test-bench | Go |
| 9 | VulnerableLightApp | C# |
| 10 | OWASP crAPI | Java, Go, Python, TypeScript, JavaScript – several services |
| 11 | Vulnserver | C – a network server for Windows with buffer overflows |
| 12 | exploit_me | C++ – a program for Linux on ARM, one bug per level |

Vulnserver and exploit_me have no third-party components, so their SCA and licence lists are empty. The DVWA export has no
SCA or licence findings either. Choose another example to work with components. You do not need to build or run the examples: you only work with their source code.

The source code is downloaded from GitHub at a pinned commit and verified by hash. After that the example folder is yours: edit
the code in your editor, the stand does not touch it. If you need a clean copy, press **Download again**: a new folder appears
next to the old one.

**Create project** loads the example export and links the codebases to the source folders.

## 4. SAST findings

SAST (static analysis) looks for dangerous constructs in the source code using rules. A rule does not understand the whole
program, so some findings are false: the data is in fact validated, the function is never called from an external request, or the
line is a sample in a test.

### Start triage for the project

On the project page, go to the **SAST triage by the model** step:

1. Check **Model profile** and **Model**.
2. Choose the **Scope**: "Live in Hub" – findings that are neither fixed nor closed, selected by default; "All SAST…" – fixed and
   closed ones as well; "Urgent only" – a short list to begin with. You can also analyze just a few findings: select them in the
   **Findings** list and start triage from there.
3. Press **Start triage**.

The model takes one finding at a time: urgent ones first, then by severity. It reuses existing verdicts without a new request. To
ask again, for example after changing the profile, tick "Ask the model again instead of reusing existing verdicts…".

### Where to watch progress

- **The Triage progress bar** is visible on every page. "~… left" appears after a few model answers, and the first ones may
  not count. **Hide** removes only the bar; the run continues.
- **Tasks** in the top bar lists everything that takes a while: findings triage, component research, feed loading, example
  downloads. Of the finished tasks, it shows recent triage runs and component research. The result of loading a feed is on the
  **Feeds** page, and a downloaded example is on the **Examples** page.
- **The run page** opens from the **Runs** table on the project page or from **Tasks**. It shows errors and has the **Pause**,
  **Resume**, **Stop** and **Retry failed** buttons.
- **Journal** keeps all runs.

The **Analyze with the model** button on a finding card analyzes that one finding; if there is already a verdict, use
**Re-analyze the verdict** in step 4. The analysis starts if the model is available, the finding is in the current export and
the project has no unfinished run, including a paused one. The card shows how long the request has been running; "usually
about … for this model" appears once the stand has enough measurements of that model.

### Work through a finding

1. Read the rule and the CWE class on the card. The class is described at https://cwe.mitre.org and, if the CWE catalog is loaded
   (section 10), on the card itself, in the **Weakness class (CWE)** block.
2. Look at the code around the flagged line. **Open in VS Code** opens the file at that line.
3. Trace where the data comes from (source) and where it ends up (sink). A vulnerability is usually where outside data reaches a
   dangerous operation without validation or escaping. In C and C++, also look at sizes: how many bytes are copied and how many
   the buffer holds.
4. Compare your conclusion with the model verdict. If they differ, work out who is wrong and why.
5. Choose a decision:
   - **False positive** – with a short comment explaining why;
   - **Confirm defect** – with a rationale and a recommendation; the defect text appears after you save (section 8);
   - **Postpone** – if you do not have enough information; the finding stays unreviewed.

You choose the decision in step 5 of the card or in the bottom panel, which needs no scrolling. Keys: `n` – false positive,
`y` – defect, `l` – postpone. Choosing in the panel does not save the decision yet: press **Save** in step 5 or **Next**
(Ctrl+Enter). **Next** saves it and usually opens the next unreviewed finding. If the list is filtered to findings that are
already reviewed or entered in Hub, it opens the next one from that list.

## 5. Component vulnerabilities (SCA)

SCA (software composition analysis) compares the versions of third-party components with databases of known vulnerabilities. The
exports of the downloadable examples were built with OSV-Scanner from pinned dependency versions. The findings are on the
project's **SCA** tab.

For each finding, check whether this exact version is vulnerable, whether there is a fixed one (the **Fixed version (Hub)**
column), and whether the example code uses the vulnerable function: a vulnerability in a component is not always reachable from
the application.

You choose the decision in the bottom panel of the card:

- **Own decision** – then, in the **Conclusion** field, "update", "false positive…" or "uncertain"; a false positive needs a
  rationale in the **Comment for Hub** field;
- **Risk accepted** – with a rationale, a review condition and a state in the **GOST R KAPO refinement** field;
- **Postpone**;
- **Agree with agent** – if the card has an agent conclusion that applies to this finding. It comes from an uploaded agent
  answer or from component research. If the advice "not applicable" conflicts with the research, tick "I accept the agent's
  advice even though it conflicts with the research" to save.

**Save** and **Next** save the decision. If nothing is chosen, the stand answers "Not saved: choose a decision in this panel".

When a component version has several findings, the card has an **Apply the decision to findings of this version** block, and
all of them are ticked in it from the start. The decision, the comment and the **Reviewed** mark are recorded for the ticked
findings, even if you have not opened them, and replace their previous decisions. Before you save, clear the checkboxes of
the findings you want to decide on separately. With **Agree with agent**, all ticked findings must have the same agent
conclusion, otherwise nothing is saved.

### The Components tab

On **SCA** you decide on findings; on **Components** you decide on the component version as a whole: what is known about
it, whether it is supported and which version to move to. One decision covers the whole version. The steps are:

1. **Build a task** – a list of components with their versions and public vulnerability numbers (the **Build task** button).
2. **Research** – with a provider from this page, or with an external agent: **Download ZIP**, then upload its answer. The
   provider needs a "Chat Completions API" or "Anthropic Messages API" profile, DeepSeek being the easiest; an Ollama profile does not
   run research. Before sending, the stand shows the task rows, the instructions and a sample first message and asks for your
   consent: look through the rows, the provider gets everything written in them.
3. **Decide on the version** – on the component card. Check the model's conclusions against the linked sources.

Until something is researched, the figures based on research results are zero. This does not mean there are no vulnerabilities:
those from the export are on the **SCA** tab. You do not need the **Components** tab to hand in your decisions on SCA findings.

### Export decisions to VEX

VEX is a file that tells other programs whether a known vulnerability affects your product. On the **SCA** tab press **VEX
(CycloneDX)**, then **Download VEX**. You get a file named `vex-<date>.cdx.json` in CycloneDX 1.6 format. The file is saved
to your computer; you pass it on yourself. If the current export has no SCA findings, there is no **VEX (CycloneDX)** button.
If no finding is suitable for the file, the page gives the reason instead of the file.

| Decision on the stand | State in the file |
|---|---|
| no decision, "Postpone", "uncertain", or an outdated decision | `in_triage` |
| "update", the vulnerability is "relevant" | `exploitable` |
| "update", "analysis not finished" or no refinement chosen | `in_triage` |
| "Risk accepted", "neutralized by the measures taken" | `exploitable` |
| "Risk accepted", "not relevant to the product" | `not_affected` |
| "Risk accepted" without a refinement, for example accepted from Hub | `in_triage` |
| "false positive" | `false_positive` |
| decisions on findings with the same vulnerability and component lead to different states | `in_triage` |

The export page has counters: how many findings went into the file and how many were skipped because they lack a component name or
version, or a public vulnerability identifier.

The rationale of a decision in force goes into the file as you wrote it, but without the analyzer's internal numbers and the
links that contain them. Read the file before you pass it on. The file has no rationale if:

- the decision is postponed, "uncertain" or outdated;
- decisions on the findings of one record lead to different states;
- the text starts like an agent draft for a different conclusion. The export page lists the numbers of such findings under **What to
  check**;
- there is no text, or nothing is left of it once the numbers and links are removed.

The file was tested with Dependency-Track 4.14.2 on 22 December 2026. That program applies it only to vulnerabilities it has already
found in the project itself; records with FSTEC BDU numbers (the Russian threat database) were not applied. The file has not been
tested with other programs.

## 6. Component licences

The SCA Compliance sheet of the export lists components whose licence is not on the allowed list of the training policy:

| Level | Licences | What it means |
|---|---|---|
| High | strong copyleft: GPL, AGPL and others | derived software is distributed under the same licence |
| Medium | weak copyleft: LGPL, MPL, EPL, OFL and others | the terms cover modified files or the library itself |
| Low | anything else outside the list, and "licence not determined" | ask the rights holder about the terms |

The list and the levels are for training. In an organisation the licence policy is approved by lawyers, and it differs between
internal software and a product for sale. Licence findings are in the general findings list, kind "SCA, licences" (the link
on the **SCA** tab opens it directly). DVWA and OWASP RailsGoat have none because there was no licence data for their
ecosystems when the export was built; the **Dropped** line on the example card shows this. go-test-bench and
VulnerableLightApp have none either. OWASP Juice Shop, OWASP NodeGoat or OWASP crAPI suit this section.

For each licence finding, write a short conclusion: the licence class, what it requires from whoever uses or distributes the
component, and what to do with the component – keep it, replace it or pass the question to lawyers. The stand does not record a
decision on such findings: the conclusion stays with you and is handed in as text.

## 7. Vulnerability classes in the examples

| Class | CWE | What the attack looks like |
|---|---|---|
| SQL injection | CWE-89 | the input `' OR '1'='1` changes the meaning of a database query |
| Cross-site scripting (XSS) | CWE-79 | a script from the input runs in another user's browser |
| OS command injection | CWE-78 | the shell executes `; rm -rf` after a file name |
| Code injection | CWE-95 | a string from the request reaches `eval` |
| Path traversal | CWE-22 | `../../etc/passwd` instead of a file name |
| Insecure deserialization | CWE-502 | a crafted object executes code while being parsed |
| XXE | CWE-611 | an external XML entity reads a file on the server |
| SSRF | CWE-918 | the server requests an address set by the attacker, including one on the internal network |
| Secret in code | CWE-798 | anyone with access to the repository sees the key or password |
| JWT signature check | CWE-347 | a token without a signature is accepted as genuine |
| Weak cryptography | CWE-327, CWE-328 | passwords hashed with MD5 or SHA-1 are cracked in minutes |
| Buffer overflow (C, C++) | CWE-120, CWE-787 | long input goes past the end of a buffer and changes adjacent memory |
| Use after free (C, C++) | CWE-416 | the program reads or calls an object that is already freed and now holds the attacker's data |
| Format string (C, C++) | CWE-134 | `%x %n` in the input reads and changes program memory |

The classes are described on the application's **CWE** page, if the CWE catalog is loaded (section 10), and at
https://cwe.mitre.org.

## 8. The defect

A defect is a record for the development team: what is wrong, where, what it can lead to and how to fix it. On the stand you prepare
it like this:

0. Once, enter your team name: **Settings**, section **Defect text**. It goes into the first sentence of the defect; without it the
   defect text is not produced, and the finding card says so with a link to the field.
1. On the finding card, choose **Confirm defect** and fill in the rationale and the recommendation.
2. Press **Save**. The defect text appears in the **Transfer to Hub (ASOC)** step only after saving.
3. Copy the title and the text with the **Copy defect title** and **Copy defect text** buttons – this is the result you hand in.
   The training stand does not send the defect anywhere: it has no connection to AppSec.Hub.

A good defect:

- names the file, the line and the code fragment;
- explains the data path from the source to the dangerous operation, if there is one;
- states the consequences for the system;
- suggests a fix: a parameterized query, escaping, a path check, a length check, a component update.

On an SCA card, the defect text is in the **Defect from the team template** section. The section appears after you save an "update"
decision. If the text is not ready, the first line of the section gives the reason and what to do.

## 9. By design

This behaviour may look like a bug, but it is intentional.

- **The model's analysis details are collapsed.** If the finding has a model verdict, step 2 of the card shows the verdict,
  the model's confidence and the summary. Only the **Analysis details** section is collapsed – what the code does, why the
  verdict is what it is, the data path. Expand it once and the stand remembers: it stays open on other cards too.
- **"Re-analyze with a model" and "Move to archive" are inside collapsed blocks.** These are rare actions: a repeated analysis keeps
  the model busy for a long time (the **Re-analyze with a model** block on the finding card), and archiving removes the project from
  the list (the **Project settings** block on the project page, which also has **Delete project…**). In the project list the same
  actions are the **Archive** and **Delete…** buttons. Archiving asks for confirmation first, and deletion opens a separate
  confirmation page.
- **The example card opens the finished project and does not create a second one.** Each example has one project, which keeps your decisions. Once it exists, the example
  card shows **Open project**. For a clean copy of the code, use **Download again**; your decisions are not lost.
  The **Create demo project** button on the **Projects** page creates one more Demo Library
  project each time. If a new version of the stand brings updated example code, the card shows **Create project** again,
  and the previous project stays in the list.
- **Feeds load one at a time.** While one archive is being processed, the **Upload** buttons on the other cards are unavailable. Wait
  for the "Done" line and load the next one.
- **After the stand is killed in Task Manager, the next start waits.** The stand prints "A previous app process still holds the data
  folder – waiting for its lock mark to expire…" and continues by itself in less than a minute, connecting to its database. No
  decisions are lost. The normal way to stop it is Ctrl+C in the stand window or closing the window.
- **Earlier model answers keep their language.** Switching the interface language does not translate them. To get an answer in the new
  language, analyze the finding with the model again.

## 10. Feeds

Triage and component research do not need the feeds: the model does not receive them. They add information to the pages people read,
and you can start the lesson without them.

| Feed | What it adds | File |
|---|---|---|
| CWE catalog | the **Weakness class (CWE)** block on SAST cards and the list of classes on the **CWE** page | `cwec_latest.xml.zip`, https://cwe.mitre.org/data/xml/cwec_latest.xml.zip |
| CAPEC catalog | the **Related attack patterns** block on SAST cards | `capec_latest.zip`, https://capec.mitre.org/data/archive/capec_latest.zip |
| FSTEC BDU (Russian threat database) | a record by CVE on SCA cards (name, severity, remediation) and Russian names of CWE classes; the texts are in Russian | `vulxml.zip`, the vulnerability export section at https://bdu.fstec.ru/ |

Load them in this order. A block appears only if the feed has a record for the finding. The application does not download the files by
itself:

1. Download the `.zip` archive and do not unpack it.
2. Open **Feeds**, drop the archive into the frame on the card of that feed and press **Upload**.
3. Wait for the "Done: …" line and load the next one.

If a site does not open, download the archive on another computer or ask your teacher for it. You can load a feed after triage as
well: the information appears on existing cards at once, and you do not need to repeat triage. The feeds are shared by all projects.
The archive size limit is 50 MB, the loading time limit is 30 minutes.

## 11. Where repeated findings are merged

The same problem often gets into the reports several times. The stand shows and merges repeats in three places:

- **When an example is built.** If several rules or analyzers point to the same line of code, the export keeps one finding. The
  **Dropped** line on the example card shows how many findings were left out and why: tests, vendored and built files, same line
  repeated, over the limit.
- **On the SAST card.** "Same line, same category and same code in N more places" is a group that should have one decision and one
  text. The decision is not copied to the other findings of the group: make it on each card. "Same line and
  category, different code" and "Same category nearby" are neighbours: their decision may differ, so check each one.
- **By component version.** The **Components** tab collects vulnerabilities by version, with one decision for the version. An "update"
  decision can be recorded for all its findings at once with the **Apply the decision to findings of this version** button on the
  component card. The SCA card has a block with the same name: there the decision is recorded for the ticked findings, see section 5 for the
  conditions.

The stand has no separate correlation module. In organisations, an ASOC system brings together the results of different analyzers.

## 12. Glossary

- **SAST** – static analysis of source code without running the program.
- **SCA** – software composition analysis: third-party components, their vulnerabilities and licences.
- **Finding** – a place in the code or a component that an analyzer pointed to.
- **False positive** – a finding without a real vulnerability.
- **Triage** – working through findings: confirm, reject, postpone.
- **CWE** – a list of software weakness classes (https://cwe.mitre.org).
- **CVE** – an identifier of a specific known vulnerability.
- **CVSS** – a numeric severity score from 0 to 10.
- **CAPEC** – a catalog of common attack patterns (https://capec.mitre.org).
- **VEX** (Vulnerability Exploitability eXchange) – a machine-readable statement of whether a vulnerability affects a product.
- **Copyleft** – a licence condition under which derived software is distributed on the same terms.
- **ASOC** (Application Security Orchestration and Correlation) – a class of systems that collect the results of all security
  analyzers in one place, remove repeats and keep decisions and defects. AppSec.Hub is one example.
- **Hub export** – an Excel workbook with analysis results in the AppSec.Hub format.
