# Local Triage – training stand · Локальный триаж – учебный стенд

**[English](#english)** · **[Русский](#русский)**

The interface is in English by default; Russian is available in Settings, under Interface language.
Интерфейс по умолчанию на английском; русский включается в «Settings», раздел «Interface language».

# English

## What it is

Security analyzers scan code and flag suspicious places: a possible SQL injection, a password written straight into
the code, an outdated library with a known vulnerability. There are usually hundreds of such findings, and some of them
are false. Someone has to go through each one: look at the code, decide whether the problem is real and record the
decision. This work is called **triage**.

Local Triage is a training stand for learning it. It comes with open training applications that contain deliberate
vulnerabilities – in Java, JavaScript, Python, PHP, Ruby, Go, C#, C and C++ – plus ready-made scan results for them. You
open a finding, read the code and the language model's hint, and make the decision yourself: "False positive" or
"Confirm defect".

What you triage on the stand:

- **SAST** – findings in the source code (injections, cross-site scripting, path traversal, secrets in code and more);
- **SCA** – vulnerabilities in third-party components the application uses (for example, an old library version);
- **component licences** – components whose licence terms have to be taken into account.

The stand runs on your computer and opens in the browser. It installs with one command, no Docker needed.

## Before you start

1. **A computer** with Windows 10 or 11 (64-bit) or Linux. The stand has not been tested on macOS. Windows on ARM
   processors is not supported.
2. **Node.js 20 or newer.** On Linux, see [Linux and Astra Linux](#linux-and-astra-linux).

   On Windows, Node.js installs with one PowerShell command, no need to visit the website:

   ```powershell
   winget install OpenJS.NodeJS.LTS
   ```

   If Windows asks for permission to make changes, answer "Yes". After the installation, close the terminal window and
   open a new one, otherwise the `node` and `npm` commands will not be found. To check: `node -v` should print v20 or
   higher. If you already have an older Node.js, update it with one command too: `winget upgrade OpenJS.NodeJS.LTS`.
   If winget is disabled on the computer, download the LTS installer from https://nodejs.org/ and run it with the
   default settings.

3. **About 2 GB of free disk space and internet access** on the first start: the stand downloads everything it
   needs by itself.

## Installation and first start

1. Open a terminal: PowerShell on Windows (press Start and type "PowerShell"), Terminal on Linux.
2. Type the command and press Enter:

   ```
   npx local-triage
   ```

   If you see the question `Ok to proceed? (y)`, press `y` and Enter.

3. Wait a few minutes. The window shows lines about the installation progress. When everything is ready, the line
   "The stand is running: http://127.0.0.1:8765/" appears and the browser opens the stand. If port 8765 is busy, the
   stand takes the next free one – the number will be different, so open the address from that line. If the browser
   does not open, copy the address into the browser yourself.
4. **Keep the terminal window open while you work.** The stand runs in it. Close the window and the stand stops.
5. When you finish, press Ctrl+C in the terminal window or just close it. All your decisions are saved.

Next time, start the stand with the same `npx local-triage` command: it takes a few seconds.

The stand window and the interface are in English by default; `npx local-triage --lang ru` starts both in Russian. If you
have already saved a language in **Settings**, the interface keeps it.

To find out in advance what would stop the stand on this computer, use `npx local-triage --doctor`: it checks the
system, free space, folder permissions, Python, PostgreSQL and ports, and changes nothing on disk.

## Linux and Astra Linux

The stand has not been tested on Astra Linux. On any Linux, `--doctor` prints the warning "The stand has not been tested
on this OS"; it does not prevent the installation.

You do not need administrator rights. Work as a regular user, without `sudo`: the stand does not run as root.

1. Check the versions: `node -v` and `npx -v`. If Node.js 20 or newer is already installed, go to step 4. According to
   the package lists of 17 December 2026, the main repositories of Astra Linux Special Edition have Node.js 10 (edition
   1.7) and 18 (1.8), which is too old (https://wiki.astralinux.ru/pages/viewpage.action?pageId=3276917).
2. Download Node.js 24 from https://nodejs.org/dist/latest-v24.x/ – the file `node-v24.<…>-linux-x64.tar.gz`
   (`linux-arm64` for an ARM processor). In the folder with the archive, unpack it into your home folder:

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

   Other terminal windows will see Node.js after you log out and log in again. If `node` is still not found then, add
   the same `export` line to `~/.bashrc`.
4. Check the computer with `npx local-triage --doctor --network`, fix the `FAIL` lines and run `npx local-triage`.

Another way to install Node.js in your home folder is NVM (https://github.com/nvm-sh/nvm): after installing it, run
`nvm install 24`. The official Node.js 22 and 24 builds need glibc 2.28 and Linux kernel 4.18 or newer
(https://github.com/nodejs/node/blob/v24.x/BUILDING.md).

The stand sets up Python and PostgreSQL by itself, in your own folders. You do not need to build Python, install
`-dev` packages, edit `pg_hba.conf` or delete `postmaster.pid`.

## First steps on the stand

The usual order is: connect a model, create a project from an example, start triage for the whole project, and work through
the finding cards while the model is busy.

### 1. Connect a language model

The model reads the code of a finding and suggests its verdict. You can also work without a model: you make the
decisions, just without the hint.

Choose one of three options. The presets for Ollama and DeepSeek are on the **Examples** page, in the **Getting
started** block.

- **Ollama – a model on your computer.** Suitable if your graphics card has 16 GB of memory or more. The code stays on
  your computer.
  1. Install Ollama from https://ollama.com.
  2. In a terminal, run `ollama pull gpt-oss:20b` – the model is downloaded once, it takes several gigabytes.
  3. In the stand, click the "Ollama on this computer" preset link, then **Check** and **Save**.
- **Your own server: Strata or another Chat Completions API server on your computer.** The server runs the model on your
  computer and triages code the same way as Ollama.
  1. Start the server and load a model in it.
  2. In the stand, open **Help**, section **Model**, and click the "preset" link in the sentence about the Chat
     Completions API server. **Getting started** does not have this link.
  3. Check the server address (for Strata, `http://127.0.0.1:<port>/v1`), press **Check**, choose the model and press
     **Save**.

  You are responsible for the server running the model itself and not forwarding code elsewhere. Step-by-step setup (in
  Russian): https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/local-chat-server.md
- **DeepSeek – a model on the internet.** Suitable for any computer. You need your own DeepSeek API key
  (https://platform.deepseek.com); requests to the model are paid.
  1. Get a key in your DeepSeek account, set a spending limit there right away and make sure the balance is positive:
     without funds the provider does not serve requests.
  2. In the stand, click the DeepSeek preset link: the address, the model and the **Advanced** section (reasoning,
     limits, search) are already filled in with recommended values, and the fields have hints. If you created a
     DeepSeek profile earlier, open it, expand **Advanced** and press **Fill in recommended DeepSeek values**.
  3. Paste the key into the **Key** field, press **Check**, then **Save**.

  Code goes to DeepSeek only for a project marked "code is not secret". Projects of the training examples get this
  mark right away: the downloadable examples have open code, and Demo Library is made up. You can remove the mark
  in **Project settings**. The data is processed by the provider in China.

The app asks the model to answer in the interface language.

![The Getting started block on the Examples page](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/02-start.png)

![The DeepSeek profile preset](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/03-preset-deepseek.png)

The Ollama and DeepSeek presets make the saved profile the **Profile for examples**: a new project created from a
downloadable example gets it, provided the profile exists and is enabled. For your own server, choose the profile in
the **Profile for examples** field of the same block and press **Save**. Demo Library uses the default profile: a
different profile is chosen on its project page. If the stand is started with `--local-only`, an external profile
(DeepSeek) is not assigned to new projects – they get the default profile; if that one is external too, choose Ollama
or your own server on the project page.

### 2. Choose an example and create a project

The **Examples** page has cards for the training applications: OWASP Juice Shop, OWASP WebGoat, PyGoat, OWASP NodeGoat,
DVWA, OWASP RailsGoat, DVGA, go-test-bench, VulnerableLightApp, OWASP crAPI, Vulnserver (C) and exploit_me (C++). There
is also a small made-up example, Demo Library – a good place to start. Vulnserver and exploit_me have no third-party
components, so they only have SAST findings.

![The Examples page](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/01-examples.png)

1. Demo Library is ready right away. After the first start, the stand downloads the source code of the other examples
   from GitHub by itself. Press **Refresh** to see whether the card says "Downloaded". If it says "Not downloaded",
   press **Download**; if the first download failed, press **Retry**.
2. Press **Create project**. The stand loads the example's findings and opens the project page.

Each example has one project. Once it is created, the card shows **Open project** instead of **Create project**: your
decisions on the findings are kept in it.

### 3. Start triage for the project

On the project page, find the **SAST triage by the model** step, check the model, choose the **Scope** and press **Start
triage**. "Live in Hub" is selected by default and covers the findings that are neither fixed nor closed; "Urgent only"
gives a short list to begin with. Without a model, skip this step.

The **Triage progress** bar at the top shows how far the run has got. An estimate of the time left appears after a few
model answers, and the first ones may not count. If you hide the bar, the run continues: every long task is on the
**Tasks** page in the top bar.

### 4. Work through the findings

You do not have to wait for the run to finish.

1. On the project page, open the **Findings** tab – the list of all project findings; SAST findings in the code are
   under the **Kind** filter set to "SAST" (or the **Unreviewed** selection).
2. Open a finding. The card shows the rule that fired, the vulnerability class (CWE) and the code around the flagged
   line. The classes are described at https://cwe.mitre.org; the card shows the description too if you load the CWE
   feed (section 6 below). **Open in VS Code** opens the file at that line if the VS Code editor is installed.
3. Compare the code with the model verdict. If there is no verdict, work the finding out yourself or, when the project
   has no unfinished run, including a paused one, press **Analyze with the model**.
4. Choose a decision in the bottom panel or in step 5 of the card: **False positive** (with a short reason), **Confirm
   defect** (with a rationale and a recommendation in step 5) or **Postpone**. Then press **Save** or **Next** – choosing
   alone does not save the decision.
5. Component vulnerabilities are on the **SCA** tab; licence findings are in the general findings list, kind
   "SCA, licences".

![The project's findings list](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/05-findings.png)

![A finding card](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/06-card.png)

![Component licence findings](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/07-licenses.png)

### 5. Components and VEX

On **SCA** you decide on findings. If a component version has several, the card has an **Apply the decision to
findings of this version** block, and all of them are ticked in it from the start: the decision is recorded for the
ticked findings. Clear the checkboxes of the findings you want to decide on separately. For the conditions of **Agree
with agent**, see the [student
guide](https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.en.md).

The **Components** tab is for the component version as a whole: build a task, research it with a provider or an external
agent, and decide on the version. An Ollama profile does not run this research; DeepSeek does. You do not need this tab
to decide on SCA findings.

**VEX (CycloneDX)** on the **SCA** tab exports your decisions to a CycloneDX 1.6 file for other programs. The button
is there when the current export has SCA findings. The file is saved to your computer; you pass it on yourself. It was
tested with Dependency-Track 4.14.2, which applies the decisions only to vulnerabilities it has already found itself.
The rationale of a decision in force goes into the file as you wrote it, but without the analyzer's internal numbers
and the links that contain them. Read the file before you share it. For the cases when the file has no rationale, see
the [student
guide](https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.en.md).

### 6. Feeds – optional

Triage and component research work without the feeds: the model does not receive them. They add descriptions to the
cards. If you want them, download the archives and load them on the **Feeds** page, one at a time, without unpacking:

- CWE – https://cwe.mitre.org/data/xml/cwec_latest.xml.zip: descriptions of weakness classes on SAST cards;
- CAPEC – https://capec.mitre.org/data/archive/capec_latest.zip: attack patterns on SAST cards;
- FSTEC BDU, the Russian threat database – the `vulxml.zip` file from https://bdu.fstec.ru/: records by CVE on SCA cards,
  in Russian.

If a site does not open, start without the feeds or take the archive from your teacher. You can load it later, and
existing cards will show the new information.

Detailed help and a glossary are behind the **Help** button in the top bar of the stand. The full student guide:
https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.en.md

## Where the files are

The stand creates two folders:

- **The code folder** – the `local-triage` folder in your home folder: `%USERPROFILE%\local-triage` on Windows,
  `~/local-triage` on Linux. It holds the source code of the examples. You can open this folder in VS Code and change
  the code: the stand does not touch your edits. To get a clean copy of an example, press **Download again** on its
  card – the new copy appears next to the old one, and the old one stays.
- **The service folder** (the stand window calls it "Home folder") – `%LOCALAPPDATA%\local-triage` on Windows,
  `~/.local/share/local-triage` on Linux. It holds the database with your decisions, Python and the logs. Nothing in it
  needs changing.

The `npx local-triage --where` command shows both folders with full paths. If you started the stand with `--home`, add
the same option: `npx local-triage --home "<full path>" --where`. On Windows, a path like `%USERPROFILE%\local-triage`
can be pasted into the File Explorer address bar to open the folder.

## By design

This behaviour may look like a bug, but it is intentional.

- **The model's analysis details are collapsed.** If the finding has a model verdict, step 2 of the card shows the
  verdict, the model's confidence and the summary. Only the **Analysis details** section is collapsed – what the code
  does, why the verdict is what it is, the data path. Expand it once and the stand remembers: it stays open in other
  cards too.
- **"Re-analyze with a model" and "Move to archive" are inside collapsed blocks.** These are rare actions: a repeated
  analysis keeps the model busy for a long time (the "Re-analyze with a model" block on the finding card), and the
  archive removes a project from the list (the **Project settings** block on the project page, which also has
  **Delete project…**). In the project list the same actions are the **Archive** and **Delete…** buttons. Archiving asks
  for confirmation first, and deletion opens a separate confirmation page.
- **The example card opens the finished project and does not create a second one.** Each example has one project, which keeps your decisions. Once the
  project exists, the example card shows **Open project**. For a clean copy of the code, use **Download again** – your
  decisions are not lost. The **Create demo project** button on the **Projects** page creates one more Demo Library
  project each time. If a new version of the stand brings updated example code, the card shows **Create project** again,
  and the previous project stays in the list.
- **Vulnerability feeds load one at a time.** While one archive is being processed, the **Upload** buttons on the other
  cards are unavailable. Wait until it is done and load the next one.
- **GitHub shows hundreds of vulnerability alerts.** They refer to the dependency snapshots of the training examples
  (`examples/catalog/*/inputs/lock`): Juice Shop, WebGoat and the other applications are vulnerable on purpose, and
  students learn to triage SCA findings on these snapshots. The stand itself does not install or run these
  dependencies.
- **After the stand is killed in Task Manager, the next start waits.** The stand prints "A previous app process still
  holds the data folder – waiting for its lock mark to expire…" and continues by itself in less than a minute,
  connecting to its database. No decisions are lost. The normal way to stop it is Ctrl+C in the stand window or
  closing the window.
- **Earlier decisions and model answers keep their language.** Switching the interface language does not translate
  what is already saved. To get a model answer in the new language, analyze the finding with the model again.

## If something goes wrong

- **The `npx` command is not found.** Node.js is not installed, or the terminal was opened before the installation.
  Install Node.js with `winget install OpenJS.NodeJS.LTS`, close the terminal and open it again.
- **The stand is already running in another window.** Repeat the command you started it with. If the stand is
  already running, its address appears in the terminal; if the browser does not open, open that address yourself.
- **An example does not download.** The stand needs direct internet access, without a proxy, to codeload.github.com. Press
  **Retry** on the card.
- **DeepSeek does not respond.** Open its profile (**Settings**, **Model providers**) and press **Save and check
  connection**: the stand shows whether the connection breaks at the server name, the connection, the secure channel
  or the model list. No tokens are spent. HTTP 401 or 403 – check the key and the "Server requires a key" mark, 402 –
  top up the balance, 429 – wait a minute.
- **The stand does not install or start.** Add `--doctor` to the command you start the stand with:
  `npx local-triage --doctor`. Under `WARN` and `FAIL` it says what to do; fix the `FAIL` lines before you start the
  stand. The [student
  guide](https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.en.md) explains
  the lines about a lost database password, missing package files and the database directory. The check does not see
  everything: occasionally the start is refused even without `FAIL` lines. The start message then gives the reason –
  show it to your teacher together with the `--doctor` output.
- **A download stops during installation.** `npx local-triage --doctor --network` also checks the internet addresses the
  stand needs and shows which of them are unreachable. If the error mentions a certificate, check the date and time of
  the computer.
- The logs are in the `logs` folder of the service folder – you can attach them and the `--doctor` output to a question
  to your teacher.

## Command options

Usually no options are needed. They go after the command, for example `npx local-triage --no-open`.

Start the stand with the same command as the first time, with the same options. Add `--where`, `--doctor` or
`--new-database` to that command: then it applies to this stand. Do not repeat `--new-database` and `--reinstall` at the
next start.

| Option | What it does |
|---|---|
| `--no-open` | do not open the browser on start |
| `--port 8800` | open the stand on this port; without it the stand takes the first free port starting from 8765 |
| `--local-only` | forbid models on the internet (DeepSeek): only models on your computer and on the local network work |
| `--lang ru` | the stand window and the interface in Russian (`en` – in English, the default); a language saved in Settings stays in the interface |
| `--where` | show where the stand's folders are |
| `--doctor` | check what would stop the stand on this computer; nothing on disk is changed |
| `--doctor --network` | the same check plus the internet addresses the stand needs |
| `--reinstall` | reinstall the Python environment of this version |
| `--new-database` | start with a clean database; the previous one is kept in the service folder, in `pg\backups` |
| `--home FOLDER` | keep the service files in another folder – this gives a separate stand with its own database; use a new empty folder and repeat the option in every command |
| `--code-dir FOLDER` | a different code folder; set on the first start. While the stand has its database, the folder cannot be changed |
| `--version`, `--help` | version and short help |

## What the stand does not do

- **It does not send decisions to external systems.** In organisations, the results of all analyzers are collected in
  an ASOC system (Application Security Orchestration and Correlation). One such system is AppSec.Hub, and the Local
  Triage application can send decisions to it. The training stand has no such connection: all decisions stay only in
  the database on your computer. The example findings are prepared in the AppSec.Hub export format, which is why the
  program mentions "Hub" and "Transfer to Hub (ASOC)".
- **It does not work through a proxy server.** The stand connects to DeepSeek and to GitHub (example downloads)
  directly. Only the installation can use a proxy: Python and its packages are downloaded through the one set in
  `HTTPS_PROXY`. On Windows, the installer of uv (the program that installs Python) takes the proxy from the Windows
  settings instead. `npx local-triage --doctor --network` shows how each address is reached.
- **On Linux it does not start as root** – start it as a regular user.

## Restore the database from before the update

When a new version of the stand comes out, it may update the database structure. Before that, the stand saves a copy of
the previous database in the `pg\backups\<copy name>` folder of the service folder. Next to it are the file
`<copy name>.json` (the `npm_version` field holds the stand version that worked with this database) and the file
`<copy name>.pg.pw` – the password of this database. To go back to the copy:

1. Find the service folder of this stand: add `--where` to the command you start it with. Close the stand window.
2. In that folder, rename the `pg\data` folder to `pg\data-new` and the `secrets\pg.pw` file to
   `secrets\pg.pw-new`.
3. Rename the copy folder to `pg\data`, and copy its password file `<copy name>.pg.pw` to `secrets\pg.pw`.
4. Start the stand version given in the `npm_version` field: `npx local-triage@<version>` with your usual options. If
   it says `unknown`, you can find the version in the `logs\supervisor-<date>.log` log for the day this database was
   in use, in the line that contains `npm package <version>` (`пакет npm <version>` if the log is in Russian). If the
   previous version cannot be started, the new version updates the database again, and a copy from before the update is
   saved again.

Copies made by the `--new-database` option are named `<time>-replaced-v<version>`: the database and the password are
inside the copy folder (`data` and `pg.pw`), and the version is in the `<copy name>.json` file.

## How to remove the stand

Several stands can live on one computer: `--home` creates a separate one. First make sure you have found the one you
want to remove.

1. Add `--where` to the command you start this stand with: `npx local-triage --where`. The "Home folder" line is its
   service folder.
2. Open the stand and compare: in **Help**, the **Documentation and stand details** block must show the same **Service
   folder**. If the folders differ, this is another stand: do not delete anything.
3. Close the stand window.
4. Python may lie outside the service folder. In the service folder, open the folder with the stand version number and
   look at the `installed.json` file. If it says `"via": "uv"`, the `uv.path` field names the uv program that was
   used. Run that program with `python dir` and then with `cache dir`: it prints the folders with Python and with the
   cache. Delete them only if neither you nor another stand needs uv. With `"via": "pip"` skip this step.
5. Delete the service folder. The database with your decisions and its copies in `pg/backups` are deleted with it.
6. Delete the code folder only if it holds none of your work and no other stand uses it: stands started without
   `--code-dir` share the `local-triage` folder in your home folder.

## For those who want to look at the stand's code

The source code is at https://github.com/pikov-vitaliy/local-triage-for-students. To run the stand from source you
also need Git:

```
git clone https://github.com/pikov-vitaliy/local-triage-for-students.git
cd local-triage-for-students
npm install
npx local-triage
```

The sources of the training examples and their licences are in `examples/catalog/NOTICE.md`.

---

# Русский

Интерфейс стенда по умолчанию на английском. Чтобы включить русский, откройте «Settings», в разделе «Interface
language» выберите «Русский» и нажмите «Save language»: выбор сохраняется в базе стенда. Названия кнопок ниже даны
по-русски – так они выглядят после переключения.

## Что это

Программы проверки безопасности кода (анализаторы) находят в нём подозрительные места: возможную SQL-инъекцию,
пароль, записанный прямо в коде, устаревшую библиотеку с известной уязвимостью. Таких находок обычно сотни, и часть из
них ложные. Человек должен разобрать каждую: посмотреть код, понять, есть ли настоящая проблема, и записать решение.
Этот разбор называется **триажем**.

Учебный стенд «Локальный триаж» – приложение, на котором этому учатся. В нём уже есть открытые учебные приложения с
намеренно оставленными уязвимостями – на Java, JavaScript, Python, PHP, Ruby, Go, C#, C и C++ – и готовые результаты их
проверки. Вы открываете находку, смотрите код, читаете подсказку языковой модели и принимаете решение сами: «Ложное
срабатывание» или «Подтверждаю дефект».

Что разбирается на стенде:

- **SAST** – находки в исходном коде (инъекции, межсайтовый скриптинг, обход пути, секреты в коде и другие);
- **SCA** – уязвимости сторонних компонентов, которые использует приложение (например, старая версия библиотеки);
- **лицензии компонентов** – компоненты, условия лицензии которых нужно учитывать.

Стенд работает на вашем компьютере и открывается в браузере. Ставится одной командой, Docker не нужен.

## Что нужно заранее

1. **Компьютер:** Windows 10 или 11 (64-разрядная) или Linux. На macOS стенд не проверялся. Windows на процессорах ARM
   не поддерживается.
2. **Node.js версии 20 или новее.** На Linux – раздел [Linux и Astra Linux](#linux-и-astra-linux).

   На Windows Node.js ставится одной командой в PowerShell, на сайт заходить не нужно:

   ```powershell
   winget install OpenJS.NodeJS.LTS
   ```

   Если Windows спросит разрешение на изменения, ответьте «Да». После установки закройте окно терминала и откройте
   новое, иначе команды `node` и `npm` не найдутся. Проверка: `node -v` – должно быть v20 или больше. Node.js уже
   стоит, но старый – обновите его так же одной командой: `winget upgrade OpenJS.NodeJS.LTS`. Если winget на
   компьютере отключён, скачайте установщик LTS с https://nodejs.org/ и пройдите его с настройками по умолчанию.

3. **Около 2 ГБ свободного места и интернет** при первом запуске: стенд сам скачает всё, что ему нужно.

## Установка и первый запуск

1. Откройте терминал: на Windows – PowerShell (нажмите «Пуск», наберите «PowerShell»), на Linux – «Терминал».
2. Введите команду и нажмите Enter:

   ```
   npx local-triage
   ```

   Если появится вопрос `Ok to proceed? (y)`, нажмите `y` и Enter.

3. Подождите несколько минут. В окне будут появляться строки о ходе установки. Когда всё будет готово, появится строка
   «The stand is running: http://127.0.0.1:8765/» (с ключом `--lang ru` – «Стенд работает: …») и откроется
   браузер со страницей стенда. Если порт 8765 занят, стенд сам возьмёт следующий свободный – номер будет другим,
   открывайте адрес из этой строки. Если браузер не открылся, скопируйте этот адрес в браузер сами.
4. **Не закрывайте окно терминала, пока работаете.** В нём работает стенд. Закрыли окно – стенд остановился.
5. Закончили работу – нажмите в окне терминала Ctrl+C или просто закройте окно. Все ваши решения сохраняются.

В следующий раз запускайте стенд той же командой `npx local-triage`: запуск займёт несколько секунд.

Окно стенда и интерфейс по умолчанию на английском; `npx local-triage --lang ru` запускает и то и другое на
русском. Если язык уже сохранён в «Настройках», интерфейс останется на нём.

Заранее узнать, что помешает стенду на этом компьютере, можно командой `npx local-triage --doctor`: она проверяет
систему, свободное место, права на папки, Python, PostgreSQL и порты и ничего не меняет на диске.

## Linux и Astra Linux

На Astra Linux стенд не проверялся. На любом Linux `--doctor` покажет предупреждение «На этой ОС стенд не
проверялся»: ставить стенд это не мешает.

Права администратора не нужны. Работайте от обычного пользователя, без `sudo`: от root стенд не запускается.

1. Проверьте версии: `node -v` и `npx -v`. Если Node.js 20 или новее уже стоит, переходите к шагу 4. В основных
   репозиториях Astra Linux Special Edition, по спискам пакетов на 17.12.2026, лежат Node.js 10 (редакция 1.7) и 18
   (1.8) – этого мало (https://wiki.astralinux.ru/pages/viewpage.action?pageId=3276917).
2. Скачайте Node.js 24 с https://nodejs.org/dist/latest-v24.x/ – файл `node-v24.<…>-linux-x64.tar.gz` (для процессора
   ARM – `linux-arm64`). В папке с архивом распакуйте его в домашнюю папку:

   ```
   mkdir -p ~/.local
   tar -xzf node-v24.*-linux-*.tar.gz -C ~/.local
   mv ~/.local/node-v24.*-linux-* ~/.local/node
   ```

3. Добавьте Node.js в PATH и проверьте:

   ```
   echo 'export PATH="$HOME/.local/node/bin:$PATH"' >> ~/.profile
   . ~/.profile
   node -v
   ```

   Другие окна терминала увидят Node.js после выхода из системы и нового входа. Если и тогда команда `node` не
   найдена, допишите ту же строку с `export` в `~/.bashrc`.
4. Проверьте компьютер командой `npx local-triage --doctor --network`, исправьте строки `FAIL` и запустите
   `npx local-triage`.

Второй способ поставить Node.js в домашнюю папку – программа NVM (https://github.com/nvm-sh/nvm): после её установки
выполните `nvm install 24`. Официальным сборкам Node.js 22 и 24 нужны glibc 2.28 и ядро Linux 4.18 или новее
(https://github.com/nodejs/node/blob/v24.x/BUILDING.md).

Python и PostgreSQL стенд готовит сам, в папках пользователя. Собирать Python, ставить пакеты `-dev`, править
`pg_hba.conf` и удалять `postmaster.pid` не нужно.

## Первые шаги в стенде

Обычный порядок такой: подключить модель, создать проект из примера, запустить триаж всего проекта и, пока модель
работает, разбирать карточки находок.

### 1. Подключите языковую модель

Модель читает код находки и предлагает свой вердикт. Без модели тоже можно работать: решения принимаете вы, просто
без подсказки.

Выберите один из трёх вариантов. Заготовки для Ollama и DeepSeek – на странице **«Примеры»**, в блоке **«Начало
работы»**.

- **Ollama – модель на вашем компьютере.** Подходит, если у видеокарты 16 ГБ памяти или больше. Код остаётся на вашем
  компьютере.
  1. Установите Ollama с https://ollama.com.
  2. В терминале выполните `ollama pull gpt-oss:20b` – модель скачивается один раз, это несколько гигабайт.
  3. В стенде нажмите ссылку «заготовка «Ollama на этом компьютере»», затем «Проверить» и «Сохранить».
- **Свой сервер: Strata или другой сервер API чат-завершений на вашем компьютере.** Сервер исполняет модель на вашем
  компьютере и разбирает код так же, как Ollama.
  1. Запустите сервер и загрузите в нём модель.
  2. В стенде откройте «Справка», раздел «Модель», и нажмите ссылку «заготовка» в предложении о сервере API
     чат-завершений. В «Начале работы» этой ссылки нет.
  3. Проверьте адрес сервера (у Strata – `http://127.0.0.1:<порт>/v1`), нажмите «Проверить», выберите модель и нажмите
     «Сохранить».

  За то, что сервер исполняет модель сам и не пересылает код дальше, отвечаете вы. Пошаговая настройка:
  https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/local-chat-server.md
- **DeepSeek – модель в интернете.** Подходит для любого компьютера. Нужен свой ключ API DeepSeek
  (https://platform.deepseek.com), запросы к модели платные.
  1. Получите ключ в кабинете DeepSeek, сразу поставьте там лимит расхода и проверьте, что баланс положительный: без
     средств на счёте провайдер запросы не выполняет.
  2. В стенде нажмите ссылку «заготовка DeepSeek»: адрес, модель и раздел «Дополнительно» (рассуждение, пределы,
     поиск) уже заполнены рекомендуемыми значениями, у полей есть подсказки. Если профиль DeepSeek создан раньше,
     откройте его, раскройте «Дополнительно» и нажмите «Подставить рекомендуемые значения DeepSeek».
  3. Вставьте ключ в поле «Ключ», нажмите «Проверить», затем «Сохранить».

  Код уходит в DeepSeek только у проекта с отметкой «код не секретный». Проекты учебных примеров получают её сразу:
  у скачиваемых примеров код открытый, у Demo Library – выдуманный. Снять отметку можно в «Параметрах
  проекта». Данные обрабатываются провайдером в Китае.

Приложение просит модель отвечать на языке интерфейса.

![Блок «Начало работы» на странице «Примеры»](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/ru/02-start.png)

![Заготовка профиля DeepSeek](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/ru/03-preset-deepseek.png)

Заготовки Ollama и DeepSeek сразу делают сохранённый профиль «Профилем для примеров»: его получает новый проект из
скачиваемого примера, если профиль существует и включён. Для своего сервера выберите профиль в поле **«Профиль для
примеров»** того же блока и нажмите «Сохранить». Demo Library работает с профилем по умолчанию: другой профиль
выбирается на странице её проекта. Если стенд запущен с `--local-only`, внешний профиль (DeepSeek) новым проектам не
назначается – они получают профиль по умолчанию; если и он внешний, выберите на странице проекта Ollama или свой
сервер.

### 2. Выберите пример и создайте проект

На странице «Примеры» – карточки учебных приложений: OWASP Juice Shop, OWASP WebGoat, PyGoat, OWASP NodeGoat, DVWA,
OWASP RailsGoat, DVGA, go-test-bench, VulnerableLightApp, OWASP crAPI, Vulnserver (C) и exploit_me (C++). Есть и
небольшой выдуманный пример Demo Library – с него удобно начать. У Vulnserver и exploit_me нет сторонних компонентов,
поэтому в них только находки SAST.

![Страница «Примеры»](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/ru/01-examples.png)

1. Demo Library готова сразу. Исходный код остальных примеров стенд после первого запуска сам скачивает с GitHub:
   нажимайте «Обновить», пока на карточке не появится «Скачан». Если написано «Не скачан», нажмите «Скачать», если
   первое скачивание не удалось – «Повторить».
2. Нажмите **«Создать проект»**. Стенд загрузит находки примера и откроет страницу проекта.

У каждого примера один проект. Когда он уже создан, на карточке вместо «Создать проект» стоит «Открыть проект»: ваши
решения по находкам хранятся в нём.

### 3. Запустите триаж проекта

На странице проекта найдите шаг **«Триаж SAST моделью»**, проверьте модель, выберите **«Охват»** и нажмите **«Запустить
триаж»**. Сразу отмечен вариант «Живые в Hub» – находки, которые не исправлены и не закрыты; «Только срочные» – короткий
список для начала. Без модели этот шаг пропустите.

Полоса «Ход разбора» вверху показывает, сколько разобрано. Оценка оставшегося времени появляется после нескольких
ответов модели, первые могут не считаться. Если полосу скрыть, прогон продолжится: все долгие задачи собраны на
странице **«Задачи»** в верхней строке.

### 4. Разберите находки

Ждать конца прогона не нужно.

1. На странице проекта откройте вкладку **«Находки»** – общий список находок проекта; находки SAST в коде – фильтр
   «Вид»: «SAST» (или подборка «Непроверенные»).
2. Откройте находку. В карточке – правило, которое сработало, класс уязвимости (CWE) и код вокруг строки срабатывания.
   Классы описаны на https://cwe.mitre.org; если загрузить справочник CWE (раздел 6 ниже), описание появится и в карточке.
   Кнопка **«Открыть в VS Code»** открывает файл на нужной строке, если установлен редактор VS Code.
3. Сравните код с вердиктом модели. Вердикта нет – разберитесь сами или, когда у проекта нет незавершённого прогона, в
   том числе на паузе, нажмите «Разобрать моделью».
4. Выберите решение в нижней панели или в шаге 5 карточки: **«Ложное срабатывание»** (с короткой причиной),
   **«Подтверждаю дефект»** (с обоснованием и рекомендацией в шаге 5) или **«Отложить»**. Затем нажмите «Сохранить» или
   «Дальше»: сам выбор решение не сохраняет.
5. Уязвимости компонентов – на вкладке **«SCA»**, находки о лицензиях – в общем списке находок, вид «SCA, лицензии».

![Список находок проекта](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/ru/05-findings.png)

![Карточка находки](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/ru/06-card.png)

![Находки о лицензиях компонентов](https://raw.githubusercontent.com/pikov-vitaliy/local-triage-for-students/main/docs/images/stand/ru/07-licenses.png)

### 5. Компоненты и VEX

На вкладке «SCA» решают по находкам. Если у версии компонента их несколько, в карточке есть блок **«Применить решение
к находкам этой версии»**, и отмечены в нём сразу все: решение записывается отмеченным находкам. Снимите галочки у
находок, по которым хотите решить отдельно. Условия для «Согласен с агентом» – в [руководстве
студента](https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.md).

Вкладка **«Компоненты»** – о версии компонента целиком: собрать задание, исследовать его провайдером или внешним
агентом, решить по версии. Профиль Ollama такое исследование не исполняет, DeepSeek – исполняет. Чтобы принять решения
по находкам SCA, эта вкладка не обязательна.

**«VEX (CycloneDX)»** на вкладке «SCA» выгружает ваши решения в файл CycloneDX 1.6 для других программ. Кнопка есть,
если в текущей выгрузке есть находки SCA. Файл сохраняется на ваш компьютер, передаёте его вы сами. Он проверен в
Dependency-Track 4.14.2: программа применяет решения только к уязвимостям, которые уже нашла сама. Обоснование
действующего решения идёт в файл, как вы его написали, но без внутренних номеров анализатора и ссылок, в которых они
есть. Прочитайте файл перед передачей. Когда обоснования в файле не будет, сказано в [руководстве
студента](https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.md).

### 6. Справочники – по желанию

Триаж и исследование компонентов работают без справочников: модель их не получает. Они добавляют описания в карточки. Если
они нужны, скачайте архивы и загрузите их на странице **«Справочники»** по одному, не распаковывая:

- CWE – https://cwe.mitre.org/data/xml/cwec_latest.xml.zip: описания классов слабостей в карточках SAST;
- CAPEC – https://capec.mitre.org/data/archive/capec_latest.zip: сценарии атак в карточках SAST;
- БДУ ФСТЭК России – файл `vulxml.zip` с https://bdu.fstec.ru/: записи по CVE в карточках SCA, на русском.

Сайт не открывается – начинайте без справочников или возьмите архив у преподавателя. Загрузить его можно и позже: сведения
появятся в прежних карточках.

Подробная справка и словарь терминов – кнопка **«Справка»** в верхней строке стенда. Полное руководство студента:
https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.md

## Где лежат файлы

Стенд создаёт две папки:

- **Папка кода** – папка `local-triage` в вашей личной папке: `%USERPROFILE%\local-triage` на Windows,
  `~/local-triage` на Linux. Здесь лежит исходный код примеров. Эту папку можно открыть в VS Code и менять код: стенд
  ваши правки не трогает. Чтобы получить чистую копию примера, нажмите на его карточке «Скачать заново» – новая копия
  появится рядом, старая останется.
- **Служебная папка** (в окне стенда на английском – «Home folder») – `%LOCALAPPDATA%\local-triage` на Windows,
  `~/.local/share/local-triage` на Linux. Здесь база с вашими решениями, Python и журналы. Менять в ней ничего не нужно.

Обе папки полными путями покажет команда, которой вы запускаете стенд, с ключом `--where`: `npx local-triage --where`.
На Windows путь вида `%USERPROFILE%\local-triage` можно вставить в адресную строку Проводника – откроется нужная
папка.

## Так задумано

Это поведение может показаться ошибкой, но оно намеренное.

- **Подробности разбора модели свёрнуты.** Если у находки есть вердикт модели, в шаге 2 карточки видны он сам, уверенность модели и итог. Свёрнут только раздел «Подробности разбора» – что делает код, почему такой вердикт, путь данных. Раскройте его один раз, и стенд запомнит: дальше он будет открыт и в других карточках.
- **«Пересмотреть моделью» и «Убрать в архив» спрятаны в свёрнутых блоках.** Это редкие действия: повторный разбор надолго занимает модель (блок «Пересмотреть моделью» в карточке находки), архив убирает проект из списка (блок «Параметры проекта» на странице проекта, там же «Удалить проект…»). В списке проектов те же действия – кнопки «В архив» и «Удалить…». Архив перед действием спрашивает подтверждение, удаление открывает отдельную страницу подтверждения.
- **Карточка примера открывает готовый проект, а второй не создаёт.** У каждого примера один проект: в нём хранятся ваши решения. Когда проект создан, на карточке примера стоит «Открыть проект». Чистая копия кода – кнопка «Скачать заново», решения при этом не пропадают. Кнопка «Создать демо-проект» на странице «Проекты» каждый раз создаёт ещё один проект Demo Library. Если в новой версии стенда обновился код примера, на карточке снова будет «Создать проект», а прежний проект останется в списке.
- **Справочники загружаются по одному.** Пока разбирается один архив, кнопки «Загрузить» в других карточках недоступны. Дождитесь строки «Готово» и загрузите следующий.
- **GitHub показывает сотни предупреждений об уязвимостях.** Они относятся к снимкам зависимостей учебных примеров (`examples/catalog/*/inputs/lock`): Juice Shop, WebGoat и другие приложения уязвимы нарочно, по этим снимкам студенты учатся разбирать находки SCA. Сам стенд эти зависимости не устанавливает и не запускает.
- **После снятия стенда через Диспетчер задач следующий запуск ждёт.** Стенд пишет «A previous app process still holds the data folder – waiting for its lock mark to expire…» (с `--lang ru` – «Прежний процесс приложения ещё держит папку данных – жду, пока его отметка устареет…») и меньше чем через минуту продолжает сам, подключаясь к своей базе. Решения не теряются. Обычная остановка – Ctrl+C в окне стенда или закрыть окно.
- **Прежние решения и ответы модели остаются на своём языке.** Смена языка интерфейса не переводит сохранённое. Чтобы получить ответ модели на новом языке, разберите находку моделью заново.

## Если что-то пошло не так

- **Команда `npx` не найдена.** Node.js не установлен или терминал открыт до установки. Установите Node.js командой
  `winget install OpenJS.NodeJS.LTS`, закройте терминал и откройте его снова.
- **Стенд уже запущен в другом окне.** Повторите команду, которой его запустили. Если стенд уже работает, его
  адрес появится в терминале; браузер не открылся – откройте этот адрес сами.
- **Пример не скачивается.** Стенду нужен прямой доступ в интернет, без прокси, к codeload.github.com. Нажмите на карточке
  «Повторить».
- **DeepSeek не отвечает.** Откройте его профиль («Настройки», «Провайдеры моделей») и нажмите «Сохранить и проверить
  связь»: стенд покажет, где обрыв – на имени сервера, соединении, защищённом канале или списке моделей. Токены на это
  не расходуются. HTTP 401 или 403 – проверьте ключ и отметку «Сервер требует ключ», 402 – пополните баланс, 429 –
  подождите минуту.
- **Стенд не ставится или не запускается.** Добавьте `--doctor` к команде, которой запускаете стенд:
  `npx local-triage --doctor`. Под `WARN` и `FAIL` написано, что сделать; строки `FAIL` исправьте до запуска. Строки о
  потерянном пароле базы, нехватке файлов пакета и каталоге базы объяснены в [руководстве
  студента](https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/docs/stand-student-guide.md).
  Проверка видит не всё: изредка запуск отказывает и без строк `FAIL`. Причину тогда называет сообщение запуска –
  покажите его преподавателю вместе с выводом `--doctor`.
- **Установка останавливается на скачивании.** `npx local-triage --doctor --network` проверит ещё и адреса в интернете,
  которые нужны стенду, и покажет, какие недоступны. Если в ошибке упомянут сертификат, проверьте дату и время
  компьютера.
- Журналы работы лежат в папке `logs` служебной папки – их и вывод `--doctor` можно приложить к вопросу преподавателю.

## Параметры команды

Обычно параметры не нужны. Пишутся после команды, например `npx local-triage --no-open`.

Запускайте стенд той же командой, что и в первый раз, с теми же параметрами. `--where`, `--doctor` и `--new-database`
добавляйте к ней же: тогда команда относится к этому стенду. При следующем запуске `--new-database` и `--reinstall` не
повторяйте.

| Параметр | Что делает |
|---|---|
| `--no-open` | не открывать браузер при запуске |
| `--port 8800` | открыть стенд на заданном порту; без этого ключа стенд сам берёт первый свободный порт, начиная с 8765 |
| `--local-only` | запретить модели в интернете (DeepSeek): работают только модели на вашем компьютере и в локальной сети |
| `--lang ru` | окно стенда и интерфейс по-русски (`en` – по-английски, по умолчанию); язык, сохранённый в «Настройках», у интерфейса остаётся |
| `--where` | показать, где лежат папки стенда |
| `--doctor` | проверить, что помешает стенду на этом компьютере; на диске ничего не меняется |
| `--doctor --network` | та же проверка и адреса в интернете, которые нужны стенду |
| `--reinstall` | заново поставить окружение Python этой версии |
| `--new-database` | начать с чистой базы; прежняя база сохраняется в служебной папке, в `pg\backups` |
| `--home ПАПКА` | держать служебные файлы в другой папке – получится отдельный стенд со своей базой; указывайте новую пустую папку и повторяйте ключ в каждой команде |
| `--code-dir ПАПКА` | другая папка кода; задаётся при первом запуске. Пока у стенда есть база, сменить папку нельзя |
| `--version`, `--help` | версия и краткая справка |

## Что стенд не умеет

- **Не передаёт решения во внешние системы.** В организациях результаты всех анализаторов собирают в системе класса
  ASOC (Application Security Orchestration and Correlation – оркестрация и корреляция результатов анализа
  защищённости). Одна из таких систем – AppSec.Hub, и приложение «Локальный триаж» умеет отправлять в неё решения. На
  учебном стенде этой связи нет: все решения остаются только в базе на вашем компьютере. Находки примеров подготовлены
  в формате выгрузки AppSec.Hub, поэтому в программе встречаются слова «Hub» и «Перенос в Hub (ASOC)».
- **Не работает через прокси-сервер.** К DeepSeek и к GitHub (скачивание примеров) стенд подключается напрямую. Прокси
  годится только для установки: Python и его пакеты скачиваются через тот, что задан в `HTTPS_PROXY`. На Windows
  установщик uv (программы, которая ставит Python) берёт прокси не оттуда, а из параметров Windows. Каким путём доступен
  каждый адрес, показывает `npx local-triage --doctor --network`.
- **На Linux не запускается от пользователя root** – запускайте от обычного пользователя.

## Вернуть базу до обновления

Когда выходит новая версия стенда, она может обновить устройство базы. Перед этим стенд сохраняет копию прежней базы
в папке `pg\backups\<имя копии>` служебной папки. Рядом лежат файл `<имя копии>.json` (в поле `npm_version` – версия
стенда, которая работала с этой базой) и файл `<имя копии>.pg.pw` – пароль этой базы. Чтобы вернуться к копии:

1. Узнайте служебную папку этого стенда: добавьте `--where` к команде, которой его запускаете. Закройте окно стенда.
2. В этой папке переименуйте папку `pg\data` в `pg\data-new` и файл `secrets\pg.pw` в `secrets\pg.pw-new`.
3. Переименуйте папку копии в `pg\data`, а её файл пароля `<имя копии>.pg.pw` скопируйте в `secrets\pg.pw`.
4. Запустите ту версию стенда, что указана в поле `npm_version`: `npx local-triage@<версия>` с теми же параметрами,
   что обычно. Если там `unknown`, версию можно найти в журнале `logs\supervisor-<дата>.log` за день, когда работала
   эта база, в строке с `npm package <версия>` (в журнале на русском – `пакет npm <версия>`). Если запустить
   прежнюю версию нельзя, новая версия снова обновит базу, а копия до обновления опять сохранится.

Копии, которые делает параметр `--new-database`, называются `<время>-replaced-v<версия>`: база и пароль лежат внутри
папки копии (`data` и `pg.pw`), версия – в файле `<имя копии>.json`.

## Как удалить стенд

На одном компьютере может быть несколько стендов: `--home` создаёт отдельный. Сначала убедитесь, что нашли тот,
который хотите удалить.

1. Добавьте `--where` к команде, которой запускаете этот стенд: `npx local-triage --where`. Строка «Home folder» (с
   `--lang ru` – «Служебная папка») – его служебная папка.
2. Откройте стенд и сверьте: в «Справке», в блоке «Документация и сведения о стенде», должна стоять та же «Служебная
   папка». Папки разные – это другой стенд: ничего не удаляйте.
3. Закройте окно стенда.
4. Python может лежать вне служебной папки. Откройте в служебной папке папку с номером версии стенда и посмотрите файл
   `installed.json`. Если там `"via": "uv"`, поле `uv.path` называет программу uv, которой стенд пользовался.
   Запустите её с параметрами `python dir`, затем `cache dir`: она покажет папки с Python и с кэшем. Удаляйте их,
   только если uv не нужен ни вам, ни другому стенду. При `"via": "pip"` этот шаг пропустите.
5. Удалите служебную папку. Вместе с ней удалятся база с вашими решениями и её копии в `pg/backups`.
6. Папку кода удаляйте, только если в ней нет вашей работы и ею не пользуется другой стенд: у стендов, запущенных без
   `--code-dir`, папка `local-triage` в личной папке общая.

## Для тех, кто хочет посмотреть код стенда

Исходный код – https://github.com/pikov-vitaliy/local-triage-for-students. Чтобы запустить стенд из исходников, нужен
ещё Git:

```
git clone https://github.com/pikov-vitaliy/local-triage-for-students.git
cd local-triage-for-students
npm install
npx local-triage
```

Источники учебных примеров и их лицензии – в файле `examples/catalog/NOTICE.md`.
