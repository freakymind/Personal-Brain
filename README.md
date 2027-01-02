# Family Brain 2.4

Private notes for each person in a home, kept on your own computer or NAS. Each person has a separate brain with its own password. AI apps can read only what that person allows.

![A note in Family Brain, with folders on the left](docs/screenshots/note.webp)

**[See the visual tour](https://freakymind.github.io/Personal-Brain/docs/)**

- **Notes:** folders, tags, links between notes, search, a map, older versions and a bin
- **Import:** PDF (including scans and password-protected files), Word, Excel, PowerPoint, JPG and PNG photos, CSV, Markdown and text
- **Organise:** Claude, or another connected AI app, turns your documents into short linked notes for you to approve
- **Finance:** your bank and card statements become charts of spending, income, categories and balances
- **Health:** your test reports, prescriptions and appointments become trends against the range printed on each report
- **Sub-brains:** up to three separate brains inside each brain, for example for a business or a parent's care
- **Connect AI:** Claude Desktop and other apps that support MCP, plus a REST API
- **Web links:** an optional private link for each brain, for Claude, ChatGPT and Gemini. Connect once, with nothing to copy into chats
- **You decide:** choose the folders or notes each app sees, approve its changes, or pause it
- **Copy notes as text:** for apps that cannot connect, at the bottom of **Connect AI**

It needs Node.js 20 or later and nothing else.

> This is a home project. It has not had an independent security review. Do not keep passwords, full account or card numbers, ID numbers or confidential work documents in it.

**Contents:** [Screens](#screens) | [Architecture](#architecture) | [Install on one computer](#install-on-one-computer) | [Install on a Synology NAS](#install-on-a-synology-nas) | [Import and organise](#import-and-organise) | [Finance and health](#finance-and-health) | [Sub-brains](#sub-brains) | [Connect an AI app](#connect-an-ai-app) | [Back up](#back-up) | [Security](#security) | [Settings](#settings) | [Test](#test)

## Screens

| Choose what each app sees | Approve what it wants to change |
|---|---|
| ![Connect AI page listing two connected apps and their limits](docs/screenshots/connect-ai.webp) | ![Review page with a suggested change waiting](docs/screenshots/review.webp) |

| Each brain has its own password | See how notes link together |
|---|---|
| ![Sign-in page with three brains](docs/screenshots/sign-in.webp) | ![Map of linked notes](docs/screenshots/map.webp) |

| Where the money goes | How test results change |
|---|---|
| ![Finance page with charts of income, spending and categories](docs/screenshots/finance.webp) | ![Health page with a trend for each test result](docs/screenshots/health.webp) |

| Turn documents into linked notes | On a phone, in dark mode |
|---|---|
| ![Organise page with two documents waiting](docs/screenshots/organise.webp) | <img src="docs/screenshots/phone.webp" width="260" alt="Family Brain on a phone"> |

The people and notes in these pictures are made up.

## Architecture

Family Brain is one Node.js program with no npm packages. `brain.js` serves the web page, the REST API and MCP, and stores each note as an encrypted file. There is no database and no cloud service.

```mermaid
flowchart LR
  subgraph home["At home"]
    browser["Browser<br/>phone, tablet, PC"]
    desktop["Claude Desktop, LM Studio"]
    relay["brain.js mcp<br/>on the PC"]
    script["Scripts"]
  end
  subgraph net["Internet, optional"]
    cloud["Claude on web and phone"]
    funnel["Tailscale Funnel<br/>HTTPS"]
  end
  subgraph app["brain.js on your computer or NAS, port 7777"]
    gate{"Address check"}
    ui["Web page<br/>password and session"]
    api["REST API<br/>/api"]
    mcp["MCP<br/>/mcp"]
    oauth["Sign-in for web links<br/>OAuth with PKCE"]
    rules["Access rules<br/>scope, mode, pause"]
    crypt["AES-256-GCM"]
  end
  files[("data folder<br/>encrypted files")]

  browser --> gate
  desktop -- stdio --> relay --> gate
  script --> gate
  cloud --> funnel --> gate
  gate --> ui --> api
  gate --> mcp
  gate --> oauth --> mcp
  api --> rules
  mcp --> rules
  rules --> crypt --> files
```

If the brain and Claude Desktop are on the same computer, `brain.js mcp` opens the data folder directly instead of going through port 7777.

### Parts

| File | What it does |
|---|---|
| `brain.js` | The whole server: encryption, notes, access rules, approvals, MCP, OAuth sign-in, REST API and command line |
| `ui.html` | The whole web page. It also reads imported files in the browser, so only their text reaches the brain |
| `dashboards.js` | The Finance and Health pages and their charts, drawn without a chart library |
| `vendor/pdfjs` | Mozilla's PDF.js, used by the page to read PDFs |
| `vendor/ocr` | Tesseract.js, used by the page to read English text in scans and photos |
| `start.sh`, `Start-Brain.bat` | Start it for one computer |
| `start-nas.sh` | Starts it for the home network, locked to its own folder by Node's permission flag |
| `test/test.js` | Tests that run the real server against a throwaway data folder |
| `docs/` | The visual tour and its pictures |

### Who can reach what

Every request is sorted by the address it used before anything else happens.

| Came from | Can reach |
|---|---|
| This computer | Everything, with a password or key |
| Home network (only if `BRAIN_HOST` allows it) | Everything, with a password or key |
| The public address, or anything forwarded to it by a tunnel | Web links only: `/b/<random link>/mcp` and its sign-in. Never the page or the REST API |
| Any other address | Refused |

### How the keys fit together

Each brain has one random 256-bit key that encrypts its notes. The key is never stored as it is. The disk holds separately locked copies of it, one for each way in.

```mermaid
flowchart TD
  pw["Password"] -- scrypt --> box1["Locked copy 1"]
  rec["Recovery key"] -- HKDF --> box2["Locked copy 2"]
  tok["Connection key, one per AI app"] -- HKDF --> box3["Locked copy 3 onwards"]
  box1 --> key(("Brain key"))
  box2 --> key
  box3 --> key
  key --> notes["Notes and older versions"]
  key --> pend["Suggestions"]
  key --> acl["What each app may see and change"]
```

- Changing the password re-locks one copy. Notes are not rewritten, and connected apps keep working.
- Disconnecting an app deletes its locked copy, so its key opens nothing.
- Each encrypted item is tied to its brain and its id, so files cannot be swapped around unnoticed.
- A sub-brain has its own random key. That key is stored only inside its owner's brain, locked with the owner's brain key. So the owner's password opens both, while an app connected to one cannot open the other.

### What happens when an AI app suggests a change

```mermaid
sequenceDiagram
  participant P as You
  participant A as AI app
  participant B as Family Brain
  A->>B: brain_overview, search, fetch
  B-->>A: Only notes in its scope
  A->>P: Shall I update your brain with this?
  P->>A: Yes
  A->>B: save_note
  B->>B: Hold it, encrypted, in pending
  B-->>A: Waiting for approval
  P->>B: Open Review, edit if needed, approve
  B->>B: Save, and keep the old text in Older versions
```

If the note changed in the meantime, the approval is refused and you are asked to look again.

### How documents become notes

```mermaid
flowchart LR
  file["PDF, scan, photo, Word,<br/>Excel, PowerPoint"] --> read["Your browser reads it<br/>and hides common ID numbers"]
  read -- text only --> doc["Saved with the tag<br/>imported"]
  doc --> wait["Waiting on Organise"]
  wait --> ai["Your AI app reads it<br/>and suggests linked notes"]
  ai --> rev["You approve on Review"]
  rev --> done["A note links to the document,<br/>so it leaves the list"]
```

Files are read in the browser, with nothing sent to an outside service. The AI step is separate: whatever the AI app reads goes to its provider.

### MCP tools

| Tool | What it does | Needs |
|---|---|---|
| `brain_overview` | Profile, folders, recent notes, notes due for review and documents waiting to be organised | Any key |
| `search` | Finds notes by keyword | Any key |
| `fetch` | Reads one note, in parts of 40,000 characters if it is long | Any key |
| `save_note` | Creates, adds to or replaces a note, or suggests it | Suggest or save |
| `mark_reviewed` | Marks a note as still right | Save |
| `finance_summary`, `health_summary` | Exact totals and trends from every document it may see | Any key |
| `update_finance`, `update_health` | Lists documents that have not been read yet, with the rules for reading them | Suggest or save |
| `save_finance`, `save_health` | Sends the rows read from one document | Suggest or save |

### REST API

Send `Authorization: Bearer <key>`. The running app describes the main calls at `/openapi.json`.

| Call | What it does |
|---|---|
| `GET /api/context?q=` | Notes about a question, ready to paste into a prompt |
| `GET /api/search?q=` | Search |
| `GET /api/summary/finance`, `GET /api/summary/health` | Totals and trends, within the key's scope |
| `GET /api/notes`, `GET /api/notes/{id}` | List and read |
| `POST /api/notes`, `PUT /api/notes/{id}`, `DELETE /api/notes/{id}` | Create, change, move to bin. Save keys only |

The "yes in the chat" step exists only in MCP. A **save** key used through the REST API writes straight away, within its scope.

### Data folder

```text
data/
  people.json          names (not encrypted)
  settings.json        public address, if set
  clients.json         AI apps that have used a web link
  alex/
    vault.json         locked copies of the brain key, app names and dates
    notes/<id>.enc     one encrypted file per note, with up to 10 older versions
    records/<id>.enc   numbers read from one statement or medical document
    pending/<id>.enc   suggestions waiting for approval
  alex--1a2b3c4d/      a sub-brain of alex, laid out the same way
```

`.gitignore` leaves out `data/` and `log/`, so your notes do not end up in Git.

### Limits by design

- Search opens and reads every note each time. That keeps no readable index on disk, and suits a home-sized brain rather than a very large one.
- It is one program with one live copy of the data. Two copies do not sync.
- Signed-in sessions live in memory and end after 15 minutes without use, or when the app restarts.
- Up to 12 brains, 3 open sub-brains in each, 50 connected apps for each brain, and 200 waiting suggestions.

## Install on one computer

1. Install Node.js (LTS) from https://nodejs.org.
2. On GitHub choose **Code > Download ZIP**, then unzip it somewhere permanent.
3. **Windows:** double-click `Start-Brain.bat`. **Mac or Linux:** run `sh start.sh`.
4. In the page that opens, add your name, set a password and save the recovery key.

Only this computer can open it. Keep the window open while you use it.

## Install on a Synology NAS

Everyone on your home Wi-Fi can then open their own brain. Tested on a DS124 with DSM 7.2.

1. In **Package Center**, install **Node.js v20** (or v22).
2. In **Control Panel > Shared Folder**, create a folder called `FamilyBrain`. Give access only to your administrator account.
3. In **File Station**, upload the contents of this folder into it, including the `vendor` folder.
4. In **Control Panel > Task Scheduler**, choose **Create > Triggered Task > User-defined script**. Set the event to **Boot-up** and the user to your own account, not root. Use this script, changing `volume1` if your folder is on another volume:

   `sh /volume1/FamilyBrain/start-nas.sh`

5. Select the task and choose **Run**. Choosing **Run** again later restarts the app.
6. On any device at home, open `http://YOUR-NAS-ADDRESS:7777`. Add your name and set a password straight away. Until then, anyone on your Wi-Fi could.
7. Add the other people under **More**. Ask each of them to set a password the same day.

`start-nas.sh` locks the app to its own folder, so it cannot read, change or delete anything else on the NAS. Other NAS makes and home servers should work the same way if they have Node.js 20 or later, but have not been tested.

## Import and organise

Import reads files in your browser and keeps only their text, so keep your originals. Scans and photos are read with English text recognition, so check names, dates and numbers. It can hide common UK bank, card, NHS, National Insurance and ID numbers, but it will not catch every one. Older .doc, .xls and iPhone HEIC files must be saved in a newer format first.

Family Brain has no AI of its own. To turn documents into knowledge, connect Claude, choose **Organise**, and copy the request into a Claude chat. A document leaves the Organise list when a note links to it.

## Finance and health

Every brain has a **Finance** and a **Health** page. Both work the same way:

1. Choose **Add statements** or **Add documents**. Finance takes bank, card, savings and loan statements, for one month or several. Health takes test reports, prescriptions, letters and screenshots of appointments.
2. Say **"Update finance"** or **"Update health"** to any connected AI app. It reads each new document and sends back the numbers.
3. Check them on **Review**, correct anything that is wrong, and approve. Only approved numbers count.

With an app that is allowed to save after your yes in the chat, step 3 is skipped.

**How the finance numbers are kept right**

- The AI only copies out the lines. Family Brain does the adding up, so totals cover every statement.
- Opening balance plus transactions must equal the closing balance. If not, the AI is told to look again, and you see how much it is out by.
- Overlapping statements are fine. A line on two statements of the same account is counted once, as long as the bank and account have the same names on both.
- Money moved between your own accounts, such as paying a card bill, is left out of spending and income.
- A month that your statements do not fully cover is marked with *, and missing months are listed.
- Choose a bank at the top to see its balance, spending, accounts and missing statements on their own. Two accounts with the same name at different banks stay apart.
- Change a category with **Correct**, and the AI is shown your choice next time.
- Currencies are never mixed or converted.

**How the health trends work**

- The normal range is the one printed on your report. Family Brain and the AI never supply one.
- **Improved** counts results that are nearer to the printed range than your first reading was.
- Each trend compares your last two readings with the latest printed range, such as "back in range" or "further from range". The same test in two different units is kept as two measurements.
- **What to do next** lists results outside their printed range, results in range but close to a limit, tests not measured for a year, medicines about to run out, and visits with no outcome written down. Each one opens the document it comes from. **Copy questions for the doctor** turns the list into questions.
- **Health analysis** covers every document. It groups results by area, compares results before and after each medicine, and shows results that rose and fell together over at least five reports. None of this shows that one thing caused another.
- The short line about what a test measures is general knowledge built into the app. It is not used to judge a result.
- It shows what your documents say. It is not medical advice.

Check scans and photos with care, because a misread digit looks like a real result.

**Keep it at home with a local model.** On the computer that holds the brain, set `BRAIN_TOKEN` to a key that may suggest changes and `OLLAMA_MODEL` to your model, then run `node brain.js update finance` or `node brain.js update health`. The results always wait on Review. Small models make more mistakes, so look at whether each statement adds up.

If an AI app was connected before version 2.3, it may not see the new tools until you reconnect it or refresh its tools. Plans that only allow reading can answer questions from these pages but cannot process new documents.

## Sub-brains

Each brain can hold up to three sub-brains, for parts of your life you want to keep apart. Add one under **More > Sub-brains**, then switch with the menu at the top left.

- A sub-brain is a full brain: it has its own notes, folders, search, map, Finance, Health, Review and bin.
- It opens with your own password. It does not appear on the sign-in page, and other people in the home cannot see it.
- Nothing is shared between your main brain and its sub-brains. Search, totals and links stay inside the one you are in.
- AI apps connect to one brain at a time. An app connected to your main brain cannot see a sub-brain. To connect one, switch to it first, then choose **Connect AI**.
- **Close** cuts off its connected apps and makes room for another. Nothing is deleted, and **Reopen** brings back the notes and the connections.

Notes cannot yet be moved from one brain to another.

## Connect an AI app

Open your brain, choose **Connect AI**, and make one key for each app. You choose:

| Choice | Options |
|---|---|
| What it can see | Chosen folders and notes, or the whole brain. A ticked folder includes notes added to it later |
| What it can change | Suggest changes for you to approve, nothing, or save after you say yes in the chat |

You can change, pause or disconnect a key at any time. The page then shows the exact steps and settings for Claude Desktop. If the brain runs on a NAS, Claude Desktop also needs Node.js and a copy of `brain.js` on the PC. The page has a download link.

Suggested changes wait on the **Review** page. "Save after I say yes in the chat" relies on the AI following its instructions, so choose approval if you want certainty.

### Claude on the web and phone

Claude's website connects from its own servers, so the brain needs a public HTTPS address on port 443. The phone app uses the connectors you add on the website. One free way to get an address, without opening your router, is Tailscale Funnel. These steps are not yet tested on every NAS.

1. Install **Tailscale** from Package Center, open it and sign in. You need a Tailscale account.
2. In **Task Scheduler**, create a triggered task with the user **root** and **Enabled** unticked, then run it once: `/var/packages/Tailscale/target/bin/tailscale funnel --bg 7777 > /volume1/FamilyBrain/log/funnel.log 2>&1`
3. Open `log/funnel.log`. The first time it holds a link where you approve Funnel. Approve it, then run the task again. The log then shows your `https://...ts.net` address.
4. In Family Brain, choose **More**, paste the address under **Public address for web links** and save it.
5. Each person opens **Connect AI** and copies their own link into https://claude.ai/customize/connectors.

What the internet can reach:

- Only the web links, and only for connecting an AI app. The page with your notes never opens from the internet.
- Each link has a long random part and still needs that brain's password. Five wrong passwords block internet sign-in to that brain for five minutes, without blocking you at home.
- To switch it all off, clear the address under **More**, and run `tailscale funnel reset` on the NAS.

Never forward port 7777 on your router. The home address is not encrypted, so use it only on a Wi-Fi network you trust.

### ChatGPT

ChatGPT uses the same private web link as Claude on the web. OpenAI changes these screens often. These steps follow [its help page](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) as of December 2026, and have not been tried with a live ChatGPT account.

**What you need**

- A plan that allows custom MCP servers. OpenAI's [pricing page](https://chatgpt.com/pricing) lists developer mode for Plus and Pro, while its help page names only Pro (reading only), Business and Enterprise/Edu (reading and writing). On Plus, check whether you have the option in step 3, and whether it may save. In a Business workspace, only an admin or owner can add it.
- A computer. ChatGPT supports this on its website, not in the phone app.
- The public address from [Claude on the web and phone](#claude-on-the-web-and-phone), steps 1 to 4. The computer or NAS that runs the brain must be on.

**Add it**

1. In Family Brain, open **Connect AI**, choose **ChatGPT**, then **Copy link**. It looks like `https://YOUR-ADDRESS.ts.net/b/alex-.../mcp`.
2. Open https://chatgpt.com/plugins.
3. Select **+**, then **Add custom MCP server**. If it is missing, your plan or workspace does not offer it.
4. Type a name, such as `My brain`. Under **Connection**, paste the link as the server URL.
5. For authentication, choose **OAuth**. If it asks for a client ID or secret, leave them empty, because Family Brain registers ChatGPT by itself.
6. Tick **I understand and want to continue**, then select **Create as a plugin** and install it.
7. The Family Brain sign-in page opens. Check that it names your brain and says you return to `chatgpt.com`. Type your brain password.
8. Choose what ChatGPT can see and change, then choose **Connect**. On Pro, choose **Nothing** under what it can change.
9. If you kept **Nothing until I choose it**, go back to **Connect AI** in Family Brain, choose **Change** next to ChatGPT, tick its folders and save. Until you do, ChatGPT finds no notes.

**Use it**

Start a new chat, type `@`, pick `My brain`, and ask something like "What am I working on at the moment?" Pick it again with `@` in later messages that need your notes.

**If it does not work**

| What you see | What to do |
|---|---|
| ChatGPT cannot reach the server | Check that the link ends in `/mcp`, the NAS is on and Tailscale Funnel is running. Do not use the `http://` home address |
| "Too many wrong attempts" | Wait five minutes, then try again |
| It connects but finds nothing | Do step 9 |
| It cannot save | Your plan may only allow reading, or the access is set to **Nothing** |
| It worked before, and now asks you to sign in | Someone chose **Make a new link** or **Disconnect**. Add it again |

If your plan has no custom MCP option, choose **Copy notes as text** at the bottom of **Connect AI**, tick your notes and paste the text into a chat. That works on every plan, including the phone app.

### Gemini

The Gemini app can use the same private web link. These steps follow [Google's help page](https://support.google.com/gemini/answer/17209137) as of December 2026, and have not been tried with a live Gemini account.

**What you need**

- A personal Google account, not a work or school one. Google lists custom apps for people aged 18 or over in the US, in English, with History turned on. Some people elsewhere report having the option, so check step 2.
- The public address from [Claude on the web and phone](#claude-on-the-web-and-phone), steps 1 to 4.
- Family Brain 2.5.0 or later. Earlier versions refuse Google's return address.

**Add it**

1. In Family Brain, open **Connect AI**, choose **Gemini**, then **Copy link**.
2. On a computer, open https://gemini.google.com, then **Settings > Connected Apps**. It may be inside **Personal Intelligence**. Under **Custom apps**, choose **Add a custom app**.
3. Paste the link and choose **Next**. Leave **Advanced features** alone, because Family Brain registers Gemini by itself.
4. On the Family Brain sign-in page, type your brain password and choose what Gemini can see and change.
5. Back in **Connect AI**, choose **Change** next to Gemini and tick what it may read, unless you gave it the whole brain.

Type `@` in Gemini and pick your brain. It then works in the Gemini phone app too. Gemini asks you to confirm before it saves anything.

**If Gemini has no Custom apps**, use [Google Antigravity](https://antigravity.google), Google's desktop app, instead. Make a key under **Connect AI > Add an app on a computer**, and put the settings it shows in `~/.gemini/config/mcp_config.json`.

Microsoft Copilot is not supported.

### Local models

Ollama, on the computer that holds the brain: `node brain.js ask "question"`, with `BRAIN_TOKEN` set to a key and `OLLAMA_MODEL` to the model name. It can also [read statements and medical documents](#finance-and-health). LM Studio and other MCP apps use the same settings as Claude Desktop.

## Back up

Stop the app and copy the `data` folder. The notes in it stay encrypted. Use one live copy, because two copies edited separately are not merged.

To export readable Markdown for Obsidian, set `BRAIN_TOKEN` to a key and run `node brain.js export NEW-FOLDER`. Exported files are not encrypted.

## Update from version 1

1. Copy the `data` folder somewhere safe.
2. Replace every program file, and leave `data` alone.
3. Restart the app.

Passwords, notes and existing keys keep working. Old keys keep the access they had, which is the whole brain. Limit them under **Connect AI > Change**.

## Security

- Notes, folder names, suggestions and access choices are encrypted with AES-256-GCM. Each brain has its own key, protected by its password (scrypt).
- People's names, app names, dates, the number of notes and the number of sub-brains are not encrypted. The names of sub-brains are.
- If someone loses both the password and the recovery key, nobody can recover the notes.
- A connection key works without the password, within the limits you set. Claude Desktop keeps it in its settings file. Disconnect it if a device is lost.
- Whatever an AI app reads is sent to that app's provider, unless the model runs on your own computer. Pausing or disconnecting does not remove what it has already read.
- Whoever controls the device could change this program. Run it only on devices you trust.

## Settings

Environment variables: `BRAIN_HOST` (default 127.0.0.1, this device only), `BRAIN_PORT` (7777), `BRAIN_DATA`, `BRAIN_PUBLIC_URL` (instead of the address under More), and `BRAIN_PEOPLE` (a fixed, comma-separated list of names instead of the ones added on the page).

## Test

`node test/test.js`

## Licence

Apache 2.0, see `LICENSE`. PDF reading uses Mozilla's PDF.js 4.10.38 (Apache 2.0) in `vendor/pdfjs`. Text recognition uses Tesseract.js 5.1.1 (Apache 2.0) and its English data (MIT package) in `vendor/ocr`.
