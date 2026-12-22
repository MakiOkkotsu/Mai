<div align="center">
  <img src="static/katana.webp" alt="MAI katana emblem" width="160">
  <h1>MAI</h1>
  <p><strong>Local NIST NVD vulnerability scanner for Windows</strong></p>
  <p>Research your software stack, review CVEs, and keep a personal vulnerability watchlist.</p>
  <p>Follow a live feed of the newest AI CVEs in LLMs, agents and MCP servers, with EPSS scores.</p>
</div>

## <img src="static/katana.webp" alt="" width="24" align="top"> About MAI

I built MAI because I wanted to check my projects for known vulnerabilities
without handing my whole dependency file to another website. Your scans stay on
your computer, encrypted. To look things up, MAI only sends out what it's
searching for, like a package name and version.

I also use it to keep an eye on AI vulnerabilities. The Latest AI CVEs feed is
how I follow what's being found in LLMs, agents and MCP servers, and learn from
each one. It's also a starting point for my next project, which looks at how AI
can be used to exploit software, so defenders know what to expect.

The code has short comments throughout, so it's easy to learn from or change.

MAI isn't affiliated with or endorsed by NIST. CVE data can be incomplete or
change, so check anything important against the original advisory. Please only
scan software you own or are allowed to assess.

## Theme Inspiration

The look comes from Maki and Mai Zen'in, two of my favorite anime characters.
The katana is Maki's. The six bars in the top bar are Mai's revolver: they empty
as you use up your NIST requests and reload over 30 seconds. Turn on Grade Labels
in Settings and findings get ranked like sorcerers, from Special Grade down to
Grade 3.

The reed at the end of the top bar is the one Mai gives Maki. It comes from the
Japanese saying *ashi wo fukumu*, "holding a reed in one's mouth", about
migrating geese that carry a reed for the journey. It's translated as "Perfect
Preparation", the title of that arc, and stands for Mai's sacrifice to free Maki
from the limits they shared as twins. It's a heartbreaking but powerful moment.

## What it does

- Scans packages you type in, or a dependency file you upload (up to 5 MB).
- Shows CVSS scores, weakness types and CISA's known-exploited flag, in the same
  severity colours as nvd.nist.gov.
- Shows a feed of recent AI-related CVEs (LLMs, MCP, inference servers), with
  EPSS scores for how likely each one is to be exploited.
- Keeps a watchlist of the CVEs you save, where you can add notes.
- Saves your scan history, shows what's new since you last scanned a project, and
  exports CSV or Markdown.
- Looks up any single CVE by its ID from the box in the top bar.
- Works offline with results it has already saved.
- Comes with several themes, including two colorblind-friendly ones that change
  the severity colours too.

Files it can read:

| Language | Files |
| --- | --- |
| Python | `requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock` |
| JavaScript | `package.json`, `package-lock.json`, `npm-shrinkwrap.json` |
| PHP | `composer.json`, `composer.lock` |
| Ruby | `Gemfile`, `Gemfile.lock`, `gems.rb`, `gems.locked` |
| Rust | `Cargo.toml`, `Cargo.lock` |
| Go | `go.mod` |
| Java | `pom.xml`, `build.gradle`, `build.gradle.kts` |
| .NET | `.csproj`, `.fsproj`, `.vbproj`, `packages.config`, `Directory.Packages.props` |

## Getting it

MAI runs from its source code on the `main` branch. You'll need 64-bit Windows 10
or 11, [Python](https://www.python.org/downloads/windows/) (I use 3.15) and
[Git](https://git-scm.com/download/win). Then open PowerShell and run:

```powershell
git clone https://github.com/MakiOkkotsu/Mai.git
cd Mai
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python desktop.py
```

Next time, open PowerShell in the `Mai` folder and run
`.venv\Scripts\python desktop.py`. To update, run `git pull`, then
`.venv\Scripts\python -m pip install -r requirements.txt`.

The [installation guide](INSTALL.md) also covers a desktop shortcut, uninstalling
and troubleshooting.

MAI uses Microsoft Edge WebView2, which most Windows 10 and 11 PCs already have.
If it says WebView2 is missing, get it from
[Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/).

## Why it isn't available on Linux or macOS

MAI only runs on Windows for now. It keeps the key to your encrypted database,
and your NVD API key if you add one, in Windows Credential Manager. On any other
system MAI stops at startup, because it won't fall back to saving those keys in
a plain file.

Most of the rest is ordinary Python that could run elsewhere. Supporting macOS
Keychain and the Linux keyrings, then testing on both, is what's still missing.

## <img src="static/katana.webp" alt="" width="24" align="top"> Using MAI

Type your packages one per line, like `django 4.2.1`, or switch to Upload a file
and pick a dependency file. Add a project name if you like, then select Run scan.
Without an API key, NIST limits how fast MAI can ask, so a long list takes a
while: about six seconds for each package it hasn't looked up in the last day.

Results show one CVE per line, with the riskiest first. A red KEV label means the
CVE is on CISA's list of vulnerabilities being exploited in the wild, so start
there. Use the coloured buttons to show one severity at a time, or only KEV
findings, and click a description to read the whole thing. + Save puts a finding
on your watchlist, and Dismiss is for ones that don't apply to you.

**Check the affected versions before acting on a result.** MAI searches NVD by
keyword, so it can show CVEs for other versions and miss some that do apply. A
scan checks up to 40 packages and returns up to 25 CVEs for each.

To check a single CVE, type its ID into the box at the top and select Search.
Next to the package box, a card cycles through the newest AI CVEs so you can keep
an eye on them while you work.

The Guide tab in the app explains CVEs, CVSS scores and the other terms you'll
run into. [How MAI Works](static/how_mai_works.html) covers the rest, including
the AI feed, scan history, exporting and clearing data.

### NVD API key (optional)

Without a key NIST allows 5 requests every 30 seconds, which is fine for small
scans. A [free API key](https://nvd.nist.gov/developers/request-an-api-key)
raises that to 50. Paste it into Settings. It's stored in Windows Credential
Manager, not in MAI's database, and only ever sent to NIST.

## Privacy and safety

Your scans, watchlist and notes live in one file,
`%USERPROFILE%\.mai-scanner\mai.db`, encrypted with SQLCipher. The key is in
Windows Credential Manager, tied to your Windows account. MAI doesn't collect
usage data.

What leaves your computer, always over HTTPS:

- **To NIST's NVD:** package names and versions when you scan, CVE IDs you look
  up, and search words like "LLM" for the AI feed.
- **To FIRST.org:** CVE IDs, to get their EPSS scores.

Uploaded files are read on your computer and never sent anywhere.

MAI's local server only listens on `127.0.0.1`, so nothing else on your network
can reach it, and it rejects requests from other websites. Pages you visit while
MAI is open can't read your data.

Encryption protects the file on disk. It can't protect you from malware already
running under your account, so keep Windows updated and consider BitLocker.

If your Windows profile is deleted or rebuilt, the key goes with it and MAI
can't open your old data. Export anything you want to keep before that happens.

To report a security problem, see [SECURITY.md](SECURITY.md).
# Mai
