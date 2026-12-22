<div align="center">
  <img src="static/katana.webp" alt="MAI katana emblem" width="160">
  <h1>MAI</h1>
  <p><strong>Local NIST NVD vulnerability scanner for Windows</strong></p>
  <p>Research your software stack, review CVEs, and keep a personal vulnerability watchlist.</p>
</div>

---

## About MAI

MAI helps you review vulnerabilities in your software stack for research and
education. Its visual theme is inspired by Maki Zen'in and Mai Zen'in. (Two of my favorite anime characters)

MAI is an independent project and is not endorsed by NIST. CVE data can be
incomplete or change over time, so please verify findings, affected versions,
and remediation guidance against the upstream advisories.

I made sure to add as much comments as needed to explain some of the code functions in each module for learners or anyone wanting to make changes.

## Responsible use

Please use MAI only to audit software you own and are explicitly authorized to
assess. (or for educational purposes)

## What you can do with MAI

- Scan a software stack you type in, one component and version per line.
- Upload a dependency manifest: `requirements.txt`, `package.json`, or `go.mod`
  (up to 1 MB).
- Review CVSS scores, CWE identifiers, and CISA Known Exploited Vulnerabilities
  (KEV) information when NIST provides it.
- Browse the newest AI-related CVEs, hide the ones that don't matter to you, and
  save the rest to a watchlist with your own notes.
- Review your scan history, dismiss findings, compare scans, and export CSV or
  Markdown reports.
- Tidy up any time: remove single items with **×**, or clear your scan history,
  watchlist, or hidden CVEs in one go.
- Switch on **Offline Cache** to work only with results already stored on your
  computer.
- Read the [How MAI Works guide](static/how_mai_works.html) for more detail on
  downloading, connecting, safety, your local data, and NIST requests.

## Download, connect, and launch

### Download and open MAI

1. When a release is available, download the latest **MAI.exe** from this
   project's official GitHub Releases page.
2. Save it somewhere you can find it.
3. Double-click **MAI.exe** to open MAI.

Windows may show a security warning for downloaded programs. Only continue if
you downloaded MAI from the project's official release page and trust that
source. You don't need to install Python or open a terminal.

MAI shows its interface with Microsoft Edge WebView2, which comes with most
Windows 10 and 11 installations. If MAI tells you WebView2 is missing, you can
install it from Microsoft's official
[WebView2 download page](https://developer.microsoft.com/microsoft-edge/webview2/).

### Connecting

There's nothing to pair or set up. When you open MAI, it starts its own private
local service and shows the dashboard in its window.

- MAI normally uses `http://127.0.0.1:8000`. If another program is already
  using port 8000, MAI quietly picks a different free port and shows the
  address in the window title, so you don't need to close anything.
- You can also open that address in a browser on the same computer while MAI
  is running.
- The service only listens on `127.0.0.1` (your own computer), so other devices
  on your network can't connect. You don't need to open a firewall port,
  change router settings, or forward any ports, and we recommend you don't.
- If you see **"This MAI session has expired"**, MAI was restarted while the
  page was open. Reload the window or browser tab and carry on.

For fresh vulnerability data, MAI needs an internet connection to reach the
NIST NVD API over HTTPS. An NVD API key is optional (see below). **Offline
Cache** mode makes no live NVD requests and uses only results stored on your
computer.

## Using MAI

1. Choose **Manual Stack / Versions** to type your components, or
   **Dependency File Upload** to pick a manifest file.
2. Optionally enter a project name, then select **Run Scan**.
3. Review the findings with the severity filters, search, and triage buttons.
   Select the **×** in a search box (or press **Esc**) to clear it.
4. Open **Trending AI CVEs** to browse the feed and save items for later.
5. Find earlier results under **Scan History**. To export an open scan, select
   **Export CSV** or **Export MD** and choose where to save it in the Save
   dialog.

### Trending AI CVEs

The feed shows the newest AI-related CVEs NIST has published in the last 115
days, searching for LLM, MCP, and AI vulnerabilities. It refreshes from NIST
when MAI starts (at most every 12 hours); select **Update from NIST** to get the
latest right away. Turn on **Offline Cache** if you'd rather avoid live NVD
requests; only results that are already cached are available in that mode.

- **+ Save** adds a CVE to your watchlist. Open the **Saved** tab to add notes.
- **×** hides a CVE from the feed. If that CVE is also in your watchlist, MAI
  asks whether to remove it from Saved as well, or keep it saved.
- **Clear hidden** brings back every CVE you've hidden.
- In the **Saved** tab, **×** removes a single CVE and **Clear all saved**
  empties your watchlist. MAI asks before deleting anything that has a note.

### Scan History

Select **Open** to reload a scan, or **×** to delete it. **Clear history**
deletes every saved scan after you confirm. It doesn't affect your watchlist.
Export any reports you want to keep before clearing.

## Optional NVD API key

NIST limits how many requests you can make. You can request a free personal key
from the [NVD API key page](https://nvd.nist.gov/developers/request-an-api-key)
and add it under **Settings** for a higher allowance (50 instead of 5 requests
every 30 seconds).

Your key is saved in Windows Credential Manager, never in MAI's database. MAI
only ever shows its last four characters, and sends it only to NIST over HTTPS.
To remove it, open **Settings**, leave the field empty, and select **Save Key**.

## Is MAI safe to use?

MAI is designed to keep your data on your computer and to stay out of reach of
websites and other devices:

- **Only your computer can connect.** The local service listens on
  `127.0.0.1` and ignores requests that come from other devices or use a
  different web address for it.
- **Websites can't control MAI.** Each time MAI starts, it creates a new
  random session key that only its own window knows. Requests from other
  websites, or requests without that key, are refused. This protects you even
  if you visit a malicious page while MAI is running.
- **Other pages can't embed MAI** in a hidden frame to trick you into clicking
  buttons.
- **MAI's window only runs MAI's own code.** A strict browser security policy
  blocks injected scripts, and every CVE link is checked and opens only on
  `nvd.nist.gov` or `www.cve.org`, in your normal browser.
- **Exports are safe to open.** CSV reports are written so that spreadsheet
  apps such as Excel can't run text in them as formulas, and Markdown reports
  can't contain hidden links or HTML.
- **Your data is encrypted.** MAI encrypts its local database with SQLCipher.
  The encryption key is kept in Windows Credential Manager and unlocks only for
  your Windows account. If you used an older version of MAI that stored data
  unencrypted, MAI converts it automatically the first time you start the new
  version, then overwrites and deletes the old unencrypted file.
- **MAI's components are kept up to date.** Every library MAI uses is pinned
  to a specific version that has been checked against public vulnerability
  databases.
- **No telemetry.** MAI doesn't collect or send usage data.

Some limits are good to know about. Encryption protects your data while it's
stored, but it can't stop malware or other software already running under your
Windows account while you're signed in. Keep Windows updated, protect your
account with a strong sign-in, and turn on BitLocker for extra protection of
the files on your device. No software can be guaranteed risk-free.

### If you lose your Windows profile

The database key lives in Windows Credential Manager. If it's lost or reset
(for example, if your Windows profile is deleted or rebuilt), MAI can't unlock
your saved data. Before changing or reinstalling your Windows profile, export
any reports you want to keep. If only your NVD API key is lost, just enter it
again under **Settings**.

## Privacy and network behavior

- MAI has no telemetry.
- Your scan history, saved CVEs, notes, settings, and cache are stored
  encrypted at `%USERPROFILE%\.mai-scanner\mai.db`. The key is held in Windows
  Credential Manager and tied to your Windows account.
- Live scans send only the component names and versions being checked to the
  NIST NVD API over HTTPS. Uploaded files are read on your computer and are
  never sent anywhere as files. The AI feed also comes from NIST.
- Links you open from findings go to NVD or CVE.org in your default browser.
- The local service is reachable only from your own computer, and only by
  MAI's window or a browser tab showing MAI's dashboard.
