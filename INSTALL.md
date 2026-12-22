# Installing MAI

This guide walks you through getting MAI from GitHub, opening it for the first
time, keeping it up to date, and removing it if you ever want to. MAI runs from
its source code on the `main` branch.

## What you need

- A 64-bit Windows 10 or Windows 11 computer.
- [Python for Windows](https://www.python.org/downloads/windows/). MAI is
  developed with Python 3.15.
- [Git](https://git-scm.com/download/win).
- Microsoft Edge WebView2, which MAI uses to show its window. It comes with
  almost every Windows 10 and 11 installation. If it's missing, MAI tells you,
  and you can get it from Microsoft's
  [WebView2 download page](https://developer.microsoft.com/microsoft-edge/webview2/).
- An internet connection to install MAI and for live vulnerability lookups. MAI
  also works offline with results it has already saved.

## 1. Download MAI

Open PowerShell, go to the folder where you want to keep MAI, and run:

```powershell
git clone https://github.com/MakiOkkotsu/Mai.git
cd Mai
```

Only get MAI from this GitHub page. Copies from other websites or file-sharing
sites may have been changed.

## 2. Install what MAI needs

In the same window, run:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

This puts MAI's libraries in a `.venv` folder inside `Mai`, separate from the
rest of your Python setup.

## 3. Open MAI

```powershell
.venv\Scripts\python desktop.py
```

The first time, MAI:

- creates its data folder at `%USERPROFILE%\.mai-scanner`,
- creates a random encryption key for your data and stores it in Windows
  Credential Manager, under your Windows account,
- opens its dashboard window.

There's nothing else to set up. MAI runs entirely on your own computer, so you
don't need to change your firewall or router settings.

### Optional: make a desktop shortcut

1. Right-click your desktop and choose **New**, then **Shortcut**.
2. For the location, enter the line below, replacing both `C:\path\to\Mai` with
   the folder you cloned MAI into:

   ```text
   "C:\path\to\Mai\.venv\Scripts\pythonw.exe" "C:\path\to\Mai\desktop.py"
   ```

3. Name it **MAI**. Double-clicking it opens MAI without a PowerShell window.

### Optional: add a free NVD API key

Without a key, NIST allows 5 lookups every 30 seconds, so a large scan can take
a few minutes. With a free key it's 50 every 30 seconds, which makes scans much
faster.

1. Request a key from the
   [NVD API key page](https://nvd.nist.gov/developers/request-an-api-key).
   NIST emails you a link to activate it.
2. In MAI, open **Settings**, paste the key and select **Save**.

Your key is stored in Windows Credential Manager, not in a file, and is sent
only to NIST.

## Updating MAI

1. Close MAI.
2. In PowerShell, in your `Mai` folder, run:

   ```powershell
   git pull
   .venv\Scripts\python -m pip install -r requirements.txt
   ```

Your scans, watchlist, notes and settings are kept, because they're stored
separately in `%USERPROFILE%\.mai-scanner`.

## Uninstalling MAI

1. Close MAI.
2. Delete the `Mai` folder and any shortcuts you made.

That removes the app, but leaves your saved data in case you reinstall. To
remove everything:

3. Delete the folder `%USERPROFILE%\.mai-scanner` (paste that path into File
   Explorer's address bar to find it).
4. Open **Credential Manager** from the Start menu, choose **Windows
   Credentials**, and remove the entries whose names contain **MAI
   Vulnerability Scanner**. These hold your database key and, if you added one,
   your NVD API key.

Do steps 3 and 4 together. Without its key, the data in the folder can't be
read, by MAI or by anyone else.

## Troubleshooting

| What you see | What to do |
|---|---|
| `python` or `git` **is not recognized** | Install it from the links above, then open a new PowerShell window. For Python, choose the option to add it to PATH if the installer offers it. |
| MAI says **WebView2 is missing** | Install it from Microsoft's [WebView2 download page](https://developer.microsoft.com/microsoft-edge/webview2/), then open MAI again. |
| The window title shows an address like `127.0.0.1:52344` | Another program was using MAI's usual port, so MAI picked a free one. Nothing to fix. |
| **"This MAI session has expired"** | MAI was restarted while the page was open. Reload the window. |
| MAI says it **can't unlock its database** | MAI couldn't find its key in Credential Manager. This usually happens after a Windows profile is reset or moved to a new PC. MAI won't overwrite your data; see Privacy and safety in the [README](README.md). |
| Scans are slow | Add a free NVD API key (above). Components you've scanned in the last 24 hours are reused instantly. |
