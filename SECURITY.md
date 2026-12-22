# Security policy

## Supported versions

Only the `main` branch is maintained. There are no releases or older versions
that get fixes, so update to the latest `main` before reporting a problem.

## Reporting a vulnerability

If you find a security problem in MAI, please report it privately rather than
opening a public issue:

1. Go to the **Security** tab of MAI's GitHub page.
2. Select **Report a vulnerability**.
3. Describe what you found, how to reproduce it, and which commit of `main` you
   used.

I'll reply as soon as I can, usually within a week, and let you know when a fix
is out. Please give me a reasonable chance to fix it before sharing details
publicly. I'm happy to credit you in the fix unless you'd rather stay anonymous.

Please don't include real secrets, such as your own NVD API key or database key,
in a report.

### What counts

- Ways to read or change MAI's data without the database key.
- Ways for a website, another program or another computer to reach MAI's local
  server or run code in MAI's window.
- A dependency file that makes MAI crash, hang or behave unsafely.
- MAI sending anything over the network that it shouldn't.

Vulnerabilities in the packages MAI scans aren't MAI vulnerabilities. Report
those to the package's own maintainers.

## How MAI protects your data

- **Encrypted storage.** Scans, your watchlist, notes and cached CVE data are
  kept in `%USERPROFILE%\.mai-scanner\mai.db`, encrypted with SQLCipher.
- **Keys in Windows Credential Manager.** The database key and your NVD API
  key, if you add one, are stored in Windows Credential Manager under your
  Windows account. They're never written to the database or to a plain file.
  Settings only ever shows the last 4 characters of your API key.
- **Local only.** MAI's server listens on `127.0.0.1`, so other computers on
  your network can't reach it. Every request needs a random session token
  that changes each time MAI starts, and requests from other websites are
  rejected.
- **Locked-down window.** MAI's pages only run MAI's own scripts and can't be
  embedded in other sites.
- **Limited network use.** MAI sends package names and versions, CVE IDs you
  look up and AI feed search words to the NIST NVD API, and CVE IDs to
  FIRST.org for EPSS scores, all over HTTPS. Uploaded files are read on your
  computer and never sent anywhere. MAI doesn't collect usage data.
- **Size limits.** Uploads are capped at 5 MB and a scan checks up to 40
  packages.

## Things to be aware of

- **Only get MAI from its official GitHub page.** Copies from other websites or
  file-sharing sites may have been changed.
- **Encryption doesn't stop malware.** It protects the file on disk, but
  malware running under your Windows account could use your account's access to
  the key. Keep Windows updated and consider turning on BitLocker.
- **Exports aren't encrypted.** CSV and Markdown exports and copied summaries
  are plain text. Store and share them as carefully as you would the findings
  themselves.
- **Your key lives with your Windows profile.** If your profile is deleted or
  rebuilt, the key goes with it and your old data can't be opened. Export
  anything you want to keep first.
- **CVE data can be wrong or incomplete.** MAI shows what NIST and FIRST.org
  publish. A clean scan doesn't prove your software is safe, so check anything
  important against the original advisory.
- **Only scan what you're allowed to.** Use MAI on software you own or have
  permission to assess.

MAI isn't affiliated with or endorsed by NIST, CISA or FIRST.org.
