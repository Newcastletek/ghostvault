# GhostVault — How to Use

## What this is
A single HTML file that packs your notes, passwords and small records into one
ordinary-looking photo. Everything runs inside the page on your own computer.
Nothing is uploaded anywhere — no servers, no account, no cloud, no tracking.

## Getting started
1. Save `ghostvault.html` and double-click it — it opens in your browser.
   (Microsoft Edge or Google Chrome recommended: they can write back into the
   picture file you open. Other modern browsers still open and read vaults.)
2. Click **Open Picture…** to choose a PNG photo to work in.
3. Choose a passphrase (minimum 12 characters). Write it down and keep it
   somewhere safe — if you lose it, your packed data cannot be recovered. There
   is no reset.
4. Pick a cover image:
   - **Generate Image** makes one for you, or
   - **Upload Your Own** accepts JPG, PNG or WebP (at least 256×256).
5. Click **Pack Into Photo**. When it finishes, your photo is saved inside this
   app and can also be downloaded as a PNG file.

## How saving works (important)
Your data is written back into **the same picture file you opened** — that
picture *is* your vault. Nothing is stored or downloaded anywhere else.

Saves happen on explicit actions:

- **Save Backup** — re-packs your changes into the picture you opened.
- **Lock Backup** — saves any pending changes first, then seals the photo and
  clears the working copy from memory.
- **Write to Folder** — copies the current PNG into a folder you choose
  (Chromium browsers).

The app never downloads a file and never asks for folder permission on a timer.

One automatic safety net: **Auto-Lock** (Settings → Auto-Lock, default
**5 minutes**). If you go idle with unsaved changes, it saves them first — into
the opened picture where the browser allows write-back, otherwise into the app's
local copy — and then locks, so idle edits are not lost. Set Auto-Lock to
**Never** if you want saves to happen only when you press the buttons above.

Closing or reloading the tab never saves on its own; if there are unsaved
changes, the browser shows its usual "leave site?" warning.

## Adding your data
After packing, you can add:

- **Passwords** (site, username, password, URL)
- **Documents** (paste text, or import .txt / .md / .csv / .json files)
- **Financial records** (accounts, balances)

New and edited items are marked unsaved until you write them back with
**Save Backup** or **Lock Backup** (or copy them out with **Write to Folder**).

## Restoring later
- If your backup lives inside the app: open the page and click **Open Saved
  Backup**, then enter your passphrase.
- If you downloaded the PNG: click **Open Picture…**, choose the PNG file, then
  enter your passphrase.

If the photo was edited or damaged, or the passphrase is wrong, the restore
fails with one clear error. That is normal.

## Honest limits — please read
- This is a privacy-convenience tool, not a forensic-grade hiding system. A
  determined expert with access to your computer may be able to tell that this
  page is more than a simple photo viewer.
- The in-app working slot uses your browser's local storage. Clearing site data,
  using a different browser, or a private window will remove access to it. Keep
  a downloaded copy of your photo as well.
- The app can warn you if the stored photo was changed outside the app, but that
  warning is a convenience only — it is not a security guarantee.
- No network connection is needed or used. There is no password recovery, no
  account, no cloud.
- Works by opening the file directly (double-click). No installation, no server.

## As-is notice — important
This is a FREE tool, supplied "AS IS" and without warranty of any kind, to the
maximum extent permitted by law. Total liability for any claim arising from its
use is $0. It writes directly into the picture you open; your passphrase cannot
be recovered if lost; and every copy you pack is your own responsibility — always
keep your own independent copies of anything important.

Full terms: https://newcastletek.com/terms/
Privacy:    https://newcastletek.com/privacy/

## Tips
- Use a passphrase of 6 or more random words, or 16+ mixed characters.
- A larger photo holds more data. If the capacity meter shows "TOO SMALL", use a
  bigger photo.
- If the meter warns your backup uses more than 10% of the photo's capacity,
  consider a larger photo for better cover.

## Staying safe
- Never type your passphrase on a page you did not open yourself.
- Keep your passphrase (or password manager) separate from the photo file.
- Make periodic downloaded copies of your packed photo and store them in more
  than one safe place.
- Share the PNG as a **file / document**, never as an inline photo — chat apps
  re-compress images and destroy the hidden data.
