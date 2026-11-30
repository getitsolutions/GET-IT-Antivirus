![Mobisafe](branding/mobisafe-logo.png)

# Mobisafe – Android antivirus & anti-spy app

Mobisafe protects an Android phone mainly against attacks that come through **WhatsApp**:
fake APK apps, disguised files, risky RAR/ZIP files, spy and remote-control apps,
screen mirroring, and theft of bank details or OTPs.
All checks run **on the phone**. Nothing is uploaded.

## What it does

| Feature | What it catches |
|---|---|
| **Scan WhatsApp files** | Every WhatsApp / WhatsApp Business folder: Documents, Images, Video, Audio, Statuses, Sent |
| **APK detection** | Android apps sent on WhatsApp, including fake bank/KYC/RTO-challan/wedding-invite apps (flagged CRITICAL), even when renamed to `.jpg` or `.pdf` |
| **Disguised files** | `photo.jpg.apk`, hidden "reverse-text" names, long blank spaces before the extension, an APK/EXE/ZIP pretending to be a photo or PDF (checks the real file bytes, not just the name) |
| **RAR / ZIP check** | Looks inside without extracting: hidden APK/EXE/scripts, password-locked archives, zip bombs |
| **Documents** | Office macros (`.docm`, old `.doc`/`.xls` with VBA), PDFs with JavaScript or "launch" actions, fake bank login / OTP HTML pages |
| **Virus signatures** | SHA-256 match against a signature list (you can import more) |
| **Live protection (always on)** | Every new WhatsApp / Telegram / download file is checked the instant it arrives. **Every newly installed or updated app is checked the moment it's installed.** When any app gets screen-reading, notification-reading or keyboard access, or debugging is switched on, it's checked immediately. A background sweep re-checks WhatsApp files and all apps **every 15 minutes** (only changed files, plus a full re-check once a day, to save battery). Starts again automatically after a reboot |
| **WhatsApp danger alarm** | When a harmful WhatsApp message arrives (fake bank/KYC link, look-alike website, APK, OTP/UPI-PIN request, lottery, fake job, "digital arrest", electricity-bill or challan threat, AnyDesk request), the phone plays a **loud siren** (even on silent), vibrates and shows a **full-screen red warning**, even on the lock screen. English and common Hindi/Hinglish phrases are covered |
| **Buzzer + voice warning** | The danger alarm buzzes, then says "Warning! Your mobile is not safe. Kindly delete the file." (English or Hindi), then plays the siren. If the file wasn't removed automatically, a separate pop-up asks "Remove this file now?" |
| **Emergency help** | "I've been scammed" screen: one-tap call to 1930, cybercrime.gov.in, Sanchar Saathi (Chakshu) and step-by-step recovery |
| **Wi-Fi safety** | Warns when the phone joins an open Wi-Fi with no password (Android 12+) |
| **Weekly report, Quick Settings tile, problem reports** | Weekly safety notification; swipe-down "Mobisafe scan" tile; crash details can be sent with one tap |
| **Block and remove immediately** | A harmful file arriving on WhatsApp is removed about 0.3 seconds after it lands, then the siren and red warning appear. You can choose quarantine (can be restored) or permanent delete |
| **Check before opening** | In WhatsApp: long-press a file › Share › **Check with Mobisafe** |
| **Spy & mirroring check** | Screen currently being cast; AnyDesk/TeamViewer/RustDesk/AirDroid and similar; apps with Accessibility (screen-reading) or notification-reading access; device-admin apps; USB/wireless debugging |
| **WhatsApp hacking check** | Modded WhatsApp (GB/FM/Yo/Aero…), WhatsApp not installed from Play Store, plus guided checks: Linked devices, Two-step verification, auto-download, group privacy |
| **Bank-data safety** | Sideloaded keyboards (could record passwords and PINs), a sideloaded default SMS app (gets all OTPs), sideloaded apps that read SMS, draw fake screens or hide their icon, apps allowed to install other apps, no screen lock, old security patch, rooted phone |
| **Quarantine** | Dangerous files are scrambled and locked away. You can restore them or delete them for good |

## How to build the APK (one time, about 15 minutes)

1. Install **Android Studio** (free) from developer.android.com/studio on your laptop.
2. Unzip `Mobisafe.zip`. In Android Studio: **File › Open** › choose the `Mobisafe` folder.
3. Wait for "Gradle sync" to finish. This needs internet the first time.
4. **Build › Build App Bundle(s) / APK(s) › Build APK(s)**.
   The file is created at `app/build/outputs/apk/debug/app-debug.apk`.
5. Copy that APK to your phone and install it. Android will ask you to allow
   installing from your file manager. Allow it once, then **turn that permission off again**
   (Mobisafe will warn you if you leave it on).

Or: connect the phone by USB with USB debugging on, then press ▶ Run in Android Studio.
**Turn USB debugging off afterwards.** Mobisafe flags it as a risk.

> For a version to give to customers or the public, use **Build › Generate Signed Bundle / APK**
> with your own signing key.

## First run on the phone

1. Tap **Allow access** and turn on *All files access* for Mobisafe.
2. Turn on **Real-time protection** and allow notifications.
3. Tap **Scan WhatsApp files**, then **Check for spying, mirroring & bank-data theft**.
4. Fix everything marked red or orange first.
5. Tap **Let Mobisafe run in background (battery)** › Allow, so live protection is never stopped.
6. On Xiaomi, Oppo, Vivo and Realme phones: Settings › Apps › Mobisafe › Battery › **No restrictions**
   (and enable **Autostart**). Otherwise the phone may stop real-time protection.

## Turning on the WhatsApp danger alarm

1. Main screen › turn on **Siren and red pop-up for harmful WhatsApp messages**.
2. On the settings screen that opens, turn **Mobisafe** ON under *Notification access*.
   - If Android says **"Restricted setting"** (normal for apps not installed from the Play Store):
     Settings › Apps › Mobisafe › ⋮ (top right) › **Allow restricted settings**, then try again.
3. On Android 14 and newer, tap **Allow pop-up over lock screen** if it appears.
4. Tap **Test the alarm** to hear the siren and see the red screen.

Mobisafe reads only the preview text of new WhatsApp messages from the notification.
It checks the text on the phone and never saves or sends it. It doesn't see messages in chats you have muted
or messages that arrive while that chat is already open on screen.

## Testing it safely

- **EICAR test file**: make a text file `test.txt` containing exactly
  `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
  and put it in Download. Mobisafe must report it as CRITICAL. (It's a harmless industry test string.)
- Rename any APK to `invoice.pdf` and send it to yourself on WhatsApp. It must show
  "Android app disguised as a .pdf file".
- Zip that APK and send the ZIP. It must report "Archive hides program file(s)".

## Adding more virus signatures

Main screen › **Import signature list**. Accepts any `.txt` or `.csv` that contains SHA-256 hashes,
for example the "recent additions" CSV export from MalwareBazaar (bazaar.abuse.ch).
Use the recent lists, not the full database. The full one is too big for a phone.

## Honest limits

- No app can make a phone 100% safe. Mobisafe catches the common real-world tricks
  (fake APKs, disguised files, remote-control scams, spy apps, OTP theft). It does not have
  the cloud database or zero-day protection of commercial antivirus products. Keep **Google Play Protect** on as well.
- No app is allowed to delete a message inside a WhatsApp chat. Mobisafe removes the harmful **file** from the phone and raises the alarm. You delete and report the message in WhatsApp yourself.
- The message alarm uses pattern rules, so it can occasionally sound on a normal message (for example, a friend writing "send OTP"). Tap **Stop alarm** and carry on.
- Android doesn't let any app read inside WhatsApp itself. That's why Linked devices and Two-step verification are
  guided steps, not automatic checks.
- Screen recording started by another app (MediaProjection) can't be detected directly.
  Mobisafe detects casting and the apps that are able to do it.
- RAR5 and 7-Zip archives can't be opened. They are flagged so you can be careful with them.

## Editing the lists

- Remote-control apps: `KNOWN_REMOTE` in `app/src/main/java/com/mobisafe/app/spy/SpyDetector.kt`
- Scam words in APK names: `SCAM_WORDS` in `scanner/NameRules.kt`
- Watched folders: `util/Locations.kt`
- Built-in signatures: `app/src/main/assets/malware_hashes.txt`

## If money is stolen
Call **1930** (National Cyber Crime Helpline) or report at **cybercrime.gov.in** immediately.

## Threat feed: automatic updates, no setup needed

`.github/workflows/threat-feed.yml` runs on GitHub every 6 hours. It collects new malware fingerprints (MalwareBazaar) and
dangerous websites (URLhaus, OpenPhish), adds the rules from `cloud/seed-rules.json`, and publishes everything to the
`threat-feed` branch. Every Mobisafe phone downloads only what changed, every 3 hours.

To push a new rule or malware hash to all phones, edit `cloud/seed-rules.json`, `cloud/extra-hashes.txt` or
`cloud/extra-bad-hosts.txt` on GitHub and commit. Phones receive it within a few hours.

## Mobisafe Cloud (optional, for link/file look-ups and the admin dashboard)

The `cloud/` folder is the backend: a Cloudflare Worker with a D1 database (free plan is enough).

What it does:
- **Virus signatures, updated every 6 hours** from public threat feeds (MalwareBazaar, URLhaus, OpenPhish). Phones download only the new ones every 3 hours.
- **Detection rules you control**: scam phrases, fake-bank brands, link shorteners, remote-control and modded-WhatsApp apps. Change them on the admin page and every phone picks them up at its next sync, with no new APK needed.
- **Link check**: links in WhatsApp messages are checked against known phishing and malware sites.
- **File and app check**: APKs, archives and sideloaded apps are fingerprinted (SHA-256) and checked against known malware.
- **App updates**: phones are offered the newest Mobisafe.apk from this repo's Releases and update in-app.
- **Admin page** (`/admin`): threats blocked on phones, active phones, rules, hashes and feed status.

Privacy: phones send only file fingerprints, web addresses found in messages, and anonymous counters. Message text, files, contacts and phone numbers are never sent.

### One-time setup
1. Create a free Cloudflare account. In **My Profile › API Tokens › Create token**, use the "Edit Cloudflare Workers" template, add the **D1: Edit** permission, and create it. Copy the token and your **Account ID**.
2. In this GitHub repo: **Settings › Secrets and variables › Actions › New repository secret**:
   - `CLOUDFLARE_API_TOKEN`: the token
   - `CLOUDFLARE_ACCOUNT_ID`: the account ID
   - `MOBISAFE_ADMIN_TOKEN`: any long password for the admin page
   - optional `ABUSECH_AUTH_KEY` (free at auth.abuse.ch) and `GSB_API_KEY` (Google Safe Browsing)
3. **Actions › Deploy Mobisafe Cloud › Run workflow**. The run summary shows your cloud address, e.g. `https://mobisafe-cloud.yourname.workers.dev`.
4. **Settings › Secrets and variables › Actions › Variables › New variable**: `MOBISAFE_CLOUD_URL` = that address. Then **Actions › Build Mobisafe APK › Run workflow**. New APKs then connect to the cloud on their own. You can also type the address in the app under *Mobisafe Cloud updates*.

Local test of the backend: `cd cloud && npm run seed && npm test`.

## Updates of the app itself
Every push builds a new APK with a higher version number and publishes it under Releases.
Installed copies check for it every 6 hours and show **Update available › Update now**.
All builds are signed with the same key (`app/mobisafe-dev.keystore`), so updates install over the old version.
For public distribution, set your own private key with the secrets `MOBISAFE_KEYSTORE_*`.
