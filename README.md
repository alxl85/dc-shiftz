# DC SH!FTZ on Cloudflare (free)

DC SH!FTZ v2.8.1: the same app the team uses now, moved off the Claude-hosted page onto its own free server and database.

- **App + server:** one Cloudflare Worker (`src/worker.js`) serves the screens (`public/`) and the API (`/api/*`).
- **Database:** Cloudflare D1, a SQLite database (`schema.sql`).
- **Cost:** $0 on Cloudflare's free plan, at `https://shiftz.dacut.workers.dev`. A custom domain is optional (about $10 a year).

## What's better than the Claude version

| | Claude-hosted page | This version |
|---|---|---|
| Who can open it | Only people with a claude.ai account you share it with | Anyone with the link; the 5-digit code is the login |
| Login codes | Checked in the browser | Checked on the server, 10 wrong tries per 15 minutes per network |
| Roles | Enforced by the app's screens | Enforced by the server on every read and write |
| Privacy | Anyone technical with page access could read everything | Employees never receive login hashes, the audit log, other people's alerts or direct messages, manager-only notes, or who offered on their shift |
| Home screen | No | Installs like an app ("Add to Home Screen") |
| History | Newest 1,000 records | Everything, within D1's 5 GB free storage |
| Chat cleanup | When a manager opens the app | Automatic every night (older than 90 days) |

**One thing works differently:** **Email to HR** now downloads the Excel report and opens a new email in your mail app with the summary filled in. You attach the downloaded file and send it. Sending straight from Gmail with the file attached would need a paid email service and a domain.

## Free plan limits (and how much DC SH!FTZ uses)

| Limit (per day, resets at midnight UTC: 6 pm Central in winter, 7 pm in summer) | Free plan | DC SH!FTZ, about 30 staff |
|---|---|---|
| Requests to the Worker | 100,000 | Each open screen checks for updates every 15 seconds and stops when the app is in the background. 3 workstation screens open all day plus phones ≈ 10,000–30,000 |
| D1 rows read | 5,000,000 | Well under 1 million: update checks read only what changed |
| D1 rows written | 100,000 | A few hundred |
| D1 storage | 5 GB total | Years of history fit in a few MB |
| Builds from GitHub | 3,000 minutes a month | About 1 minute per update |

If a daily limit is ever hit, the app stops saving until the reset. Nothing is charged. Cloudflare emails the account owner when that happens. Sources: [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/), [Workers pricing](https://developers.cloudflare.com/workers/about/pricing), [Builds limits](https://developers.cloudflare.com/workers/ci-cd/builds/limits-and-pricing/).

## Setup (about 30 minutes, once)

You need a computer with a terminal. Every command runs inside this folder.

1. **Install Node.js** (the "LTS" version) from [nodejs.org](https://nodejs.org).
2. **Make a free Cloudflare account** at [dash.cloudflare.com](https://dash.cloudflare.com/sign-up).
3. **Install the tools and sign in:**
   ```sh
   npm install
   npx wrangler login
   ```
   A browser window opens. Allow access to your Cloudflare account.
4. **Create the database:**
   ```sh
   npx wrangler d1 create dc-shiftz
   ```
   It prints a `database_id`. Paste it into `wrangler.jsonc` in place of `REPLACE_WITH_YOUR_DATABASE_ID`.
5. **Set up the tables and bring over your current data:**
   ```sh
   npm run db:schema
   npm run db:import
   ```
   `db:import` loads `migration/live-data.sql`: Alex (Admin), Kyle (Manager), the settings, the audit log and your 3 old requests. Everyone's login code stays the same, and Kyle's one-time code still works. If the team keeps using the Claude version before you switch, ask Claude for a fresh export first.
   **Starting empty instead?** Skip `db:import`. The first person to open the app creates the Admin account.
6. **Put it online:**
   ```sh
   npm run deploy
   ```
   If asked for a workers.dev subdomain, enter `dacut` (or `dacut-nb` if it's taken). It prints the app's address, `https://shiftz.dacut.workers.dev`. Open it on your phone and log in with your usual code.
7. **Share it with the team.** Send them the link and tell them to use "Add to Home Screen". On iPhone that's in Safari's Share menu; on Android it's in Chrome's menu.

## Auto-update from GitHub (optional, recommended)

1. Make a **private** repository on GitHub and push this folder to it. The `migration/` folder stays out on purpose (see `.gitignore`), because it holds login code hashes.
2. In the Cloudflare dashboard: **Workers & Pages** → **shiftz** → **Settings** → **Builds** → **Connect**, then pick the repository.
3. From then on, every push to the main branch deploys automatically. The Worker's name in Cloudflare must stay `shiftz`, matching `wrangler.jsonc`.

## Everyday commands

| Task | Command |
|---|---|
| Run it on your computer (uses a separate local database) | `npm run db:schema:local` once, then `npm run dev` |
| Deploy changes by hand | `npm run deploy` |
| Back up the live database | `npx wrangler d1 export dc-shiftz --remote --output=backup.sql` |
| See live errors | `npx wrangler tail` |
| Run the automated tests | `npm test` (needs `npx playwright install chromium` once) |

## How it fits together

```
public/index.html        the whole app (screens, styles, logic), served as-is
public/schedule-import.mjs  reads the weekly schedule PDF (loaded only when a manager uploads)
public/vendor/pdfjs/     Mozilla pdf.js 6.2.108 (Apache-2.0, see its LICENSE), used to read the PDF
public/manifest...       home-screen name and icons
src/worker.js            the server: login, sessions, permissions, live updates, nightly cleanup
schema.sql               database tables (docs, sessions, login_attempts)
migration/live-data.sql  your data exported from the Claude version (don't commit)
test/                    local test server + 95 automated checks
```

Every record is stored as a JSON document in the `docs` table (`col` = record type, `id` = record id). This keeps the same data shapes the Claude version used. Test-mode records live in the same table with a `t_` prefix and are only visible to managers.

### Who can do what (enforced by the server)

| Role | Can |
|---|---|
| Employee | See open shifts and their own history, request cover, offer on shifts, confirm arranged covers, chat, change their own code |
| Lead | Everything an employee can, plus Reports (Excel download, email to HR) |
| Manager | Everything: approvals, worked/no-show, staff, settings, audit log, test mode, posting extra open shifts, uploading the weekly schedule. Can't change the Admin account |
| Admin | Everything a manager can, plus editing Admin accounts and making Admins |

## Weekly schedule

Managers open **Schedule** → **Upload schedule PDF** and pick the weekly "All Schedule" page printed to PDF. The app reads it on the phone, shows a preview (shifts per day, time off, and any day that's missing), and saves it after the manager confirms. Everyone can then browse the team schedule by day, search for a name, and see their own week at the top.

- **Time off** (PTO, unpaid) is shown to managers and leads only. The server never sends it to employees.
- **A missing day** (for example Sunday cut off at the right edge of the page) is reported in the preview. Print in landscape, or upload a second PDF with that day: it's added to the same week without replacing the others.
- **Linking people:** managers set **Name on schedule** on each staff profile (Manage → Staff), with suggestions from the uploaded schedule (e.g. "Alex" → Alexander Logan). Someone whose app name already matches exactly ("Marquis Hackney") is linked automatically. Employees can't link themselves, so nobody can claim another person's shifts. The Staff list marks anyone "Not linked".
- **Adding people from the schedule:** on the Schedule tab, managers can tap any name that has no app account to open New employee with the name, schedule link, role (Shift lead → Lead, Management → Manager) and main position filled in from their job title. **Manage → Settings → Schedule names** lists everyone on the latest schedule without an account, with a filter, **Add user**, and **Link** to attach the name to an existing account.
- **Tap a name for a menu:**
  - **Managers and admins:** change hours, give the shift to someone else, switch it with another shift, remove it, view profile, message, add as a user, or link. Changes save to the schedule right away, the people affected get an alert, and edited rows show "Changed".
  - **Employees and leads:** on their own upcoming shift: request cover, request different hours, or swap with a coworker. On a coworker's shift: ask to swap with one of their own shifts that week. A swap goes to the coworker to accept, then to a manager. Hours changes go straight to a manager. Managers decide under Manage → Approvals → Shift changes, and approving updates the schedule.
  - Re-uploading a PDF for a day with in-app changes shows a warning, because the PDF replaces that day.
- **Cover only for your own scheduled shifts:** Request cover lists your upcoming shifts from the posted schedule and nothing else; there are no date or time fields. Pick one and send. Shifts already requested are greyed out. Accounts not linked to a schedule name, or with no upcoming shifts, can't request cover and are told why. The server enforces this too. Managers posting an extra open shift still choose any date and hours.
- **Tap to request cover:** tapping one of your own upcoming shifts opens Request cover with the date, hours and position filled in. Once a request exists, the shift shows "Cover requested" instead.
- Schedules older than 8 weeks are cleared by the nightly cleanup. Everyone gets a "New schedule posted" notification the first time a week is uploaded.

### Working from the schedule (v2.4)

- **Store time:** shift times are the store's clock (Eastern by default; Manage → Settings → Store time zone). Call-off colors, "starts in" and "today" are right even on a phone set to Central.
- **Approved cover updates the schedule:** the covering person replaces the requester (or takes the covered part of a longer shift). Approved extra shifts are added.
- **Re-uploading a week:** the preview lists exactly what changes compared with what's posted, keeps changes made in the app (unless unticked), and only the people whose shifts changed get an alert. Managers see a notice when a day (like Sunday) is missing.
- **Approval checks:** each offer shows time off, overlapping shifts, doubles, more than 40 hours that week, and clopens (closing one night, opening the next morning).
- **Suggest people:** on an open request, a ranked list of people who are trained, free, under 40 hours and not clopening, with an Ask button that sends them an alert.
- **Hours:** managers and leads get an Hours view on the Schedule tab (total per person, over 40, 12 h+ shifts, doubles, clopens). Everyone sees their own weekly total. The payroll report adds a Scheduled hours sheet.
- **Calendar:** Schedule → Your week → Add to calendar gives a private link that keeps a phone calendar up to date (iPhone, Google, Outlook), or a one-time .ics download. Reset link turns the old one off.
- **Add everyone:** Settings → Schedule names → Add all as users creates accounts for everyone on the schedule with role and position from their job title, then shows a printable sheet of one-time codes. Managers are listed for review, and names that might already have an account are left unticked.
- **Cleanup:** Settings lists accounts not on the last two schedules (with Deactivate) and suggests main positions from job titles.

### Flags, filters and the week report (v2.5)

- **Flags:** the upload preview lists shifts that look wrong: starts before 6:00a or after 8:00p (with a likely am/pm fix), under 3 hours, over 13.5 hours, overlapping shifts, scheduled during time off, and all 7 days. Managers and leads see a "Check" tag on those shifts. Where the fix is clear, the manager's shift menu has a one-tap **Fix**.
- **Filters:** position (the app's Budtender, Inventory, Reception and Online, plus Shift leads and Managers; schedule job titles are mapped: Fulfillment → Online, Receptionist → Reception, Inventory specialist / Inventory manager / Merch → Inventory), time of day (Opening, Mid, Closing), and for managers and leads: Flagged, Changed in the app, Not in the app and In the app. They work on the day list and on search.
- **Week report** (managers and leads; Schedule → Week report): total hours versus last week, people and average hours, overtime hours and who's over 40, close to 40, full-time (30 h+) versus part-time, PTO and unpaid days off, 6+ days in a row, clopens and under 10 h rest, 12 h+ shifts, flags, coverage (requests, approvals, call-offs, no-shows, extra shifts, swaps), hours by job, and a per-employee Mon–Sun hours grid you can filter and sort. **Download week (Excel)** has Summary, By employee, Hours by job, Flags, Shifts and Time off sheets.

### Test mode from the real schedule (v2.6)

Opening test mode for the first time, or tapping **Reset** on the test bar, asks what to build from: **the current schedule and employees** (the posted weeks, every active account, and everyone on the latest schedule without one; you're the first test person) or **the sample team** (38 made-up people). Either way, months of practice requests, offers, approvals, no-shows and chat are generated. With the real schedule, practice cover requests in posted weeks are for people's actual shifts, and approved ones show on the test schedule. Nothing in test mode touches live data.

### View as, and the bottom bar (v2.6.1)

- **Bottom bar:** everyone has seven slots with Request in the middle. The last slot is **Manage** for managers and leads, and **Profile** for everyone else. Manage has a **My profile** link.
- **View as:** managers and admins can pick **View the app as** Employee, Lead or Manager on their profile. A banner shows while previewing, with **Back to my view**. Only the screens change: the account keeps its manager access, and anything done while previewing still counts as you.

### Faster swaps and call-offs (v2.7)

- **Days I can't work** (Profile): people mark weekdays they can never work. They aren't asked or alerted about those days, and managers see it on offers.
- **Smarter alerts:** open-shift alerts only go to people who could take the shift: trained for the position, free at that time on the posted schedule, not on time off, and not marked unavailable that day. Managers aren't included (they hear about offers).
- **Call-off:** on your own shift starting within 18 hours, **I can't make it** asks for a reason, posts the shift as a call-off, alerts the free and trained people right away, and tells managers (with how many were alerted).
- **Open → By day:** the next two weeks day by day, every open shift on a day with checkboxes to **offer on several at once**, and who's working that day.
- **Request → Trade it:** the Request screen offers **Need cover** or **Trade it** (managers also get **Open shift**). Trade it uses the same list of your scheduled shifts, then the days and time of day you'd take instead and an optional note, and posts it to Open → Trades. A shift with a cover request or an open trade can't be posted again.
- **Open → Trades:** post one of your shifts and say what you'd take instead (days and time of day). Coworkers with a matching shift that week tap **Offer my …**; you accept on the Schedule tab and a manager approves, then the schedule updates and the trade closes.
- **Shift history:** each shift's menu shows its History: the posted original, covers, swaps, hour changes and manager edits.
- **Undo:** managers can undo an approved cover (Approvals → Approved, or the shift's History), an approved swap or hour change, and their own schedule edits. The schedule goes back exactly as it was and the people affected get an alert. If the shift changed again since, the later change has to be undone first.
- **Changes sheet:** on the Schedule tab, leads and managers tap **N changes ›** for a day's list of changes against the posted schedule plus anything still needing cover, with Print and Share/Copy.
- **Morning summary:** the nightly job (about 4 a.m. Eastern) sends managers and leads "Today: N changes to the posted schedule, N shifts still need cover" when there's something to know. It uses the app's address saved the first time someone turns on notifications.
- **Week report** shows schedule numbers only (hours, overtime risk, streaks, clopens, long shifts, days off on the schedule, coverage); no full-time/part-time or PTO counts.

## Phone notifications

Each person turns them on in **My account → Phone notifications**. On iPhone, the app has to be added to the Home Screen first (iOS 16.4 or later). The server makes its own notification keys the first time they're needed, so there's nothing to set up in Cloudflare. They notify:

- **Everyone:** a new weekly schedule, a new shift needing cover or an extra shift a manager posted (each person can switch this one off), a coworker asking them to confirm a cover, their request approved or denied, being given a shift, a shift they offered on closing, and direct messages.
- **Managers:** a new offer waiting for approval.

One change notifies at most 40 phones, which stays inside the free plan's limit of 50 outgoing requests per call.

## Not done yet

- **Multiple stores:** see the DC SH!FTZ Multi-Store Plan doc. The `docs` table already makes adding a `storeId` straightforward.
