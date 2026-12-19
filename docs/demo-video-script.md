# Demo video script (human-narrated, aim for 4 minutes)

Rules (official guide, rechecked 2026-12-19): a human speaks the narration; native language is
allowed; AI voiceover or AI-generated voices make the entry ineligible. Aim for 4 minutes; the
recording stops at 5 minutes and one take is selected for judging. Record real terminal output only;
do not edit metrics or use simulated screenshots. Presentation and demonstration is 25% of the Indie
score.

The video must cover, in this order:
1. the problem and the intended user;
2. what was built and how Fireworks Nexus was used with the coding agent and model option;
3. a working demo with a real input and a real result;
4. the sentence "My favorite feature about Fireworks Nexus is..." with an example from this build.

All numbers below were MEASURED on 2026-12-19 with `nrea 1.1.0` built from `main` (`01fce3f`) on
Windows, using `scripts/demo.ps1`.

## Before you press record

Open the submission form first: if it records in the browser, follow its recorder.

```powershell
cd D:\Nrea
git pull
cargo build --release -p nrea-cli          # build now, so the compile is not on camera
mkdir D:\nrea-rec -Force                   # keeps your Windows user name out of printed paths
$env:TEMP = "D:\nrea-rec"
git rev-parse --short HEAD
.\target\release\nrea.exe --version         # expect: nrea 1.1.0
```

- Terminal font large; close every window with keys, email, `.env` or private dashboards.
- The demo makes a throwaway signing key in `D:\nrea-rec`; it is fine on screen. Never show a real key.
- Do a full dry run once off camera. It takes about one minute.

## Timeline (about 4:00)

| Time | Part | On screen |
|---|---|---|
| 0:00–0:35 | 1. Problem and user | README top of https://github.com/dolev159/Nrea |
| 0:35–1:20 | 2. What was built and Nexus use | `docs/AI-DISCLOSURE.md`, `docs/evidence/SESSIONS.md`, then the provenance test |
| 1:20–3:15 | 3. Live demo | `powershell -ExecutionPolicy Bypass -File scripts/demo.ps1`, then the HTML dashboard |
| 3:15–3:40 | Honest limits | `docs/SUBMISSION.md` §5 |
| 3:40–4:00 | 4. Favorite Nexus feature, close | the release page v1.1.0 |

### Part 2: a verifiable Nexus contribution

Commit `24fd473` (trailer `Coding-Agent: OpenCode (Fireworks Nexus, nexus-fireworks/auto)`) added
signed provenance. Show it and run its tests (8 tests passed on 2026-12-19):

```powershell
git show --stat 24fd473 | Select-Object -First 15
cargo test -q -p nrea-cli --test provenance
```

Say who did what: OpenCode on Nexus Auto built most of the product (186 OpenCode sessions, all on
Nexus, in `docs/evidence/SESSIONS.md`); AgentRun / OpenAI Codex and Claude Code also helped and are
disclosed separately in `docs/AI-DISCLOSURE.md`. Do not show the private Nexus dashboard.

### Part 3: what the demo prints (MEASURED 2026-12-19)

| Step | Result |
|---|---|
| Baseline self-test | PASS (24 checks) |
| Scan | 8 files, **9 findings** (high 3, medium 3, low 3), exit 1 |
| Dry-run | predicted 9 → 2, nothing written |
| Protect (signed) | 4 files copied, 2 removed, 2 archived privately; **9 → 2**; exit 1 on purpose |
| Protected self-test | PASS (24 checks) |
| Verify | OK, signature valid and trusted; provenance OK |
| Tamper one file | FAILED, `[modified] Nrea.Demo.runtimeconfig.json`, exit 1 |
| Benchmark | 5/5 functional runs, median 61 ms |
| AI Shield oracle | exposed 7/7 → 2/7 |

The 9 findings: debug path inside `Nrea.Demo.dll` and `Nrea.Demo.exe` (high x2), development config
`appsettings.Development.json` (high), `Nrea.Demo.pdb` symbols (medium), `docs/dev-notes.md` (medium),
`proprietary-rules.dat` (medium), no integrity manifest (low), possible client-side rule logic in the
notes and the rules file (low x2).

The 2 that remain are the PDB paths compiled into the two binaries. A staged copy cannot remove text
inside a compiled file; the fix is a build setting. NREA reports it instead of hiding it, which is
why protect exits 1. The 2 oracle items still exposed are expected runtime material (dependency
metadata and the compiled assembly).

### Part 4: favorite feature (DRAFT — say it only if it is true for you)

Draft example: Nexus Auto routed each request to a fast model for me. I ran parallel OpenCode
workstreams on it, and it also ran the paid reconstruction benchmark, whose raw answers and reported
cost ($0.14214 for 3 runs) are in the repository. Replace this with your own real experience.

## Hebrew speaking script (for the owner; read in your own voice)

הקטעים לפי סדר הזמנים. אפשר לנסח במילים שלך.

**חלק 1 — הבעיה (0:00–0:35).**
"שלום, אני דולב. זה נריאה: להגן, לבדוק ולהוכיח.
מפתחים ואולפני משחקים שולחים גרסה למשתמשים.
בתוך הגרסה נשארים לפעמים קבצים שלא היו אמורים לצאת: קבצי ניפוי, הגדרות פיתוח, הערות פנימיות.
היום כלי בינה מלאכותית קורא גרסה כזו בשניות.
נריאה מראה מה בדיוק חשוף, מכין עותק נקי, חותם עליו ובודק שאף אחד לא שינה אותו."

**חלק 2 — מה נבנה ואיך השתמשתי בנקסוס (0:35–1:20).**
"בניתי את הכלי השבוע, בעיקר עם אופן־קוד על נקסוס אוטו של פיירוורקס.
כאן רואים 186 שיחות עבודה, כולן על נקסוס.
דוגמה אחת: נקסוס בנה את החתימה על מקור הגרסה. הנה הבדיקות שלה עוברות.
היו גם כלים נוספים, והם מפורטים בנפרד במסמך הגילוי."

**חלק 3 — הדגמה חיה (1:20–3:15).**
"אני מריץ את ההדגמה על תוכנה אמיתית קטנה.
קודם היא עובדת: 24 בדיקות עוברות.
הסריקה מוצאת 9 בעיות. למשל קובץ ניפוי והגדרות פיתוח שנשלחו בטעות.
עכשיו אני יוצר עותק מוגן. המקור לא משתנה.
נשארו 2 בעיות. הן בתוך הקובץ המהודר עצמו, ומתקנים אותן בהגדרות הבנייה. הכלי לא מסתיר אותן.
התוכנה המוגנת עדיין עובדת: 24 בדיקות עוברות.
החתימה תקינה.
עכשיו אני משנה בית אחד בקובץ. הבדיקה נכשלת ומראה בדיוק איזה קובץ השתנה.
ובסוף מדידה: לפני ההגנה 7 מתוך 7 פריטים היו חשופים. אחרי, 2 מתוך 7."

**מגבלות בכנות (3:15–3:40).**
"חשוב לי להיות כן.
הגנה בצד הלקוח לא הופכת קוד לבלתי קריא. הסודות והלוגיקה החשובה צריכים להישאר בשרת.
חלק מהמתאמים נבדקו רק על דוגמאות שבנינו בעצמנו. כל המספרים והגבולות כתובים במאגר."

**חלק 4 — הפיצ'ר האהוב וסיום (3:40–4:00).**
"הפיצ'ר האהוב עליי בנקסוס הוא... [כאן הדוגמה שלך מהבנייה].
הקוד פתוח, ברישיון חופשי, והגרסה 1.1.0 זמינה להורדה. תודה."

## Recording checklist

- [ ] Recorded after `git pull`; `nrea --version` shows `nrea 1.1.0`; commit hash noted.
- [ ] `$env:TEMP` set to `D:\nrea-rec`; no personal paths, keys, emails or tokens on screen.
- [ ] Human speaker audible throughout; no AI voiceover.
- [ ] All four required parts present; under 5 minutes.
- [ ] Submit through the event dashboard before **Mon Dec 21, 2026, 04:59 UTC** (06:59 Israel time).
