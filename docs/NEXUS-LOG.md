# Nexus usage log (evidence for the Buildathon)

The rules require proof that Nexus did meaningful work on this project:
a redacted Nexus dashboard screenshot (models used, usage, estimated savings)
and a short note on how the Nexus activity connects to this project.
Log every working session here: date, harness, model, task, result, commit.

| Date (UTC) | Harness | Model | Task | Result / commit |
|---|---|---|---|---|
| 2026-12-16 | OpenCode | Nexus Auto | חיבור מאגר ציבורי והגנת סודות | תיעוד המשימה ביומן וסקירה מחדש של ראיות | 2a7554a |
| 2026-12-16 | OpenCode | Nexus Auto | בניית פלטפורמת NREA מלאה עם AI Shield וראיות מדודות | כלי CLI, סורק, הגנה, חתימה, אימות, דוחות, פיקסצ'רים, אינטגרציות, בנצ'מרקים גולמיים ודוחות HTML | b414094 |
| 2026-12-16 | OpenCode | Nexus Auto | גל שני: Unity אמיתי, provenance, מתאם gitleaks, מאמתים, בנצ'מרק LLM ולינוקס | בניית Unity 6000.7.0f1 אמיתית, חתימת provenance, בדיקות אבטחה מורחבות, תיקוני באגים, הרצת LLM דרך Nexus Auto (22/22 מול 19/22, עלות 0.0555$) ואימות WSL | 24fd473 |
| 2026-12-16 | OpenCode | Nexus Auto | תיקון clippy ללינוקס, שחרור v0.1.0 ואימות CI ירוק | תיקון non-Windows is_link_or_reparse, תג v0.1.0, שחרור GitHub עם בינאריים ל-Windows/Linux/macOS ו-CI ירוק | 372e901 |
| 2026-12-16 | OpenCode | Nexus Auto | Java/WASM hardening evidence, AES-256-GCM asset encryption, hardened JAR scanner, round-5 fixes | Java -g:none JAR -12.0% debug finding cleared; WASM 19/19 functional both, WAT reconstruction 3/3,3/3,2/3 honest; asset encryption 11 unit+10 CLI tests; JAR fail-closed bounds; Electron 12/12+5/5, server 14/14, dotnet prep 8/8; security review round 5 remediated | f190fc3 |
| 2026-12-16 | OpenCode | Nexus Auto | Unreal/Godot auditing, server-isolation hardening, LLM budget research, competitor comparison, security round 6 | Unreal pak adapter 15+5 tests; Godot PCK parser 5+42 tests; server 28/28; LLM 32768-token research 7 runs .82763174 (default 10/12, strong2 0/12 strict with 6/7 numeric-correct format mismatches); competitor doc 42 sources; R6 fixes + release workflow green-CI gate | 50de329 |
| 2026-12-16 | OpenCode | Nexus Auto | Native PE/ELF + iOS/Android/Python/Web auditing, chunked asset encryption, AI failure classes, QA/release scripts, literature review | PE/ELF metadata parser 15+5 tests (baseline 5 native findings vs stripped 0); iOS IPA 20+6 tests; Android APK 20+6; Python 13 tests; Web 15+12; chunked AES-256-GCM streaming 15 unit+12 CLI tests; failure_class/summarizer 27+4 tests; verify-all 25 steps; 63-source literature review; secret scan clean | e049788 |
| 2026-12-16 | OpenCode | Nexus Auto | Mach-O auditing, nrea plan, architecture analyzer, regression benchmarks, multi-model research, security round 7 fixes | Mach-O 21 unit+9 integration tests; plan 14+5 tests + schema; architecture 13+9 tests; regression 6 scenarios/170 runs; multi-model 12 auto runs .48150577 (explicit models 403, NOT MEASURED); Firecrawl deep research doc; R7-1..R7-8 fixed; verify-all 29 steps 28 pass 1 skip; v0.3.0 release assets verified | 8f91365 |
