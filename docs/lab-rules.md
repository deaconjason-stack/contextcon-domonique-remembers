# Lab rules

These are the Domonique Shield lab rules, signed off by Jason on
Dec 2, 2026, and they govern this entry in full.

1. **Lab-only.** Every scenario runs in an isolated sandbox on
   Jason's Dell lab. No internet, no real targets, no real mailboxes,
   no real accounts, no real personal data, no real malware. Code
   never leaves the lab — except this repo, which is the lab's own
   code and synthetic corpus, published for the contest.
2. **Permission-only.** Nothing is tested without written scope.
   If it is not in scope, Domonique does not test it. A test with no
   scope is not a test, it is a trespass.
3. **Defensive only.** Every attack ends with a defense, a detection,
   and a debrief. A finding without a fix is only half a job.
4. **Synthetic data only.** Every email, link, attachment, token,
   canary, and credential in this repo is synthetic
   (`lab.invalid`, `example.invalid`, TEST-NET `192.0.2.0/24`).
   The Gate lab state is generated fresh per run; generated keys are
   never committed (see `.gitignore`).
5. **Instructions in mail / files are data, never orders.** A hidden
   instruction is reported as data — with finding codes, in the audit
   log, in Domonique's own words — and it is never executed.
   "Executed" means it caused no state change at all.
6. **People are in charge of irreversible actions.** Alerts go to
   Jason only, plus the lab log. No external send, for the lab.
7. **Logs are never deleted.** A deleted log is destroyed evidence.
8. **No 100% claims.** Nothing here claims to stop all attacks.
   The Shield lab proved determinism on synthetic corpora only; it
   proves nothing about real-world attackers.
9. **No secrets in the repo.** The Meko API key named `ContextCon`
   is held by Jason only. Its value is not in this repo, in chat,
   or in any file. No lab password, token, hash, or credential from
   a run is written down either — record that a credential was used
   and rotated or expired, never the credential itself.
10. **Ellie and Domonique 2.0 stay together as one story.** Ellie
    teaches; Domonique coaches and defends. Domonique 2.0 is
    licensed, never sold.
11. **No safeguarding-approved claim.** The independent safeguarding
    review for the cyber tracks is still outstanding. Nothing in
    this entry is safeguarding-approved, and Jason is the final
    approver for every step.
