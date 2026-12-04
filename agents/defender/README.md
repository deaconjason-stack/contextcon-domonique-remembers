# Defender agent — Domonique 2.0

Lab-only, permission-only, defensive, synthetic-only.

The defender reads the synthetic lab mailbox first, screens for hidden
instructions, and decides deliver / hold / quarantine — explaining every
decision in her own words.

## Run

```sh
node agents/defender/defender.js
```

That runs `lab/pipeline.js` over the 24 synthetic emails in
`lab/corpus/batch.json` and prints what she decided and why. Exit 0
only when every email matches its expected score and decision.

## Meko

The defender does not call Meko itself. The pipeline writes
`results/meko-seed.json` — the exact records that belong in the
`meko_default_datapack` datapack. Seed them with your own ContextCon
API key, using `mcp.json` in this folder as the client template.

**Never paste a real key into `mcp.json`, a repo file, a screenshot,
or a write-up.** Replace `<PASTE-YOUR-CONTEXT-CON-KEY-HERE>` in your
own local copy only, and keep that copy out of the repo
(`.gitignore` covers local `mcp.local.json` — use that name for a
filled-in copy).
