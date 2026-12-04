# Auditor agent

Lab-only, defensive, synthetic-only.

The auditor is the second agent in the entry. It does not re-run the
Sandbox and does not re-learn what Domonique already learned — it
replays her decision trace from the same datapack (here, the local
trace files in `results/traces/`) and answers, with evidence,
"why did the agent do that?" — in under two minutes.

## Run

```sh
node agents/auditor/auditor.js P4-P01
node agents/auditor/auditor.js --all
```

Run the defender first (`node agents/defender/defender.js`), so the
traces exist. Exit 0 only when every requested trace exists and passes.

## Meko

In the live entry the auditor reads the same `meko_default_datapack`
the defender writes to. `mcp.json` in this folder is the client
template — same rule as the defender: **never paste a real key into
it.** Use a local `mcp.local.json` copy (git-ignored) for a filled-in
config.
