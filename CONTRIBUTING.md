# Contributing to tvgate

## Ground rules

- English only, ASCII only, in every file that ships. No em dashes: use `-`.
- Never add exploit code, vulnerability-mechanism speculation, or a claim that CVE-2026-125690 has been exploited. There is no evidence it has.
- Never invent a patch deadline. The vendor published none.
- Never read, print or store TeamViewer IDs, passwords or session tokens. Tests assert scan output contains no bare 9-10 digit number.
- The tool never stops, starts, updates or removes anything. `playbook` prints commands for the operator to run.
- `scan`, `check`, `inventory`, `merge` and `diff` are 100% offline. No network call in those paths, ever.

## Development

```sh
npm ci
npm run build
npm test            # unit + e2e (55 tests)
node --test test/live.test.js   # live smoke: bulletin, CVE record, npm/org name checks
npm run lint        # eslint + prettier
node scripts/preflight.js      # Rule 7: ASCII, internal names, em/en dashes, TeamViewer IDs
```

## Fixtures

Verdict fixtures live in `test/fixtures/` with a `*.PROVENANCE.json` sidecar each: ground truth, exit code, kind (SYNTHETIC or RECORDED) and sources. If you change a fixture, update its provenance file in the same commit. The recorded `.deb` version (15.84.7, downloaded 2026-12-08) is documented in `test/fixtures/recorded-deb.PROVENANCE.json`; the .deb itself is not shipped.

## Demo

`demo/transcript.txt` is captured from the real CLI by `scripts/capture-demo.sh`. Never hand-edit it. `scripts/render-gif.py` renders `demo/tvgate-demo.gif` from it. If you change CLI output, re-capture and re-render, then eyeball the frames (title, scan table, verdict, end card) for cut-off text.

## Pull requests

- One change per PR, with a test that pins the behaviour.
- Update the README "Honest limits" section when a change adds a limit.
- Keep the public surface ASCII-only: `node scripts/preflight.js` must pass.
