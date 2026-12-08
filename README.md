# tvgate

Find every TeamViewer install on a host and judge it against bulletin TV-2026-1017 (CVE-2026-125690, CVSS 10.0) - before an attacker finds the one you forgot.

![tvgate demo](demo/tvgate-demo.gif)

tvgate is a zero-dependency TypeScript CLI. It sweeps the package database, known install paths, a bounded filesystem walk, running processes and the service state, then judges each install against the fixed build of its own branch. One command, offline, no account, no agent, no telemetry.

## The problem

A remote-access tool is the worst place to have a zero-click vulnerability: the tool itself is the way in. On 7 December 2026 TeamViewer published bulletin TV-2026-1017 for CVE-2026-125690, an unauthenticated remote code execution chain with a CVSS 3.1 score of 10.0. No user interaction, low complexity, no privileges needed.

The question is not whether you have TeamViewer. It is whether you know everywhere it is installed. Fleets always have installs the inventory never saw: a Host on an old laptop, a QuickSupport left in Downloads, a vendor machine nobody owns. Independent data: Acronis analysed about 1.8 million endpoints (01/2025-03/2026) and found 63% had two or more remote-access tools installed, 22% had three or more.

## Install

npm is not published yet (the package name `tvgate` is unclaimed; publishing waits on the maintainer). Install from source:

```sh
git clone https://github.com/techdevfun/tvgate.git
cd tvgate
npm ci
npm run build
npm link
```

Requires Node 20 or later. Zero runtime dependencies.

## Usage

```sh
tvgate init                                  # scaffold tvgate.json + tvgate.config.json
tvgate scan                                  # sweep this host, print the verdict table
tvgate scan --json                           # same, as JSON
tvgate check                                 # one-line CI gate: GATE PASS / GATE FAIL
tvgate inventory --format json               # export this host's inventory
tvgate merge host-a.json host-b.json         # fleet view from host inventories (offline)
tvgate playbook --os linux                   # first-hour stopgap commands (printed, never run)
tvgate diff --baseline last-week.json        # regression vs a baseline inventory
tvgate explain cve                           # the facts, with sources and checked dates
tvgate explain branches                      # fixed builds per branch and platform
```

`scan` accepts a root to sweep (`tvgate scan /path/to/fixture-root`), which is how the fixtures in `test/fixtures/` are checked. `check` accepts `--root` too.

## Verdicts

Each install gets one verdict, then the host takes the worst:

| Verdict | Meaning |
| --- | --- |
| EXPOSED | Below its branch's fixed build, and reachable: the service or a process is running, reachability could not be excluded, or it is a portable client that can run at any time. |
| AT-RISK | Below its branch's fixed build, but the service is confirmed stopped. Still must be patched before restarting. |
| SAFE | At or above the fixed build of its branch. |
| UNKNOWN | Branch not recognised, version unparseable, or the sweep could not run. Never inferred SAFE from missing data. |

Exit codes: `0` SAFE, `1` EXPOSED or AT-RISK, `2` UNKNOWN or input error.

Fixed builds come from the bulletin, one per branch (a single threshold would be wrong here):

| Branch | Fixed build |
| --- | --- |
| 15.84 (current desktop, Windows/Linux/macOS) | 15.84.7 |
| 15.64 (Windows 7/8) | 15.64.12 |
| 14.7 | 14.7.48883 |
| 13.2 Windows / Linux / macOS | 13.2.36233 / 13.2.154025 / 13.2.154024 |

Mobile fixed builds (QuickSupport Android 15.84.325, iOS 15.84.419, Host Android 15.84.326, Assist AR and SDK builds) live in the branch table and in `tvgate explain branches`. A host CLI cannot observe a phone install, so no verdict is ever derived from them.

The patch window is a count of days since disclosure (7 December 2026). The vendor published no patch deadline for this CVE, so tvgate invents none.

## Example

```sh
$ tvgate scan test/fixtures/fleet-mixed --as-of 2026-12-08
tvgate scan: test/fixtures/fleet-mixed (as of 2026-12-08)
coverage: roots test/fixtures/fleet-mixed/opt, test/fixtures/fleet-mixed/usr/bin, test/fixtures/fleet-mixed/usr/local/bin; depth 4; 8 files scanned; sources: known-path, filesystem-walk, service, process
patch window: day 1 since disclosure 2026-12-07 (bulletin TV-2026-1017, CVE-2026-125690, CVSS 10.0)

PRODUCT                 VERSION        BRANCH  FIXED         VERDICT   PATH
Host                    14.7.48800     14.7    14.7.48883    EXPOSED   test/fixtures/fleet-mixed/opt/teamviewer-host/teamviewer
Full Client             13.2.36200     13.2    13.2.36233    EXPOSED   test/fixtures/fleet-mixed/opt/teamviewer-legacy/teamviewer
QuickSupport Portable   15.82.0        15.84   15.84.7       EXPOSED   test/fixtures/fleet-mixed/opt/teamviewer-qs/TeamViewerQS
Full Client             15.84.7        15.84   15.84.7       SAFE      test/fixtures/fleet-mixed/opt/teamviewer/teamviewer

Verdict: EXPOSED (3 exposed, 0 at-risk, 0 unknown, 1 safe) - exit 1
```

Then stop the bleeding and verify:

```sh
$ tvgate playbook --os linux     # stop service, update, verify - commands for you to run
$ tvgate check                   # GATE PASS - SAFE
```

## Where rivals beat us

Honest comparison, checked 2026-12-08:

- **TeamViewer Management Console (vendor):** real fleet inventory and patch status, managed updates, central policy. Beats tvgate on anything multi-host and managed. Needs a TeamViewer account, an agent on every host, and data through the vendor cloud; it cannot run offline, has no CI gate, and cannot find an install with no agent on it.
- **Uptycs / Tenable / Qualys:** full vulnerability management across every CVE, with agents and consoles. Beats tvgate on breadth and reporting. Heavy, paid, and none of them is a one-command local verdict against this bulletin's branch table.
- **Intune / Jamf / endpoint management:** query installed software across the fleet. Beats tvgate on scale. Only lists what the package database knows: no portable binary, no stray QuickSupport, no CVE verdict, no playbook.
- **Manual checks (`winget list`, `dpkg -l`, Help > About):** free and always available. Beats tvgate on zero setup. No filesystem sweep, no service/process check, no branch table, no gate.

tvgate wins one narrow thing: turning "do you know everywhere TeamViewer is installed" into a verdict you can run in one command, offline, with no account - including the installs the package database never saw.

## Honest limits

- A sweep that finds nothing is not proof there is none. Every scan prints its coverage (roots, depth, files scanned, sources used); read it.
- The filesystem walk is bounded (default depth 4, 20,000 files). Deep or oddly placed installs can be missed. Widen `roots` and `maxDepth` in `tvgate.config.json` if your estate needs it.
- Mobile installs are in the branch table and `explain` only. tvgate cannot verify a phone from a host CLI; use your MDM export for those.
- The server-side block (unpatched devices only accept partners they have connected to before) is vendor-side state. tvgate cannot observe it and counts an unpatched install as EXPOSED anyway, because the vendor says the block does not replace the patch.
- Version reading trusts the binary's `--version` output or a version-shaped token in the file. A tampered binary can lie; this is a discovery tool, not a forensic one.
- Windows registry detection is not implemented in 0.1.0: known paths and the walk cover the common cases, and the fixture suite records which OS paths were verified live (Linux) and which were not (Windows, macOS).
- tvgate never reads or prints TeamViewer IDs, passwords, session tokens or logs that contain them. The sweep reads versions, paths and service state only.

## Shape-repeat, stated plainly

This is the tenth CLI in the same verdict family from this author. What is genuinely different here, not a re-skin: the core is discovery (finding installs the inventory forgot - filesystem sweep plus package database plus process plus service), the verdict is a four-branch table with a different fixed build per branch and per OS instead of one threshold, and the verdict carries a patch-window countdown from the disclosure date. If you only need to check one known binary against one version, this tool is overkill.

## Roadmap

- Windows registry source (HKLM uninstall keys) for installs the walk misses.
- MDM export import for mobile installs (verdicts from an export file, still offline).
- `inventory --format sarif` for code-scanning pipelines.
- `--watch` mode for a daily cron that diffs against yesterday's baseline.

## Facts and sources

- Bulletin TV-2026-1017, 7 December 2026: https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/
- CVE-2026-125690: https://www.cve.org/CVERecord?id=CVE-2026-125690
- Secondary issue CVE-2026-125686 (TeamViewer Audio driver LPE, Windows 15.80-15.83, fixed 15.84): Uptycs threat bulletin, 2026-12-07. It does not change any verdict: every version below 15.84.7 is already EXPOSED for CVE-2026-125690.
- Acronis endpoint data via ingite.com, read 2026-12-08.
- All facts above were checked on 2026-12-08. Run `tvgate explain <topic>` for the same facts inside the tool.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports that include a `tvgate scan --json` excerpt (with paths redacted if you like) are the most useful kind.

## License

MIT. See [LICENSE](LICENSE).

tvgate is not affiliated with TeamViewer GmbH. TeamViewer is a trademark of TeamViewer GmbH.
