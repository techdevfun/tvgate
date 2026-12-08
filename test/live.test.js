import assert from "node:assert/strict";
import test from "node:test";

function softSkip(res) {
  return res.status === 403 || res.status === 429;
}

test("live: npm package name tvgate is still unclaimed (404)", async () => {
  let res;
  try {
    res = await fetch("https://registry.npmjs.org/tvgate");
  } catch {
    console.log("# SKIP npm name check: registry unreachable (soft skip)");
    return;
  }
  if (softSkip(res)) {
    console.log(
      `# SKIP npm name check: registry returned ${res.status} (soft skip)`,
    );
    return;
  }
  assert.equal(res.status, 404, `npm tvgate returned ${res.status}`);
});

test("live: org repo techdevfun/tvgate is 404 now or 200 after flip", async () => {
  let res;
  try {
    res = await fetch("https://api.github.com/repos/techdevfun/tvgate", {
      headers: { "User-Agent": "tvgate-live-test" },
    });
  } catch {
    console.log("# SKIP org repo check: GitHub API unreachable (soft skip)");
    return;
  }
  if (softSkip(res)) {
    console.log(
      `# SKIP org repo check: GitHub API returned ${res.status} (soft skip)`,
    );
    return;
  }
  assert.ok(
    res.status === 404 || res.status === 200,
    `org repo returned ${res.status}`,
  );
});

test("live: bulletin TV-2026-1017 still serves (source of the fixed builds)", async () => {
  let res;
  try {
    res = await fetch(
      "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/",
      { headers: { "User-Agent": "tvgate-live-test" } },
    );
  } catch {
    console.log(
      "# SKIP bulletin check: teamviewer.com unreachable (soft skip)",
    );
    return;
  }
  if (softSkip(res)) {
    console.log(
      `# SKIP bulletin check: teamviewer.com returned ${res.status} (soft skip)`,
    );
    return;
  }
  assert.equal(res.status, 200, `bulletin returned ${res.status}`);
});

test("live: CVE-2026-125690 record still serves", async () => {
  let res;
  try {
    res = await fetch("https://www.cve.org/CVERecord?id=CVE-2026-125690", {
      headers: { "User-Agent": "tvgate-live-test" },
    });
  } catch {
    console.log("# SKIP CVE check: cve.org unreachable (soft skip)");
    return;
  }
  if (softSkip(res)) {
    console.log(`# SKIP CVE check: cve.org returned ${res.status} (soft skip)`);
    return;
  }
  assert.equal(res.status, 200, `CVE record returned ${res.status}`);
});
