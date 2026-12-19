import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// `cm.ts monitor` against a fake indexer: what it says about the mapping of the alert index.
const dir = mkdtempSync(join(tmpdir(), "monitor-"));
writeFileSync(join(dir, "password"), "example");

const ALERTS = ".opendistro-alerting-alerts";
const mapping = (key: object) =>
  Response.json({ [ALERTS]: { mappings: { properties: { agg_alert_content: { properties: { bucket: { properties: { key } } } } } } } });
let reply: () => Response;
let requests: string[] = [];

const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch(req) {
    const path = new URL(req.url).pathname;
    requests.push(`${req.method} ${path}`);
    if (path === `/${ALERTS}/_mapping`) return reply();
    if (path.endsWith("/_search")) return Response.json({ hits: { hits: [] } });
    return Response.json({ _id: "new" }, { status: 201 });
  },
});
afterAll(() => {
  server.stop(true);
  rmSync(dir, { recursive: true });
});

async function monitor(answer: () => Response) {
  reply = answer;
  requests = [];
  const p = Bun.spawn(["bun", join(import.meta.dir, "../scripts/cm.ts"), "monitor", "cases-stale.json"], {
    env: { ...process.env, WAZUH_INDEXER_URL: server.url.origin, WAZUH_INDEXER_USER: "anna", WAZUH_INDEXER_PASSWORD_FILE: join(dir, "password"), WAZUH_INDEXER_CA: "" },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [err, code] = await Promise.all([new Response(p.stderr).text(), p.exited]);
  expect(code).toBe(0);
  return err.trim();
}

test("warns before the deployment when the key is mapped as text", async () => {
  expect(await monitor(() => mapping({ type: "text" }))).toContain("bucket.key as text");
  expect(requests[0]).toBe(`GET /${ALERTS}/_mapping`);
});
test("is silent when the key is an object or no alert is stored", async () => {
  expect(await monitor(() => mapping({ properties: { source_ip: { type: "text" } } }))).toBe("");
  expect(await monitor(() => Response.json({}, { status: 404 }))).toBe("");
});
test("says so when the mapping cannot be read", async () => {
  expect(await monitor(() => Response.json({}, { status: 403 }))).toContain("cannot read the mapping");
});
