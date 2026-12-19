import { afterAll, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// scripts/cases.ts against a fake indexer: request sizes, partial failures and the export file.
const dir = mkdtempSync(join(tmpdir(), "cases-"));
writeFileSync(join(dir, "password"), "example");

let hits: object[] = [];
let failing = "";
let updates: any[][] = [];
let queries: any[] = [];

const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(req) {
    const path = new URL(req.url).pathname;
    const body: any = await req.json().catch(() => undefined);
    if (path.endsWith("/_search/point_in_time")) return Response.json({ pit_id: "pit" });
    if (path === "/_search") {
      queries.push(body.query);
      return Response.json({ hits: { hits } });
    }
    if (path.endsWith("/findings/_update")) {
      updates.push(body.findings);
      const items = body.findings.map((f: any) => (f._id === failing ? { _id: f._id, status: 404, error: "missing" } : { _id: f._id, status: 200 }));
      return Response.json({ items }, { status: items.some((i: any) => i.status === 404) ? 207 : 200 });
    }
    return new Response("unexpected request", { status: 500 });
  },
});
afterAll(() => {
  server.stop(true);
  rmSync(dir, { recursive: true });
});
beforeEach(() => {
  hits = Array.from({ length: 23 }, (_, i) => ({ _id: `f${i}`, _index: ".ds-x-000001", sort: [i], _source: { "@timestamp": "t", wazuh: { case: { status: "completed" } } } }));
  failing = "";
  updates = [];
  queries = [];
});

async function cases(...args: string[]) {
  const p = Bun.spawn(["bun", join(import.meta.dir, "../scripts/cases.ts"), ...args], {
    env: { ...process.env, WAZUH_INDEXER_URL: server.url.href, WAZUH_INDEXER_USER: "anna", WAZUH_INDEXER_PASSWORD_FILE: join(dir, "password"), WAZUH_INDEXER_CA: "" },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  return { out, err, code };
}
const set = ["set", "--query", "x", "--status", "error", "--title", "t", "--severity", "low"];

test("set changes nothing without --apply and leaves out findings that have a case", async () => {
  expect((await cases(...set)).code).toBe(0);
  expect(updates).toEqual([]);
  expect(queries[0].bool.must_not).toEqual([{ exists: { field: "wazuh.case" } }]);
});

test("set sends at most 10 findings per request, with the user and the times", async () => {
  const r = await cases(...set, "--apply");
  expect([r.code, r.out.includes("23 case(s) written, 0 failed")]).toEqual([0, true]);
  expect(updates.map((u) => u.length)).toEqual([10, 10, 3]);
  expect(updates[0][0].case.user).toEqual({ name: "anna" });
  expect(updates[0][0].case.created_at).toBe(updates[0][0].case.updated_at);
});

test("set reports a partial failure (207)", async () => {
  failing = "f12";
  const r = await cases(...set, "--apply");
  expect([r.code, r.err.trim(), r.out.includes("22 case(s) written, 1 failed")]).toEqual([1, "f12: 404 missing", true]);
});

test("set stops when more findings match than --max", async () => {
  expect((await cases(...set, "--apply", "--max", "5")).code).not.toBe(0);
  expect(updates).toEqual([]);
});

test("export writes a private file and does not overwrite one", async () => {
  const file = join(dir, "out.ndjson");
  expect((await cases("export", file)).code).toBe(0);
  expect(readFileSync(file, "utf8").trim().split("\n")).toHaveLength(23);
  expect(statSync(file).mode & 0o777).toBe(0o600);
  expect((await cases("export", file)).code).not.toBe(0);
});
