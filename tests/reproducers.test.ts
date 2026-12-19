import { afterEach, expect, test } from "bun:test";
import { Refused, remove, throwawayOpenSearch, type Reply } from "../reproducers/lib";

const servers: ReturnType<typeof Bun.serve>[] = [];
const saved = process.env.OPENSEARCH_URL;
afterEach(() => {
  servers.splice(0).forEach((s) => s.stop(true));
  if (saved === undefined) delete process.env.OPENSEARCH_URL;
  else process.env.OPENSEARCH_URL = saved;
});

const search = (value: number, failed = 0) => ({ timed_out: false, _shards: { failed }, hits: { total: { value } } });

function cluster(status: number, monitors: unknown, indices: string[] = []) {
  const s = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch(req) {
      const path = new URL(req.url).pathname;
      if (path === "/") return Response.json({ version: { number: "3.6.0" } });
      if (path === "/_cat/indices") return Response.json(indices.map((index) => ({ index })));
      return Response.json(monitors, { status });
    },
  });
  servers.push(s);
  process.env.OPENSEARCH_URL = s.url.href;
}

test("an empty cluster is accepted", async () => {
  cluster(200, search(0));
  expect(await throwawayOpenSearch()).toBeFunction();
});

test.each([
  ["monitors", 200, search(1), []],
  ["a failed shard", 200, search(0, 1), []],
  ["404 without the plugin", 404, { error: "no handler" }, []],
  ["an error that carries zero hits", 500, search(0), []],
  ["an unexpected body", 200, {}, []],
  ["Wazuh indices", 200, search(0), ["wazuh-findings-v5-other"]],
  ["stored alerts", 200, search(0), [".opendistro-alerting-alerts"]],
])("refuses a cluster with %s", async (_, status, monitors, indices) => {
  cluster(status, monitors, indices);
  await expect(throwawayOpenSearch()).rejects.toBeInstanceOf(Refused);
});

test.each<[string, Reply, number]>([
  ["index removed", { status: 200, body: { acknowledged: true } }, 0],
  ["document removed", { status: 200, body: { _id: "x", _version: 2, result: "deleted" } }, 0],
  ["monitor removed", { status: 200, body: { _id: "x", _version: 2 } }, 0],
  ["channel removed", { status: 200, body: { delete_response_list: { x: "OK" } } }, 0],
  ["delete by query finished", { status: 200, body: { deleted: 1, timed_out: false, version_conflicts: 0, failures: [] } }, 0],
  ["index removal not acknowledged", { status: 200, body: { acknowledged: false } }, 1],
  ["channel kept", { status: 200, body: { delete_response_list: { x: "FORBIDDEN" } } }, 1],
  ["an empty 200", { status: 200, body: {} }, 1],
  ["404 for an unknown route", { status: 404, body: { error: { type: "resource_not_found_exception" } } }, 1],
  ["document already gone", { status: 404, body: { result: "not_found" } }, 0],
  ["index already gone", { status: 404, body: { error: { type: "index_not_found_exception" } } }, 0],
  ["404 from something else", { status: 404, body: "not found" }, 1],
  ["forbidden", { status: 403, body: {} }, 1],
  ["server error", { status: 500, body: {} }, 1],
  ["delete by query left documents", { status: 200, body: { deleted: 1, timed_out: false, version_conflicts: 1, failures: [] } }, 1],
])("cleanup: %s", async (_, reply, left) => {
  expect(await remove(async () => reply, "DELETE", "/x")).toHaveLength(left);
});

test("cleanup: a dropped connection is reported, not thrown", async () => {
  const api = async () => { throw new Error("connection refused"); };
  expect((await remove(api, "DELETE", "/x"))[0]).toContain("connection refused");
});

test("a script whose cleanup is refused exits with 3", async () => {
  const s = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => Response.json({}, { status: 403 }) });
  servers.push(s);
  const script = `
    import { removeAtEnd, reproduce } from "./reproducers/lib";
    await reproduce(async () => {
      removeAtEnd(async (m, p) => ({ status: (await fetch("${s.url.href}x")).status, body: {} }), "DELETE", "/x");
    });`;
  const p = Bun.spawn([process.execPath, "-e", script], { cwd: import.meta.dir + "/..", stdout: "pipe", stderr: "pipe" });
  expect(await p.exited).toBe(3);
  expect(await new Response(p.stderr).text()).toContain("DELETE /x -> 403");
});
