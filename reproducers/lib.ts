/** Shared helpers of the reproducers: an HTTP client, checks and exit codes. */
import { readFileSync } from "node:fs";

export type Doc = Record<string, any>;
export type Reply = { status: number; body: any };
export type Client = (method: string, path: string, body?: unknown) => Promise<Reply>;

/** The environment does not fit the reproducer: nothing was tested. */
export class Refused extends Error {}

function client(base: string, headers: Record<string, string>, ca?: string): Client {
  return async (method, path, body) => {
    const res = await fetch(base.replace(/\/$/, "") + path, {
      method,
      headers: { "Content-Type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      tls: ca ? { ca } : undefined,
    } as RequestInit);
    const text = await res.text();
    let parsed: any = text;
    try {
      parsed = JSON.parse(text);
    } catch {}
    return { status: res.status, body: parsed };
  };
}

/** Like the client, but any status of 300 or more is an error. */
export async function must(api: Client, method: string, path: string, body?: unknown): Promise<any> {
  const r = await api(method, path, body);
  if (r.status >= 300) throw new Error(`${method} ${path} -> ${r.status}: ${JSON.stringify(r.body).slice(0, 600)}`);
  return r.body;
}

/**
 * A throwaway OpenSearch without the security plugin. The reproducers delete the alert index, so
 * this refuses any cluster that holds Wazuh indices, monitors or stored alerts.
 */
export async function throwawayOpenSearch(): Promise<Client> {
  const url = process.env.OPENSEARCH_URL;
  if (!url) throw new Refused("set OPENSEARCH_URL to a throwaway OpenSearch, see reproducers/README.md");
  const api = client(url, {});
  const info = await must(api, "GET", "/");
  console.log(`OpenSearch ${info.version.number}`);
  const indices: Doc[] = await must(api, "GET", "/_cat/indices?format=json&expand_wildcards=all&h=index");
  const foreign = indices.map((i) => i.index as string).filter((i) => i.includes("wazuh") || i === ".opendistro-alerting-alerts");
  if (foreign.length) throw new Refused(`not a throwaway cluster, found: ${foreign.slice(0, 5).join(", ")}`);
  const monitors = await api("POST", "/_plugins/_alerting/monitors/_search", { size: 0, query: { match_all: {} } });
  // 404: the monitor index does not exist yet
  if (monitors.status !== 404 && monitors.body.hits?.total?.value !== 0) throw new Refused("the cluster has monitors");
  return api;
}

/** A Wazuh 5 test installation, configured like scripts/cm.ts. */
export async function wazuhIndexer(): Promise<Client> {
  const env = (name: string) => {
    const v = process.env[name];
    if (!v) throw new Refused(`missing environment variable ${name}`);
    return v;
  };
  const password = readFileSync(env("WAZUH_INDEXER_PASSWORD_FILE"), "utf8").trim();
  const auth = Buffer.from(`${env("WAZUH_INDEXER_USER")}:${password}`).toString("base64");
  const ca = process.env.WAZUH_INDEXER_CA ? readFileSync(process.env.WAZUH_INDEXER_CA, "utf8") : undefined;
  const api = client(env("WAZUH_INDEXER_URL"), { Authorization: `Basic ${auth}` }, ca);
  if (process.env.REPRODUCER_CONFIRM !== "test-installation")
    throw new Refused("this writes synthetic findings: set REPRODUCER_CONFIRM=test-installation on a test installation");
  const info = await must(api, "GET", "/");
  console.log(`Wazuh indexer, OpenSearch ${info.version.number}`);
  return api;
}

const different: string[] = [];

/** Compare one observation with the documented behaviour. */
export function check(what: string, actual: unknown, expected: unknown) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  console.log(`${ok ? "as described" : "DIFFERENT   "}  ${what}: ${JSON.stringify(actual)}${ok ? "" : `, described ${JSON.stringify(expected)}`}`);
  if (!ok) different.push(what);
}

/** Exit 0: reproduced as described. 1: different behaviour. 2: nothing was tested. */
export async function reproduce(body: () => Promise<void>) {
  try {
    await body();
  } catch (e) {
    console.error(`${e instanceof Refused ? "refused" : "error"}: ${(e as Error).message}`);
    process.exit(2);
  }
  console.log(different.length ? `\nbehaviour differs in ${different.length} point(s)` : "\nreproduced as described");
  process.exit(different.length ? 1 : 0);
}

export const sleep = (seconds: number) => new Promise((r) => setTimeout(r, seconds * 1000));

/** One synthetic finding in wazuh-findings-v5-other, written the way a detector writes it. */
export async function syntheticFinding(api: Client, id: string) {
  await must(api, "PUT", `/wazuh-findings-v5-other/_create/${id}?refresh=true`, {
    "@timestamp": new Date().toISOString(),
    event: { doc_id: `${id}-event` },
    source: { ip: "192.0.2.10" },
    wazuh: {
      agent: { id: "999999", name: "agent-that-does-not-exist" },
      integration: { name: "reproducer", category: "other" },
      rule: { id, title: "Synthetic finding of a reproducer", level: "informational" },
    },
  });
  const hit = async () => {
    const r = await must(api, "POST", "/wazuh-findings-v5-other/_search", { query: { ids: { values: [id] } } });
    return r.hits.hits[0];
  };
  const index: string = (await hit())._index;
  return {
    index,
    read: async () => (await hit())._source.wazuh.case,
    /** The endpoint the dashboard uses. Returns the status of the item, not of the request. */
    updateCase: async (body: Doc) => {
      const r = await must(api, "PUT", "/_plugins/_security_analytics/findings/_update", {
        findings: [{ _id: id, _index: index, case: body }],
      });
      await must(api, "POST", `/${index}/_refresh`);
      return r.items[0].status as number;
    },
    /** The change that Clean case makes: the whole object goes. */
    removeCase: () =>
      must(api, "POST", `/${index}/_update/${id}?refresh=true`, { script: { lang: "painless", source: "ctx._source.wazuh.remove('case')" } }),
    remove: () => api("DELETE", `/${index}/_doc/${id}?refresh=true`),
  };
}
