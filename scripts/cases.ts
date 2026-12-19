#!/usr/bin/env bun
/**
 * cases.ts: list, set and export Wazuh 5 cases (the wazuh.case object of a finding).
 *
 * Usage:
 *   bun scripts/cases.ts list [--status active,acknowledged]
 *   bun scripts/cases.ts set --query '<query string>' --status <s> --title <t> --severity <s>
 *                            [--comment <text>] [--tags a,b] [--since 24h] [--max 100] [--apply]
 *   bun scripts/cases.ts export <file.ndjson> [--status completed,error,audit,deleted]
 *
 * `set` opens one case per matching finding. It only prints the matches until --apply is given,
 * and it skips findings that already have a case, so it never replaces existing comments.
 * The update endpoint stores user and timestamps as sent, so this script fills them in the way
 * the dashboard does.
 * `export` writes whole findings, one JSON document per line, to a new file with mode 0600.
 *
 * Environment: the same WAZUH_INDEXER_* variables as scripts/cm.ts.
 */
import { closeSync, openSync, readFileSync, writeSync } from "node:fs";
import { parseArgs } from "node:util";

const FINDINGS = "wazuh-findings-v5-*";
const BULK = 10; // default of plugins.security_analytics.max_case_management_bulk_size
const PAGE = 500;

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`missing environment variable ${name}`);
  return v;
}

const BASE = env("WAZUH_INDEXER_URL").replace(/\/$/, "");
const USER = env("WAZUH_INDEXER_USER");
const PASSWORD = readFileSync(env("WAZUH_INDEXER_PASSWORD_FILE"), "utf8").trim();
const AUTH = "Basic " + Buffer.from(`${USER}:${PASSWORD}`).toString("base64");
const CA = process.env.WAZUH_INDEXER_CA ? readFileSync(process.env.WAZUH_INDEXER_CA, "utf8") : undefined;

async function must(method: string, path: string, body?: unknown): Promise<any> {
  const res = await fetch(BASE + path, {
    method,
    headers: { Authorization: AUTH, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    tls: CA ? { ca: CA } : undefined,
  } as RequestInit);
  const text = await res.text();
  if (res.status >= 300) throw new Error(`${method} ${path} -> ${res.status}: ${text.slice(0, 800)}`);
  return JSON.parse(text);
}

type Hit = { _id: string; _index: string; _source: any; sort: unknown[] };

/** All matching findings, read page by page from a point in time. */
async function* search(query: unknown, source: string[] | boolean): AsyncGenerator<Hit> {
  let { pit_id } = await must("POST", `/${FINDINGS}/_search/point_in_time?keep_alive=2m`);
  try {
    let after: unknown[] | undefined;
    while (true) {
      const r = await must("POST", "/_search", {
        size: PAGE,
        pit: { id: pit_id, keep_alive: "2m" },
        query,
        _source: source,
        sort: [{ "@timestamp": "asc" }, { _shard_doc: "asc" }],
        ...(after && { search_after: after }),
      });
      pit_id = r.pit_id ?? pit_id;
      const hits: Hit[] = r.hits.hits;
      yield* hits;
      if (hits.length < PAGE) return;
      after = hits.at(-1)!.sort;
    }
  } finally {
    await must("DELETE", "/_search/point_in_time", { pit_id: [pit_id] });
  }
}

const { values: o, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    status: { type: "string" },
    query: { type: "string" },
    title: { type: "string" },
    severity: { type: "string" },
    comment: { type: "string" },
    tags: { type: "string" },
    since: { type: "string", default: "24h" },
    max: { type: "string", default: "100" },
    apply: { type: "boolean", default: false },
  },
});
const [command, file] = positionals;
const statuses = (fallback: string) => ({ terms: { "wazuh.case.status": (o.status ?? fallback).split(",") } });

if (command === "list") {
  for await (const h of search(statuses("active,acknowledged"), ["@timestamp", "wazuh"])) {
    const c = h._source.wazuh.case;
    console.log(
      [c.updated_at ?? "-", c.status, c.severity ?? "-", c.priority ?? "-", c.user?.name ?? "-", c.title ?? "-", h._index, h._id].join("\t"),
    );
  }
} else if (command === "set") {
  for (const k of ["query", "status", "title", "severity"] as const) if (!o[k]) throw new Error(`--${k} is required`);
  const max = Number(o.max);
  const hits: Hit[] = [];
  const query = {
    bool: {
      filter: [{ query_string: { query: o.query } }, { range: { "@timestamp": { gte: `now-${o.since}` } } }],
      must_not: [{ exists: { field: "wazuh.case" } }],
    },
  };
  for await (const h of search(query, ["@timestamp", "wazuh.rule.title", "wazuh.agent.name"])) {
    hits.push(h);
    if (hits.length > max) throw new Error(`more than ${max} findings match, narrow --query or raise --max`);
  }
  for (const h of hits)
    console.log([h._source["@timestamp"], h._source.wazuh.agent?.name ?? "-", h._source.wazuh.rule?.title ?? "-", h._id].join("\t"));
  if (!o.apply) {
    console.log(`${hits.length} finding(s) would get a case, run again with --apply`);
  } else {
    let failed = 0;
    for (let i = 0; i < hits.length; i += BULK) {
      const now = new Date().toISOString();
      const r = await must("PUT", "/_plugins/_security_analytics/findings/_update", {
        findings: hits.slice(i, i + BULK).map((h) => ({
          _id: h._id,
          _index: h._index,
          case: {
            status: o.status,
            title: o.title,
            severity: o.severity,
            tags: o.tags ? o.tags.split(",") : [],
            user: { name: USER },
            created_at: now,
            updated_at: now,
            ...(o.comment && { comments: [{ author: USER, comment: o.comment, created_at: now, updated_at: now }] }),
          },
        })),
      });
      // 207 Multi-Status: some items can fail while the request succeeds
      for (const item of r.items.filter((x: any) => x.status >= 300)) {
        failed++;
        console.error(`${item._id}: ${item.status} ${item.error}`);
      }
    }
    console.log(`${hits.length - failed} case(s) written, ${failed} failed`);
    if (failed) process.exit(1);
  }
} else if (command === "export") {
  if (!file) throw new Error("export needs an output file");
  const fd = openSync(file, "wx", 0o600);
  let n = 0;
  for await (const h of search(statuses("completed,error,audit,deleted"), true)) {
    writeSync(fd, JSON.stringify({ _index: h._index, _id: h._id, _source: h._source }) + "\n");
    n++;
  }
  closeSync(fd);
  console.log(`${n} case(s) written to ${file}`);
} else {
  console.error("usage: cases.ts <list|set|export>, see the header of this file");
  process.exit(2);
}
