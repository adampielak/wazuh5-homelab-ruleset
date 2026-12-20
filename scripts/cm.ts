#!/usr/bin/env bun
/**
 * cm.ts: deploy and test this ruleset through the Wazuh 5 Content Manager API.
 *
 * Usage:
 *   bun scripts/cm.ts deploy [integration...]   create or update content in the draft space
 *   bun scripts/cm.ts promote <draft|test>      promote draft -> test or test -> custom
 *   bun scripts/cm.ts test [integration...]     run tests/<integration>/*.yml through /logtest (test space)
 *   bun scripts/cm.ts status                    list content per space
 *   bun scripts/cm.ts wait [seconds]            wait until the draft policy exists and the Engine has the standard space (CI)
 *   bun scripts/cm.ts detector [integration...] create or update a detector per integration (custom space rules)
 *   bun scripts/cm.ts monitor [file...]         create or update the Alerting monitors in monitors/*.json
 *
 * Environment:
 *   WAZUH_INDEXER_URL     https://indexer.example.com:9200
 *   WAZUH_INDEXER_USER    user with Content Manager permissions
 *   WAZUH_INDEXER_PASSWORD_FILE  file holding the password (never put it on the command line)
 *   WAZUH_INDEXER_CA      CA certificate of the indexer (PEM)
 *
 * Layout (see README.md):
 *   ruleset.yml                       space settings: root decoder, policy metadata, integration order,
 *                                     standard integrations to enable (standard_enable)
 *   integrations/<name>/integration.yml
 *   integrations/<name>/decoders/*.yml   one decoder per file
 *   integrations/<name>/kvdbs/*.yml      one KVDB per file
 *   integrations/<name>/rules/*.yml      one Sigma rule per file
 *   tests/<name>/*.yml                   logtest cases (decode_space: standard runs the rules on events
 *                                        decoded by the Wazuh standard space)
 */
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const CM = "/_plugins/_content_manager";

type Doc = Record<string, any>;

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`missing environment variable ${name}`);
  return v;
}

const BASE = env("WAZUH_INDEXER_URL").replace(/\/$/, "");
const AUTH =
  "Basic " +
  Buffer.from(
    `${env("WAZUH_INDEXER_USER")}:${readFileSync(env("WAZUH_INDEXER_PASSWORD_FILE"), "utf8").trim()}`,
  ).toString("base64");
const CA = process.env.WAZUH_INDEXER_CA ? readFileSync(process.env.WAZUH_INDEXER_CA, "utf8") : undefined;

async function api(method: string, path: string, body?: unknown, timeoutMs?: number): Promise<{ status: number; json: any }> {
  const res = await fetch(BASE + path, {
    method,
    signal: timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined,
    headers: { Authorization: AUTH, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    tls: CA ? { ca: CA } : undefined,
  } as RequestInit);
  const text = await res.text();
  let json: any = text;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, json };
}

async function must(method: string, path: string, body?: unknown): Promise<any> {
  const r = await api(method, path, body);
  if (r.status >= 300) {
    const msg = JSON.stringify(r.json);
    throw new Error(`${method} ${path} -> ${r.status}: ${process.env.CM_DEBUG ? msg : msg.split("\\nList of errors")[0].slice(0, 1500)}`);
  }
  return r.json;
}

const yaml = (file: string): Doc => Bun.YAML.parse(readFileSync(file, "utf8")) as Doc;

function yamlFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort()
    .map((f) => join(dir, f));
}

/** All documents of one resource type in a space, read from the Content Manager indices. */
async function spaceDocs(kind: string, space: string): Promise<Doc[]> {
  const r = await must("POST", `/wazuh-threatintel-${kind}/_search`, {
    size: 1000,
    query: { term: { "space.name": space } },
  });
  return r.hits.hits.map((h: Doc) => h._source.document);
}

function ruleset(): Doc {
  return yaml(join(ROOT, "ruleset.yml"));
}

function selected(args: string[]): string[] {
  const order: string[] = ruleset().integrations;
  for (const a of args) if (!order.includes(a)) throw new Error(`unknown integration ${a}`);
  return args.length ? order.filter((i) => args.includes(i)) : order;
}

async function deploy(args: string[]) {
  const rs = ruleset();
  const names = selected(args);
  const integrations = await spaceDocs("integrations", "draft");
  const decoders = await spaceDocs("decoders", "draft");
  const kvdbs = await spaceDocs("kvdbs", "draft");
  const rules = await spaceDocs("rules", "draft");

  for (const name of names) {
    const dir = join(ROOT, "integrations", name);
    const spec = yaml(join(dir, "integration.yml"));
    if (spec.metadata.title !== name) throw new Error(`${dir}: metadata.title must be ${name}`);
    let integ = integrations.find((i) => i.metadata?.title === name);
    if (!integ) {
      const r = await must("POST", `${CM}/integrations`, { resource: spec });
      console.log(`integration ${name}: created ${r.message}`);
      integ = { id: r.message, decoders: [], kvdbs: [], rules: [] };
    } else {
      console.log(`integration ${name}: exists ${integ.id}`);
    }
    const iid: string = integ.id;

    // KVDBs first: decoders may reference them.
    for (const f of yamlFiles(join(dir, "kvdbs"))) {
      const res = yaml(f);
      const cur = kvdbs.find((k) => k.metadata?.title === res.metadata.title && integ.kvdbs?.includes(k.id));
      if (cur) {
        await must("PUT", `${CM}/kvdbs/${cur.id}`, { resource: res });
        console.log(`  kvdb ${res.metadata.title}: updated`);
      } else {
        const r = await must("POST", `${CM}/kvdbs`, { integration: iid, resource: res });
        console.log(`  kvdb ${res.metadata.title}: created ${r.message}`);
      }
    }
    for (const f of yamlFiles(join(dir, "decoders"))) {
      const res = yaml(f);
      const cur = decoders.find((d) => d.name === res.name);
      if (cur) {
        await must("PUT", `${CM}/decoders/${cur.id}`, { resource: res });
        console.log(`  decoder ${res.name}: updated`);
      } else {
        const r = await must("POST", `${CM}/decoders`, { integration: iid, resource: res });
        console.log(`  decoder ${res.name}: created ${r.message}`);
      }
    }
    for (const f of yamlFiles(join(dir, "rules"))) {
      const res = yaml(f);
      if (res.logsource?.product !== name) throw new Error(`${f}: logsource.product must be ${name}`);
      const own = rules.filter((r) => integ.rules?.includes(r.id));
      // Match by title; a renamed rule is found by its unchanged detection block instead.
      const byDetection = own.filter((r) => JSON.stringify(r.detection) === JSON.stringify(res.detection));
      const cur =
        own.find((r) => r.metadata?.title === res.metadata.title) ??
        (byDetection.length === 1 ? byDetection[0] : undefined);
      if (cur) {
        await must("PUT", `${CM}/rules/${cur.id}`, { resource: res });
        console.log(`  rule ${res.metadata.title}: updated`);
      } else {
        const r = await must("POST", `${CM}/rules`, { integration: iid, resource: res });
        console.log(`  rule ${res.metadata.title}: created ${r.message}`);
      }
    }
  }

  // Space policy: the root decoder is referenced by its UUID.
  const all = await spaceDocs("decoders", "draft");
  const root = all.find((d) => d.name === rs.root_decoder);
  if (!root) throw new Error(`root decoder ${rs.root_decoder} is not in the draft space`);
  const [policy] = await spaceDocs("policies", "draft");
  await must("PUT", `${CM}/policy/draft`, {
    resource: {
      metadata: rs.policy.metadata,
      root_decoder: root.id,
      integrations: policy.integrations,
      filters: policy.filters,
      enrichments: rs.policy.enrichments ?? policy.enrichments,
      enabled: true,
      index_unclassified_events: rs.policy.index_unclassified_events ?? false,
      index_discarded_events: rs.policy.index_discarded_events ?? false,
    },
  });
  console.log(`policy draft: root decoder ${rs.root_decoder} (${root.id})`);

  // Standard integrations the rules read that ship disabled; enabled is the only field the
  // standard space lets a user change (stored as a user override, kept across CTI updates).
  const wanted: string[] = rs.standard_enable ?? [];
  if (wanted.length) {
    const std = await spaceDocs("integrations", "standard");
    for (const title of wanted) {
      const i = std.find((d) => d.metadata?.title === title);
      if (!i) throw new Error(`standard integration ${title} not found`);
      if (i.enabled === true) {
        console.log(`standard ${title}: already enabled`);
        continue;
      }
      await must("PUT", `${CM}/integrations/${i.id}`, { resource: { enabled: true } });
      console.log(`standard ${title}: enabled (${i.id})`);
    }
  }
}

async function promote(space: string) {
  if (space !== "draft" && space !== "test") throw new Error("promote takes draft or test");
  const preview = await must("GET", `${CM}/promote?space=${space}`);
  console.log(JSON.stringify(preview.changes, null, 1));
  const r = await must("POST", `${CM}/promote`, { space, changes: preview.changes });
  console.log(`promoted ${space}: ${JSON.stringify(r)}`);
}

/** Read a dotted path from a nested object. */
function pick(obj: Doc, path: string): unknown {
  return path.split(".").reduce<any>((o, k) => (o == null ? undefined : o[k]), obj);
}

function same(actual: unknown, expected: unknown): boolean {
  if (expected === null) return actual == null; // null in a test means "field absent"
  return JSON.stringify(actual) === JSON.stringify(expected);
}

async function test(args: string[]) {
  const names = selected(args);
  const integrations = await spaceDocs("integrations", "test");
  let failed = 0;
  let passed = 0;
  for (const name of names) {
    const integ = integrations.find((i) => i.metadata?.title === name);
    if (!integ) throw new Error(`integration ${name} is not in the test space: deploy and promote draft first`);
    for (const f of yamlFiles(join(ROOT, "tests", name))) {
      const suite = yaml(f);
      for (const c of suite.cases as Doc[]) {
        const raw = {
          queue: c.queue ?? suite.queue ?? 1,
          location: c.location ?? suite.location ?? "/var/log/remote.log",
          event: typeof c.event === "string" ? c.event : JSON.stringify(c.event),
          trace_level: "NONE",
        };
        let out: Doc;
        let matches: Doc[];
        let engineError: string | undefined;
        if (suite.decode_space) {
          // Rules over events that another space decodes (e.g. the Wazuh standard space):
          // decode there, then run this integration's rules on the decoded event.
          const n = await must("POST", `${CM}/logtest/normalization`, { space: suite.decode_space, ...raw });
          out = n.message?.output ?? {};
          engineError = n.message?.error?.message ?? n.message?.error;
          const d = await must("POST", `${CM}/logtest/detection`, { space: "test", integration: integ.id, input: out });
          matches = d.message?.matches ?? [];
          if (!engineError && d.message?.status !== "success") engineError = `detection ${JSON.stringify(d.message)}`;
        } else {
          const r = await must("POST", `${CM}/logtest`, { space: "test", integration: integ.id, ...raw });
          out = r.message?.normalization?.output ?? r.normalization?.output ?? {};
          matches = r.message?.detection?.matches ?? r.detection?.matches ?? [];
          engineError = r.message?.normalization?.error?.message ?? r.message?.normalization?.error;
          const det = r.message?.detection;
          if (!engineError && det?.status !== "success") engineError = `detection ${JSON.stringify(det)}`;
        }
        const titles = matches.map((m) => m.rule?.title ?? m.title);
        const errors: string[] = engineError ? [`engine: ${typeof engineError === "string" ? engineError : JSON.stringify(engineError)}`] : [];
        for (const [k, v] of Object.entries(c.expect ?? {})) {
          const a = pick(out, k);
          if (!same(a, v)) errors.push(`${k}: expected ${JSON.stringify(v)}, got ${JSON.stringify(a)}`);
        }
        for (const t of c.rules ?? []) if (!titles.includes(t)) errors.push(`rule not matched: ${t}`);
        if (c.rules && !c.extra_rules_ok) {
          for (const t of titles) if (!c.rules.includes(t)) errors.push(`unexpected rule: ${t}`);
        }
        if (errors.length) {
          failed++;
          console.log(`FAIL ${name} :: ${c.name}\n  ${errors.join("\n  ")}`);
          if (process.env.CM_DEBUG) console.log(JSON.stringify({ out, matches }, null, 1));
        } else {
          passed++;
          console.log(`ok   ${name} :: ${c.name}`);
        }
      }
    }
  }
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
}

async function status() {
  for (const space of ["draft", "test", "custom"]) {
    const ints = await spaceDocs("integrations", space);
    const decs = await spaceDocs("decoders", space);
    const rules = await spaceDocs("rules", space);
    console.log(`${space}: ${ints.length} integrations, ${decs.length} decoders, ${rules.length} rules`);
    for (const i of ints) {
      console.log(`  ${i.metadata.title} (${i.category}) ${i.id}: ${i.decoders?.length ?? 0} decoders, ${i.rules?.length ?? 0} rules`);
    }
  }
}

/** Create or update one Security Analytics detector per integration, with its rules from the custom space. */
async function detector(args: string[]) {
  const ints = await spaceDocs("integrations", "custom");
  const existing: Doc[] = (
    await must("POST", "/_plugins/_security_analytics/detectors/_search", { size: 500, query: { match_all: {} } })
  ).hits.hits;
  for (const name of selected(args)) {
    const integ = ints.find((i) => i.metadata?.title === name);
    if (!integ) throw new Error(`${name}: not in the custom space (deploy and promote first)`);
    if (!integ.rules?.length) {
      console.log(`detector ${name}: no rules, skipped`);
      continue;
    }
    const body = {
      type: "detector",
      detector_type: name,
      name,
      enabled: true,
      schedule: { period: { interval: 2, unit: "MINUTES" } },
      inputs: [
        {
          detector_input: {
            description: `${name} custom rules`,
            indices: [`wazuh-events-v5-${integ.category}`],
            custom_rules: integ.rules.map((id: string) => ({ id })),
            pre_packaged_rules: [],
          },
        },
      ],
      triggers: [],
    };
    const cur = existing.find((h) => h._source?.name === name);
    if (cur) {
      await must("PUT", `/_plugins/_security_analytics/detectors/${cur._id}`, body);
      console.log(`detector ${name}: updated ${cur._id} (${integ.rules.length} rules)`);
    } else {
      const r = await must("POST", "/_plugins/_security_analytics/detectors", body);
      console.log(`detector ${name}: created ${r._id} (${integ.rules.length} rules)`);
    }
  }
}

/** Create or update the Alerting monitors in monitors/*.json, matched by name. */
async function monitor(args: string[]) {
  await alertMapping();
  const dir = join(ROOT, "monitors");
  const files = args.length ? args : readdirSync(dir).filter((f) => f.endsWith(".json")).sort();
  for (const f of files) {
    const body = JSON.parse(readFileSync(join(dir, f.replace(/^monitors\//, "")), "utf8"));
    const hits: Doc[] = (
      await must("POST", "/_plugins/_alerting/monitors/_search", {
        size: 10,
        query: { term: { "monitor.name.keyword": body.name } },
      })
    ).hits.hits;
    if (hits.length) {
      await must("PUT", `/_plugins/_alerting/monitors/${hits[0]._id}`, body);
      console.log(`monitor ${body.name}: updated ${hits[0]._id}`);
    } else {
      const r = await must("POST", "/_plugins/_alerting/monitors", body);
      console.log(`monitor ${body.name}: created ${r._id}`);
    }
  }
}

/**
 * All monitors share one alert index. A terms or multi_terms monitor that stores the first alert
 * maps the bucket key as text, and alerts of composite monitors are then dropped without an error.
 */
async function alertMapping() {
  const index = ".opendistro-alerting-alerts";
  const r = await api("GET", `/${index}/_mapping`);
  if (r.status === 404) return; // no alert stored yet
  if (r.status !== 200) {
    console.error(`warning: cannot read the mapping of ${index} (${r.status}), so it is unknown whether alerts will be stored; see README, Monitors`);
    return;
  }
  const key = r.json?.[index]?.mappings?.properties?.agg_alert_content?.properties?.bucket?.properties?.key;
  if (key?.type)
    console.error(
      `warning: ${index} maps agg_alert_content.bucket.key as ${key.type}, so the bucket-level monitors ` +
        "of this repository store no alerts and send no notifications; see README, Monitors",
    );
}

/**
 * A fresh install creates the spaces and downloads the standard content after the indexer is up,
 * and the Content Manager loads the standard space into the Engine later, on a cluster-state event.
 * Until then logtest answers "The 'standard' environment does not exist."
 */
async function wait(seconds = 900) {
  if (!Number.isFinite(seconds) || seconds <= 0) throw new Error(`wait: invalid number of seconds ${seconds}`);
  const end = Date.now() + seconds * 1000;
  const left = () => Math.max(1, Math.min(30_000, end - Date.now()));
  const call = (path: string, body: unknown) =>
    api("POST", path, body, left()).catch((e) => ({ status: 0, json: { message: String((e as Error).message ?? e) } }));
  let last = "";
  while (Date.now() < end) {
    const state: string[] = [];
    for (const [kind, space] of [["policies", "draft"], ["decoders", "standard"]]) {
      const r = await call(`/wazuh-threatintel-${kind}/_count`, { query: { term: { "space.name": space } } });
      state.push(`${kind}/${space}: ${r.status === 200 ? r.json.count : `HTTP ${r.status} ${JSON.stringify(r.json?.message ?? r.json)}`}`);
    }
    const probe = await call(`${CM}/logtest/normalization`, {
      space: "standard",
      queue: 49,
      location: "/var/log/syslog",
      event: "ci readiness probe",
      trace_level: "NONE",
    });
    const m = probe.json?.message;
    const loaded = probe.status === 200 && m?.output && typeof m.output === "object" && !m.error;
    state.push(`engine/standard: ${loaded ? "loaded" : `HTTP ${probe.status} ${typeof m === "string" ? m : JSON.stringify(m?.error ?? m)}`}`);
    const line = state.join(", ");
    if (line !== last) console.log(line);
    last = line;
    if (state.every((s) => /: ([1-9]\d*|loaded)$/.test(s))) return;
    await Bun.sleep(Math.min(10_000, Math.max(0, end - Date.now())));
  }
  throw new Error(`Content Manager not ready after ${seconds}s (${last})`);
}

const [cmd, ...rest] = process.argv.slice(2);
try {
  if (cmd === "deploy") await deploy(rest);
  else if (cmd === "promote") await promote(rest[0]);
  else if (cmd === "test") await test(rest);
  else if (cmd === "status") await status();
  else if (cmd === "detector") await detector(rest);
  else if (cmd === "monitor") await monitor(rest);
  else if (cmd === "wait") await wait(rest[0] ? Number(rest[0]) : undefined);
  else {
    console.error("usage: bun scripts/cm.ts <deploy|promote|test|status|detector|monitor|wait> [args]");
    process.exit(2);
  }
} catch (e) {
  console.error(String((e as Error).message ?? e));
  process.exit(1);
}
