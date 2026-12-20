#!/usr/bin/env bun
/**
 * promotion-lab.ts: measure how long the manager takes to apply a promotion test -> custom and a
 * rollback, on the throwaway single-node stack of the engine workflow.
 *
 * Version A is the repository content. Version B is a faulty release: the Proxmox VE decoder maps a
 * snapshot rollback to event.action "snapshot-restored", so the rule "snapshot rolled back" stops
 * matching. The lab promotes A to custom, then runs ROUNDS times: release B, roll back to A.
 *
 * During each operation a probe event (a unique Proxmox VE snapshot rollback line) goes straight
 * into the manager's engine every PROBE_SECONDS through the event socket, the same path remoted
 * uses for agent events. Each probe is then looked up in wazuh-events-v5-system-activity: the
 * version that decoded it is read from event.action. The switch time is the send time of the first
 * probe decoded by the new version; the version changed between the previous probe and that one.
 * At the end every probe is looked up in wazuh-findings-v5-system-activity: A probes decoded after
 * the detector exists must have a finding, B probes must not.
 *
 * Environment: the same WAZUH_INDEXER_* variables as scripts/cm.ts.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const MANAGER = process.env.LAB_MANAGER_CONTAINER ?? "single-node-wazuh.manager";
const ROUNDS = Number(process.env.LAB_ROUNDS ?? 3);
const PROBE_SECONDS = 5;
const OP_TIMEOUT_SECONDS = 420;
const EVENTS = "wazuh-events-v5-system-activity";
const FINDINGS = "wazuh-findings-v5-system-activity";
const DECODER = join(ROOT, "integrations/proxmox-ve/decoders/proxmox-ve.yml");
const ORIGINAL = readFileSync(DECODER, "utf8");
const A_ACTION = "snapshot-rolled-back";
const B_ACTION = "snapshot-restored";

const BASE = process.env.WAZUH_INDEXER_URL!.replace(/\/$/, "");
const AUTH =
  "Basic " +
  Buffer.from(`${process.env.WAZUH_INDEXER_USER}:${readFileSync(process.env.WAZUH_INDEXER_PASSWORD_FILE!, "utf8").trim()}`).toString("base64");
const CA = readFileSync(process.env.WAZUH_INDEXER_CA!, "utf8");

async function api(method: string, path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(BASE + path, {
    method,
    headers: { Authorization: AUTH, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    tls: { ca: CA },
  } as RequestInit);
  const text = await res.text();
  try {
    return { status: res.status, json: JSON.parse(text) };
  } catch {
    return { status: res.status, json: text };
  }
}

const iso = (ms: number) => new Date(ms).toISOString();
const sec = (ms: number) => (ms / 1000).toFixed(1);

function run(cmd: string[], stdin?: string): string {
  const p = Bun.spawnSync(cmd, { cwd: ROOT, stdin: stdin === undefined ? "ignore" : Buffer.from(stdin), stdout: "pipe", stderr: "pipe" });
  const out = p.stdout.toString() + p.stderr.toString();
  if (p.exitCode !== 0) throw new Error(`${cmd.join(" ")} -> exit ${p.exitCode}\n${out}`);
  return out;
}

function cm(...args: string[]): void {
  const t = Date.now();
  run(["bun", "scripts/cm.ts", ...args]);
  console.log(`  cm.ts ${args.join(" ")}: ${sec(Date.now() - t)} s`);
}

function setVersion(v: "A" | "B"): void {
  if (v === "A") writeFileSync(DECODER, ORIGINAL);
  else {
    const from = `event.action: ${A_ACTION}`;
    if (ORIGINAL.split(from).length !== 2) throw new Error(`${DECODER}: expected exactly one "${from}"`);
    writeFileSync(DECODER, ORIGINAL.replace(from, `event.action: ${B_ACTION}`));
  }
}

// Volumes are separate mounts, so no -xdev.
const FIND = "find / \\( -path /proc -o -path /sys \\) -prune -o -type s";
const socket = run(["docker", "exec", MANAGER, "sh", "-c", `${FIND} -name engine-ingest-http.sock -print 2>/dev/null | head -1`]).trim();
if (!socket) {
  const all = run(["docker", "exec", MANAGER, "sh", "-c", `${FIND} -print 2>/dev/null`]);
  throw new Error(`engine-ingest-http.sock not found in the manager container; sockets:\n${all}`);
}
run(["docker", "exec", MANAGER, "sh", "-c", "command -v curl"]);
console.log(`event socket: ${socket}`);

type Probe = { op: string; n: number; id: string; name: string; sent: number; action?: string; space?: string; finding?: boolean };
const probes: Probe[] = [];
let seq = 0;

function sendProbe(op: string): Probe {
  seq++;
  const p: Probe = { op, n: seq, id: String(90000 + seq), name: `lab-${op}-${seq}`, sent: Date.now() };
  const line = `Dec 20 12:00:00 pve-lab qm[4242]: <root@pam> rollback snapshot VM ${p.id}: ${p.name}`;
  const body = `H {"wazuh":{"agent":{"id":"001","name":"lab-probe"}}}\nE 1:journald:${line}\n`;
  const out = run(
    ["docker", "exec", "-i", MANAGER, "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--unix-socket", socket,
      "-X", "POST", "http://localhost/events/enriched", "--data-binary", "@-"],
    body,
  ).trim();
  if (out !== "200") throw new Error(`probe ${p.name}: ingest answered ${out}`);
  probes.push(p);
  return p;
}

async function lookup(index: string, ps: Probe[]): Promise<Map<string, any>> {
  const found = new Map<string, any>();
  if (!ps.length) return found;
  const body = { size: 500, query: { terms: { "orchestrator.resource.name": ps.map((p) => p.name) } } };
  let r = await api("POST", `/${index}/_search`, body);
  // 429 is the indexer's circuit breaker; a probe sent meanwhile is only looked up later.
  for (let i = 0; r.status === 429 && i < 6; i++) {
    console.log(`  ${index} search -> 429, retry in 10 s`);
    await Bun.sleep(10_000);
    r = await api("POST", `/${index}/_search`, body);
  }
  if (r.status === 404) return found;
  if (r.status !== 200) throw new Error(`${index} search -> ${r.status} ${JSON.stringify(r.json).slice(0, 500)}`);
  for (const h of r.json.hits.hits) found.set(h._source?.orchestrator?.resource?.name, h._source);
  return found;
}

/** Probe until the manager decodes with the expected action; returns the switch time. */
async function measure(op: string, expect: string, start: number): Promise<number> {
  const mine: Probe[] = [];
  const deadline = start + OP_TIMEOUT_SECONDS * 1000;
  while (Date.now() < deadline) {
    mine.push(sendProbe(op));
    await Bun.sleep(PROBE_SECONDS * 1000);
    await api("POST", `/${EVENTS}/_refresh`);
    const docs = await lookup(EVENTS, mine.filter((p) => !p.action));
    for (const p of mine) {
      const d = docs.get(p.name);
      if (d) {
        p.action = d.event?.action;
        p.space = d.wazuh?.space?.name;
      }
    }
    const first = mine.findIndex((p) => p.action === expect);
    // The switch is settled when the first new-version probe is followed by two more of them.
    if (first >= 0 && mine.slice(first).filter((p) => p.action === expect).length >= 3) {
      const late = mine.slice(first).filter((p) => p.action && p.action !== expect);
      if (late.length) throw new Error(`${op}: old version after the switch: ${late.map((p) => p.name).join(", ")}`);
      const sw = mine[first];
      const prev = mine[first - 1];
      console.log(
        `  ${op}: first ${expect} probe ${sw.name} sent ${sec(sw.sent - start)} s after the promotion returned` +
          (prev ? ` (previous probe ${sec(prev.sent - start)} s, ${prev.action ?? "not indexed"})` : "") +
          `, space ${sw.space}`,
      );
      return sw.sent - start;
    }
  }
  throw new Error(`${op}: no probe decoded as ${expect} within ${OP_TIMEOUT_SECONDS} s`);
}

function managerLog(): string {
  return run([
    "docker", "exec", MANAGER, "sh", "-c",
    "f=$(find / \\( -path /proc -o -path /sys \\) -prune -o \\( -name 'wazuh-manager.log' -o -name 'ossec.log' \\) -type f -print 2>/dev/null | head -1); [ -n \"$f\" ] && grep -E 'CMSync|CM::Sync' \"$f\" | tail -n 40 || echo 'no manager log file'",
  ]);
}

const results: { op: string; release: number; applied: number }[] = [];

async function operation(op: string, v: "A" | "B", first = false): Promise<void> {
  console.log(`\n== ${op}: version ${v}`);
  setVersion(v);
  const t0 = Date.now();
  if (!first) {
    cm("deploy", "proxmox-ve");
    cm("promote", "draft");
  }
  cm("promote", "test");
  const promoted = Date.now();
  console.log(`  release commands took ${sec(promoted - t0)} s, promotion test -> custom returned at ${iso(promoted)}`);
  const applied = await measure(op, v === "A" ? A_ACTION : B_ACTION, promoted);
  results.push({ op, release: promoted - t0, applied });
}

await operation("promote-A", "A", true);
cm("detector", "proxmox-ve");
const detectorAt = Date.now();
for (let r = 1; r <= ROUNDS; r++) {
  await operation(`release-B-${r}`, "B");
  await operation(`rollback-A-${r}`, "A");
}
setVersion("A");

// Findings: custom detectors run every minute; give them three runs after the last probe.
console.log("\n== findings");
await Bun.sleep(180_000);
const found = await lookup(FINDINGS, probes);
let bad = 0;
for (const p of probes) {
  p.finding = found.has(p.name);
  const want = p.action === A_ACTION && p.sent > detectorAt ? true : p.action === B_ACTION ? false : undefined;
  if (want !== undefined && want !== p.finding) {
    bad++;
    console.log(`  MISMATCH ${p.name}: action ${p.action}, finding ${p.finding}, expected ${want}`);
  }
}
const count = (f: (p: Probe) => boolean) => probes.filter(f).length;
console.log(`  probes: ${probes.length}, indexed: ${count((p) => !!p.action)}, not indexed: ${count((p) => !p.action)}`);
console.log(`  A probes after the detector with a finding: ${count((p) => p.action === A_ACTION && p.sent > detectorAt && !!p.finding)}/${count((p) => p.action === A_ACTION && p.sent > detectorAt)}`);
console.log(`  B probes with a finding: ${count((p) => p.action === B_ACTION && !!p.finding)}/${count((p) => p.action === B_ACTION)}`);
const sample = [...found.values()][0];
if (sample) console.log(`  sample finding rule: ${JSON.stringify(sample.wazuh?.rule ?? sample.rule ?? {}).slice(0, 300)}`);
else {
  const any = await api("POST", `/${FINDINGS}/_search`, { size: 1 });
  console.log(`  no finding matched a probe name; ${FINDINGS}: ${any.status} ${JSON.stringify(any.json).slice(0, 1500)}`);
}

console.log("\n== manager log (CMSync)\n" + managerLog());
console.log("\n== summary (seconds)\noperation,release_commands,applied_after_promotion");
for (const r of results) console.log(`${r.op},${sec(r.release)},${sec(r.applied)}`);
writeFileSync(join(process.env.RUNNER_TEMP ?? "/tmp", "promotion-lab.json"), JSON.stringify({ results, probes }, null, 1));
if (bad) {
  console.error(`${bad} probe(s) with an unexpected finding state`);
  process.exit(1);
}
