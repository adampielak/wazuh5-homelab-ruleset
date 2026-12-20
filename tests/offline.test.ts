import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { addressProblems, coverageProblems, monitorProblems, monitorSetProblems, ruleProblems } from "./offline-checks";

const ROOT = dirname(import.meta.dir);
const files = (dir: string, ext: string) =>
  (readdirSync(join(ROOT, dir), { recursive: true }) as string[]).filter((f) => f.endsWith(ext)).sort().map((f) => join(dir, f));
const text = (f: string) => readFileSync(join(ROOT, f), "utf8");
const yaml = (f: string): any => Bun.YAML.parse(text(f));

const monitors = files("monitors", ".json").map((f) => [f, JSON.parse(text(f))] as const);
const integrations: string[] = yaml("ruleset.yml").integrations;
const ymls = files("integrations", ".yml");

describe("repository content", () => {
  test.each(monitors)("%s", (_, m) => expect(monitorProblems(m)).toEqual([]));
  test("monitor set", () => expect(monitorSetProblems(monitors.map(([, m]) => m))).toEqual([]));

  test("ruleset.yml lists every integration", () => {
    expect(readdirSync(join(ROOT, "integrations")).filter((d) => !d.startsWith(".")).sort()).toEqual([...integrations].sort());
  });

  for (const name of integrations) {
    const rules = ymls.filter((f) => f.startsWith(`integrations/${name}/rules/`));
    test(`${name}: files parse, rules are valid`, () => {
      expect(yaml(`integrations/${name}/integration.yml`).metadata.title).toBe(name);
      for (const f of ymls.filter((f) => f.startsWith(`integrations/${name}/decoders/`))) expect(yaml(f).name).toMatch(/^decoder\//);
      expect(rules.flatMap((f) => ruleProblems(yaml(f), name).map((p) => `${basename(f)}: ${p}`))).toEqual([]);
    });
    if (rules.length)
      test(`${name}: every rule has a test`, () => {
        const cases = files(`tests/${name}`, ".yml").flatMap((f) => yaml(f).cases);
        expect(coverageProblems(rules.map((f) => yaml(f).metadata.title), cases)).toEqual([]);
      });
  }

  test("no real public addresses", () => {
    const all = [...ymls, ...files("tests", ".yml"), ...files("monitors", ".json"), ...files("reproducers", ".ts"), "README.md"];
    expect(all.flatMap((f) => addressProblems(text(f)).map((p) => `${f}: ${p}`))).toEqual([]);
  });
});

// Each check must reject the mistake it exists for.
describe("rejected content", () => {
  const bucket = (agg: object, parent = "by_source") => ({
    monitor_type: "bucket_level_monitor",
    inputs: [{ search: { query: { aggregations: { by_source: agg } } } }],
    triggers: [{ bucket_level_trigger: { condition: { parent_bucket_path: parent } } }],
  });
  const doc = (index: string, query: string, monitor_type = "doc_level_monitor") => ({
    monitor_type,
    inputs: [{ doc_level_input: { indices: [index], queries: [{ name: "q", query }] } }],
  });
  const guarded = 'wazuh.rule.level:"critical" AND NOT _exists_:wazuh.case.status';

  test("bucket-level monitor grouping with terms or multi_terms", () => {
    expect(monitorProblems(bucket({ terms: {} }))).toHaveLength(1);
    expect(monitorProblems(bucket({ multi_terms: {} }))).toHaveLength(1);
    expect(monitorProblems(bucket({ composite: { size: 1000 } }))).toEqual([]);
    expect(monitorProblems(bucket({ composite: { size: 1000 } }, "by_host"))).toHaveLength(1);
  });
  test("script of bucket_selector differs from the trigger", () => {
    const withSelector = (selector: unknown, trigger: unknown) => ({
      monitor_type: "bucket_level_monitor",
      inputs: [{ search: { query: { aggregations: { by_source: { composite: { size: 1000 }, aggs: { over: { bucket_selector: { buckets_path: { n: "_count" }, script: selector } } } } } } } }],
      triggers: [{ bucket_level_trigger: { condition: { parent_bucket_path: "by_source", buckets_path: { n: "_count" }, script: typeof trigger === "string" ? { source: trigger } : trigger } } }],
    });
    expect(monitorProblems(withSelector("params.n >= 5", "params.n >= 3"))).toHaveLength(1);
    expect(monitorProblems(withSelector("params.n >= 5", "params.n >= 5"))).toEqual([]);
    expect(monitorProblems(withSelector("params.n  >=  5", "params.n >= 5"))).toEqual([]);
    const t = "params.n >= params.threshold";
    expect(monitorProblems(withSelector({ source: t, params: { threshold: 5 } }, { source: t, params: { threshold: 3 } }))).toHaveLength(1);
    // Spacing inside a string literal changes the script
    expect(monitorProblems(withSelector("params.n > 0 && params.label == 'a  b'", "params.n > 0 && params.label == 'a b'"))).toHaveLength(1);
    expect(monitorProblems(withSelector("params.n >= 5 // threshold", "params.n>=5"))).toEqual([]);
    // Operators are whole tokens: a++ + b is not a + ++b
    expect(monitorProblems(withSelector("int a = 1; int b = 1; return a++ + b >= 3;", "int a = 1; int b = 1; return a + ++b >= 3;"))).toHaveLength(1);
  });
  test("reduce_script with nested loops over states", () => {
    const reduce = (script: unknown) =>
      bucket({ composite: { size: 1000 }, aggs: { m: { scripted_metric: { reduce_script: script } } } });
    expect(monitorProblems(reduce("for (a in states) { for (b in states) { } }"))).toHaveLength(1);
    expect(monitorProblems(reduce({ source: "for (a in states) { if (a == null) { continue } for (b in states) { } }" }))).toHaveLength(1);
    expect(monitorProblems(reduce("for (s in states) { } for (s in states) { }"))).toEqual([]);
    expect(monitorProblems(reduce("for (s in states) { } for (x in all) { }"))).toEqual([]);
    // Comments and string literals are not code
    expect(monitorProblems(reduce("for (s in states) { /* in states */ } return 0;"))).toEqual([]);
    expect(monitorProblems(reduce("for (s in states) { String marker = '}'; for (t in states) {} } return 0;"))).toHaveLength(1);
    expect(monitorProblems(reduce("for (s in states) { String x = 'for (t in states) {'; } return 0;"))).toEqual([]);
  });
  test("composite aggregation with small pages", () => {
    expect(monitorProblems(bucket({ composite: {} }))).toHaveLength(1);
    expect(monitorProblems(bucket({ composite: { size: 100 } }))).toHaveLength(1);
  });
  test("doc-level monitor without the case condition, or with an index pattern", () => {
    expect(monitorProblems(doc("wazuh-findings-v5-other", 'wazuh.rule.level:"critical"'))).toHaveLength(1);
    expect(monitorProblems(doc("wazuh-findings-v5-other", 'wazuh.rule.id:"x"', "active_response_monitor"))).toHaveLength(1);
    expect(monitorProblems(doc("wazuh-findings-v5-*", guarded))).toHaveLength(1);
    expect(monitorProblems(doc("wazuh-findings-v5-other", guarded))).toEqual([]);
  });
  test("too many monitors, repeated names", () => {
    expect(monitorSetProblems(Array.from({ length: 11 }, (_, i) => ({ name: `m${i}` })))).toHaveLength(1);
    expect(monitorSetProblems([{ name: "a" }, { name: "a" }])).toHaveLength(1);
  });
  test("rule with an aggregation, or a regular expression with a space or slash", () => {
    const rule = (detection: object) => ({ logsource: { product: "x" }, detection });
    expect(ruleProblems(rule({ s: { a: 1 }, condition: "s | count() by b > 5" }), "x")).toHaveLength(1);
    expect(ruleProblems(rule({ s: { "a|re": "^/ip service" }, condition: "s" }), "x")).toHaveLength(1);
    expect(ruleProblems(rule({ s: { "a|re": ["ok", "a b"] }, condition: "s" }), "x")).toHaveLength(1);
    expect(ruleProblems(rule({ s: { "a|re": "^.ip.service" }, condition: "s" }), "x")).toEqual([]);
    expect(ruleProblems(rule({ s: { a: 1 }, condition: "s" }), "y")).toHaveLength(1);
  });
  test("rule without a test, test without a rule", () => {
    expect(coverageProblems(["a", "b"], [{ rules: ["a"] }])).toHaveLength(1);
    expect(coverageProblems(["a"], [{ rules: ["a", "c"] }])).toHaveLength(1);
    expect(coverageProblems(["a", "a"], [{ rules: ["a"] }])).toHaveLength(1);
  });
  test("real public address", () => {
    // Assembled here so that the file itself holds no real address.
    expect(addressProblems(["8", "8", "8", "8"].join("."))).toHaveLength(1);
    expect(addressProblems("192.0.2.10 10.0.0.1 192.168.1.20")).toEqual([]);
  });
});
