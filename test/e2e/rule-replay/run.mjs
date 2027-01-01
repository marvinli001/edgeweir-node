// Linux, with the console workspace's dependencies installed. Only the
// synthetic fixture makes a real request, inside a networkless container.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const root = resolve(import.meta.dirname, "../../..");
const core = resolve(process.argv[2]);
const load = createRequire(join(core, "apps/console/package.json"));
load("tsx/cjs");
const { compileNodeConfig } = load("@edgeweir/config-compiler");
const { NodeConfigSchema } = load("@edgeweir/proto");
const { toBinary } = load("@bufbuild/protobuf");
const { parseExpression, simulatePipeline } = load("@edgeweir/rule-engine");
const { replaySample } = load("./src/server/services/replay-sample.ts");
const fixtures = join(core, "packages/rule-engine/test");
assert.deepEqual(readFileSync(join(fixtures, "vectors.json")),
  readFileSync(join(root, "test/lua/expression-vectors.json")));
const vector = JSON.parse(readFileSync(join(fixtures, "replay-vectors.json")));
const { sample } = vector;
const rules = vector.rules.map(r => ({ ...r, expression: parseExpression(r.condition, r.phase) }));
const config = compileNodeConfig({
  clusterId: "test",
  listeners: [{ port: 38802, protocol: "http" }],
  originAllowedCidrs: ["127.0.0.1/32"],
  platformRules: rules.filter(r => r.scope === "platform"),
  sites: [{
    id: "s", name: "test", enabled: true, cacheGeneration: 1, cacheRules: [],
    domains: [{ name: sample.host, wildcard: false }],
    rules: rules.filter(r => r.scope === "site"),
    originPool: { id: "pool", policy: "round_robin", origins: [{
      id: "origin", scheme: "http", address: "127.0.0.1", port: 38803,
      weight: 1, backup: false, hostHeader: "", sni: "",
    }] },
  }],
}, 27n);
const site = config.sites[0];
const synthetic = sample => replaySample({ source: { kind: "synthetic", sample } }, site, undefined, site);
const input = synthetic(sample);
function checkEvidence() {
  const key = "http.request.headers.x-empty";
  const rule = { id: "empty", scope: "site", phase: "waf-custom",
    expression: parseExpression('http.request.headers["x-empty"] eq ""'),
    action: { kind: "block", statusCode: 403 } };
  for (const [fields, state, match] of [
    [{}, "missing", "unknown"],
    [{ unavailable: { [key]: "disabled" } }, "disabled", "unknown"],
    [{ unavailable: { [key]: "masked" } }, "masked", "unknown"],
    [{ unavailable: { [key]: "truncated" } }, "truncated", "unknown"],
    [{ headers: { "x-empty": "" } }, "empty", true],
    [{ headers: { "x-empty": "0" } }, "present", false],
  ]) {
    const [step] = simulatePipeline(synthetic(fields), [rule], { single: true }).steps;
    assert.equal(step.match, match);
    assert.equal(step.fields[key], state);
  }
  const raw = "http.request.body.raw";
  const partial = synthetic({ headers: { "content-type": "application/json" },
    body: '{"cmd":[', unavailable: { [raw]: "truncated" } });
  const json = { ...rule, expression: parseExpression('json_value("cmd.0") eq ""') };
  const result = simulatePipeline(partial, [json]);
  assert.equal(result.action, "unknown");
  assert.equal(result.steps[0].fields[raw], "truncated");
  const rate = { ...rule, phase: "ratelimit", expression: parseExpression("true"),
    action: { kind: "rate_limit", key: "ip.src", limit: 1, windowSeconds: 60, statusCode: 429 } };
  const dynamic = simulatePipeline(input, [rate]);
  assert.equal(dynamic.action, "unknown");
  assert.equal(dynamic.steps[0].reason, "dynamic");
  console.log("PASS single evidence, truncated JSON and unknown rate bucket");
}
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8" }).trim();
const dir = mkdtempSync(join(tmpdir(), "replay-"));
let container;
try {
  const lkg = join(dir, "current.binpb");
  writeFileSync(lkg, toBinary(NodeConfigSchema, config), { mode: 0o644 });
  container = docker("run", "-d", "--network", "none", "--user", "1000:1000",
    "--read-only", "--tmpfs", "/tmp:mode=1777", "-v", root + "/lua:/node/lua:ro",
    "-v", root + "/bin/edgeweir-node:/node/agent:ro", "-v", lkg + ":/node/current.binpb:ro",
    "-v", import.meta.dirname + ":/fixture:ro", process.argv[3], "bash", "/fixture/start.sh");
  const run = (...args) => docker("exec", container, ...args);
  const curl = (...args) => run("curl", "-sS", "--max-time", "5", ...args);
  const control = path => JSON.parse(curl("-f", "--unix-socket", "/tmp/control.sock", "http://localhost/v1/" + path));
  for (let i = 0; i < 100; i++) {
    if (run("sh", "-c", "curl -sf --unix-socket /tmp/control.sock http://localhost/v1/status || true").includes(config.contentHash)) break;
    await delay(100);
  }
  function snapshot() {
    const { revision, content_hash, version, purge } = control("status");
    assert.equal(revision, "27");
    assert.equal(content_hash, config.contentHash);
    return { revision, content_hash, version, purge, bans: control("bans?list=1"),
      buckets: run("cat", "/tmp/buckets"), cache: run("find", "/tmp/cache", "-type", "f"),
      origin: run("cat", "/tmp/origin.log"), trace: run("cat", "/tmp/trace") };
  }
  const before = snapshot();
  assert.equal(before.buckets, "0");
  assert.equal(before.bans.entries, 0);
  assert.equal(before.origin + before.cache + before.trace, "");
  checkEvidence();
  const result = simulatePipeline(input, rules);
  assert.equal(result.action, "block");
  assert.equal(result.status, 451);
  assert.deepEqual(result.steps.filter(s => s.match === true).map(s => s.ruleId), vector.expected);
  assert.equal(result.steps.find(s => s.ruleId === "allow").reason, "terminated");
  assert.deepEqual(snapshot(), before, "simulation changed the node");

  const request = path => curl("--path-as-is", "-H", "Host: " + sample.host,
    "-X", sample.method, "-i", "http://127.0.0.1:38802" + path);
  const response = request(sample.rawPath + "?" + sample.query);
  assert.match(response, /^HTTP\/1\.1 451 /);
  assert.match(response, /^x-result: denied\r?$/im);
  const { trace, ...after } = snapshot();
  const expected = result.steps.filter(s => s.match !== undefined).map(s =>
    [s.phase, s.ruleId, s.action, s.match].join(" "));
  assert.deepEqual(trace.split("\n"), expected);
  assert.deepEqual({ ...after, trace: "" }, before);
  console.log(trace);
  console.log("PASS status=451 x-result=denied revision=27 bans=0 buckets=0 cache=0 origin=0");
  assert.match(request("/control"), /origin-ok$/);
  assert.equal(run("cat", "/tmp/origin.log").split("\n").length, 1);
  console.log("PASS independent control reached origin once");
} catch (error) {
  if (container) execFileSync("docker", ["logs", "--tail", "15", container], { stdio: "inherit" });
  throw error;
} finally {
  if (container) docker("rm", "-f", container);
  rmSync(dir, { recursive: true, force: true });
}
