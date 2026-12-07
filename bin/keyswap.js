#!/usr/bin/env node
import { createInterface } from "node:readline/promises";
import { readFileSync, existsSync } from "node:fs";
import { platform } from "node:os";
import { c, run } from "../src/run.js";
import { scanKeys, clientInfo, probeGitHub, PQ_KEX } from "../src/scan.js";
import { renderBlock, writeConfig, rollbackConfig } from "../src/config.js";
import {
  newKeyPath, generateKey, pqKexList, ghStatus, missingScopes, NEEDED_SCOPES, uploadKey,
  configureSigning, verifySigning, listGitHubKeys, keyBody, deleteGitHubKey,
} from "../src/swap.js";

const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url))).version;
const argv = process.argv.slice(2);
const flag = (f) => argv.includes(f);
const opt = (f, d) => { const i = argv.indexOf(f); return i !== -1 && argv[i + 1] ? argv[i + 1] : d; };
const cmd = argv.find((a) => !a.startsWith("-") && argv[argv.indexOf(a) - 1] !== "--host") || "swap";
const HOST = opt("--host", "github.com");
const OFFLINE = flag("--offline");
const log = (...a) => console.log(...a);
const dot = { red: c.red("●"), yellow: c.yellow("●"), green: c.green("●") };

function help() {
  log(`keyswap ${VERSION}  Swap old SSH keys for modern ones and turn on post-quantum key exchange, in one command.

Usage
  npx keyswap              scan, show the plan, press Enter to swap, then verify
  npx keyswap scan         only report (add --json for machine output)
  npx keyswap verify       re-run the checks
  npx keyswap cleanup      remove your OLD keys from GitHub, one by one, after confirming
  npx keyswap rollback     restore your previous ~/.ssh/config

Options
  --yes             no prompts (CI or scripted use)
  --dry-run         show what would change, change nothing
  --no-passphrase   create the new key without a passphrase (not recommended)
  --hardware        create an ed25519-sk key on a FIDO/YubiKey
  --no-upload       do not add the key to GitHub
  --no-sign         do not set up SSH commit signing
  --offline         skip the live connection test to GitHub
  --host <name>     default github.com`);
}

function upgradeHint() {
  if (platform() === "darwin") return "brew install openssh";
  if (platform() === "win32") return "winget install Microsoft.OpenSSH.Preview";
  return "upgrade the openssh-client package (OpenSSH 9.9 or newer adds mlkem768x25519)";
}

function report() {
  const keys = scanKeys();
  const client = clientInfo(HOST);
  const probe = OFFLINE || !client.installed ? null : probeGitHub(null, HOST);
  return { keys, client, probe };
}

function printReport({ keys, client, probe }) {
  log(c.bold("\nYour SSH keys"));
  if (!keys.length) log(c.dim("  none found in ~/.ssh"));
  for (const k of keys) log(`  ${dot[k.level]} ${k.name.padEnd(32)} ${`${k.type} ${k.bits}`.padEnd(14)} ${c.dim(k.reason)}`);

  log(c.bold("\nKey exchange (what protects your traffic from store now, decrypt later)"));
  if (!client.installed) { log(`  ${dot.red} ssh is not installed`); return; }
  log(`  ${client.version ? client.version.raw : "unknown OpenSSH"}`);
  if (!client.pqSupported.length) log(`  ${dot.red} no post-quantum key exchange in this client. Fix: ${upgradeHint()}`);
  else if (!client.pqOffered.length) log(`  ${dot.red} supported (${client.pqSupported.join(", ")}) but disabled by your ssh config`);
  else if (!client.pqFirst) log(`  ${dot.yellow} offered, but a classical algorithm is preferred first`);
  else log(`  ${dot.green} post-quantum first: ${client.pqOffered[0]}`);
  if (probe) {
    if (probe.kex) log(`  ${probe.pq ? dot.green : dot.red} live connection to ${HOST} used ${probe.kex}`);
    else log(`  ${dot.yellow} could not reach ${HOST} over SSH`);
    log(`  ${probe.authenticated ? dot.green : dot.yellow} ${probe.authenticated ? `authenticated as ${probe.user}` : "not authenticated with your current keys"}`);
  }
}

function plan({ keys, client, probe }) {
  const steps = [];
  const good = keys.find((k) => k.level === "green");
  if (!good || keys.some((k) => k.level === "red") || flag("--force-new")) steps.push("newkey");
  const kexOk = client.pqFirst && (!probe || !probe.kex || probe.pq);
  if (client.pqSupported.length && !kexOk) steps.push("kex");
  if (steps.includes("newkey")) {
    steps.push("config");
    if (!flag("--no-upload")) steps.push("upload");
    if (!flag("--no-sign")) steps.push("sign");
  } else if (steps.includes("kex")) steps.push("config");
  return { steps, good };
}

const STEP_TEXT = {
  newkey: "Create a new ed25519 key (your old keys stay on disk, untouched)",
  kex: `Prefer post-quantum key exchange for ${HOST}`,
  config: "Update ~/.ssh/config (backed up first)",
  upload: "Add the new key to GitHub for login and for commit signing",
  sign: "Sign your git commits with the new key",
};

async function confirm(q, defYes = true) {
  if (flag("--yes")) return true;
  if (!process.stdin.isTTY) { log(c.yellow("\nNot an interactive terminal. Re-run with --yes to apply.")); return false; }
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const a = await rl.question(q);
  rl.close();
  return (defYes && a.trim() === "") || /^y(es)?$/i.test(a.trim());
}

async function swap() {
  const t0 = Date.now();
  const r = report();
  printReport(r);
  if (!r.client.installed) process.exit(2);
  const { steps, good } = plan(r);
  if (!steps.length) {
    log(c.green("\nPASS") + " nothing to swap. Modern key and post-quantum key exchange already in place.");
    return;
  }
  log(c.bold("\nPlan"));
  steps.forEach((s, i) => log(`  ${i + 1}. ${STEP_TEXT[s]}`));
  if (flag("--dry-run")) { log(c.dim("\n--dry-run: nothing changed.")); return; }

  let gh = null;
  if (steps.includes("upload")) {
    gh = ghStatus();
    if (!gh.installed || !gh.loggedIn) {
      log(c.yellow(`\nGitHub CLI is ${gh.installed ? "not logged in" : "not installed"}. Install it from https://cli.github.com and run: gh auth login`));
      log(c.dim("Or re-run with --no-upload and add the key by hand at https://github.com/settings/keys"));
      process.exit(3);
    }
    const miss = missingScopes(gh);
    if (miss.length) {
      log(c.yellow(`\nYour gh token is missing ${miss.join(", ")}. Run this once, then run keyswap again:`));
      log(`  gh auth refresh -h github.com -s ${NEEDED_SCOPES.join(",")}`);
      process.exit(3);
    }
  }

  if (!(await confirm(c.bold("\nPress Enter to swap, or Ctrl+C to cancel "))) ) process.exit(1);

  let key = null;
  if (steps.includes("newkey")) {
    key = generateKey(newKeyPath(), { passphrase: !flag("--no-passphrase"), hardware: flag("--hardware") });
    log(`${dot.green} created ${key.pub} ${c.dim(key.fingerprint)}`);
  }
  if (steps.includes("config")) {
    const identity = key ? key.path : null;
    const kex = steps.includes("kex") || key ? pqKexList(r.client.supported) : null;
    const w = writeConfig(renderBlock({ host: HOST, identity, kex: r.client.pqSupported.length ? kex : null }));
    log(`${dot.green} updated ${w.path}${w.backup ? c.dim(` (backup: ${w.backup})`) : ""}`);
  }
  if (steps.includes("upload")) {
    const res = uploadKey(key.pub, `keyswap ${new Date().toISOString().slice(0, 10)}`);
    for (const [type, v] of Object.entries(res)) log(`${v.ok ? dot.green : dot.red} GitHub ${type} key ${v.ok ? (v.already ? "already there" : "added") : `failed: ${v.error}`}`);
  }
  if (steps.includes("sign")) {
    const s = configureSigning(key.pub);
    log(`${dot.green} git signs commits with ${key.pub}${s.email ? "" : c.yellow(" (set git user.email so GitHub can match it)")}`);
  }

  const ok = verify(key ? key.path : good && good.private);
  log(c.dim(`\nDone in ${((Date.now() - t0) / 1000).toFixed(1)}s.`));
  if (ok) log(c.dim("When you are happy, remove the old keys from GitHub with: npx keyswap cleanup"));
  process.exitCode = ok ? 0 : 1;
}

function verify(identity) {
  log(c.bold("\nVerify"));
  const results = [];
  const client = clientInfo(HOST);
  results.push(["post-quantum key exchange preferred", client.pqFirst]);
  if (!OFFLINE) {
    const p = probeGitHub(identity && existsSync(identity) ? identity : null, HOST);
    results.push([`live ${HOST} session uses ${p.kex || "unknown"}`, p.pq]);
    results.push([`login to ${HOST}${p.user ? ` as ${p.user}` : ""}`, p.authenticated]);
  }
  const signing = !flag("--no-sign") && existsSync(String(readGit("user.signingkey")));
  if (signing) {
    const v = verifySigning();
    results.push([`signed commit verifies (${v.ok ? "Good signature" : v.error || v.detail})`, v.ok]);
    if (!OFFLINE && !flag("--no-upload")) {
      const pub = readFileSync(readGit("user.signingkey"), "utf8");
      const { signing: gk } = listGitHubKeys();
      results.push(["GitHub knows the signing key, commits will show Verified", gk.some((k) => keyBody(k.key || "") === keyBody(pub))]);
    }
  }
  let all = true;
  for (const [label, pass] of results) { all &&= pass; log(`  ${pass ? c.green("PASS") : c.red("FAIL")} ${label}`); }
  log(all ? c.green("\nPASS") + " all checks passed." : c.red("\nFAIL") + " see the lines above. Undo with: npx keyswap rollback");
  return all;
}

const readGit = (k) => run("git", ["config", "--global", k]).stdout.trim() || null;

async function cleanup() {
  const local = scanKeys();
  const weak = new Set(local.filter((k) => k.level !== "green").map((k) => keyBody(k.pub)));
  const keep = new Set(local.filter((k) => k.level === "green").map((k) => keyBody(k.pub)));
  const gh = listGitHubKeys();
  const items = [...gh.auth.map((k) => ({ ...k, kind: "authentication" })), ...gh.signing.map((k) => ({ ...k, kind: "signing" }))];
  let removed = 0;
  for (const k of items) {
    const body = keyBody(k.key || "");
    if (keep.has(body)) { log(`  ${dot.green} keep  ${k.kind} "${k.title}"`); continue; }
    const isWeak = weak.has(body);
    log(`  ${isWeak ? dot.red : dot.yellow} ${k.kind} "${k.title}" ${c.dim(isWeak ? "matches an old key on this machine" : "not from this machine, maybe another computer")}`);
    if (flag("--yes") && !isWeak) continue; // never auto-delete keys we cannot identify
    if (await confirm("    Delete it from GitHub? [y/N] ", false)) {
      const r = deleteGitHubKey(k.kind, k.id);
      log(r.ok ? `    ${c.green("deleted")}` : `    ${c.red("failed")} ${r.stderr.trim()}`);
      if (r.ok) removed++;
    }
  }
  log(`\n${removed} key(s) removed.`);
}

async function main() {
  if (flag("--version") || flag("-v")) return log(VERSION);
  if (flag("--help") || flag("-h") || cmd === "help") return help();
  if (cmd === "scan") {
    const r = report();
    if (flag("--json")) return log(JSON.stringify({ ...r, plan: plan(r).steps, pqAlgorithms: PQ_KEX }, null, 2));
    printReport(r);
    const { steps } = plan(r);
    log(steps.length ? c.yellow(`\n${steps.length} thing(s) to fix. Run: npx keyswap`) : c.green("\nPASS") + " nothing to fix.");
    process.exitCode = steps.length ? 1 : 0;
    return;
  }
  if (cmd === "verify") { process.exitCode = verify(null) ? 0 : 1; return; }
  if (cmd === "rollback") { const r = rollbackConfig(); log(r.restored ? `Restored ${r.restored}` : r.removedBlock ? "Removed the keyswap block from ~/.ssh/config" : "Nothing to roll back"); return; }
  if (cmd === "cleanup") return cleanup();
  if (cmd === "swap") return swap();
  help();
  process.exitCode = 2;
}

main().catch((e) => { console.error(c.red("keyswap: ") + e.message); process.exit(1); });
