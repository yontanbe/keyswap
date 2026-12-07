import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { run } from "./run.js";

export const PQ_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];

export const sshDir = () => join(process.env.HOME || homedir(), ".ssh");

// Grade a key by type and size. No classical key is quantum safe; the grade is about
// today's strength and whether it is the current recommended type.
export function gradeKey(type, bits) {
  const t = type.toUpperCase();
  if (t.includes("DSA") && !t.includes("ECDSA")) return { level: "red", reason: "DSA is broken and disabled in modern OpenSSH" };
  if (t === "RSA") {
    if (bits < 2048) return { level: "red", reason: `RSA ${bits} is too short` };
    if (bits < 3072) return { level: "red", reason: `RSA ${bits} is below the 3072 bit minimum NIST allows after 2030` };
    return { level: "yellow", reason: `RSA ${bits} is OK today, but slow and large. ed25519 is the modern default` };
  }
  if (t.startsWith("ECDSA")) return { level: "yellow", reason: "ECDSA on NIST curves works, but ed25519 is safer against implementation bugs" };
  if (t.includes("ED25519")) return { level: "green", reason: t.includes("SK") ? "ed25519 hardware key" : "ed25519, the current OpenSSH default" };
  return { level: "yellow", reason: `Unknown key type ${type}` };
}

// "256 SHA256:abc comment here (ED25519)"
export function parseFingerprint(line) {
  const m = line.trim().match(/^(\d+)\s+(\S+)\s+(.*)\s+\(([^)]+)\)$/);
  if (!m) return null;
  return { bits: Number(m[1]), fingerprint: m[2], comment: m[3], type: m[4] };
}

export function scanKeys(dir = sshDir()) {
  if (!existsSync(dir)) return [];
  const keys = [];
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith(".pub")) continue;
    const path = join(dir, name);
    const r = run("ssh-keygen", ["-lf", path]);
    if (!r.ok) continue;
    const info = parseFingerprint(r.stdout.split("\n")[0]);
    if (!info) continue;
    const pub = readFileSync(path, "utf8").trim();
    keys.push({ path, private: path.slice(0, -4), name, ...info, pub, ...gradeKey(info.type, info.bits) });
  }
  return keys;
}

export function parseVersion(text) {
  const m = text.match(/OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)/);
  return m ? { major: Number(m[1]), minor: Number(m[2]), raw: text.trim().split("\n")[0] } : null;
}

export function clientInfo(host = "github.com") {
  const v = run("ssh", ["-V"]);
  if (v.missing) return { installed: false };
  const version = parseVersion(v.stderr + v.stdout);
  const supported = run("ssh", ["-Q", "kex"]).stdout.split("\n").map((s) => s.trim()).filter(Boolean);
  const g = run("ssh", ["-G", host]);
  const line = g.stdout.split("\n").find((l) => l.startsWith("kexalgorithms "));
  const offered = line ? line.slice("kexalgorithms ".length).split(",") : [];
  const pqSupported = PQ_KEX.filter((k) => supported.includes(k));
  const pqOffered = offered.filter((k) => PQ_KEX.includes(k));
  return { installed: true, version, supported, offered, pqSupported, pqOffered, pqFirst: PQ_KEX.includes(offered[0]) };
}

// Ask the real server which key exchange it agreed to and whether auth works.
export function probeGitHub(identity, host = "github.com") {
  const args = ["-T", "-v", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"];
  if (identity) args.push("-i", identity, "-o", "IdentitiesOnly=yes");
  args.push(`git@${host}`);
  const r = run("ssh", args, { timeout: 20000 });
  const all = r.stderr + r.stdout;
  const kex = (all.match(/kex: algorithm: (\S+)/) || [])[1] || null;
  const user = (all.match(/Hi ([^!]+)! You've successfully authenticated/) || [])[1] || null;
  return { kex, pq: PQ_KEX.includes(kex), authenticated: Boolean(user), user, raw: all };
}
