import { existsSync, readFileSync, writeFileSync, appendFileSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir, hostname } from "node:os";
import { run } from "./run.js";
import { sshDir, PQ_KEX, parseFingerprint } from "./scan.js";

export function newKeyPath(date = new Date()) {
  const d = date.toISOString().slice(0, 10).replace(/-/g, "");
  let p = join(sshDir(), `id_ed25519_keyswap_${d}`), i = 2;
  while (existsSync(p)) p = join(sshDir(), `id_ed25519_keyswap_${d}_${i++}`);
  return p;
}

export function generateKey(path, { passphrase = true, hardware = false } = {}) {
  const type = hardware ? "ed25519-sk" : "ed25519";
  const args = ["-t", type, "-a", "100", "-f", path, "-C", `keyswap ${hostname()} ${new Date().toISOString().slice(0, 10)}`];
  if (!passphrase) args.push("-N", "");
  // With a passphrase ssh-keygen asks the user directly on the terminal.
  const r = run("ssh-keygen", args, passphrase ? { stdio: "inherit" } : {});
  if (!r.ok || !existsSync(path + ".pub")) throw new Error(`ssh-keygen failed: ${r.stderr || "see above"}`);
  const fp = parseFingerprint(run("ssh-keygen", ["-lf", path + ".pub"]).stdout);
  return { path, pub: path + ".pub", fingerprint: fp && fp.fingerprint, type };
}

export function pqKexList(supported) {
  const pq = PQ_KEX.filter((k) => supported.includes(k));
  const classic = ["curve25519-sha256", "curve25519-sha256@libssh.org"].filter((k) => supported.includes(k));
  return [...pq, ...classic];
}

// ---------------------------------------------------------------- GitHub via gh

export function ghStatus() {
  const r = run("gh", ["auth", "status", "--hostname", "github.com"]);
  if (r.missing) return { installed: false };
  const out = r.stdout + r.stderr;
  const scopes = ((out.match(/Token scopes: (.*)/) || [])[1] || "").replace(/'/g, "").split(",").map((s) => s.trim()).filter(Boolean);
  return { installed: true, loggedIn: r.ok, scopes, user: (out.match(/account (\S+)/) || [])[1] };
}

export const NEEDED_SCOPES = ["admin:public_key", "admin:ssh_signing_key"];

export function missingScopes(status) {
  return NEEDED_SCOPES.filter((s) => !status.scopes.includes(s) && !status.scopes.includes(s.replace("admin:", "write:")));
}

export function uploadKey(pubPath, title) {
  const results = {};
  for (const type of ["authentication", "signing"]) {
    const r = run("gh", ["ssh-key", "add", pubPath, "--title", title, "--type", type]);
    const already = /already (exists|in use)/i.test(r.stderr + r.stdout);
    results[type] = { ok: r.ok || already, already, error: r.ok || already ? null : (r.stderr || r.stdout).trim() };
  }
  return results;
}

export function listGitHubKeys() {
  const auth = run("gh", ["api", "user/keys"]);
  const sign = run("gh", ["api", "user/ssh_signing_keys"]);
  const parse = (r) => { try { return JSON.parse(r.stdout); } catch { return []; } };
  return { auth: parse(auth), signing: parse(sign) };
}

export const keyBody = (pub) => pub.trim().split(/\s+/).slice(0, 2).join(" ");

export function deleteGitHubKey(kind, id) {
  const path = kind === "signing" ? `user/ssh_signing_keys/${id}` : `user/keys/${id}`;
  return run("gh", ["api", "-X", "DELETE", path]);
}

// ---------------------------------------------------------------- git signing

export function configureSigning(pubPath) {
  const email = run("git", ["config", "--global", "user.email"]).stdout.trim();
  const signers = join(sshDir(), "allowed_signers");
  const pub = readFileSync(pubPath, "utf8").trim();
  const line = `${email || "*"} ${keyBody(pub)}`;
  const existing = existsSync(signers) ? readFileSync(signers, "utf8") : "";
  if (!existing.includes(keyBody(pub))) appendFileSync(signers, (existing && !existing.endsWith("\n") ? "\n" : "") + line + "\n");
  const prev = {};
  for (const k of ["gpg.format", "user.signingkey", "commit.gpgsign", "gpg.ssh.allowedSignersFile"]) prev[k] = run("git", ["config", "--global", k]).stdout.trim() || null;
  run("git", ["config", "--global", "gpg.format", "ssh"]);
  run("git", ["config", "--global", "user.signingkey", pubPath]);
  run("git", ["config", "--global", "commit.gpgsign", "true"]);
  run("git", ["config", "--global", "gpg.ssh.allowedSignersFile", signers]);
  return { signers, email, previous: prev };
}

// Make a real signed commit in a throwaway repo and verify the signature.
export function verifySigning() {
  const dir = mkdtempSync(join(tmpdir(), "keyswap-verify-"));
  try {
    const g = (...a) => run("git", ["-C", dir, ...a]);
    g("init", "-q");
    if (!run("git", ["config", "--global", "user.email"]).stdout.trim()) g("config", "user.email", "keyswap@localhost");
    if (!run("git", ["config", "--global", "user.name"]).stdout.trim()) g("config", "user.name", "keyswap");
    writeFileSync(join(dir, "proof.txt"), `keyswap ${new Date().toISOString()}\n`);
    g("add", "proof.txt");
    const commit = g("commit", "-q", "-S", "-m", "keyswap signing check");
    if (!commit.ok) return { ok: false, error: commit.stderr.trim() };
    const v = g("verify-commit", "-v", "HEAD");
    const out = v.stdout + v.stderr;
    return { ok: v.ok && /Good "git" signature/.test(out), detail: out.trim().split("\n").find((l) => /signature/i.test(l)) || out.trim() };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
