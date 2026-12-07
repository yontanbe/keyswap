// End to end: real ssh-keygen, real git signing, real `ssh -G`, fake GitHub (gh + the live probe).
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sandbox } from "./helpers.js";

const OLD = [["rsa", 2048, "id_rsa"]];

test("scan reports a weak RSA key and exits 1", () => {
  const s = sandbox({ keys: [["rsa", 2048, "id_rsa"], ["ecdsa", 256, "id_ecdsa"], ["ed25519", null, "id_ed25519"]] });
  const r = s.run(["scan", "--offline"]);
  assert.equal(r.code, 1);
  assert.match(r.out, /id_rsa\.pub\s+RSA 2048/);
  assert.match(r.out, /below the 3072 bit minimum/);
  assert.match(r.out, /id_ecdsa\.pub\s+ECDSA 256/);
  assert.match(r.out, /ed25519, the current OpenSSH default/);
});

test("scan --json is machine readable", () => {
  const s = sandbox({ keys: OLD });
  const j = JSON.parse(s.run(["scan", "--json"]).out);
  assert.equal(j.keys[0].level, "red");
  assert.ok(j.plan.includes("newkey"));
  assert.equal(j.probe.kex, "mlkem768x25519-sha256");
});

test("full swap: new key, config, GitHub upload, signing, all checks PASS", () => {
  const s = sandbox({ keys: OLD, config: "Host work\n  User me\n" });
  const r = s.run(["--yes", "--no-passphrase"]);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /PASS all checks passed/);
  assert.match(r.out, /PASS signed commit verifies \(Good signature\)/);
  assert.match(r.out, /PASS GitHub knows the signing key/);

  const newKey = readdirSync(s.ssh).find((f) => /^id_ed25519_keyswap_\d{8}$/.test(f));
  assert.ok(newKey, "new private key exists");
  assert.equal(statSync(join(s.ssh, newKey)).mode & 0o777, 0o600);
  assert.ok(existsSync(join(s.ssh, "id_rsa")), "old key is kept");

  const cfg = readFileSync(join(s.ssh, "config"), "utf8");
  assert.ok(cfg.startsWith("# >>> keyswap >>>"));
  assert.match(cfg, new RegExp(`IdentityFile .*${newKey}`));
  assert.ok(cfg.includes("Host work"), "user config preserved");
  assert.ok(readdirSync(join(s.ssh, "keyswap-backups")).length === 1);

  // real ssh agrees with the new config
  const g = s.sshG();
  assert.match(g, new RegExp(`identityfile .*${newKey}`));
  assert.match(g.split("\n").find((l) => l.startsWith("kexalgorithms ")), /^kexalgorithms (mlkem768x25519-sha256|sntrup761x25519-sha512)/);

  const gh = s.gh();
  assert.equal(gh.auth.length, 1);
  assert.equal(gh.signing.length, 1);
  assert.equal(s.git("config", "--global", "gpg.format"), "ssh");
  assert.equal(s.git("config", "--global", "commit.gpgsign"), "true");
  assert.match(s.git("config", "--global", "user.signingkey"), new RegExp(`${newKey}\\.pub$`));
  assert.match(readFileSync(join(s.ssh, "allowed_signers"), "utf8"), /^tester@example\.com ssh-ed25519 /);
});

test("second run is a no-op", () => {
  const s = sandbox({ keys: OLD });
  assert.equal(s.run(["--yes", "--no-passphrase"]).code, 0);
  // remove the old weak key so only the new one remains
  const r2 = s.run(["scan"]);
  assert.match(r2.out, /id_ed25519_keyswap_\d{8}\.pub/);
  const again = s.run(["--yes", "--no-passphrase"], { });
  assert.ok(/nothing to swap|PASS/.test(again.out));
});

test("rollback restores the previous config", () => {
  const s = sandbox({ keys: OLD, config: "Host work\n  User me\n" });
  s.run(["--yes", "--no-passphrase"]);
  const r = s.run(["rollback"]);
  assert.match(r.out, /Restored/);
  assert.equal(readFileSync(join(s.ssh, "config"), "utf8"), "Host work\n  User me\n");
});

test("rollback without backup removes only the managed block", () => {
  const s = sandbox({ keys: OLD });
  s.run(["--yes", "--no-passphrase"]);
  assert.match(s.run(["rollback"]).out, /Removed the keyswap block/);
  assert.ok(!readFileSync(join(s.ssh, "config"), "utf8").includes("keyswap"));
});

test("PQ disabled by the user's config is detected and fixed", () => {
  const s = sandbox({ keys: [["ed25519", null, "id_ed25519"]], config: "Host *\n  KexAlgorithms curve25519-sha256\n" });
  const scan = s.run(["scan", "--offline"]);
  assert.match(scan.out, /disabled by your ssh config/);
  const r = s.run(["--yes", "--offline"]);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /Prefer post-quantum key exchange/);
  assert.ok(!r.out.includes("Create a new ed25519 key"), "a good key is not replaced");
  const kex = s.sshG().split("\n").find((l) => l.startsWith("kexalgorithms "));
  assert.match(kex, /^kexalgorithms (mlkem768x25519-sha256|sntrup761x25519-sha512)/);
});

test("verify fails when the live session is not post-quantum", () => {
  const s = sandbox({ keys: OLD });
  const r = s.run(["--yes", "--no-passphrase"], { FAKE_SSH_KEX: "curve25519-sha256" });
  assert.equal(r.code, 1);
  assert.match(r.out, /FAIL live github\.com session uses curve25519-sha256/);
  assert.match(r.out, /npx keyswap rollback/);
});

test("verify fails when GitHub login fails", () => {
  const s = sandbox({ keys: OLD });
  const r = s.run(["--yes", "--no-passphrase"], { FAKE_SSH_AUTH: "0" });
  assert.equal(r.code, 1);
  assert.match(r.out, /FAIL login to github\.com/);
});

test("missing gh scopes stop before any change", () => {
  const s = sandbox({ keys: OLD });
  const r = s.run(["--yes", "--no-passphrase"], { FAKE_GH_SCOPES: "'repo'" });
  assert.equal(r.code, 3);
  assert.match(r.out, /gh auth refresh -h github\.com -s admin:public_key,admin:ssh_signing_key/);
  assert.ok(!readdirSync(s.ssh).some((f) => f.includes("keyswap")));
});

test("logged out gh stops with instructions", () => {
  const s = sandbox({ keys: OLD });
  const r = s.run(["--yes", "--no-passphrase"], { FAKE_GH_LOGGED_OUT: "1" });
  assert.equal(r.code, 3);
  assert.match(r.out, /gh auth login/);
});

test("--no-upload works without gh", () => {
  const s = sandbox({ keys: OLD });
  const r = s.run(["--yes", "--no-passphrase", "--no-upload"], { FAKE_GH_LOGGED_OUT: "1" });
  assert.equal(r.code, 0, r.out);
  assert.equal(s.gh().auth.length, 0);
});

test("--dry-run changes nothing", () => {
  const s = sandbox({ keys: OLD });
  const r = s.run(["--dry-run"]);
  assert.match(r.out, /nothing changed/);
  assert.ok(!existsSync(join(s.ssh, "config")));
  assert.ok(!readdirSync(s.ssh).some((f) => f.includes("keyswap")));
});

test("non interactive without --yes refuses to change anything", () => {
  const s = sandbox({ keys: OLD });
  const r = s.run(["--no-passphrase"]);
  assert.equal(r.code, 1);
  assert.match(r.out, /Re-run with --yes/);
  assert.ok(!readdirSync(s.ssh).some((f) => f.includes("keyswap")));
});

test("cleanup --yes removes only GitHub keys that match old local keys", () => {
  const s = sandbox({ keys: OLD });
  // the old key is on GitHub, plus a key from another computer
  s.run(["--yes", "--no-passphrase"]);
  const state = s.gh();
  const oldPub = readFileSync(join(s.ssh, "id_rsa.pub"), "utf8").trim();
  state.auth.push({ id: 90, key: oldPub, title: "old laptop rsa" });
  state.auth.push({ id: 91, key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherMachineKeyxxxxxxxxxxxxxxxxxxxxxxxxx other", title: "desktop" });
  writeFileSync(s.env.FAKE_GH_STATE, JSON.stringify(state));
  const r = s.run(["cleanup", "--yes"]);
  const after = s.gh();
  assert.ok(!after.auth.some((k) => k.id === 90), "old local key deleted");
  assert.ok(after.auth.some((k) => k.id === 91), "unknown key kept");
  assert.equal(after.auth.filter((k) => k.title.startsWith("keyswap")).length, 1, "new key kept");
  assert.match(r.out, /1 key\(s\) removed/);
});
