import { test } from "node:test";
import assert from "node:assert/strict";
import { gradeKey, parseFingerprint, parseVersion, PQ_KEX } from "../src/scan.js";
import { renderBlock, upsertBlock, START, END } from "../src/config.js";
import { pqKexList, keyBody, missingScopes } from "../src/swap.js";

test("grades key types", () => {
  assert.equal(gradeKey("DSA", 1024).level, "red");
  assert.equal(gradeKey("RSA", 1024).level, "red");
  assert.equal(gradeKey("RSA", 2048).level, "red");
  assert.equal(gradeKey("RSA", 4096).level, "yellow");
  assert.equal(gradeKey("ECDSA", 256).level, "yellow");
  assert.equal(gradeKey("ECDSA", 384).level, "yellow");
  assert.equal(gradeKey("ED25519", 256).level, "green");
  assert.equal(gradeKey("ED25519-SK", 256).level, "green");
});

test("parses ssh-keygen fingerprints", () => {
  assert.deepEqual(parseFingerprint("256 SHA256:AbC+/12 me@laptop (ED25519)"), { bits: 256, fingerprint: "SHA256:AbC+/12", comment: "me@laptop", type: "ED25519" });
  assert.equal(parseFingerprint("3072 SHA256:x a comment with spaces (RSA)").comment, "a comment with spaces");
  assert.equal(parseFingerprint("garbage"), null);
});

test("parses OpenSSH versions", () => {
  assert.deepEqual(parseVersion("OpenSSH_10.0p2, LibreSSL 3.3.6").major, 10);
  assert.equal(parseVersion("OpenSSH_9.6p1 Ubuntu-3ubuntu13").minor, 6);
  assert.equal(parseVersion("OpenSSH_for_Windows_9.5p1").major, 9);
  assert.equal(parseVersion("nope"), null);
});

test("managed config block is inserted at the top and replaced in place", () => {
  const original = "Host work\n  User me\n";
  const b1 = renderBlock({ identity: "/h/.ssh/new", kex: ["mlkem768x25519-sha256", "curve25519-sha256"] });
  const once = upsertBlock(original, b1);
  assert.ok(once.startsWith(START));
  assert.ok(once.includes("Host work"));
  assert.ok(once.includes("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"));
  const b2 = renderBlock({ identity: "/h/.ssh/newer" });
  const twice = upsertBlock(once, b2);
  assert.equal(twice.split(START).length, 2, "only one managed block");
  assert.ok(twice.includes("/h/.ssh/newer") && !twice.includes("/h/.ssh/new\n"));
  assert.ok(twice.includes(END) && twice.includes("Host work"));
});

test("PQ kex list keeps only supported algorithms, PQ first", () => {
  const supported = ["curve25519-sha256", "sntrup761x25519-sha512@openssh.com", "ecdh-sha2-nistp256"];
  assert.deepEqual(pqKexList(supported), ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]);
  assert.deepEqual(pqKexList([...supported, "mlkem768x25519-sha256"])[0], "mlkem768x25519-sha256");
  assert.ok(PQ_KEX.includes("mlkem768x25519-sha256"));
});

test("key body ignores the comment", () => {
  assert.equal(keyBody("ssh-ed25519 AAAA me@a\n"), keyBody("ssh-ed25519 AAAA other@b"));
});

test("detects missing gh scopes", () => {
  assert.deepEqual(missingScopes({ scopes: ["repo"] }), ["admin:public_key", "admin:ssh_signing_key"]);
  assert.deepEqual(missingScopes({ scopes: ["admin:public_key", "admin:ssh_signing_key"] }), []);
  assert.deepEqual(missingScopes({ scopes: ["write:public_key", "write:ssh_signing_key"] }), []);
});
