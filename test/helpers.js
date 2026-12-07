import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync, execSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const BIN = join(here, "..", "bin", "keyswap.js");
const FAKES = join(here, "fakes");
const REAL_SSH = execSync("command -v ssh", { encoding: "utf8" }).trim();

export function sandbox({ keys = [], config = null, env = {} } = {}) {
  const home = mkdtempSync(join(tmpdir(), "keyswap-test-"));
  const ssh = join(home, ".ssh");
  mkdirSync(ssh, { mode: 0o700 });
  for (const [type, bits, name] of keys) {
    const args = ["-q", "-t", type, "-f", join(ssh, name), "-N", "", "-C", `${name}@test`];
    if (bits) args.push("-b", String(bits));
    const r = spawnSync("ssh-keygen", args);
    if (r.status !== 0) throw new Error(r.stderr.toString());
  }
  if (config !== null) writeFileSync(join(ssh, "config"), config);
  writeFileSync(join(home, ".gitconfig"), "[user]\n\tname = Test User\n\temail = tester@example.com\n");
  const baseEnv = {
    HOME: home, PATH: `${FAKES}:${process.env.PATH}`, REAL_SSH, NO_COLOR: "1",
    GIT_CONFIG_NOSYSTEM: "1", FAKE_GH_STATE: join(home, "gh.json"), ...env,
  };
  const run = (args, extra = {}) => {
    const r = spawnSync(process.execPath, [BIN, ...args], { env: { ...baseEnv, ...extra }, encoding: "utf8", input: "" });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const gh = () => { try { return JSON.parse(readFileSync(baseEnv.FAKE_GH_STATE, "utf8")); } catch { return { auth: [], signing: [], calls: [] }; } };
  const git = (...a) => spawnSync("git", a, { env: baseEnv, encoding: "utf8" }).stdout.trim();
  const sshG = (host = "github.com") => spawnSync(REAL_SSH, ["-F", join(ssh, "config"), "-G", host], { env: baseEnv, encoding: "utf8" }).stdout;
  return { home, ssh, run, gh, git, sshG, env: baseEnv };
}
