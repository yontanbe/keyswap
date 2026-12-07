import { spawnSync } from "node:child_process";

// Single place for running external commands, so tests can swap binaries via PATH.
export function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: "utf8", env: process.env, ...opts });
  if (r.error && r.error.code === "ENOENT") return { ok: false, code: 127, stdout: "", stderr: `${cmd} not found`, missing: true };
  return { ok: r.status === 0, code: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

export const c = {
  on: process.stdout.isTTY && !process.env.NO_COLOR,
  wrap(code, s) { return this.on ? `\x1b[${code}m${s}\x1b[0m` : s; },
  red(s) { return c.wrap("31;1", s); }, green(s) { return c.wrap("32;1", s); },
  yellow(s) { return c.wrap("33;1", s); }, dim(s) { return c.wrap("2", s); }, bold(s) { return c.wrap("1", s); },
  cyan(s) { return c.wrap("36;1", s); },
};
