import { existsSync, readFileSync, writeFileSync, copyFileSync, mkdirSync, chmodSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { sshDir } from "./scan.js";

export const START = "# >>> keyswap >>>";
export const END = "# <<< keyswap <<<";

export function configPath() { return join(sshDir(), "config"); }

export function renderBlock({ host = "github.com", identity, kex }) {
  const lines = [START, `# Managed by keyswap. Run "npx keyswap rollback" to undo.`, `Host ${host}`];
  if (identity) lines.push(`  IdentityFile ${identity}`, "  IdentitiesOnly yes");
  if (kex && kex.length) lines.push(`  KexAlgorithms ${kex.join(",")}`);
  lines.push(END);
  return lines.join("\n");
}

// Insert or replace the managed block. It goes at the TOP of the file because in
// ssh_config the first value found for an option wins.
export function upsertBlock(text, block) {
  const s = text.indexOf(START), e = text.indexOf(END);
  if (s !== -1 && e !== -1) return text.slice(0, s) + block + text.slice(e + END.length);
  return block + "\n\n" + text;
}

export function backup(path) {
  if (!existsSync(path)) return null;
  const dir = join(sshDir(), "keyswap-backups");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const dest = join(dir, `config.${stamp}`);
  copyFileSync(path, dest);
  return dest;
}

export function writeConfig(block) {
  const path = configPath();
  mkdirSync(sshDir(), { recursive: true, mode: 0o700 });
  const before = existsSync(path) ? readFileSync(path, "utf8") : "";
  const saved = backup(path);
  writeFileSync(path, upsertBlock(before, block));
  chmodSync(path, 0o600);
  return { path, backup: saved, existed: Boolean(before) };
}

export function rollbackConfig() {
  const path = configPath();
  const dir = join(sshDir(), "keyswap-backups");
  const backups = existsSync(dir) ? readdirSync(dir).filter((f) => f.startsWith("config.")).sort() : [];
  if (backups.length) {
    copyFileSync(join(dir, backups[backups.length - 1]), path);
    return { restored: join(dir, backups[backups.length - 1]) };
  }
  if (existsSync(path)) {
    const text = readFileSync(path, "utf8");
    const s = text.indexOf(START), e = text.indexOf(END);
    if (s !== -1) { writeFileSync(path, (text.slice(0, s) + text.slice(e + END.length)).replace(/^\n+/, "")); return { removedBlock: true }; }
  }
  return { nothing: true };
}
