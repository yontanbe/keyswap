# keyswap

Swap your old SSH keys for modern ones and turn on post-quantum SSH key exchange, in one command. Then prove it worked.

```bash
npx --yes github:yontanbe/keyswap
```

The npm package is coming soon. Until then, run it straight from GitHub as above. In the commands below, use `npx --yes github:yontanbe/keyswap` wherever you see `npx keyswap`.

Website: https://yontanbe.github.io/keyswap/

```
Your SSH keys
  ● id_rsa.pub        RSA 2048    below the 3072 bit minimum NIST allows after 2030
  ● id_ecdsa.pub      ECDSA 256   ed25519 is safer against implementation bugs

Key exchange (what protects your traffic from store now, decrypt later)
  ● live connection to github.com used curve25519-sha256

Plan
  1. Create a new ed25519 key (your old keys stay on disk, untouched)
  2. Prefer post-quantum key exchange for github.com
  3. Update ~/.ssh/config (backed up first)
  4. Add the new key to GitHub for login and for commit signing
  5. Sign your git commits with the new key

Press Enter to swap, or Ctrl+C to cancel

Verify
  PASS post-quantum key exchange preferred
  PASS live github.com session uses mlkem768x25519-sha256
  PASS login to github.com as you
  PASS signed commit verifies (Good signature)
  PASS GitHub knows the signing key, commits will show Verified
```

## Guides and website

- Website and demo: https://yontanbe.github.io/keyswap/
- Full guide in English: https://jonathanai.io/blog/keyswap-post-quantum-ssh
- מדריך מלא בעברית: https://theailazyleader.com/he/blog/keyswap-post-quantum-ssh-guide-hebrew
- More free tools: https://github.com/yontanbe/free-tools

## What "quantum ready" means here, honestly

There are two different things in SSH:

| Part | Quantum risk | What keyswap does |
| --- | --- | --- |
| **Key exchange** (encrypts the session) | Real today. Traffic recorded now can be decrypted later by a quantum computer ("store now, decrypt later"). | Makes sure your client prefers `mlkem768x25519-sha256` (default since OpenSSH 10.0) or `sntrup761x25519-sha512` (since 9.0), and checks the **live** connection to GitHub actually used it. |
| **Your key** (proves who you are) | Only matters once a quantum computer exists. Past logins cannot be forged retroactively. | Replaces weak keys (DSA, RSA under 3072, ECDSA) with ed25519, the current OpenSSH default. |

No OpenSSH release ships post-quantum signature keys yet, so no tool can give you a "quantum proof" key today. keyswap will add ML-DSA keys once OpenSSH supports them. Anyone selling you a P-384 or bigger RSA key as quantum safe is wrong: all classical keys fall to the same quantum attack.

## Safety

- Old keys are never deleted from disk.
- `~/.ssh/config` is backed up to `~/.ssh/keyswap-backups/` before any change. keyswap only edits its own marked block.
- New keys get a passphrase by default (ssh-keygen asks you).
- Nothing is removed from GitHub unless you run `npx keyswap cleanup` and confirm each key. With `--yes`, cleanup only removes keys that match an old key on this machine, never keys it cannot identify.
- Undo: `npx keyswap rollback`

## Requirements

- Node 18+
- OpenSSH client. For post-quantum key exchange: 9.0 or newer (10.0+ recommended). macOS ships an old one: `brew install openssh`.
- [GitHub CLI](https://cli.github.com) logged in, with key scopes:
  ```bash
  gh auth refresh -h github.com -s admin:public_key,admin:ssh_signing_key
  ```
  Or use `--no-upload` and add the key by hand.

## Commands

```
npx keyswap              scan, plan, press Enter, swap, verify
npx keyswap scan         report only (exit 1 if something should be fixed). --json for CI
npx keyswap verify       re-run the checks
npx keyswap cleanup      remove old keys from GitHub, one by one
npx keyswap rollback     restore the previous ~/.ssh/config

--yes  --dry-run  --no-passphrase  --hardware (ed25519-sk on a YubiKey)
--no-upload  --no-sign  --offline  --host <name>
```

## Tests

```bash
npm test
```

22 tests. The end to end tests run real `ssh-keygen`, real `ssh -G`, real git SSH commit signing and verification in a sandboxed `$HOME`, with GitHub replaced by a fake `gh` and a fake live probe.

## License

MIT
