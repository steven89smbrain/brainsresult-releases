# Vault cryptography: published for review

| File | What it is |
|---|---|
| [DESIGN.md](DESIGN.md) | How the Vault protects secrets: threat model, keys, formats, sharing, known limits |
| [crypto.ts](crypto.ts) | The Vault's cryptographic core, exactly as in the app (every encryption, key derivation, wrapping and file format goes through it) |
| [crypto.test.ts](crypto.test.ts) | Its tests, including **fixed vectors** that must never change, tampering cases and the list of allowed algorithms |

These copies are updated with every app version that changes them; the first line of each file says which version and commit it comes from. Comments in the code that mention plan or design sections (e.g. "33a section 4") refer to the private, Indonesian design documents; [DESIGN.md](DESIGN.md) covers the same ground. They are published so anyone can review them; they are not a separate library and are not licensed for reuse.

## Running the tests

Needs Node.js 24.

```
npx vitest@5 run
```

(run in this folder). The tests use only `node:crypto`, as the app does.

## Reporting a problem

Please **don't** open a public issue for a security problem: use **Security → Report a vulnerability** in this repository ([SECURITY.md](../../SECURITY.md)). Questions about the design, without a concrete weakness, are welcome as normal issues.
