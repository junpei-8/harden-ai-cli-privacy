# Mutation, backup, and rollback safety

Read this before changing any local configuration.

## Preflight

- Resolve the exact user-scope target.
- Classify the target before proposing a write: tool-owned config, account/GUI,
  invocation-only environment, or persistent launch context.
- Treat `.zshrc`, other shell startup files, aliases/functions, wrappers,
  terminal/IDE launchers, OS services, CI settings, and managed environment
  sources as a separate persistent launch-context scope. Never include one in a
  tool-config bundle or edit it without the user's explicit choice of the exact
  tool, source, file or setting, and variable.
- Refuse symlinks, hard links, FIFOs, devices, sockets, files not owned by the
  current user, oversized files, extended ACLs, unsafe writable parent
  directories, malformed syntax, duplicate target keys, and paths containing
  control characters.
- Record a SHA-256 preimage hash without printing file contents.
- Preflight every target before writing any target.

Backups can contain secrets. Store them locally in a private directory, never
display their contents, never upload them, and never prune them without a
separate destructive request.

The bundled snapshot helper records preimages only. It performs no config write,
stores no postimage, and cannot safely automate rollback.

If snapshot creation fails after allocating a transaction, the helper retains
the incomplete private transaction and reports only its opaque ID. Treat it as
secret-bearing. Inspection or cleanup is a separate explicit request.

## Write

- Change only allowlisted scalar selectors.
- Compare parsed before/after trees; unrelated semantic changes are a failure.
- Preserve encoding, newline style, comments, mode, ownership, ACLs, and
  extended attributes, or stop before mutation.
- Write a same-directory temporary file, flush and fsync it, confirm the original
  preimage hash again, atomically replace it, then fsync the parent directory.
- Record the postimage hash.

## Partial failure

Apply and verify one file at a time unless the host supplies a tested transaction
mechanism. Restore prior writes in reverse order only when the host recorded
postimages and current hashes still equal them. If another process or the user
changed a file, do not overwrite it; report a partial transaction with a
redacted path label.

For a newly created config, rollback may remove it only while its hash still
equals a recorded created postimage. Without postimages, rollback is manual.

## Manual rollback

Do not automate rollback from a preimage-only snapshot. Before restoring:

1. compare the current file with the recorded post-change hash;
2. if no post-change hash exists, stop and ask the user to review a redacted
   manual recovery plan;
3. stop if it differs;
4. copy the current file aside;
5. restore the byte-exact backup atomically;
6. reparse and verify the restored configuration.

Rollback, log deletion, identifier reset, and backup cleanup require an explicit
user request.
