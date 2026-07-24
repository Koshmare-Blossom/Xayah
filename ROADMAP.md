# Roadmap

What exists today, what is left, and the larger direction for Xayah.

## Done

- [x] PIC agent (PEB walk, ROR-13 hashes, TEB instance)
- [x] Compile-time XOR strings (per-build key)
- [x] Indirect syscalls (FreshyCalls / Zw*)
- [x] WinHTTP transport + check-in / task poll
- [x] Commands: `sleep`, `shell`, `shellex`, `exit`
- [x] `inline-execute` (CoffeeLdr / BOF)
- [x] Sleep obfuscation (XOR image while waiting)
- [x] Call-stack spoofing (ntdll gadget)
- [x] Patchless AMSI (HWBP + VEH)
- [x] Go handler ↔ Mugen WebSocket service
- [x] Dev test loader (`tools/loader`)
- [x] Real stomping loader (local only, not in git)

---

## Near term

### Agent / tasks

- [ ] File system: `ls`, `cd`, `pwd`, `cat`, `upload`, `download`, `rm`, `mkdir`
- [ ] Process: `ps`, `kill`, `getuid` / token info
- [ ] Shellcode load / inject / spawn (self + remote process)
- [ ] Job / token impersonation where useful for FS and process ops
- [ ] Cleaner task I/O errors back to the operator (structured replies)

### Evasion

- [ ] ETW bypass (HWBP / patchless), currently deferred
- [ ] Ekko / full timer-queue sleep (or harden current XOR sleep)
- [ ] Heap / stack / call-site hygiene pass after spoof
- [ ] Optional sleep encryption key rotation
- [ ] Configurable evasion profile (toggle spoof / sleep / AMSI at build or runtime)

### Config & malleability

- [ ] Unify agent config: no hardcoded host in source; inject at build from handler GUI
- [ ] Malleable HTTP: multiple hosts, URI jitter, header profiles, User-Agent pools
- [ ] HTTPS / proxy / pinned host options that match Mugen listeners
- [ ] Sleep / jitter exposed cleanly from the client

### Handler

- [ ] Build pipeline from Mugen GUI (`Generate`) that patches config into shellcode
- [ ] Payload HTTP endpoint hardened (auth / one-shot / path malleable)
- [ ] Better session metadata and reconnect handling
- [ ] Command registration parity with what the agent actually supports

---

## Mid term

### Execution

- [ ] Process injection suite (classic + less noisy variants)
- [ ] Module stomping / sacrificial process helpers from the agent side
- [ ] BOF ecosystem: standard Beacon API surface, known-good BOF set
- [ ] Inline PE / reflective load path (separate from BOF)

### Opsec

- [ ] Traffic shaping / padding
- [ ] Kill date / working hours
- [ ] Self-delete / fade-out task
- [ ] Debug build clearly separated (no dbg strings in release)

### Tooling

- [ ] One-command lab bring-up (handler + fake listener notes)
- [ ] CI: agent smoke build (cross-compile) + Go tests
- [ ] Doc for operators: commands, BOF packaging, loader usage (local)

---

## Long term / big ideas

- **Full malleable C2 profile**: YAML/JSON profile driving URIs, headers, transform, sleep, like a small Cobalt-style malleable layer scoped to Xayah.
- **Multi-transport**: HTTP(S) first, then optional DNS / SMB / other channels behind the same task protocol.
- **Peer / pivot**: socks, portfwd, named-pipe or SMB pivot between agents.
- **Loader family** (kept out of public git): stomping, staged download, encrypted payload blobs, different parent/mitigation recipes.
- **BOF-first operator model**: thin agent core, heavy lifting in BOFs (recon, lateral, creds) so the agent stays small.
- **Mugen-native UX**: generate, configure, and task Xayah entirely from the client without hand-editing `XayahConfig`.
- **Architecture split**: stable protocol crate/package shared by agent packing scripts and handler, so IDs never drift.
- **Evasion research track**: keep sleep / spoof / bypass modular so new techniques can be swapped without rewriting transport.
