# Roadmap

What exists today, what is left, and the larger direction for Xayah.

**North star:** same role as Jhin (evasive 3rd-party PIC agent + BOF/shellcode execution), but more modern residency/evasion, and operator features Jhin never shipped (native shell already, then FS / process / config / malleable C2).

> LOC note: GitHub "75k lines" on Jhin is mostly duplicated `Native.h` (~22k x2). Real agent+handler code is ~6k for Jhin vs ~7k for Xayah. The gap to close is **features and depth**, not raw line count.

## Done

- [x] PIC agent (PEB walk, ROR-13 hashes, TEB instance)
- [x] Compile-time XOR strings (per-build key)
- [x] Indirect syscalls (FreshyCalls / Zw*)
- [x] WinHTTP transport + check-in / task poll
- [x] Commands: `sleep`, `shell`, `shellex`, `exit`
- [x] `inline-execute` (ScoffLdr / BOF, SEC_IMAGE stomp + private fallback)
- [x] Sleep obfuscation (XOR image while waiting)
- [x] Call-stack spoofing (ntdll gadget)
- [x] Patchless AMSI (HWBP + VEH)
- [x] Go handler ↔ Mugen WebSocket service
- [x] Dev test loader (`tools/loader`)
- [x] Real stomping loader (local only, not in git)
- [x] ScoffLdr research PoC (external repo) + ported into agent `inline-execute`

### Already ahead of Jhin

- Native `shell` (Jhin has none)
- Stack spoof on CreateProcess / WinHttp
- AMSI HWBP more complete than Jhin's stub
- Working Mugen path (Jhin targets Havoc)

### Behind Jhin (parity to close)

- [x] Shellcode technique pipeline: `shellcode-load` / `shellcode-inject` (+ builtin fallback)
- [x] `shellcode-spawn` technique
- [ ] Real Ekko (timer-queue + encrypt), not only XOR+NtDelay
- [ ] CFG / call-target helpers where useful
- [ ] Shipped BOF set + operator helpers (e.g. `ps` family)
- [x] Beacon API inject/spawn/token stubs filled enough for common BOFs

---

## Near term (build order)

### 1. Jhin parity - execution

- [x] `shellcode-load` (encrypted technique blob in memory)
- [x] `shellcode-inject` wired to loaded technique (builtin if none)
- [x] Minimal inject module (`tools/inject`, Open -> Alloc RW -> Write -> RX -> thread)
- [x] `shellcode-spawn`
- [x] Fill Beacon inject/spawn/token enough for TrustedSec-style BOFs

### 2. Beyond Jhin - operator surface

- [ ] File system: `ls`, `cd`, `pwd`, `cat`, `upload`, `download`, `rm`, `mkdir` (`pwd`/`cd`/`ls`/`cat` done)
- [ ] Process: `ps`, `kill`, `getuid` / token info
- [ ] Job / token impersonation where useful for FS and process ops
- [ ] Cleaner structured task errors back to the operator

### 3. Modern evasion (Scoff-era + sleep/spoof)

- [x] Port ScoffLdr residency into agent BOF path (SEC_IMAGE / no RWX / wipe)
- [ ] ETW bypass (HWBP / patchless), currently deferred
- [ ] Ekko / timer-queue sleep (or harden current XOR sleep)
- [ ] Stack spoof unwindable (beyond single gadget)
- [ ] HWBP setup without noisy `SetThreadContext` (NtContinue / PAGE_GUARD)
- [ ] Configurable evasion profile (toggle spoof / sleep / AMSI at build or runtime)

### 4. Config & malleability

- [ ] Unify agent config: no hardcoded host in source; inject at build from handler GUI
- [ ] Malleable HTTP: multiple hosts, URI jitter, header profiles, User-Agent pools
- [ ] HTTPS / proxy / pinned host options that match Mugen listeners
- [ ] Sleep / jitter exposed cleanly from the client

### 5. Handler

- [ ] Build pipeline from Mugen GUI (`Generate`) that patches config into shellcode
- [ ] Payload HTTP endpoint hardened (auth / one-shot / path malleable)
- [ ] Better session metadata and reconnect handling
- [ ] Command registration parity with what the agent actually supports
- [ ] Fix `PROTOCOL.md` drift vs live IDs

---

## Mid term

### Execution

- [ ] Process injection suite (classic + less noisy variants)
- [ ] Module stomping / sacrificial process helpers from the agent side
- [ ] BOF ecosystem: known-good BOF set + docs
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

- **Full malleable C2 profile**: YAML/JSON profile driving URIs, headers, transform, sleep.
- **Multi-transport**: HTTP(S) first, then optional DNS / SMB / other channels.
- **Peer / pivot**: socks, portfwd, named-pipe or SMB pivot between agents.
- **Loader family** (kept out of public git): stomping, staged download, encrypted payloads.
- **BOF-first operator model**: thin agent core, heavy lifting in BOFs where it stays small.
- **Mugen-native UX**: generate, configure, and task Xayah entirely from the client.
- **Architecture split**: shared protocol package so IDs never drift.
- **Evasion research track**: modular sleep / spoof / bypass (Scoff, moonwalk-class spoof, etc.).
