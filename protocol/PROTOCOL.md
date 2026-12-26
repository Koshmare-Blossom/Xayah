# Xayah Protocol v1.0

## Overview

Xayah uses a binary protocol over HTTP/1.1 to the Mugen External C2 endpoint.
The Go handler (WebSocket client to the Mugen service) parses uplink frames and
returns a binary body as the HTTP response.

Endianness (matches the C agent):

- Uplink (agent -> handler): big-endian
- Downlink (handler -> agent): little-endian

---

## Outer envelope

Same shape as Mugen `ParseHeader`:

```
Offset  Size  Description
0       4     SIZE (u32 BE) - total size excluding this field: 4+4+N
4       4     MAGIC (u32 BE) - 0x58415941 ("XAYA")
8       4     AGENT_ID (u32 BE) - 0 before check-in, assigned ID after
12      N     PAYLOAD - command-specific data
```

---

## Payload format

```
Offset  Size  Description
0       4     CMD_ID (u32)
4       ...   Command-specific data
```

Length-prefixed strings: `[u32: length][bytes]` (endianness follows direction).

---

## Uplink commands (agent -> handler)

### 0x100 - CHECKIN

Sent once at startup to register the agent.

**Payload:**
```
[u32: agent_id]       Provisional ID (0 at init)
[str: hostname]       Hostname
[str: username]       Username
[str: domain]         Domain or FQDN
[str: ip_addr]        Internal IP
[str: proc_path]      Full process path
[u32: pid]            Current PID
[u8:  flags]          0x01 = arch64, 0x10 = elevated
[u8:  os_major]       OS major
[u8:  os_minor]       OS minor
[u32: os_build]       OS build
```

**Response (4 bytes):**
```
[u32: assigned_id]    ID assigned by the teamserver
```

### 0x101 - TASK_GET

Poll for queued tasks. Sent periodically after check-in.

**Payload:** none

**Response:**
- Concatenated tasks (format below) if the queue is non-empty
- `[u32: 0x102]` (TASK_NOP) if idle

### 0x103 - OUTPUT

Result of an executed task.

**Payload:**
```
[u32: cb_type]   0x90=Good, 0x91=Info, 0x92=Error
[u32: text_len]
[text_len: text]
```

**Response:** empty

---

## Downlink commands (handler -> agent)

### 0x102 - TASK_NOP

No work available. Reply to TASK_GET.

**Payload:** none (CMD_ID only).

### Task framing

Each task in a TASK_GET response:
```
[u32: cmd_id]
[u32: task_id]
[u32: payload_len]
[payload_len: payload]
```

### 0x200 - CMD_SLEEP

**Payload:**
```
[u32: sleep_ms]      New poll interval (min 100 ms)
[u32: jitter_pct]    Jitter percent [0-99]
```

### 0x201 - CMD_SHELL_EX

Legacy / alternate exec path (see handler `CmdShellEx`).

### 0x202 - CMD_EXIT

Clean agent shutdown. No payload.

### 0x203 - CMD_SHELL

Run a command through `cmd.exe /c`.

**Payload:**
```
[str: command]   Command line
```

### 0x204 - CMD_INLINE_EXECUTE

Run a Beacon Object File (COFF) via ScoffLdr.

**Payload:**
```
[bytes: coff_object]   Raw .o object
```

### 0x205 - CMD_SHELLCODE_LOAD

Load a PIC inject technique (XOR-encrypted at rest). Optional: builtin inject is used when none is loaded.

**Payload:**
```
[u32: technique]   0x1 = inject, 0x2 = spawn
[u32: format]      0x1 = bin, 0x2 = coff (coff not implemented)
[bytes: binary]    Technique PIC (entry = start)
```

### 0x206 - CMD_SHELLCODE_INJECT

Inject shellcode into a remote process (loaded technique or builtin).

**Payload:**
```
[u32: pid]
[u32: arch]        0x1 = x64, 0x2 = x86
[bytes: payload]   Shellcode to inject
[u64: offset]      Entry offset into payload
[bytes: argv]      Optional argument blob
[u32: flags]
```

### 0x208 - CMD_PWD

No payload.

### 0x209 - CMD_CD

**Payload:** `[bytes: path]`

### 0x20a - CMD_LS

**Payload:** `[bytes: path]` (empty = current directory)

### 0x20b - CMD_CAT

**Payload:** `[bytes: path]` (max 512 KiB read in agent)

### 0x207 - CMD_SHELLCODE_SPAWN

Spawn a sacrificial process (suspended), inject shellcode, then resume (loaded spawn technique or builtin).

**Payload:**
```
[u32: arch]        0x1 = x64, 0x2 = x86
[bytes: spawn_to]  Host binary path (empty blob => agent default rundll32.exe)
[bytes: payload]   Shellcode to run in the child
[u64: offset]      Entry offset into payload
[bytes: argv]      Optional argument blob
[u32: flags]
```

---

## Notes

- Unknown command IDs are ignored (warning logged on the handler).
- Field sizes are validated before reads.
- Max uplink message size: 4 MB; max response: 8 MB.
