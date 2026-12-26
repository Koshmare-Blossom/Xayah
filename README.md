<div align="center">
    <img style="border-radius: 20px" width="500px" src="assets/xayah.jpg" />
</div>

# Xayah

Xayah is a 3rd party agent for the [Mugen Framework](https://github.com/MugenWave/Mugen).  
PIC Windows x64 shellcode (C) with a Go handler. The core goal is to stay as evasive and malleable as possible.  
Inspired by [Jhin](https://github.com/Cracked5pider/Jhin).

```
agent/     shellcode
handler/   Mugen service
tools/     test loader, BOF samples
```

The stomping loader stays under `loader/` locally and is not versioned.

### Build

Python needs **pefile** for shellcode extraction (`extract.py`). On Arch / PEP 668, use the repo venv (not `pipx` — pefile is a library, not a CLI):

```bash
cd agent && make deps && make
cd handler && go build -o ../bin/xayah-handler ./cmd
```

Alternative: `sudo pacman -S python-pefile` then `make` uses system `python3`.

Default `make` bakes **127.0.0.1:8080 HTTP** into the agent — fine on the host for dev, **wrong inside a VirtualBox VM** (127.0.0.1 is the guest). For a NAT guest use:

```bash
# VirtualBox NAT (hôte = 10.0.2.2)
./scripts/build-lab-agent.sh

# Réseau lab host-only (vboxnet0 = 10.10.10.1)
C2_HOST=10.10.10.1 C2_PORT=40056 C2_HTTPS=1 ./scripts/build-lab-agent.sh
# Lab FROST: ./scripts/lab-frost.sh
```

Or edit `agent/Source/Xayah.c` (`XayahConfig`) before `make`.

### Run

Start Mugen (e.g. `profiles/mugen.yaotl`) **and** the handler. The handler registers the **External** listener `POST /xayah` on the teamserver TLS port by default (`-ext-endpoint xayah`, disable with `-no-ext-c2`). Alternatively use `scripts/mugen-xayah-frost.yaotl` or add `External { Endpoint = "xayah" }` in the profile.

```bash
./mugen server --profile profiles/mugen.yaotl
make run-handler MUGEN_PATH=service-endpoint MUGEN_PASS=service-password DEBUG=1
```

For stable polling with `mugen.yaotl`, apply the service-agent WebSocket fix in Mugen `teamserver/pkg/handlers/handlers.go` (`handleServiceAgent` sends a minimal `NameID` map) and `make ts-compile` in the Mugen tree.

See [ROADMAP.md](ROADMAP.md).
