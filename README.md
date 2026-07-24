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

```bash
cd agent && make
cd handler && go build -o ../bin/xayah-handler ./cmd
```

Configure the callback in `agent/Source/Xayah.c` (`XayahConfig`) before building.

### Run

```bash
./bin/xayah-handler \
  -host 127.0.0.1:40056 \
  -path service-xayah \
  -pass <password>
```

See [ROADMAP.md](ROADMAP.md).
