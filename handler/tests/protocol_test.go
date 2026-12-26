// Tests for the protocol package: parsing and serialisation of Xayah messages.
//
// Test conventions:
//   - buildCheckin* simulates UPLINK data (agent -> handler): big-endian
//   - TestBuildNop / TestBuildSleep ... verify DOWNLINK data: little-endian
package tests

import (
	"encoding/binary"
	"testing"

	"xayah-handler/internal/protocol"
)

// -------------------------------------------------------------------- //
// Helpers: build a big-endian uplink packet                            //
// -------------------------------------------------------------------- //

func beU32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func beStr(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

func beAppend(slices ...[]byte) []byte {
	var out []byte
	for _, s := range slices {
		out = append(out, s...)
	}
	return out
}

// -------------------------------------------------------------------- //
// Packer tests (downlink -> little-endian)                             //
// -------------------------------------------------------------------- //

func TestPackerU32LittleEndian(t *testing.T) {
	pk := protocol.NewPacker(8)
	pk.AddU32LE(0x01020304)
	b := pk.Bytes()
	if len(b) != 4 {
		t.Fatalf("expected length 4, got %d", len(b))
	}
	// Little-endian: least-significant byte first
	if b[0] != 0x04 || b[1] != 0x03 || b[2] != 0x02 || b[3] != 0x01 {
		t.Errorf("incorrect little-endian: %02x %02x %02x %02x", b[0], b[1], b[2], b[3])
	}
}

func TestPackerU8(t *testing.T) {
	pk := protocol.NewPacker(4)
	pk.AddU8(0xAB)
	b := pk.Bytes()
	if len(b) != 1 || b[0] != 0xAB {
		t.Errorf("incorrect u8: %x", b)
	}
}

func TestPackerStringLE(t *testing.T) {
	pk := protocol.NewPacker(32)
	if err := pk.AddString("hello", 256); err != nil {
		t.Fatalf("AddString: %v", err)
	}
	b := pk.Bytes()
	// [u32 LE len=5][5 bytes]
	if len(b) != 9 {
		t.Fatalf("expected length 9, got %d", len(b))
	}
	l := binary.LittleEndian.Uint32(b[:4])
	if l != 5 {
		t.Errorf("expected LE length 5, got %d", l)
	}
	if string(b[4:]) != "hello" {
		t.Errorf("incorrect content: %q", string(b[4:]))
	}
}

func TestPackerStringTooLong(t *testing.T) {
	pk := protocol.NewPacker(16)
	err := pk.AddString("toolong", 4)
	if err == nil {
		t.Error("should return an error for string exceeding max length")
	}
}

func TestPackerBytesLE(t *testing.T) {
	pk := protocol.NewPacker(16)
	data := []byte{0x01, 0x02, 0x03}
	pk.AddBytes(data)
	b := pk.Bytes()
	// [u32 LE len=3][3 bytes]
	if len(b) != 7 {
		t.Fatalf("expected length 7, got %d", len(b))
	}
	l := binary.LittleEndian.Uint32(b[:4])
	if l != 3 {
		t.Errorf("expected LE length 3, got %d", l)
	}
}

// -------------------------------------------------------------------- //
// Parser tests (uplink -> big-endian)                                  //
// -------------------------------------------------------------------- //

func TestParserU32BE(t *testing.T) {
	// Simulate big-endian agent data
	data := beAppend(beU32(0xDEADBEEF), beU32(0x12345678))

	p := protocol.NewParser(data)
	v1, err := p.ReadU32()
	if err != nil {
		t.Fatalf("ReadU32 #1: %v", err)
	}
	v2, err := p.ReadU32()
	if err != nil {
		t.Fatalf("ReadU32 #2: %v", err)
	}
	if v1 != 0xDEADBEEF || v2 != 0x12345678 {
		t.Errorf("incorrect values: 0x%x 0x%x", v1, v2)
	}
}

func TestParserU32Truncated(t *testing.T) {
	p := protocol.NewParser([]byte{0x01, 0x02, 0x03})
	_, err := p.ReadU32()
	if err == nil {
		t.Error("should return an error on truncated data")
	}
}

func TestParserStringBE(t *testing.T) {
	// Length-prefixed big-endian string (agent uplink format)
	data := beStr("xayah-test")
	p := protocol.NewParser(data)
	s, err := p.ReadString(256)
	if err != nil {
		t.Fatalf("ReadString: %v", err)
	}
	if s != "xayah-test" {
		t.Errorf("incorrect value: %q", s)
	}
}

func TestParserStringOverflow(t *testing.T) {
	data := beStr("longstring")
	p := protocol.NewParser(data)
	_, err := p.ReadString(5) // max too small
	if err == nil {
		t.Error("should return an error when length exceeds max")
	}
}

func TestParserU8(t *testing.T) {
	p := protocol.NewParser([]byte{0xCC})
	v, err := p.ReadU8()
	if err != nil {
		t.Fatalf("ReadU8: %v", err)
	}
	if v != 0xCC {
		t.Errorf("expected 0xCC, got 0x%x", v)
	}
}

// -------------------------------------------------------------------- //
// ParseCheckin tests (uplink big-endian)                               //
// -------------------------------------------------------------------- //

func buildCheckinPayload(t *testing.T) []byte {
	t.Helper()
	return beAppend(
		beU32(0x00000001),                     // agent_id
		beStr("testhost"),                     // hostname
		beStr("testuser"),                     // username
		beStr("TESTDOMAIN"),                   // domain
		beStr("192.168.1.10"),                 // ip
		beStr(`C:\Windows\System32\host.exe`), // proc_path
		beU32(1234),                           // pid
		[]byte{protocol.FlagArch64},           // flags (x64)
		[]byte{5},                             // os_major
		[]byte{15},                            // os_minor
		beU32(19045),                          // os_build (Windows 10)
	)
}

func TestParseCheckinOK(t *testing.T) {
	p := protocol.NewParser(buildCheckinPayload(t))
	info, err := protocol.ParseCheckin(p)
	if err != nil {
		t.Fatalf("ParseCheckin: %v", err)
	}
	if info.Hostname != "testhost" {
		t.Errorf("hostname: expected testhost, got %q", info.Hostname)
	}
	if info.Username != "testuser" {
		t.Errorf("username: expected testuser, got %q", info.Username)
	}
	if info.AgentID != 1 {
		t.Errorf("agent_id: expected 1, got %d", info.AgentID)
	}
	if info.PID != 1234 {
		t.Errorf("pid: expected 1234, got %d", info.PID)
	}
	if info.ProcessArch() != "x64" {
		t.Errorf("ProcessArch: expected x64, got %q", info.ProcessArch())
	}
	if info.OSMajor != 5 || info.OSMinor != 15 || info.OSBuild != 19045 {
		t.Errorf("OS version: got %d.%d.%d", info.OSMajor, info.OSMinor, info.OSBuild)
	}
	if !containsStr(info.OSVersion(), "Windows") {
		t.Errorf("OSVersion should contain 'Windows', got %q", info.OSVersion())
	}
	if info.ProcessName() != "host.exe" {
		t.Errorf("ProcessName: expected host.exe, got %q", info.ProcessName())
	}
}

func TestParseCheckinTruncated(t *testing.T) {
	data := buildCheckinPayload(t)
	p := protocol.NewParser(data[:len(data)/2])
	_, err := protocol.ParseCheckin(p)
	if err == nil {
		t.Error("ParseCheckin should fail on truncated data")
	}
}

// -------------------------------------------------------------------- //
// ParseOutput tests (uplink big-endian)                                //
// -------------------------------------------------------------------- //

func TestParseOutputOK(t *testing.T) {
	text := "command output result"
	data := beAppend(
		beU32(protocol.CbGood),
		beU32(uint32(len(text))),
		[]byte(text),
	)
	p := protocol.NewParser(data)
	out, err := protocol.ParseOutput(p)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if out.Type != protocol.CbGood {
		t.Errorf("type: expected CbGood, got %d", out.Type)
	}
	if out.Text != text {
		t.Errorf("text mismatch: expected %q, got %q", text, out.Text)
	}
}

func TestParseOutputUnknownType(t *testing.T) {
	data := beAppend(beU32(0xDEAD), beU32(0))
	p := protocol.NewParser(data)
	_, err := protocol.ParseOutput(p)
	if err == nil {
		t.Error("ParseOutput should reject an unknown cb_type")
	}
}

// -------------------------------------------------------------------- //
// Downlink builder tests (little-endian)                               //
// -------------------------------------------------------------------- //

func TestBuildNop(t *testing.T) {
	nop := protocol.BuildNop()
	if len(nop) != 4 {
		t.Fatalf("BuildNop: expected length 4, got %d", len(nop))
	}
	v := binary.LittleEndian.Uint32(nop)
	if v != protocol.CmdTaskNop {
		t.Errorf("BuildNop: expected 0x%x, got 0x%x", protocol.CmdTaskNop, v)
	}
}

func TestBuildShellcodeSpawn(t *testing.T) {
	spawnTo := `C:\Windows\System32\notepad.exe`
	payload := []byte{0x90, 0x90, 0xC3}
	pkt := protocol.BuildShellcodeSpawn(protocol.ScArchX64, spawnTo, payload, 0, nil, 0)
	if len(pkt) < 12 {
		t.Fatalf("packet too short: %d", len(pkt))
	}
	cmd := binary.LittleEndian.Uint32(pkt[:4])
	if cmd != protocol.CmdShellcodeSpawn {
		t.Errorf("cmd: expected 0x%x, got 0x%x", protocol.CmdShellcodeSpawn, cmd)
	}
}

func TestBuildSleep(t *testing.T) {
	data := protocol.BuildSleep(5000)
	if len(data) != 8 {
		t.Fatalf("BuildSleep: expected length 8, got %d", len(data))
	}
	cmd := binary.LittleEndian.Uint32(data[:4])
	ms  := binary.LittleEndian.Uint32(data[4:])
	if cmd != protocol.CmdSleep {
		t.Errorf("cmd: expected 0x%x, got 0x%x", protocol.CmdSleep, cmd)
	}
	if ms != 5000 {
		t.Errorf("ms: expected 5000, got %d", ms)
	}
}

func TestBuildShellEx(t *testing.T) {
	sc := []byte{0x90, 0x90, 0xCC} // NOP NOP INT3
	data := protocol.BuildShellEx(sc)
	// [cmd u32 LE][len u32 LE][bytes]
	if len(data) != 4+4+len(sc) {
		t.Fatalf("BuildShellEx: expected length %d, got %d", 4+4+len(sc), len(data))
	}
	cmd := binary.LittleEndian.Uint32(data[:4])
	l   := binary.LittleEndian.Uint32(data[4:8])
	if cmd != protocol.CmdShellEx {
		t.Errorf("cmd: expected 0x%x, got 0x%x", protocol.CmdShellEx, cmd)
	}
	if int(l) != len(sc) {
		t.Errorf("payload len: expected %d, got %d", len(sc), l)
	}
}

// -------------------------------------------------------------------- //
// Test helpers                                                          //
// -------------------------------------------------------------------- //

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub ||
		func() bool {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}
