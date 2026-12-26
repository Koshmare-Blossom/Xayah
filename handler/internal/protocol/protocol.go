// Package protocol defines the Xayah protocol constants and
// serialisation/deserialisation helpers.
//
// Endianness convention (mirrors the C agent code):
//   - Uplink   (agent -> handler) : big-endian    -> Parser.ReadU32 uses BE
//   - Downlink (handler -> agent) : little-endian -> Packer.AddU32LE uses LE
//
// Length-prefixed strings follow the same convention depending on direction.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// -------------------------------------------------------------------- //
// Protocol constants                                                    //
// -------------------------------------------------------------------- //

const (
	// MagicValue: 'XAYA' in ASCII big-endian = 0x58415941
	MagicValue uint32 = 0x58415941

	// Uplink commands (agent -> handler)
	CmdCheckin uint32 = 0x100
	CmdTaskGet uint32 = 0x101
	CmdOutput  uint32 = 0x103

	// Downlink commands (handler -> agent)
	CmdTaskNop uint32 = 0x102
	CmdSleep   uint32 = 0x200
	CmdShellEx uint32 = 0x201
	CmdExit    uint32 = 0x202
	CmdShell   uint32 = 0x203 // Execute a shell command (cmd.exe /c)
	CmdInlineExecute uint32 = 0x204 // Execute a Beacon Object File (COFF)
	CmdShellcodeLoad   uint32 = 0x205 // Load inject/spawn technique PIC
	CmdShellcodeInject uint32 = 0x206 // Inject shellcode via technique/builtin
	CmdShellcodeSpawn  uint32 = 0x207 // Spawn sacrificial process + inject
	CmdPwd             uint32 = 0x208
	CmdCd              uint32 = 0x209
	CmdLs              uint32 = 0x20a
	CmdCat             uint32 = 0x20b

	// shellcode-load technique / format
	ScTechInject uint32 = 0x1
	ScTechSpawn  uint32 = 0x2
	ScFmtBin     uint32 = 0x1
	ScFmtCoff    uint32 = 0x2
	ScArchX64    uint32 = 0x1
	ScArchX86    uint32 = 0x2

	// OUTPUT callback types (uplink)
	CbGood  uint32 = 0x90
	CbInfo  uint32 = 0x91
	CbError uint32 = 0x92

	// Metadata flags
	FlagArch64   byte = 0x01
	FlagArch86   byte = 0x02
	FlagElevated byte = 0x10

	// Size limits
	MaxMsgSize  = 4 * 1024 * 1024 // 4 MB (uplink)
	MaxRespSize = 8 * 1024 * 1024 // 8 MB
)

// -------------------------------------------------------------------- //
// Parser: big-endian reader (data coming from the C agent)             //
// -------------------------------------------------------------------- //

// Parser reads big-endian fields from a byte slice.
type Parser struct {
	data []byte
	pos  int
}

// NewParser creates a parser over the provided slice.
func NewParser(data []byte) *Parser {
	return &Parser{data: data}
}

// Remain returns the number of bytes not yet read.
func (p *Parser) Remain() int {
	if p.pos >= len(p.data) {
		return 0
	}
	return len(p.data) - p.pos
}

// Buffer returns the unread bytes.
func (p *Parser) Buffer() []byte {
	if p.pos >= len(p.data) {
		return nil
	}
	return p.data[p.pos:]
}

// ReadU8 reads one byte.
func (p *Parser) ReadU8() (byte, error) {
	if p.Remain() < 1 {
		return 0, errors.New("protocol.ReadU8: truncated data")
	}
	v := p.data[p.pos]
	p.pos++
	return v, nil
}

// ReadU32 reads a 32-bit big-endian integer (C agent uplink format).
func (p *Parser) ReadU32() (uint32, error) {
	if p.Remain() < 4 {
		return 0, errors.New("protocol.ReadU32: truncated data")
	}
	v := binary.BigEndian.Uint32(p.data[p.pos : p.pos+4])
	p.pos += 4
	return v, nil
}

// ReadString reads a length-prefixed string (u32 BE + bytes).
func (p *Parser) ReadString(maxLen int) (string, error) {
	strLen, err := p.ReadU32()
	if err != nil {
		return "", fmt.Errorf("protocol.ReadString: length: %w", err)
	}
	if int(strLen) > maxLen {
		return "", fmt.Errorf("protocol.ReadString: length %d > max %d", strLen, maxLen)
	}
	if p.Remain() < int(strLen) {
		return "", fmt.Errorf("protocol.ReadString: insufficient data (%d req, %d avail)",
			strLen, p.Remain())
	}
	s := string(p.data[p.pos : p.pos+int(strLen)])
	p.pos += int(strLen)
	return s, nil
}

// ReadBytes reads a length-prefixed blob (u32 BE + bytes).
func (p *Parser) ReadBytes(maxLen int) ([]byte, error) {
	blobLen, err := p.ReadU32()
	if err != nil {
		return nil, fmt.Errorf("protocol.ReadBytes: length: %w", err)
	}
	if int(blobLen) > maxLen {
		return nil, fmt.Errorf("protocol.ReadBytes: length %d > max %d", blobLen, maxLen)
	}
	if p.Remain() < int(blobLen) {
		return nil, fmt.Errorf("protocol.ReadBytes: insufficient data")
	}
	b := make([]byte, blobLen)
	copy(b, p.data[p.pos:p.pos+int(blobLen)])
	p.pos += int(blobLen)
	return b, nil
}

// -------------------------------------------------------------------- //
// Packer: little-endian writer (data sent to the C agent)             //
// -------------------------------------------------------------------- //

// Packer builds a binary little-endian message for the agent.
type Packer struct {
	buf []byte
}

// NewPacker creates a packer with an initial capacity.
func NewPacker(initialCap int) *Packer {
	if initialCap <= 0 {
		initialCap = 256
	}
	return &Packer{buf: make([]byte, 0, initialCap)}
}

// AddU8 appends one byte.
func (p *Packer) AddU8(v byte) {
	p.buf = append(p.buf, v)
}

// AddU32LE appends a 32-bit little-endian integer (to agent).
func (p *Packer) AddU32LE(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	p.buf = append(p.buf, b[:]...)
}

// AddBytes appends a length-prefixed blob (u32 LE + bytes).
func (p *Packer) AddBytes(data []byte) {
	p.AddU32LE(uint32(len(data)))
	p.buf = append(p.buf, data...)
}

// AddU64LE appends a 64-bit little-endian integer.
func (p *Packer) AddU64LE(v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	p.buf = append(p.buf, b[:]...)
}

// AddString appends a length-prefixed string (u32 LE + bytes).
func (p *Packer) AddString(s string, maxLen int) error {
	if len(s) > maxLen {
		return fmt.Errorf("protocol.AddString: length %d > max %d", len(s), maxLen)
	}
	p.AddU32LE(uint32(len(s)))
	p.buf = append(p.buf, []byte(s)...)
	return nil
}

// Bytes returns the accumulated content.
func (p *Packer) Bytes() []byte {
	return p.buf
}

// -------------------------------------------------------------------- //
// Pre-built downlink packets                                            //
// -------------------------------------------------------------------- //

// BuildNop builds a TASK_NOP packet (u32 LE).
func BuildNop() []byte {
	pk := NewPacker(4)
	pk.AddU32LE(CmdTaskNop)
	return pk.Bytes()
}

// BuildSleep builds a SLEEP packet (cmd + ms as u32 LE).
func BuildSleep(ms uint32) []byte {
	pk := NewPacker(8)
	pk.AddU32LE(CmdSleep)
	pk.AddU32LE(ms)
	return pk.Bytes()
}

// BuildShellEx builds a SHELLEX packet (cmd + shellcode bytes).
func BuildShellEx(shellcode []byte) []byte {
	pk := NewPacker(8 + len(shellcode))
	pk.AddU32LE(CmdShellEx)
	pk.AddBytes(shellcode)
	return pk.Bytes()
}

// BuildShell builds a SHELL packet: agent runs "cmd.exe /c <cmd>" and
// sends back the captured stdout+stderr via OUTPUT.
func BuildShell(cmd string) []byte {
	pk := NewPacker(8 + len(cmd))
	pk.AddU32LE(CmdShell)
	pk.AddBytes([]byte(cmd))
	return pk.Bytes()
}

// BuildInlineExecute builds an INLINE_EXECUTE packet with a COFF/BOF object.
func BuildInlineExecute(object []byte) []byte {
	pk := NewPacker(8 + len(object))
	pk.AddU32LE(CmdInlineExecute)
	pk.AddBytes(object)
	return pk.Bytes()
}

// BuildShellcodeLoad packs technique + format + PIC binary.
func BuildShellcodeLoad(technique, format uint32, binary []byte) []byte {
	pk := NewPacker(12 + 4 + len(binary))
	pk.AddU32LE(CmdShellcodeLoad)
	pk.AddU32LE(technique)
	pk.AddU32LE(format)
	pk.AddBytes(binary)
	return pk.Bytes()
}

// BuildShellcodeInject packs pid/arch/payload/offset/argv/flags.
func BuildShellcodeInject(pid, arch uint32, payload []byte, offset uint64, argv []byte, flags uint32) []byte {
	pk := NewPacker(4 + 8 + 4 + len(payload) + 8 + 4 + len(argv) + 4)
	pk.AddU32LE(CmdShellcodeInject)
	pk.AddU32LE(pid)
	pk.AddU32LE(arch)
	pk.AddBytes(payload)
	pk.AddU64LE(offset)
	pk.AddBytes(argv)
	pk.AddU32LE(flags)
	return pk.Bytes()
}

// BuildShellcodeSpawn packs arch/spawn_to/payload/offset/argv/flags.
func BuildPwd() []byte {
	pk := NewPacker(4)
	pk.AddU32LE(CmdPwd)
	return pk.Bytes()
}

func BuildCd(path string) []byte {
	pk := NewPacker(8 + len(path))
	pk.AddU32LE(CmdCd)
	pk.AddBytes([]byte(path))
	return pk.Bytes()
}

func BuildLs(path string) []byte {
	pk := NewPacker(8 + len(path))
	pk.AddU32LE(CmdLs)
	pk.AddBytes([]byte(path))
	return pk.Bytes()
}

func BuildCat(path string) []byte {
	pk := NewPacker(8 + len(path))
	pk.AddU32LE(CmdCat)
	pk.AddBytes([]byte(path))
	return pk.Bytes()
}

func BuildShellcodeSpawn(arch uint32, spawnTo string, payload []byte, offset uint64, argv []byte, flags uint32) []byte {
	pk := NewPacker(4 + 4 + 4 + len(spawnTo) + 4 + len(payload) + 8 + 4 + len(argv) + 4)
	pk.AddU32LE(CmdShellcodeSpawn)
	pk.AddU32LE(arch)
	pk.AddBytes([]byte(spawnTo))
	pk.AddBytes(payload)
	pk.AddU64LE(offset)
	pk.AddBytes(argv)
	pk.AddU32LE(flags)
	return pk.Bytes()
}

// -------------------------------------------------------------------- //
// Uplink data parsers                                                   //
// -------------------------------------------------------------------- //

// CheckinInfo holds metadata parsed from a check-in packet.
type CheckinInfo struct {
	AgentID  uint32
	Hostname string
	Username string
	Domain   string
	IPAddr   string
	ProcPath string
	PID      uint32
	Flags    byte
	OSMajor  byte
	OSMinor  byte
	OSBuild  uint32
}

// ProcessArch returns the processor architecture string.
func (c *CheckinInfo) ProcessArch() string {
	if c.Flags&FlagArch64 != 0 {
		return "x64"
	}
	return "x86"
}

// IsElevated reports whether the process is running elevated.
func (c *CheckinInfo) IsElevated() bool {
	return c.Flags&FlagElevated != 0
}

// OSVersion returns a human-readable Windows version string.
func (c *CheckinInfo) OSVersion() string {
	return fmt.Sprintf("Windows %d.%d build %d", c.OSMajor, c.OSMinor, c.OSBuild)
}

// ProcessName extracts the process name from the full path.
func (c *CheckinInfo) ProcessName() string {
	parts := strings.Split(strings.ReplaceAll(c.ProcPath, "\\", "/"), "/")
	return parts[len(parts)-1]
}

// ParseCheckin parses the payload of a CHECKIN packet (after cmd_id).
func ParseCheckin(p *Parser) (*CheckinInfo, error) {
	info := &CheckinInfo{}
	var err error

	if info.AgentID, err = p.ReadU32(); err != nil {
		return nil, fmt.Errorf("checkin.agent_id: %w", err)
	}
	if info.Hostname, err = p.ReadString(256); err != nil {
		return nil, fmt.Errorf("checkin.hostname: %w", err)
	}
	if info.Username, err = p.ReadString(256); err != nil {
		return nil, fmt.Errorf("checkin.username: %w", err)
	}
	if info.Domain, err = p.ReadString(256); err != nil {
		return nil, fmt.Errorf("checkin.domain: %w", err)
	}
	if info.IPAddr, err = p.ReadString(64); err != nil {
		return nil, fmt.Errorf("checkin.ip: %w", err)
	}
	if info.ProcPath, err = p.ReadString(4096); err != nil {
		return nil, fmt.Errorf("checkin.proc_path: %w", err)
	}
	if info.PID, err = p.ReadU32(); err != nil {
		return nil, fmt.Errorf("checkin.pid: %w", err)
	}
	if info.Flags, err = p.ReadU8(); err != nil {
		return nil, fmt.Errorf("checkin.flags: %w", err)
	}
	if info.OSMajor, err = p.ReadU8(); err != nil {
		return nil, fmt.Errorf("checkin.os_major: %w", err)
	}
	if info.OSMinor, err = p.ReadU8(); err != nil {
		return nil, fmt.Errorf("checkin.os_minor: %w", err)
	}
	if info.OSBuild, err = p.ReadU32(); err != nil {
		return nil, fmt.Errorf("checkin.os_build: %w", err)
	}
	return info, nil
}

// OutputInfo holds the type and text of an OUTPUT response.
type OutputInfo struct {
	Type uint32
	Text string
}

// ParseOutput parses the payload of an OUTPUT packet (after cmd_id).
func ParseOutput(p *Parser) (*OutputInfo, error) {
	cbType, err := p.ReadU32()
	if err != nil {
		return nil, fmt.Errorf("output.cb_type: %w", err)
	}
	switch cbType {
	case CbGood, CbInfo, CbError:
		// valid
	default:
		return nil, fmt.Errorf("output.cb_type 0x%x unknown", cbType)
	}

	textLen, err := p.ReadU32()
	if err != nil {
		return nil, fmt.Errorf("output.text_len: %w", err)
	}
	if int(textLen) > MaxRespSize {
		return nil, fmt.Errorf("output.text too long (%d)", textLen)
	}
	if p.Remain() < int(textLen) {
		return nil, fmt.Errorf("output.text truncated (%d req, %d avail)", textLen, p.Remain())
	}
	text := string(p.Buffer()[:textLen])
	return &OutputInfo{Type: cbType, Text: text}, nil
}
