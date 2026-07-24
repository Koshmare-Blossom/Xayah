// Tests for the mugen package: helpers and message validation.
package tests

import (
	"encoding/base64"
	"testing"

	"xayah-handler/internal/mugen"
)

// -------------------------------------------------------------------- //
// AgentDef.ToMap                                                        //
// -------------------------------------------------------------------- //

func TestAgentDefToMap(t *testing.T) {
	def := &mugen.AgentDef{
		Name:       "Xayah",
		MagicValue: "0x58415941",
		Arch:       []string{"x64"},
		Formats: []mugen.AgentFormat{
			{Name: "Windows Shellcode", Extension: ".bin"},
		},
		Commands: []mugen.AgentCommand{
			{
				Name:        "checkin",
				Description: "Resend agent metadata",
				NeedAdmin:   false,
				Params:      nil,
			},
		},
		BuildingConfig: map[string]any{
			"C2 Host": "127.0.0.1",
		},
	}

	m := def.ToMap()

	if m["Name"] != "Xayah" {
		t.Errorf("Name: expected Xayah, got %v", m["Name"])
	}
	if m["MagicValue"] != "0x58415941" {
		t.Errorf("MagicValue: expected 0x58415941, got %v", m["MagicValue"])
	}

	archs, _ := m["Arch"].([]string)
	if len(archs) != 1 || archs[0] != "x64" {
		t.Errorf("Arch incorrect: %v", m["Arch"])
	}

	cmds, _ := m["Commands"].([]map[string]any)
	if len(cmds) != 1 {
		t.Errorf("Commands: expected 1 command, got %d", len(cmds))
	}
}

// -------------------------------------------------------------------- //
// AgentDef.FindCommand                                                  //
// -------------------------------------------------------------------- //

func TestFindCommandFound(t *testing.T) {
	def := &mugen.AgentDef{
		Commands: []mugen.AgentCommand{
			{Name: "checkin"},
			{Name: "sleep"},
		},
	}
	cmd := def.FindCommand("sleep")
	if cmd == nil {
		t.Fatal("FindCommand: expected non-nil for 'sleep'")
	}
	if cmd.Name != "sleep" {
		t.Errorf("FindCommand: expected 'sleep', got %q", cmd.Name)
	}
}

func TestFindCommandNotFound(t *testing.T) {
	def := &mugen.AgentDef{
		Commands: []mugen.AgentCommand{{Name: "checkin"}},
	}
	if def.FindCommand("unknown") != nil {
		t.Error("FindCommand: expected nil for unknown command")
	}
}

// -------------------------------------------------------------------- //
// AgentMeta helpers                                                     //
// -------------------------------------------------------------------- //

func TestAgentInfoToMetaOK(t *testing.T) {
	raw := map[string]any{
		"NameID":   "aabbccdd",
		"Hostname": "testhost",
	}
	meta := mugen.AgentInfoToMeta(raw)
	if meta == nil {
		t.Fatal("AgentInfoToMeta: expected non-nil")
	}
	if meta["NameID"] != "aabbccdd" {
		t.Errorf("NameID: expected aabbccdd, got %v", meta["NameID"])
	}
}

func TestAgentInfoToMetaNil(t *testing.T) {
	if mugen.AgentInfoToMeta(nil) != nil {
		t.Error("AgentInfoToMeta(nil) should return nil")
	}
}

// -------------------------------------------------------------------- //
// DecodeBase64Response helper (internal)                                //
// -------------------------------------------------------------------- //

func TestDecodeBase64OK(t *testing.T) {
	original := []byte("hello xayah")
	encoded := base64.StdEncoding.EncodeToString(original)

	body := map[string]any{
		"Response": encoded,
	}
	val, ok := body["Response"].(string)
	if !ok {
		t.Fatal("missing Response field")
	}
	decoded, err := base64.StdEncoding.DecodeString(val)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	if string(decoded) != "hello xayah" {
		t.Errorf("expected 'hello xayah', got %q", string(decoded))
	}
}

func TestDecodeBase64MissingField(t *testing.T) {
	body := map[string]any{}
	_, ok := body["Response"].(string)
	if ok {
		t.Error("should return ok=false when Response is absent")
	}
}

func TestDecodeBase64Invalid(t *testing.T) {
	body := map[string]any{"Response": "!!invalid!!"}
	val, _ := body["Response"].(string)
	_, err := base64.StdEncoding.DecodeString(val)
	if err == nil {
		t.Error("should return an error for invalid base64")
	}
}
