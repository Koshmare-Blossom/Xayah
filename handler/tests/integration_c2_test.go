//go:build integration

package tests

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/http"
	"os"
	"testing"

	"xayah-handler/internal/protocol"
)

func beU32v(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func beStrv(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

func buildCheckinFrame() []byte {
	payload := beAppend(
		beU32v(protocol.CmdCheckin),
		beU32v(0x1),
		beStrv("labhost"),
		beStrv("labuser"),
		beStrv("LAB"),
		beStrv("10.0.2.15"),
		beStrv(`C:\lab\testloader.exe`),
		beU32v(4242),
		[]byte{protocol.FlagArch64},
		[]byte{10},
		[]byte{0},
		beU32v(22631),
	)

	size := uint32(4 + 4 + 4 + len(payload))
	frame := append(beU32v(size), beU32v(protocol.MagicValue)...)
	frame = append(frame, beU32v(0)...)
	frame = append(frame, payload...)
	return frame
}

func TestIntegrationCheckinViaTeamserver(t *testing.T) {
	if os.Getenv("XAYAH_INTEGRATION") == "" {
		t.Skip("set XAYAH_INTEGRATION=1 with mugen+handler+external listener running")
	}
	url := os.Getenv("XAYAH_C2_URL")
	if url == "" {
		url = "https://127.0.0.1:40056/xayah"
	}
	body := buildCheckinFrame()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d body %q", resp.StatusCode, data)
	}
	if len(data) < 4 {
		t.Fatalf("expected assigned_id response, got %d bytes", len(data))
	}
	id := binary.LittleEndian.Uint32(data[:4])
	if id == 0 {
		t.Fatalf("assigned id is zero, body=%x", data)
	}
	t.Logf("checkin ok, assigned_id=%d", id)
}