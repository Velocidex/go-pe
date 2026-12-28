package pe

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildMessageEntry(flags uint16, payload []byte) *MESSAGE_RESOURCE_ENTRY {
	buf := new(bytes.Buffer)
	totalLen := uint16(4 + len(payload))
	_ = binary.Write(buf, binary.LittleEndian, totalLen)
	_ = binary.Write(buf, binary.LittleEndian, flags)
	buf.Write(payload)
	profile := NewPeProfile()
	return profile.MESSAGE_RESOURCE_ENTRY(bytes.NewReader(buf.Bytes()), 0)
}

func TestMessageResourceEntryFlags(t *testing.T) {
	cases := []struct {
		name    string
		flags   uint16
		payload []byte
		want    string
	}{
		{"ansi", 0, []byte("ANSI event message\x00"), "ANSI event message"},
		{"unicode", 1, []byte{'U', 0, 'T', 0, 'F', 0, '1', 0, '6', 0, 0, 0}, "UTF16"},
		{"unknown", 2, []byte("Unknown flag\x00"), "Unknown flag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := buildMessageEntry(tc.flags, tc.payload)
			if got := entry.Message(); got != tc.want {
				t.Fatalf("flags=%d: got %q, want %q", tc.flags, got, tc.want)
			}
		})
	}
}
