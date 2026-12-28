package pe

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildSyntheticExportPE(dllNameRVA uint32, funcRVAs []uint32, base uint32) *IMAGE_NT_HEADERS {
	buf := make([]byte, 0x400)
	// DOS header: "MZ" at offset 0 so an unmapped DLLName RVA reading offset 0 leaks "MZ".
	copy(buf[0:], "MZ")
	// e_lfanew at 0x3c -> 0x80
	binary.LittleEndian.PutUint32(buf[0x3c:], 0x80)
	// PE signature
	copy(buf[0x80:], "PE\x00\x00")
	// FileHeader at 0x84: Machine=i386, NumberOfSections=1, SizeOfOptionalHeader=0xe0
	binary.LittleEndian.PutUint16(buf[0x84:], 0x014c)
	binary.LittleEndian.PutUint16(buf[0x86:], 1)
	binary.LittleEndian.PutUint16(buf[0x94:], 0xe0)
	// OptionalHeader32 at 0x98: Magic=0x10b, NumberOfRvaAndSizes=16
	binary.LittleEndian.PutUint16(buf[0x98:], 0x010b)
	binary.LittleEndian.PutUint32(buf[0x98+0x5c:], 16)
	// DataDirectory[0] (Export) at 0x98+0x60: VirtualAddress=0x1000, Size=0x100
	binary.LittleEndian.PutUint32(buf[0x98+0x60:], 0x1000)
	binary.LittleEndian.PutUint32(buf[0x98+0x64:], 0x100)

	// Section header at 0x178: VA=0x1000, VirtualSize=0x200, RawDataPtr=0x200, RawDataSize=0x200
	copy(buf[0x178:], ".edata\x00\x00")
	binary.LittleEndian.PutUint32(buf[0x178+8:], 0x200)
	binary.LittleEndian.PutUint32(buf[0x178+12:], 0x1000)
	binary.LittleEndian.PutUint32(buf[0x178+16:], 0x200)
	binary.LittleEndian.PutUint32(buf[0x178+20:], 0x200)
	binary.LittleEndian.PutUint32(buf[0x178+36:], 0x40000040)

	// IMAGE_EXPORT_DIRECTORY at file offset 0x200 (RVA 0x1000)
	ed := 0x200
	binary.LittleEndian.PutUint32(buf[ed+12:], dllNameRVA)
	binary.LittleEndian.PutUint32(buf[ed+16:], base)
	binary.LittleEndian.PutUint32(buf[ed+20:], uint32(len(funcRVAs)))
	binary.LittleEndian.PutUint32(buf[ed+24:], 0)
	binary.LittleEndian.PutUint32(buf[ed+28:], 0x1040)

	for i, rva := range funcRVAs {
		binary.LittleEndian.PutUint32(buf[0x240+i*4:], rva)
	}
	copy(buf[0x320:], "sample.dll\x00")

	profile := NewPeProfile()
	reader := bytes.NewReader(buf)
	return profile.IMAGE_NT_HEADERS(reader, 0x80)
}

func TestExportTableIncludesLastUnnamedOrdinal(t *testing.T) {
	nt := buildSyntheticExportPE(0x1120, []uint32{0x2010, 0x2020}, 1)
	rva := NewRVAResolver(nt)

	exports := nt.ExportTable(rva)
	if len(exports) != 2 {
		t.Fatalf("ExportTable len: got %d, want 2 (%+v)", len(exports), exports)
	}
	if exports[1].Ordinal != 2 || exports[1].RVA != 0x2020 {
		t.Fatalf("last unnamed export: got ordinal=%d rva=%#x, want ordinal=2 rva=0x2020", exports[1].Ordinal, exports[1].RVA)
	}
	if exports[1].DLLName != "sample.dll" {
		t.Fatalf("DLLName: got %q, want %q", exports[1].DLLName, "sample.dll")
	}
}

func TestExportDirectoryUnmappedDLLName(t *testing.T) {
	nt := buildSyntheticExportPE(0xdeadbeef, []uint32{0x2010}, 5)
	rva := NewRVAResolver(nt)
	desc, err := nt.ExportDirectory(rva)
	if err != nil {
		t.Fatalf("ExportDirectory: %v", err)
	}
	if got := desc.DLLName(rva); got != "" {
		t.Fatalf("DLLName with unmapped RVA: got %q, want empty string", got)
	}
}
