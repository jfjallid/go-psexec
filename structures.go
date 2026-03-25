// MIT License
//
// # Copyright (c) 2026 Jimmy Fjällid
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package main

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

// encryptor holds an AES cipher block and key for encrypt/decrypt operations.
type encryptor struct {
	block cipher.Block
	key   []byte
}

var le = binary.LittleEndian

type procPriority uint8

const (
	normal procPriority = iota
	background
	low
	belowNormal
	aboveNormal
	high
	realtime
)

const (
	HandshakeSizeV2_43 = 0x228 // 552 bytes
	CommandSizeV2_43   = 0x020838
)

// Legacy Command struct
type process struct {
	size            uint32
	pid             uint32
	hostname        string // UTF-16 encoded hostname
	procPath        string // Allocated 512 bytes for this
	procArgs        string // Allocated 512 bytes for this
	workDir         string // Allocated 512 bytes for this -w
	isSystem        bool   // -s
	desktop         bool   // Interact with desktop of specified session -i
	desktopNum      uint32 // Which desktop to interact with
	nonInteractive  bool   // -d
	logonUser       bool   // Logs the user in remotely (which enables Windows SSO)
	RestrictedToken bool   // Run as limited user -l
	ElevatedToken   bool   // run with Elevated token -h
	priority        procPriority
	coreAffinity    string
	username        string // optional username for login -u
	password        string // optional password for login -p
	returnedPid     uint32 // When using non-interactive mode
	returnCode      uint32 // In case of error
}

func FromUnicodeString(buf []byte) (res string, err error) {
	buflen := len(buf)
	if (buflen % 2) != 0 {
		err = fmt.Errorf("Invalid Unicode (UTF-16-LE) string")
		return
	}

	s := make([]uint16, buflen/2)
	err = binary.Read(bytes.NewReader(buf), le, &s)
	if err != nil {
		return
	}
	return string(utf16.Decode(s)), nil
}

func (p *process) Marshal() []byte {
	w := bytes.NewBuffer(make([]byte, 0, p.size))
	binary.Write(w, binary.LittleEndian, p.size)
	binary.Write(w, binary.LittleEndian, p.pid)
	// Encode hostname as UTF16 (512 bytes)
	uniHostname := utf16.Encode([]rune(p.hostname))
	binary.Write(w, binary.LittleEndian, uniHostname)
	offset := len(uniHostname)*2 + 8
	// Add padding so next item (process path) is written at offset 0x210
	w.Write(make([]byte, 0x210-offset))
	offset = 0x210

	// Encode procPath
	uniProcessPath := utf16.Encode([]rune(p.procPath))
	binary.Write(w, binary.LittleEndian, uniProcessPath)
	paddLen := (256 - len(uniProcessPath)) * 2
	w.Write(make([]byte, paddLen))
	offset += 512

	// Encode 8 byte padding or unknown value
	w.Write(make([]byte, 8))
	offset += 8

	// Encode procArgs
	uniProcessArgs := utf16.Encode([]rune(p.procArgs))
	binary.Write(w, binary.LittleEndian, uniProcessArgs)
	paddLen = (256 - len(uniProcessArgs)) * 2
	w.Write(make([]byte, paddLen))
	offset += 512

	// Encode padding
	paddLen = 0x4418 - offset
	w.Write(make([]byte, paddLen))
	offset = 0x4418

	// Encode CurrentDir (begin at offset 0x4418)
	uniWorkDir := utf16.Encode([]rune(p.workDir))
	binary.Write(w, binary.LittleEndian, uniWorkDir)
	paddLen = (256 - len(uniWorkDir)) * 2
	w.Write(make([]byte, paddLen))
	offset += 512

	// Encode padding
	w.Write(make([]byte, 8))
	binary.Write(w, binary.LittleEndian, p.nonInteractive)
	binary.Write(w, binary.LittleEndian, p.isSystem)
	binary.Write(w, binary.LittleEndian, p.desktop)
	binary.Write(w, binary.LittleEndian, p.logonUser)
	binary.Write(w, binary.LittleEndian, p.RestrictedToken)
	binary.Write(w, binary.LittleEndian, p.ElevatedToken)

	// Encode padding
	binary.Write(w, binary.LittleEndian, make([]byte, 2)) // padding

	// priority field
	priorityBuf := make([]byte, 3)
	switch p.priority {
	case background:
		priorityBuf[2] = 0x10
	case low:
		priorityBuf[0] = 0x40
	case belowNormal:
		priorityBuf[1] = 0x40
	case normal:
		//NOOP
	case aboveNormal:
		priorityBuf[1] = 0x80
	case high:
		priorityBuf[0] = 0x80
	case realtime:
		priorityBuf[1] = 0x01
	}
	binary.Write(w, binary.LittleEndian, priorityBuf)

	binary.Write(w, binary.LittleEndian, make([]byte, 1)) // padding

	// Don't care to handle error as we've already done that while parsing arguments
	coreBuf, _ := coreAffinityToString(p.coreAffinity)
	binary.Write(w, binary.LittleEndian, coreBuf) // core affinity field

	binary.Write(w, binary.LittleEndian, make([]byte, 1)) // padding

	binary.Write(w, binary.LittleEndian, p.desktopNum) // 0xFFFFFFFF for console

	// When specifying a user password, first bit here should be 1
	if p.password != "" {
		w.WriteByte(1)
	} else {
		w.WriteByte(0)
	}
	w.WriteByte(0) // unknown

	// Encode username
	uniUsername := utf16.Encode([]rune(p.username))
	binary.Write(w, binary.LittleEndian, uniUsername)
	paddLen = (256 - len(uniUsername)) * 2
	w.Write(make([]byte, paddLen))

	// Encode padding
	w.Write(make([]byte, 8))

	// Encode password
	uniPassword := utf16.Encode([]rune(p.password))
	binary.Write(w, binary.LittleEndian, uniPassword)
	paddLen = (256 - len(uniPassword)) * 2
	w.Write(make([]byte, paddLen))

	// Encode padding
	w.Write(make([]byte, 14))

	// Encode unknown value of 1
	binary.Write(w, binary.LittleEndian, uint32(1))

	// Encode final padding or unknown value
	w.Write(make([]byte, 8))

	return w.Bytes()
}

func (p *process) Unmarshal(buf []byte) (err error) {
	bufLen := len(buf)
	le := binary.LittleEndian
	r := bytes.NewReader(buf)
	err = binary.Read(r, binary.LittleEndian, &p.size)
	if err != nil {
		log.Errorln(err)
		return
	}
	err = binary.Read(r, binary.LittleEndian, &p.pid)
	if err != nil {
		log.Errorln(err)
		return
	}

	maxHostnameLen := 256 * 2 // *2 for unicode
	unc := make([]byte, maxHostnameLen)
	err = binary.Read(r, binary.LittleEndian, unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	p.hostname, err = FromUnicodeString(unc)
	if err != nil {
		log.Errorln(err)
		return
	}
	// Skip padding. The next item (process path) is written at offset 0x210
	_, err = r.Seek(0x210, io.SeekStart)
	if err != nil {
		log.Errorln(err)
		return
	}

	unc = make([]byte, 512)
	err = binary.Read(r, binary.LittleEndian, unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	p.procPath, err = FromUnicodeString(unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	// Skip 8 byte padding
	_, err = r.Seek(8, io.SeekCurrent)
	if err != nil {
		log.Errorln(err)
		return
	}

	unc = make([]byte, 512)
	err = binary.Read(r, binary.LittleEndian, unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	p.procArgs, err = FromUnicodeString(unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	_, err = r.Seek(0x4418, io.SeekStart)
	if err != nil {
		log.Errorln(err)
		return
	}

	unc = make([]byte, 512)
	err = binary.Read(r, binary.LittleEndian, unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	p.workDir, err = FromUnicodeString(unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	// Encode 8 byte padding
	_, err = r.Seek(8, io.SeekCurrent)
	if err != nil {
		log.Errorln(err)
		return
	}

	err = binary.Read(r, le, &p.nonInteractive)
	if err != nil {
		log.Errorln(err)
		return
	}
	err = binary.Read(r, le, &p.isSystem)
	if err != nil {
		log.Errorln(err)
		return
	}
	err = binary.Read(r, le, &p.desktop)
	if err != nil {
		log.Errorln(err)
		return
	}
	err = binary.Read(r, le, &p.logonUser)
	if err != nil {
		log.Errorln(err)
		return
	}
	err = binary.Read(r, le, &p.RestrictedToken)
	if err != nil {
		log.Errorln(err)
		return
	}
	err = binary.Read(r, le, &p.ElevatedToken)
	if err != nil {
		log.Errorln(err)
		return
	}

	r.Seek(2, io.SeekCurrent) // Not sure what these are

	// Read core affinity bytes
	priorityBuf := make([]byte, 3)
	err = binary.Read(r, le, priorityBuf)
	if err != nil {
		log.Errorln(err)
		return
	}
	priorityCount := 0
	if priorityBuf[0] > 0 {
		priorityCount++
		switch priorityBuf[0] {
		case 0x40:
			p.priority = low
		case 0x80:
			p.priority = high
		default:
			log.Errorf("Unknown priority value in low/high position: 0x%x\n", priorityBuf[0])
		}
	}
	if priorityBuf[1] > 0 {
		priorityCount++
		switch priorityBuf[1] {
		case 0x01:
			p.priority = realtime
		case 0x40:
			p.priority = belowNormal
		case 0x80:
			p.priority = aboveNormal
		default:
			log.Errorf("Unknown priority value in below/above/realtime position: 0x%x\n", priorityBuf[1])
		}
	}
	if priorityBuf[2] > 0 {
		priorityCount++
		if priorityBuf[2] == 0x10 {
			p.priority = background
		} else {
			log.Errorf("Unknown priority value in background position: 0x%x\n", priorityBuf[2])
		}
	}
	if priorityCount > 1 {
		log.Errorf("Unknown priority values: 0x%03x\n", priorityBuf)
	}

	r.Seek(1, io.SeekCurrent) // Not sure what this is

	coresBuf := make([]byte, 3)
	err = binary.Read(r, le, coresBuf)
	if err != nil {
		log.Errorln(err)
		return
	}
	p.coreAffinity = parseCoreAffinity(coresBuf)

	r.Seek(1, io.SeekCurrent) // Not sure what this is

	err = binary.Read(r, le, &p.desktopNum)
	if err != nil {
		log.Errorln(err)
		return
	}

	r.Seek(2, io.SeekCurrent) // first byte of the two specifies if password is set

	// Encode username
	unc = make([]byte, 512)
	err = binary.Read(r, binary.LittleEndian, unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	p.username, err = FromUnicodeString(unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	// Encode padding
	_, err = r.Seek(8, io.SeekCurrent)
	if err != nil {
		log.Errorln(err)
		return
	}

	// Encode password
	unc = make([]byte, 512)
	err = binary.Read(r, binary.LittleEndian, unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	p.password, err = FromUnicodeString(unc)
	if err != nil {
		log.Errorln(err)
		return
	}

	//TODO Won't work for 2.11 and 2.20, nor 2.30-2.34
	if p.size == 19032 || bufLen == 19032 {
		_, err = r.Seek(-16, io.SeekEnd) // For version 2.0 and 2.11
	} else {
		_, err = r.Seek(-20, io.SeekEnd) // For version 2.20 and above
	}
	if err != nil {
		log.Errorln(err)
		return
	}
	// Read returnedPid
	err = binary.Read(r, binary.LittleEndian, &p.returnedPid)
	if err != nil {
		log.Errorln(err)
		return
	}
	// Read returnCode
	err = binary.Read(r, binary.LittleEndian, &p.returnCode)
	if err != nil {
		log.Errorln(err)
		return
	}

	return
}

func parseCoreAffinity(b []byte) string {
	var parts []string

	for byteIdx, v := range b {
		for bit := 0; bit < 8; bit++ {
			if v&(1<<uint(bit)) != 0 {
				idx := byteIdx*8 + bit
				parts = append(parts, strconv.Itoa(idx))
			}
		}
	}
	return strings.Join(parts, ",")
}

func coreAffinityToString(s string) ([]byte, error) {
	cores := make([]byte, 3)

	s = strings.TrimSpace(s)
	if s == "" {
		return cores, nil
	}

	parts := strings.Split(s, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return cores, fmt.Errorf("empty core index in %q", s)
		}

		idx, err := strconv.Atoi(p)
		if err != nil {
			return cores, fmt.Errorf("invalid core %q: %w", p, err)
		}
		if idx < 0 || idx > 24 {
			return cores, fmt.Errorf("core index %d out of range [0,23]", idx)
		}
		byteIdx := idx / 8   // which byte (0..2)
		bit := uint(idx % 8) // which bit (0..7)
		cores[byteIdx] |= 1 << bit
	}

	return cores, nil
}

func priorityToBytes(p procPriority) []byte {
	priorityBuf := make([]byte, 3)
	switch p {
	case background:
		priorityBuf[2] = 0x10
	case low:
		priorityBuf[0] = 0x40
	case belowNormal:
		priorityBuf[1] = 0x40
	case normal:
		//NOOP
	case aboveNormal:
		priorityBuf[1] = 0x80
	case high:
		priorityBuf[0] = 0x80
	case realtime:
		priorityBuf[1] = 0x01
	}
	return priorityBuf
}

// priorityToCreationFlags converts a procPriority enum to the Windows
// dwCreationFlags priority class constant, suitable for OR'ing into
// the CreationFlags field of PsExecCommand.
func priorityToCreationFlags(p procPriority) uint32 {
	switch p {
	case background:
		return 0x00100000 // PROCESS_MODE_BACKGROUND_BEGIN
	case low:
		return 0x00000040 // IDLE_PRIORITY_CLASS
	case belowNormal:
		return 0x00004000 // BELOW_NORMAL_PRIORITY_CLASS
	case normal:
		return 0 // default (NORMAL_PRIORITY_CLASS is 0x20, but service adds CREATE_NEW_CONSOLE)
	case aboveNormal:
		return 0x00008000 // ABOVE_NORMAL_PRIORITY_CLASS
	case high:
		return 0x00000080 // HIGH_PRIORITY_CLASS
	case realtime:
		return 0x00000100 // REALTIME_PRIORITY_CLASS
	default:
		return 0
	}
}

type SimpleBlob struct {
	BlobHeader
	algid uint32
	blob  []byte
}

type BlobHeader struct {
	bType    byte
	bVersion byte
	reserved uint16
	keyAlg   uint32
}

type RSAPubKey struct {
	magic  uint32
	bitlen uint32
	pubexp uint32
}

type PublicKeyBlob struct {
	BlobHeader
	RSAPubKey
	modulus []byte
}

func (s *SimpleBlob) Marshal() ([]byte, error) {
	w := bytes.NewBuffer(make([]byte, 0))
	w.WriteByte(s.BlobHeader.bType)
	w.WriteByte(s.BlobHeader.bVersion)
	binary.Write(w, binary.LittleEndian, s.BlobHeader.reserved)
	binary.Write(w, binary.LittleEndian, s.BlobHeader.keyAlg)
	binary.Write(w, binary.LittleEndian, s.algid)
	binary.Write(w, binary.LittleEndian, s.blob)
	return w.Bytes(), nil
}

// Perhaps this belongs in the SMB library?
type PipeWaitReq struct {
	timeout     uint64
	nameLen     uint32
	timeoutSpec bool
	padding     byte
	name        string
}

func (r *PipeWaitReq) Marshal() []byte {
	w := bytes.NewBuffer(make([]byte, 0))
	binary.Write(w, binary.LittleEndian, r.timeout)

	uniName := utf16.Encode([]rune(r.name))
	binary.Write(w, binary.LittleEndian, uint32(len(uniName)*2))

	if r.timeoutSpec {
		w.WriteByte(1)
	} else {
		w.WriteByte(0)
	}

	// Encode padding
	w.WriteByte(0)

	// Encode name as UTF16
	binary.Write(w, binary.LittleEndian, uniName)

	return w.Bytes()
}

// Wire layout (all fields little-endian):
//
//	+0x000 [520]  WCHAR computer_name[260]
//	+0x208 [4]    DWORD version          (must be 0xD3)
//	+0x20C [1]    BYTE  is_local
//	+0x20D [3]    padding
//	+0x210 [4]    DWORD os_version
//	+0x214 [4]    DWORD filename_nonce
//	+0x218 [1]    BYTE  has_session_token
//	+0x219 [7]    padding
//	+0x220 [8]    BYTE  challenge[8]
type HandshakeV2_43 struct {
	ComputerName    [260]uint16 // null-terminated UTF-16LE hostname
	Version         uint32
	IsLocal         byte
	Pad1            [3]byte
	OSVersion       uint32
	FilenameNonce   uint32
	HasSessionToken byte
	Pad2            [7]byte
	Challenge       [8]byte
}

// Marshal serializes a HandshakeV2_43 to its 552-byte wire representation.
func (h *HandshakeV2_43) Marshal() ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.Grow(HandshakeSizeV2_43)
	if err := binary.Write(buf, binary.LittleEndian, h); err != nil {
		return nil, fmt.Errorf("marshal handshake: %w", err)
	}
	if buf.Len() != HandshakeSizeV2_43 {
		return nil, fmt.Errorf("handshake size mismatch: got %d, want %d", buf.Len(), HandshakeSizeV2_43)
	}
	return buf.Bytes(), nil
}

// Unmarshal deserializes 552 bytes into a HandshakeV2_43.
func (h *HandshakeV2_43) Unmarshal(data []byte) error {

	if len(data) < HandshakeSizeV2_43 {
		return fmt.Errorf("handshake too short: %d bytes (need %d)", len(data), HandshakeSizeV2_43)
	}
	if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, h); err != nil {
		return fmt.Errorf("unmarshal handshake: %w", err)
	}
	return nil
}

type HandshakeV2_30 struct {
	ComputerName    [260]uint16 // null-terminated UTF-16LE hostname
	Version         uint32
	IsLocal         byte
	Pad1            [3]byte
	OSVersion       uint32
	FilenameNonce   uint32
	Challenge       [8]byte
	HasSessionToken byte
	Pad2            [7]byte
}

// MarshalHandshake serializes a PsExecHandshake to its 552-byte wire representation.
func (h *HandshakeV2_30) Marshal() ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.Grow(HandshakeSizeV2_43)
	if err := binary.Write(buf, binary.LittleEndian, h); err != nil {
		return nil, fmt.Errorf("marshal handshake: %w", err)
	}
	if buf.Len() != HandshakeSizeV2_43 {
		return nil, fmt.Errorf("handshake size mismatch: got %d, want %d", buf.Len(), HandshakeSizeV2_43)
	}
	return buf.Bytes(), nil
}

// UnmarshalHandshake deserializes 552 bytes into a PsExecHandshake.
func (h *HandshakeV2_30) Unmarshal(data []byte) error {
	if len(data) < HandshakeSizeV2_43 {
		return fmt.Errorf("handshake too short: %d bytes (need %d)", len(data), HandshakeSizeV2_43)
	}
	if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, h); err != nil {
		return fmt.Errorf("unmarshal handshake: %w", err)
	}
	return nil
}

// Command is the 133,176-byte command structure sent encrypted on the control pipe.
// String fields are marshaled to/from UTF-16LE at fixed offsets on the wire.
//
// Wire layout (all fields little-endian):
//
//	+0x00000 [4]      struct_size (always 0x20838)
//	+0x00004 [4]      local pid
//	+0x00008 [512]    WCHAR src_hostname[256]
//	+0x00208 [512]    WCHAR executable[256]
//	+0x00408 [65536]  WCHAR command_line[32768]
//	+0x10408 [65536]  WCHAR working_dir[32768]
//	+0x20408 [1]      flag_detached        (-d) don't wait / detached
//	+0x20409 [1]      flag_system          (-s) run as SYSTEM
//	+0x2040A [1]      flag_interactive     (-i) interactive session
//	+0x2040B [1]      flag_no_profile      load user profile when set
//	+0x2040C [1]      flag_limited         (-l) create restricted token
//	+0x2040D [1]      flag_elevated        (-h) get linked elevated token
//	+0x2040E [1]      flag_system_desktop  selects Winlogon desktop
//	+0x2040F [1]      padding
//	+0x20410 [4]      creation_flags       OR'd with 0x414 as dwCreationFlags
//	+0x20414 [2]      processor_group      GROUP_AFFINITY.Group (0xFFFF = skip)
//	+0x20416 [2]      padding
//	+0x20418 [4]      affinity_mask        SetProcessAffinityMask
//	+0x2041C [4]      desktop_num/sessionID (-i <num>)
//	+0x20420 [1]      has_credentials
//	+0x20421 [1]      padding
//	+0x20422 [512]    WCHAR username[256]
//	+0x20622 [512]    WCHAR password[256]
//	+0x20822 [2]      padding
//	+0x20824 [4]      returned_pid    (filled by service)
//	+0x20828 [4]      error_code      (filled by service)
//	+0x2082C [4]      status          (filled by service)
//	+0x20830 [1]      cleanup_flag
//	+0x20831 [3]      padding
//	+0x20834 [4]      resource_id
type Command struct {
	structSize        uint32
	localPid          uint32 // used for naming named pipes
	srcHostname       string // max 256 chars (512 bytes on wire)
	executable        string // max 256 chars
	commandLine       string // max 32768 chars
	workingDir        string // max 32768 chars
	flagDetached      bool
	flagSystem        bool
	flagInteractive   bool
	logonUser         bool
	flagLimited       bool
	flagElevated      bool
	flagSystemDesktop bool // Redirects to winsta0\\winlogon instead of winsta0\\default
	creationFlags     uint32
	processorGroup    uint16 // 0xFFFF skips specifying a group. Only useful for systems with more than 64 processor cores
	affinityMask      uint32
	desktopNum        uint32 // SessionID 0xFFFFFFFF is active console session?
	hasCredentials    bool
	username          string // max 256 chars
	password          string // max 256 chars
	returnedPid       uint32
	errorCode         uint32 // Error before or during process creation
	status            uint32 // Exit code from process
	resourceID        uint32 // Unused, or only to indicate unsupported for Windows Nano Server
}

// writeUTF16LEAt encodes s as UTF-16LE into buf at the given byte offset.
// At most maxChars UTF-16 code units are written.
func writeUTF16LEAt(buf []byte, offset int, s string, maxChars int) {
	if s == "" {
		return
	}
	u := utf16.Encode([]rune(s))
	if len(u) > maxChars {
		u = u[:maxChars]
	}
	for i, ch := range u {
		le.PutUint16(buf[offset+i*2:], ch)
	}
}

// readUTF16LEAt reads maxChars UTF-16LE code units from data at the given byte
// offset and returns the result as a Go string, trimming trailing null chars.
func readUTF16LEAt(data []byte, offset, maxChars int) string {
	u := make([]uint16, maxChars)
	for i := 0; i < maxChars; i++ {
		u[i] = le.Uint16(data[offset+i*2:])
	}
	end := 0
	for end < len(u) && u[end] != 0 {
		end++
	}
	return string(utf16.Decode(u[:end]))
}

// Marshal serializes the Command to its 133,176-byte wire representation.
func (c *Command) Marshal() ([]byte, error) {
	buf := make([]byte, CommandSizeV2_43)

	le.PutUint32(buf[0x00000:], c.structSize)
	le.PutUint32(buf[0x00004:], c.localPid)
	writeUTF16LEAt(buf, 0x00008, c.srcHostname, 256)
	writeUTF16LEAt(buf, 0x00208, c.executable, 256)
	writeUTF16LEAt(buf, 0x00408, c.commandLine, 32768)
	writeUTF16LEAt(buf, 0x10408, c.workingDir, 32768)

	if c.flagDetached {
		buf[0x20408] = 1
	}
	if c.flagSystem {
		buf[0x20409] = 1
	}
	if c.flagInteractive {
		buf[0x2040A] = 1
	}
	if c.logonUser { //TODO Verify operation
		buf[0x2040B] = 1
	}
	if c.flagLimited {
		buf[0x2040C] = 1
	}
	if c.flagElevated {
		buf[0x2040D] = 1
	}
	if c.flagSystemDesktop {
		buf[0x2040E] = 1
	}
	// 0x2040F is padding (already zero)

	le.PutUint32(buf[0x20410:], c.creationFlags)
	le.PutUint16(buf[0x20414:], c.processorGroup)
	// 0x20416..0x20417 padding
	le.PutUint32(buf[0x20418:], c.affinityMask)
	le.PutUint32(buf[0x2041C:], c.desktopNum)

	if c.hasCredentials {
		buf[0x20420] = 1
	}
	// 0x20421 padding
	writeUTF16LEAt(buf, 0x20422, c.username, 256)
	writeUTF16LEAt(buf, 0x20622, c.password, 256)
	// 0x20822..0x20823 padding

	le.PutUint32(buf[0x20824:], c.returnedPid)
	le.PutUint32(buf[0x20828:], c.errorCode)
	le.PutUint32(buf[0x2082C:], c.status)

	// 0x20830..0x20833 padding
	le.PutUint32(buf[0x20834:], c.resourceID)

	return buf, nil
}

// Unmarshal deserializes 133,176 bytes from data into the Command.
func (c *Command) Unmarshal(data []byte) error {
	if len(data) < CommandSizeV2_43 {
		return fmt.Errorf("command too short: %d bytes (need %d)", len(data), CommandSizeV2_43)
	}

	c.structSize = le.Uint32(data[0x00000:])
	c.localPid = le.Uint32(data[0x00004:])
	c.srcHostname = readUTF16LEAt(data, 0x00008, 256)
	c.executable = readUTF16LEAt(data, 0x00208, 256)
	c.commandLine = readUTF16LEAt(data, 0x00408, 32768)
	c.workingDir = readUTF16LEAt(data, 0x10408, 32768)

	c.flagDetached = data[0x20408] != 0
	c.flagSystem = data[0x20409] != 0
	c.flagInteractive = data[0x2040A] != 0
	c.logonUser = data[0x2040B] != 0
	c.flagLimited = data[0x2040C] != 0
	c.flagElevated = data[0x2040D] != 0
	c.flagSystemDesktop = data[0x2040E] != 0

	c.creationFlags = le.Uint32(data[0x20410:])
	c.processorGroup = le.Uint16(data[0x20414:])
	c.affinityMask = le.Uint32(data[0x20418:])
	c.desktopNum = le.Uint32(data[0x2041C:])
	c.hasCredentials = data[0x20420] != 0
	c.username = readUTF16LEAt(data, 0x20422, 256)
	c.password = readUTF16LEAt(data, 0x20622, 256)

	c.returnedPid = le.Uint32(data[0x20824:])
	c.errorCode = le.Uint32(data[0x20828:])
	c.status = le.Uint32(data[0x2082C:])
	c.resourceID = le.Uint32(data[0x20834:])

	return nil
}
