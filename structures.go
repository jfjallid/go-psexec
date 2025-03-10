package main

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"unicode/utf16"
)

var le = binary.LittleEndian

type encryptor struct {
    block cipher.Block
    key []byte
}

type process struct {
	size              uint32
	pid               uint32
	hostname          string // UTF-16 encoded hostname
	procPath          string // Allocated 512 bytes for this
	procArgs          string // Allocated 512 bytes for this
	workDir           string // Allocated 512 bytes for this
	isSystem          bool
	desktop           byte // 0 (unknown what this is)
	impersonateclient bool // Not used
	username          string
	password          string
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


func (self *process) Marshal() []byte {
	w := bytes.NewBuffer(make([]byte, 0, self.size))
	binary.Write(w, binary.LittleEndian, self.size)
	binary.Write(w, binary.LittleEndian, self.pid)
	// Encode hostname as UTF16 (512 bytes)
	uniHostname := utf16.Encode([]rune(self.hostname))
	binary.Write(w, binary.LittleEndian, uniHostname)
	offset := len(uniHostname)*2 + 8
	// Add padding so next item (process path) is written at offset 0x210
	w.Write(make([]byte, 0x210 - offset))
	offset = 0x210

	// Encode procPath
	uniProcessPath := utf16.Encode([]rune(self.procPath))
	binary.Write(w, binary.LittleEndian, uniProcessPath)
	paddLen := (256 - len(uniProcessPath)) * 2
	w.Write(make([]byte, paddLen))
	offset += 512

	// Encode 8 byte padding or unknown value
	w.Write(make([]byte, 8))
	offset += 8

	// Encode procArgs
	uniProcessArgs := utf16.Encode([]rune(self.procArgs))
	binary.Write(w, binary.LittleEndian, uniProcessArgs)
	paddLen = (256 - len(uniProcessArgs)) * 2
	w.Write(make([]byte, paddLen))
	offset += 512

	// Encode padding
	paddLen = 0x4418 - offset
	w.Write(make([]byte, paddLen))
	offset = 0x4418

	// Encode CurrentDir (begin at offset 0x4418)
	uniWorkDir := utf16.Encode([]rune(self.workDir))
	binary.Write(w, binary.LittleEndian, uniWorkDir)
	paddLen = (256 - len(uniWorkDir)) * 2
	w.Write(make([]byte, paddLen))
	offset += 512

	// Encode padding
	w.Write(make([]byte, 8))

	// Encode isSystem
	if self.isSystem {
		binary.Write(w, binary.LittleEndian, uint32(256)) // 00 01 00 00
	} else {
		binary.Write(w, binary.LittleEndian, uint32(16777216)) // 00 00 00 01
	}

	// Encode padding
	w.Write(make([]byte, 12))
	binary.Write(w, binary.LittleEndian, uint32(0xffffffff))
	binary.Write(w, binary.LittleEndian, uint16(0x1))

	// Encode username
	uniUsername := utf16.Encode([]rune(self.username))
	binary.Write(w, binary.LittleEndian, uniUsername)
	paddLen = (256 - len(uniUsername)) * 2
	w.Write(make([]byte, paddLen))
	//offset += 512

	// Encode padding
	w.Write(make([]byte, 8))

	// Encode password
	uniPassword := utf16.Encode([]rune(self.password))
	binary.Write(w, binary.LittleEndian, uniPassword)
	paddLen = (256 - len(uniPassword)) * 2
	w.Write(make([]byte, paddLen))
	//offset += 512

	// Encode padding
	w.Write(make([]byte, 14))

	// Encode unknown value of 1
	binary.Write(w, binary.LittleEndian, uint32(1))

	// Encode final padding or unknown value
	w.Write(make([]byte, 8))

	return w.Bytes()
}

func (self *process) Unmarshal(buf []byte, hostIdLen uint32) (err error) {
    r := bytes.NewReader(buf)
    err = binary.Read(r, binary.LittleEndian, &self.size)
    if err != nil {
        log.Errorln(err)
        return
    }
    err = binary.Read(r, binary.LittleEndian, &self.pid)
    if err != nil {
        log.Errorln(err)
        return
    }

    unc := make([]byte, hostIdLen*2)
    err = binary.Read(r, binary.LittleEndian, unc)
    if err != nil {
        log.Errorln(err)
        return
    }

    self.hostname, err = FromUnicodeString(unc)
    if err != nil {
        log.Errorln(err)
        return
    }
	// Add padding so next item (process path) is written at offset 0x210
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

    self.procPath, err = FromUnicodeString(unc)
    if err != nil {
        log.Errorln(err)
        return
    }

	// Encode 8 byte padding or unknown value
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

    self.procArgs, err = FromUnicodeString(unc)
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

    self.workDir, err = FromUnicodeString(unc)
    if err != nil {
        log.Errorln(err)
        return
    }

	// Encode 8 byte padding or unknown value
    _, err = r.Seek(8, io.SeekCurrent)
    if err != nil {
        log.Errorln(err)
        return
    }

    val := uint32(0)
    err = binary.Read(r, binary.LittleEndian, &val)
    if err != nil {
        log.Errorln(err)
        return
    }
    if val & 0x00000100 > 0 {
        self.isSystem = true
    } 

	// Encode padding
    _, err = r.Seek(12, io.SeekCurrent)
    if err != nil {
        log.Errorln(err)
        return
    }

    _, err = r.Seek(6, io.SeekCurrent)
    if err != nil {
        log.Errorln(err)
        return
    }

	// Encode username
    unc = make([]byte, 512)
    err = binary.Read(r, binary.LittleEndian, unc)
    if err != nil {
        log.Errorln(err)
        return
    }

    self.username, err = FromUnicodeString(unc)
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

    self.password, err = FromUnicodeString(unc)
    if err != nil {
        log.Errorln(err)
        return
    }

	//// Encode padding
	//w.Write(make([]byte, 14))

	//// Encode unknown value of 1
	//binary.Write(w, binary.LittleEndian, uint32(1))

	//// Encode final padding or unknown value
	//w.Write(make([]byte, 8))


    return


/*
type process struct {
	size              uint32
	pid               uint32
	hostname          string // UTF-16 encoded hostname
	procPath          string // Allocated 512 bytes for this
	procArgs          string // Allocated 512 bytes for this
	workDir           string // Allocated 512 bytes for this
	isSystem          bool
	desktop           byte // 0 (unknown what this is)
	impersonateclient bool // Not used
	username          string
	password          string
}
*/
}


type SimpleBlob struct {
    BlobHeader
    algid       uint32
    blob        []byte
}

type BlobHeader struct {
    bType       byte
    bVersion    byte
    reserved    uint16
    keyAlg      uint32
}

type RSAPubKey struct {
    magic       uint32
    bitlen      uint32
    pubexp      uint32
}

type PublicKeyBlob struct {
    BlobHeader 
    RSAPubKey
    modulus         []byte
}

func (self *SimpleBlob) Marshal() ([]byte, error) {
    w := bytes.NewBuffer(make([]byte, 0))
    w.WriteByte(self.BlobHeader.bType)
    w.WriteByte(self.BlobHeader.bVersion)
    binary.Write(w, binary.LittleEndian, self.BlobHeader.reserved)
    binary.Write(w, binary.LittleEndian, self.BlobHeader.keyAlg)
    binary.Write(w, binary.LittleEndian, self.algid)
    binary.Write(w, binary.LittleEndian, self.blob)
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

func (self *PipeWaitReq) Marshal() []byte {
	w := bytes.NewBuffer(make([]byte, 0))
	binary.Write(w, binary.LittleEndian, self.timeout)

	uniName := utf16.Encode([]rune(self.name))
	binary.Write(w, binary.LittleEndian, uint32(len(uniName)*2))

	if self.timeoutSpec {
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
