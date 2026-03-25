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
	srand "crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"math/big"
	"unicode/utf16"

	"github.com/jfjallid/go-smb/smb"
)

type keyfileResult struct {
	keyFileName   string
	challA        [8]byte
	challB        [8]byte
	filenameNonce uint32
}

func handshakeVersionLegacy(pipe *smb.File, svcVersion uint32, forcePubkey bool, hostId string,
	ipcShare, pipeName, shareName string) (err error) {

	// Legacy v2.0 / v2.11/ v2.20 path
	var handshakeBuf []byte
	var offeredVersion byte
	switch svcVersion {
	case Version_2_0:
		handshakeBuf = make([]byte, 4)
		handshakeBuf[0] = versionByteMap[svcVersion]
		offeredVersion = versionByteMap[svcVersion]
	case Version_2_11:
		handshakeBuf = make([]byte, 12)
		handshakeBuf[0] = versionByteMap[svcVersion]
		if !forcePubkey {
			handshakeBuf[8] = 1 // We support session key method
		}
		offeredVersion = versionByteMap[svcVersion]
	case Version_2_20:
		handshakeBuf = make([]byte, 16)
		handshakeBuf[0] = versionByteMap[svcVersion]
		if !forcePubkey {
			handshakeBuf[12] = 1 // We support session key method
		}
		offeredVersion = versionByteMap[svcVersion]
	default:
		err = fmt.Errorf("Unknown svcVersion: %s\n", versionStringMap[svcVersion])
		return
	}

	ioCtlReq, err := pipe.NewIoCTLReq(smb.FsctlPipeTransceive, handshakeBuf)
	if err != nil {
		return
	}
	ioCtlReq.MaxOutputResponse = 552

	ioCtlRes, err := pipe.WriteIoCtlReq(ioCtlReq)
	if err != nil {
		log.Errorf("Failed to handshake with PsExec service with error: %v\n", err)
		return
	}
	if len(ioCtlRes.Buffer) == 0 {
		err = fmt.Errorf("Received empty response to our handshake")
		return
	}
	ver := ioCtlRes.Buffer[0]

	if ver != offeredVersion {
		err = fmt.Errorf("Protocol error. Expected protocol version %d but server responded with %d", offeredVersion, ver)
		return
	}
	return
}

func uploadKeyfile(hostId string, svcVersionRunning uint32) (result keyfileResult, err error) {
	// Generate nonce for key file name
	n, err := srand.Int(srand.Reader, new(big.Int).SetUint64(0xFFFFFFFF))
	if err != nil {
		return
	}
	filenameNonce := uint32(n.Uint64())

	// Generate challenges
	challA, challB, err := GenerateChallenge()
	if err != nil {
		return
	}
	fileData := make([]byte, 16)
	copy(fileData[:8], challA[:])
	copy(fileData[8:], challB[:])

	// Create key file on ADMIN$
	// Unfortunately, the PSEXEC part of the filename and the location of ADMIN$
	// seems to be hardcoded in the service binary so can't put the key file on
	// another share or name it arbitrarily.
	var keyFileName string
	if svcVersionRunning == Version_2_30 {
		keyFileName = fmt.Sprintf("System32\\PSEXEC-%s.key", hostId)
	} else {
		keyFileName = fmt.Sprintf("PSEXEC-%s-%08X.key", hostId, filenameNonce)
	}
	log.Infof("Creating key file: %s", keyFileName)
	result.filenameNonce = filenameNonce
	copy(result.challA[:], challA[:])
	copy(result.challB[:], challB[:])

	if svcVersionRunning <= Version_2_32 {
		// Only 8 byte keyfile
		fileData = fileData[:8]
	}

	keyCreateOpts := smb.NewCreateReqOpts()
	keyCreateOpts.ShareAccess |= smb.FileShareDelete
	keyCreateOpts.CreateDisp = smb.FileOverwriteIf
	keyCreateOpts.DesiredAccess |= smb.FAccMaskFileWriteData | smb.FAccMaskFileWriteEA | smb.FAccMaskFileAppendData | smb.FAccMaskFileWriteAttributes

	var keyFile *smb.File
	keyFile, err = session.OpenFileExt("ADMIN$", keyFileName, keyCreateOpts)
	if err != nil {
		return
	}
	result.keyFileName = keyFileName
	written, err := keyFile.WriteFile(fileData[:], 0)
	keyFile.CloseFile()
	if err != nil {
		return
	}
	if written < len(fileData) {
		err = fmt.Errorf("failed to write key file: only wrote %d of %d bytes", written, len(fileData))
		return
	}
	log.Debugln("Wrote challenges to key file")
	return
}

func handshakeVersion(pipe *smb.File, keyFile *keyfileResult, svcVersion uint32, forcePubkey bool, hostId string) (err error) {

	// Build and send handshake
	// The client uses a flag in the handshake to determine if encryption key should
	// be exchanged using public key crypto or be derived from the SMB session key.
	var hasSession byte = 1
	if forcePubkey {
		hasSession = 0
	}

	var buf []byte
	uniHostname := utf16.Encode([]rune(hostId))
	if svcVersion >= Version_2_32 {
		handshake := &HandshakeV2_43{
			Version:         uint32(versionByteMap[svcVersion]),
			OSVersion:       0x23f00206, // Windows 6.2 Build 9200?
			HasSessionToken: hasSession,
		}
		copy(handshake.ComputerName[:], uniHostname)
		if svcVersion >= Version_2_32 {
			handshake.FilenameNonce = keyFile.filenameNonce
		}
		if svcVersion >= Version_2_33 {
			// Client sends challenge
			copy(handshake.Challenge[:], keyFile.challB[:])
		}

		buf, err = handshake.Marshal()
		if err != nil {
			return
		}
	} else {
		handshake := &HandshakeV2_30{
			Version:         uint32(versionByteMap[svcVersion]),
			OSVersion:       0x23f00206, // Windows 6.2 Build 9200?
			HasSessionToken: hasSession,
		}
		copy(handshake.ComputerName[:], uniHostname)
		if svcVersion >= Version_2_32 {
			handshake.FilenameNonce = keyFile.filenameNonce
		}
		if svcVersion >= Version_2_33 {
			// Client sends challenge
			copy(handshake.Challenge[:], keyFile.challB[:])
		}

		buf, err = handshake.Marshal()
		if err != nil {
			return
		}
	}

	ioCtlReq, err := pipe.NewIoCTLReq(smb.FsctlPipeTransceive, buf)
	if err != nil {
		return
	}
	ioCtlReq.MaxOutputResponse = 552

	ioCtlRes, err := pipe.WriteIoCtlReq(ioCtlReq)
	if err != nil {
		if err == smb.StatusMap[smb.FsctlStatusPipeDisconnected] {
			session.DeleteFile("ADMIN$", keyFile.keyFileName)
			keyFile.keyFileName = ""
		}
		return
	}

	if len(ioCtlRes.Buffer) < HandshakeSizeV2_43 {
		err = fmt.Errorf("handshake response too short: %d bytes", len(ioCtlRes.Buffer))
		return
	}

	if svcVersion >= Version_2_32 {
		resp := &HandshakeV2_43{}
		err = resp.Unmarshal(ioCtlRes.Buffer)
		if err != nil {
			return
		}
		if resp.Version != uint32(versionByteMap[svcVersion]) {
			err = fmt.Errorf("version mismatch: local=0x%X remote=0x%X", versionByteMap[svcVersion], resp.Version)
			return
		}

		if !bytes.Equal(resp.Challenge[:], keyFile.challA[:]) {
			log.Errorf("response challenge: %x, expected: %x\n", resp.Challenge, keyFile.challA)
			err = fmt.Errorf("authentication failed: server did not echo challengeA")
			return
		}

		log.Debugf("Handshake OK — server version: 0x%X, has_token: %d", resp.Version, resp.HasSessionToken)

	} else {
		resp := &HandshakeV2_30{}
		err = resp.Unmarshal(ioCtlRes.Buffer)
		if err != nil {
			return
		}
		if resp.Version != uint32(versionByteMap[svcVersion]) {
			err = fmt.Errorf("version mismatch: local=0x%X remote=0x%X", versionByteMap[svcVersion], resp.Version)
			return
		}

		if !bytes.Equal(resp.Challenge[:], keyFile.challA[:]) {
			log.Errorf("response challenge: %x, expected: %x\n", resp.Challenge, keyFile.challA)
			err = fmt.Errorf("authentication failed: server did not echo challengeA")
			return
		}

		log.Debugf("Handshake OK — server version: 0x%X, has_token: %d", resp.Version, resp.HasSessionToken)
	}

	// Key exchange
	if forcePubkey {
		err = handleV243PubKey(pipe)
	} else {
		err = handleV243(pipe)
	}
	if err != nil {
		return
	}

	return
}

// parsePublicKeyBlob parses a CryptoAPI PUBLICKEYBLOB from buf and returns
// the RSA public key and the key length in bytes.
func parsePublicKeyBlob(buf []byte) (*rsa.PublicKey, uint32, error) {
	if len(buf) < 20 {
		return nil, 0, fmt.Errorf("public key blob too short: %d bytes", len(buf))
	}
	bitlen := binary.LittleEndian.Uint32(buf[12:])
	pubexp := binary.LittleEndian.Uint32(buf[16:])
	keylen := bitlen / 8

	if uint32(len(buf)) < 20+keylen {
		return nil, 0, fmt.Errorf("public key blob truncated: need %d bytes, have %d", 20+keylen, len(buf))
	}

	modulusBytes := make([]byte, keylen)
	copy(modulusBytes, buf[20:20+keylen])
	reverse(modulusBytes) // CryptoAPI sends little-endian, math/big uses big-endian
	modulus := big.NewInt(0).SetBytes(modulusBytes)

	log.Debugf("PubKey: bitlen=%d exponent=%d keylen=%d", bitlen, pubexp, keylen)
	return &rsa.PublicKey{E: int(pubexp), N: modulus}, keylen, nil
}

// rsaKeyExchange reads the server's RSA public key blob from the pipe,
// generates a random AES session key of aesKeySize bytes, encrypts it with
// the public key, and sends the SIMPLEBLOB back. keyAlg identifies the AES
// algorithm in the blob header (0x6610 for AES-256, 0x660e for AES-128).
// On success it initialises the global encryptor.
func rsaKeyExchange(f *smb.File, aesKeySize int, keyAlg uint32) error {
	// Read public key blob
	blobData, err := readMultiStep(f)
	if err != nil {
		return err
	}

	pubkey, keylen, err := parsePublicKeyBlob(blobData)
	if err != nil {
		return err
	}

	// Generate AES session key
	sessionKey := make([]byte, aesKeySize)
	if _, err = srand.Read(sessionKey); err != nil {
		return err
	}

	// RSA-encrypt the session key
	encryptedBytes, err := rsa.EncryptPKCS1v15(srand.Reader, pubkey, sessionKey)
	if err != nil {
		return err
	}
	// Pad to keylen if needed (CryptoAPI requirement)
	if len(encryptedBytes) < int(keylen) {
		padded := make([]byte, keylen)
		copy(padded[int(keylen)-len(encryptedBytes):], encryptedBytes)
		encryptedBytes = padded
	}
	reverse(encryptedBytes)

	// Build and send SIMPLEBLOB
	sblob := SimpleBlob{
		BlobHeader: BlobHeader{
			bType:    1,
			bVersion: 2,
			keyAlg:   keyAlg,
		},
		algid: 0xa400, // CALG_RSA_KEYX
		blob:  encryptedBytes,
	}
	returnBlob, err := sblob.Marshal()
	if err != nil {
		return err
	}
	if _, err = writeMultiStep(f, returnBlob); err != nil {
		return err
	}

	// Initialise encryptor
	enc, err = newEncryptor(sessionKey)
	return err
}

func handleV22(f2 *smb.File) error {
	log.Debugln("Generating session key and encrypting with received public key")
	return rsaKeyExchange(f2, 32, 0x6610) // AES-256
}

func handleV243PubKey(f *smb.File) error {
	log.Noticeln("Performing RSA key exchange for v2.43")
	return rsaKeyExchange(f, 16, 0x660e) // AES-128
}

func handleV243(f *smb.File) (err error) {
	sessionKey := f.GetSessionKey()
	aesKey, err := DeriveAESKey(sessionKey)
	if err != nil {
		return
	}
	log.Debugf("Derived AES-256 key from session key")
	enc, err = newEncryptor(aesKey)
	return
}

func waitAndOpenPipe(f *smb.File, ipcShare, name string, opts *smb.CreateReqOpts) (*smb.File, error) {
	req := PipeWaitReq{
		timeoutSpec: false,
		timeout:     0x8000000000000000,
		name:        name,
	}
	ioCtlReq, err := f.NewIoCTLReq(smb.FsctlPipeWait, req.Marshal())
	if err != nil {
		return nil, err
	}
	ioCtlReq.FileId = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	ioCtlReq.MaxOutputResponse = 0
	ioCtlRes, err := f.WriteIoCtlReq(ioCtlReq)
	if err != nil {
		return nil, err
	}
	if ioCtlRes.Header.Status != 0 {
		return nil, fmt.Errorf("waiting for pipe %s failed", name)
	}
	return session.OpenFileExt(ipcShare, name, opts)
}

// writeChunked writes data to a pipe in MaxChunkSize segments.
func writeChunked(f *smb.File, data []byte) error {
	for len(data) > 0 {
		chunk := data
		if len(chunk) > MaxChunkSize {
			chunk = data[:MaxChunkSize]
		}
		n, err := f.WriteFile(chunk, 0)
		if err != nil {
			return err
		}
		if n != len(chunk) {
			return fmt.Errorf("short write: %d of %d bytes", n, len(chunk))
		}
		data = data[len(chunk):]
	}
	return nil
}
