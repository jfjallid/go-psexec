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
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"github.com/jfjallid/go-smb/smb"
	"io"
	"sync"
	"time"
)

var (
	echoMu      sync.Mutex
	pendingEcho []byte // remaining echo bytes to suppress from stdout
)

func copyStdinEncrypted(dst *smb.File, src io.Reader) (written int64, err error) {
	log.Traceln("copyStdinEncrypted(): Enter")
	scanner := bufio.NewScanner(src)
	var input string
	defer log.Traceln("copyStdinEncrypted(): Exit")

	/* The Psexesvc binary appears to only read one byte per message on the pipe
	   so if I send a full command with line break over the stdinpipe in one message
	   to cmd I get back the response "More?". Only when I send one write request for each
	   byte of the input it seems to work correctly.
	   Inspecting traffic with WireShark there is a clear pattern with one 16 byte write per
	   character of STDIN transmitted e.g., one encrypted block per character.*/
	ciphertext := []byte{}
	n := 0
ScanLoop:
	for scanner.Scan() {
		input = scanner.Text()
		input += "\n"
		for _, b := range []byte(input) {
			// First we need to encrypt every single char written as input as its own ciphertext...
			ciphertext, err = enc.encrypt([]byte{b})
			if err != nil {
				break ScanLoop
			}

			// First write size of ciphertext
			sizeBuf := make([]byte, 4)
			binary.LittleEndian.PutUint32(sizeBuf, uint32(len(ciphertext)))
			n, err = dst.WriteFile(sizeBuf, 0)
			if err != nil {
				break ScanLoop
			}
			written += int64(n)
			// Write actual encrypted data
			n, err = dst.WriteFile(ciphertext, 0)
			written += int64(n)
			if err != nil {
				break ScanLoop
			}
			if n != len(ciphertext) {
				err = fmt.Errorf("short write")
				break ScanLoop
			}
		}
	}
	if err != nil {
		log.Errorln(err)
		return
	}
	err = scanner.Err()
	if err != nil {
		log.Errorln(err)
	}
	return
}

func copyStdin(dst *smb.File, src io.Reader) (written int64, err error) {
	log.Traceln("copyStdin(): Enter")
	scanner := bufio.NewScanner(src)
	var input string
	defer log.Traceln("copyStdin(): Exit")

	/* The Psexesvc binary appears to only read one byte per message on the pipe
	   so if I send a full command with line break over the stdinpipe in one message
	   to cmd I get back the response "More?". Only when I send one write request for each
	   byte of the input it seems to work correctly. */
ScanLoop:
	for scanner.Scan() {
		input = scanner.Text()
		echoMu.Lock()
		pendingEcho = []byte(input + "\r\n") // console echoes with \r\n
		echoMu.Unlock()
		input += "\n"
		for _, b := range []byte(input) {
			n, ew := dst.WriteFile([]byte{b}, 0)
			written += int64(n)
			if ew != nil {
				err = ew
				break ScanLoop
			}
			if n != 1 {
				err = fmt.Errorf("short write")
				break ScanLoop
			}
		}
	}
	if err != nil {
		log.Errorln(err)
		return
	}
	err = scanner.Err()
	if err != nil {
		log.Errorln(err)
	}
	return
}

type stream struct {
	find      []byte
	replace   []byte
	closeChan chan struct{}
}

func (s *stream) copyReplaceEncrypted(dst io.Writer, src *smb.File) (written int64, err error) {
	log.Traceln("copyReplaceEncrypted(): Enter")
	defer log.Traceln("copyReplaceEncrypted(): Exit")

	sizeBuf := make([]byte, 4)
	size := 0
	var buf []byte
CopyLoop:
	for {
		time.Sleep(time.Millisecond * 5)
		nr, er := src.ReadFile(sizeBuf, 0)
		/*
		   if readSize == 0, check for errors
		   if readBuf == 0, seems like there was nothing to read? Try again
		   1. Read size into buf
		   2. Read number of bytes specified in size buf
		   3. Decrypt bytes
		   4. Replace if applicable
		   5. Return
		   If error during any of the read steps, check for quit, exit etc.
		*/
		if nr > 0 {
			size = int(binary.LittleEndian.Uint32(sizeBuf))
			if size == 0 {
				log.Errorln("Read 4 bytes for size and got a size of 0")
				continue
			}
			buf = make([]byte, size)
			nr, er = src.ReadFile(buf, 0)
			if nr > 0 {
				// Check if using encryption
				plaintext, ed := enc.decrypt(buf)
				if ed != nil {
					log.Errorln(ed)
					err = ed
					break
				}
				if len(s.find) > 0 {
					plaintext = bytes.ReplaceAll(plaintext, s.find, s.replace)
				}
				nr = len(plaintext)

				nw, ew := dst.Write(plaintext)
				if nw < 0 || nr < nw {
					nw = 0
					if ew == nil {
						ew = fmt.Errorf("invalid write result")
					}
				}
				written += int64(nw)
				if ew != nil {
					err = ew
					break
				}
				if nr != nw {
					err = fmt.Errorf("short write")
					break
				}

			}
		}
		if er != nil {
			if er == smb.StatusMap[smb.FsctlStatusPipeDisconnected] {
				break CopyLoop
			} else if er == io.EOF {
				break CopyLoop
			} else {
				select {
				case <-quitChan:
					break CopyLoop
				default:
					err = er
					break CopyLoop
				}
			}
		}
	}
	close(s.closeChan)
	if err != nil {
		log.Debugf("copyReplace exit with error: %v for replace value %x\n", err, s.replace)
	}
	return written, err
}

func (s *stream) copyReplace(dst io.Writer, src *smb.File) (written int64, err error) {
	log.Traceln("copyReplace(): Enter")
	defer log.Traceln("copyReplace(): Exit")

	size := 32 * 1024
	buf := make([]byte, size)
CopyLoop:
	for {
		time.Sleep(time.Millisecond * 5)
		nr, er := src.ReadFile(buf, 0)
		if nr > 0 {
			// Suppress stdin echo from PsExecSvc
			echoMu.Lock()
			if len(pendingEcho) > 0 {
				data := buf[0:nr]
				matchLen := 0
				for matchLen < len(pendingEcho) && matchLen < len(data) && data[matchLen] == pendingEcho[matchLen] {
					matchLen++
				}
				if matchLen > 0 && matchLen == len(pendingEcho) {
					// Full echo matched, strip it from data
					pendingEcho = nil
					nr = copy(buf, data[matchLen:])
				} else if matchLen > 0 && matchLen == len(data) {
					// Entire read is part of the echo, suppress it
					pendingEcho = pendingEcho[matchLen:]
					echoMu.Unlock()
					continue
				} else {
					// No match or diverged, stop suppressing
					pendingEcho = nil
				}
			}
			echoMu.Unlock()
			if nr == 0 {
				continue
			}
			if len(s.find) > 0 {
				buf = bytes.ReplaceAll(buf, s.find, s.replace)
			}
			nw, ew := dst.Write(buf[0:nr])
			if nw < 0 || nr < nw {
				nw = 0
				if ew == nil {
					ew = fmt.Errorf("invalid write result")
				}
			}
			written += int64(nw)
			if ew != nil {
				err = ew
				break
			}
			if nr != nw {
				err = fmt.Errorf("short write")
				break
			}
		}
		if er != nil {
			if er == smb.StatusMap[smb.FsctlStatusPipeDisconnected] {
				break CopyLoop
			} else if er == io.EOF {
				continue
			} else {
				select {
				case <-quitChan:
					break CopyLoop
				default:
					err = er
					break CopyLoop
				}
			}
		}
	}
	close(s.closeChan)
	if err != nil {
		log.Debugf("copyReplace exit with error: %v for replace value %x\n", err, s.replace)
	}
	return written, err
}

func readMultiStep(f2 *smb.File) (data []byte, err error) {
	readBuf := make([]byte, 4)
	_, err = f2.ReadFile(readBuf, 0)
	if err != nil {
		log.Errorln(err)
		return
	}
	buffLen := binary.LittleEndian.Uint32(readBuf)
	data = make([]byte, buffLen)
	totalLenRead := 0
	var n int
	for {
		n, err = f2.ReadFile(data[totalLenRead:], 0)
		if err != nil {
			log.Errorln(err)
			return
		}
		totalLenRead += n
		if totalLenRead >= int(buffLen) {
			// Done
			break
		}
	}
	return
}

func writeMultiStep(f2 *smb.File, data []byte) (n int, err error) {
	encSizeBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(encSizeBuf, uint32(len(data)))
	n, err = f2.WriteFile(encSizeBuf, 0)
	if err != nil {
		log.Errorln(err)
		return
	}
	if n != 4 {
		err = fmt.Errorf("Failed to send size of data")
		return
	}

	n, err = f2.WriteFile(data, 0)
	if err != nil {
		log.Errorln(err)
		return
	}
	if n != len(data) {
		err = fmt.Errorf("Did not write entire buffer")
		return
	}
	return
}
