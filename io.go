package main

import (
	"io"
	"bufio"
    "bytes"
    "fmt"
	"time"
    "encoding/binary"
	"github.com/jfjallid/go-smb/smb"
)

func copyStdinEncrypted(dst *smb.File, src io.Reader) (written int64, err error) {
	log.Debug("copyStdinEncrypted(): Enter")
	scanner := bufio.NewScanner(src)
	var input string
	defer log.Debug("copyStdinEncrypted(): Exit")

	/* The Psexesvc binary appears to only read one byte per message on the pipe
	   so if I send a full command with line break over the stdinpipe in one message
	   to cmd I get back the response "More?". Only if I send one write request for each
	   byte of the input it seems to work correctly. */
    ciphertext := []byte{}
    n := 0
ScanLoop:
	for scanner.Scan() {
		input = scanner.Text()
		input += "\r\n"
		for _, b := range input {
            // First we need to encrypt every single char written as input as its own ciphertext...
            ciphertext, err = enc.encrypt([]byte{byte(b)})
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
			//n, ew := dst.WriteFile([]byte{byte(b)}, 0)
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
	log.Debug("copyStdin(): Enter")
	scanner := bufio.NewScanner(src)
	var input string
	defer log.Debug("copyStdin(): Exit")

	/* The Psexesvc binary appears to only read one byte per message on the pipe
	   so if I send a full command with line break over the stdinpipe in one message
	   to cmd I get back the response "More?". Only if I send one write request for each
	   byte of the input it seems to work correctly. */
ScanLoop:
	for scanner.Scan() {
		input = scanner.Text()
		input += "\r\n"
		for _, b := range input {
			n, ew := dst.WriteFile([]byte{byte(b)}, 0)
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

func (self *stream) copyReplaceEncrypted(dst io.Writer, src *smb.File) (written int64, err error) {
	log.Debug("copyReplaceEncrypted(): Enter")
	defer log.Debug("copyReplaceEncrypted(): Exit")

    sizeBuf := make([]byte, 4)
    size := 0
	var buf []byte 
CopyLoop:
	for {
		time.Sleep(time.Millisecond * 5)
		nr, er := src.ReadFile(sizeBuf, 0)
        /*
        if readSize == 0, check for errors
        if readBuf == 0, check for errors
        1. Read size into buff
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
			    if len(self.find) > 0 {
			    	plaintext = bytes.ReplaceAll(plaintext, self.find, self.replace)
			    }
                nr = len(plaintext)

			    //log.Debugf("copyReplace: Writing bytes: '%s' ending with: %x\n", buf[0:nr], buf[nr-2:nr])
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
			if er == smb.FsctlStatusMap[smb.FsctlStatusPipeDisconnected] {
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
					//if _, ok := src.(net.Conn); ok {
					//	break CopyLoop
					//}
				}
			}
		}
	}
	close(self.closeChan)
	if err != nil {
		log.Debugf("copyReplace exit with error: %v for replace value %x\n", err, self.replace)
	}
	return written, err
}

func (self *stream) copyReplace(dst io.Writer, src *smb.File) (written int64, err error) {
	log.Debug("copyReplace(): Enter")
	defer log.Debug("copyReplace(): Exit")

	size := 32 * 1024
	buf := make([]byte, size)
CopyLoop:
	for {
		time.Sleep(time.Millisecond * 5)
		//log.Debugln("Attempting to read")
		nr, er := src.ReadFile(buf, 0)
		//log.Debugf("Read %d bytes, er: %v\n", nr, er)
		if nr > 0 {
			if len(self.find) > 0 {
				buf = bytes.ReplaceAll(buf, self.find, self.replace)
			}
			//log.Debugf("copyReplace: Writing bytes: '%s' ending with: %x\n", buf[0:nr], buf[nr-2:nr])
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
			if er == smb.FsctlStatusMap[smb.FsctlStatusPipeDisconnected] {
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
					//if _, ok := src.(net.Conn); ok {
					//	break CopyLoop
					//}
				}
			}
		}
	}
	close(self.closeChan)
	if err != nil {
		log.Debugf("copyReplace exit with error: %v for replace value %x\n", err, self.replace)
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
    //fmt.Printf("Server is sending %d bytes\n", buffLen)
    data = make([]byte, buffLen)
    _, err = f2.ReadFile(data, 0)
    if err != nil {
        log.Errorln(err)
        return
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
