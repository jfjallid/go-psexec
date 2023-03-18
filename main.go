package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"math/rand"
	"syscall"

	//"encoding/hex"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/smb/dcerpc"
	log "github.com/jfjallid/golog"
)

//go:embed psexesvc2.1.exe
var psexecbytes []byte

var (
    lastCtrlC int64 = 0
    quitChan chan struct{}
    session *smb.Connection
    bind *dcerpc.ServiceBind
)

func signalHandler(input chan os.Signal) {
	for sig := range input {
		//continue
		log.Debugf("signalHandler received %s\n", sig.String())
		if (sig == syscall.SIGINT) || (sig == syscall.SIGTERM) || (sig == os.Interrupt) {
			currTime := time.Now().Unix()
			delta := currTime - lastCtrlC
			if delta > 1 {
				fmt.Printf("\nCtrl-C received, press again within 1 second to exit.\n")
				lastCtrlC = currTime
			} else {
				close(quitChan)
				//os.Exit(0)
			}
		}
	}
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

// From stackoverflow
// https://stackoverflow.com/questions/22892120/how-to-generate-a-random-string-of-a-fixed-length-in-go 
const letterBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// Non-PRNG used here
// This is only used for avoiding duplicate identifiers
func GetPsuedoRandString(n int) string {
    b := make([]byte, n)
    for i := range b {
        
        b[i] = letterBytes[rand.Int63() % int64(len(letterBytes))]
    }
    return string(b)
}

type process struct {
    size                uint32
    pid                 uint32
    hostname            string // UTF-16 encoded hostname 
    procPath            string // Allocated 512 bytes for this
    procArgs            string // Allocated 512 bytes for this
    workDir             string // Allocated 512 bytes for this
    isSystem            bool
    desktop             byte // 0 (unknown what this is)
    impersonateclient   bool // Not used
    username            string
    password            string
}

func (self *process) Marshal() []byte {
    w := bytes.NewBuffer(make([]byte, 0, self.size))
    binary.Write(w, binary.LittleEndian, self.size)
    binary.Write(w, binary.LittleEndian, self.pid)
    // Encode hostname as UTF16 (512 bytes)
	uniHostname := utf16.Encode([]rune(self.hostname))
    binary.Write(w, binary.LittleEndian, uniHostname)
    offset := len(uniHostname) * 2 + 8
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

/*
1. Check if service exists and if it does, stop and remove it
1.5 Open session, Tree connect IPC$, OpenFile svcctl, service bind. So check if bind is not nil
2. Check if service binary exists on admin$ and if it does, remove it.
2.5 Open session, Tree Connect ADMIN$, delete file
*/
func cleanup(o smb.Options, serviceName, exePath string) (err error) {
    // Probably contains some logic bugs and I should take a closer look to handle edge cases.
    // If bind variable is populated, then session should be so too since the service binary
    // is not uploaded and the service is not created until after this happens.
    if bind != nil {
        // 1
        err = uninstallService(bind, serviceName)
        if err != nil {
            log.Errorln(err)
            // Go on and try to remove the service binary
        }
        if session != nil {
            err = session.DeleteFile("ADMIN$", fmt.Sprintf("%s.exe", exePath))
            if err != nil {
                log.Errorln(err)
            }
        }
        return
    }

    // Assume a standalone cleanup run
    session, err = smb.NewConnection(o, false)
    if err != nil {
        log.Criticalln(err)
        return
    }

    defer session.Close()

    share := "IPC$"
    err = session.TreeConnect(share)
    if err != nil {
        log.Errorln(err)
        return
    }
    defer session.TreeDisconnect(share)
    svcctl, err := session.OpenFile(share, "svcctl")
    if err != nil {
        log.Errorln(err)
        return
    }
    defer svcctl.CloseFile()

    bind, err = dcerpc.Bind(svcctl, dcerpc.MSRPCUuidSvcCtl, dcerpc.MSRPCSvcCtlMajorVersion, dcerpc.MSRPCSvcCtlMinorVersion, dcerpc.MSRPCUuidNdr)
    if err != nil {
        log.Errorln("Failed to bind to service")
        log.Errorln(err)
        return
    }
    err = uninstallService(bind, serviceName)
    if err != nil {
		if err == dcerpc.ServiceResponseCodeMap[dcerpc.ErrorServiceDoesNotExist] {
            err = nil
        } else {
            log.Errorln(err)
            // Go on and try to remove the service binary
        }
    }
    err = session.DeleteFile("ADMIN$", fmt.Sprintf("%s.exe", exePath))
    if err != nil {
        if err == smb.StatusMap[smb.StatusObjectNameNotFound] {
            err = nil
        } else {
            log.Errorln(err)
        }
    }
    return
}

/*
1. If service already exists and is running, return. This could be complicated as the service binary might not be correct.
2. If service exists but is disabled, enable it and start the service. Could also be complicated if different service binary.
3. If service does not exist, create it and start it.
*/
func installService(bind *dcerpc.ServiceBind, serviceName string, exePath string) error {
    create := false
    status, err := bind.GetServiceStatus(serviceName)
    if err != nil {
        if err == dcerpc.ServiceResponseCodeMap[dcerpc.ErrorServiceDoesNotExist] {
            // 3
            create = true
        } else {
            log.Errorln(err)
            return err
        }
    } else {
        if status == dcerpc.ServiceRunning {
            // 1
            return nil
        }
        // 2. Check if disabled
        config, err := bind.GetServiceConfig(serviceName)
        if err != nil {
            log.Errorln(err)
            return err
        }
        if config.StartType == dcerpc.StartTypeStatusMap[dcerpc.ServiceDisabled] {
            // Enable service
            // Also change to correct service binary
            err = bind.ChangeServiceConfig(serviceName, dcerpc.ServiceNoChange, dcerpc.ServiceDemandStart, dcerpc.ServiceNoChange, exePath, "", "")
            if err != nil {
                log.Errorln(err)
                return err
            }
        }
    }
    if create {
        // 3. Create the service
        err = bind.CreateService(serviceName, dcerpc.ServiceWin32OwnProcess, dcerpc.ServiceDemandStart, dcerpc.ServiceErrorIgnore, exePath, "LocalSystem", serviceName, true)
        if err != nil {
            log.Errorln(err)
            return err
        }
    } else {
        // Start service
	    err = bind.StartService(serviceName)
	    if err != nil {
	    	log.Errorln(err)
	    	return err
	    }
    }

	// Wait for pipe to be created
	time.Sleep(time.Second)

    return nil
}

func uninstallService(bind *dcerpc.ServiceBind, serviceName string) error {
    return bind.DeleteService(serviceName)
}

func uploadServiceBinary(name string) (err error) {
    // Check if file exists
    createOpts := smb.NewCreateReqOpts()
    createOpts.ShareAccess = smb.FileShareRead
    createOpts.CreateDisp = smb.FileOpenIf
    filename := fmt.Sprintf("%s.exe", name)

    f, err := session.OpenFileExt("ADMIN$", filename, createOpts)
    if err != nil {
        log.Errorln(err)
        return
    }
    if f.CreateAction == smb.FileOpened {
        /* File already exists.
        Either replace the file or try to use the existing psexesvc binary.
        However, before than can be done I have to support multiple versions and version negotitation.
        For now, quit with an error.
        */
        //err = fmt.Errorf(`psexesvc binary already exists with specified pipename of %s.
        //A future release might support reuse of an existing binary through version negotiation,
        //but for now, either remove binary manually or re-run this binary with the --clean flag
        //`, name)
        //log.Errorf("%v\n", err)
        f.CloseFile()
        return
    }
    f.CloseFile()
    err = session.PutFile("ADMIN$", filename, 0, bytes.NewReader(psexecbytes).Read)
    if err != nil {
        log.Errorln(err)
        return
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
    find        []byte
    replace     []byte
    closeChan   chan struct{}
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

func main() {
    host     := flag.String("host", "", "host")
    username := flag.String("user", "", "username")
    password := flag.String("pass", "", "password")
	//hash     := flag.String("hash", "", "hex encoded NT Hash for user")
    domain   := flag.String("d", "", "domain")
    port     := flag.Int("port", 445, "SMB Port (default 445)")
    debug    := flag.Bool("debug", false, "enable debugging")
    noEnc       := flag.Bool("noenc", false, "disable smb encryption")
    forceSMB2   := flag.Bool("smb2", false, "Force smb 2.1")
    serviceName := flag.String("service", "PSEXESVC", "Name of service to create")
    pipeName := flag.String("pipe", "PSEXESVC", "Name of pipe to create (also name of binary created in remote admin share)")
    command     := flag.String("c", "ipconfig", "Command to execute. Delimit args with space")
    cleanupFlag := flag.Bool("clean", false, "Only perform cleanup of service and service binary")
    systemFlag  := flag.Bool("s", false, "Run command as NT AUTHORITY\\SYSTEM")
    workingDir  := flag.String("w", "C:\\Windows", "Working directory for remote process")
    skipCleanup := flag.Bool("noclean", false, "Skip cleanup e.g., service will be left running")

	log.Set("github.com/jfjallid/go-smb/smb", "smb", log.LevelError, log.LstdFlags|log.Lshortfile, log.DefaultOutput)
	//log.Set("github.com/jfjallid/go-smb/smb", "smb", log.LevelDebug, log.LstdFlags|log.Lshortfile, log.DefaultOutput)
    //log.SetFlags(log.LstdFlags | log.Lshortfile)
    //log.SetLogLevel(log.LevelDebug)
	var hashBytes []byte
	var err error
    quitChan = make(chan struct{})

    flag.Parse()
    if *host == "" {
        log.Errorln("Must specify a hostname")
        return
    }

	//if *hash != "" {
	//	hashBytes, err = hex.DecodeString(*hash)
	//	if err != nil {
	//		fmt.Println("Failed to decode hash")
	//		log.Errorln(err)
	//		return
	//	}
	//}

	if (*password == "") && (hashBytes == nil) {
		reader := bufio.NewReader(os.Stdin)
		fmt.Printf("Enter password: ")
		pass, err := reader.ReadString('\n')
		if err != nil {
			log.Errorln(err)
			return
		}
        pass = strings.TrimSuffix(pass, "\n") // Remove Linux newline
        pass = strings.TrimSuffix(pass, "\r") // Remove Windows Carriage Return
		*password = pass
	}

    if *password == ""{
        reader := bufio.NewReader(os.Stdin)
        fmt.Printf("Enter password: ")
        pass, err := reader.ReadString('\n')
        if err != nil {
            log.Errorln(err)
            return
        }
        *password = pass[:len(pass)-1]
    }

    //TODO Likely hash is not supported since I send the password in plaintext
    // I suppose it could be possible to use a hash for smb auth and then use other credentials
    // for the psexec process
    options := smb.Options{
        Host:           *host,
        Port:           *port,
        Initiator:      &smb.NTLMInitiator{
            User:       *username,
            Password:   *password,
            //Hash:       hashBytes,
            Domain:     *domain,
			EncryptionDisabled: *noEnc,
        },
        DisableEncryption: *noEnc,
        ForceSMB2: *forceSMB2,
    }

    if *cleanupFlag {
        err = cleanup(options, *serviceName, *pipeName)
        if err != nil {
            log.Noticef("Cleanup did not complete successfully: %v\n", err)
        } else {
            log.Noticeln("Done with the cleanup")
        }
        return
    }

    session, err = smb.NewConnection(options, *debug)
    if err != nil {
        log.Criticalln(err)
        return
    }

    defer session.Close()

    if session.IsSigningRequired {
        log.Noticeln("[-] Signing is required")
    } else {
        log.Noticeln("[+] Signing is NOT required")
    }

    if session.IsAuthenticated {
        log.Noticeln("[+] Login successful")
    } else {
        log.Noticeln("[-] Login failed")
    }

	// Create ctrl-handling
	c := make(chan os.Signal)
	signal.Notify(c, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
	go signalHandler(c)


    share := "IPC$"
    err = session.TreeConnect(share)
    if err != nil {
        log.Errorln(err)
        return
    }
    defer session.TreeDisconnect(share)
    svcctl, err := session.OpenFile(share, "svcctl")
    if err != nil {
        log.Errorln(err)
        return
    }
    defer svcctl.CloseFile()

    bind, err = dcerpc.Bind(svcctl, dcerpc.MSRPCUuidSvcCtl, dcerpc.MSRPCSvcCtlMajorVersion, dcerpc.MSRPCSvcCtlMinorVersion, dcerpc.MSRPCUuidNdr)
    if err != nil {
        log.Errorln("Failed to bind to service")
        log.Errorln(err)
        return
    }

    rand.Seed(time.Now().Unix())

    procId := uint32(rand.Intn(10000)) // Try to limit the range of numbers
    if err != nil {
        log.Errorln(err)
        return
    }

    hostId := fmt.Sprintf("DESKTOP-%s", GetPsuedoRandString(7))

    proc := process{
        size: 19032,
        pid: procId,
        hostname: hostId,
        workDir: *workingDir,
        isSystem: *systemFlag,
        username: *username,
        password: *password,
    }

    cmdParts := strings.Split(*command, " ")
    proc.procPath = cmdParts[0]
    if len(cmdParts) > 1 {
        proc.procArgs = strings.Join(cmdParts[1:], " ")
    }
    
    if !*skipCleanup {
        defer cleanup(options, *serviceName, *pipeName)
    }
    // Transfer file
    err = uploadServiceBinary(*pipeName)
    if err != nil {
        log.Errorln(err)
        return
    }

    // Check that file was written correctly and exists at location?

    err = installService(bind, *serviceName, fmt.Sprintf("C:\\Windows\\%s.exe", *pipeName))
    if err != nil {
        log.Errorln(err)
        return
    }
    
    createOpts := smb.NewCreateReqOpts()
    createOpts.DesiredAccess |= smb.FAccMaskFileWriteData|smb.FAccMaskFileWriteEA|smb.FAccMaskFileAppendData|smb.FAccMaskFileWriteAttributes
    createOpts.ShareAccess |= smb.FileShareDelete
    createOpts.CreateOpts |= smb.FileSynchronousIONonAlert

    f2, err := session.OpenFileExt(share, *pipeName, createOpts)
    if err != nil {
        log.Errorln(err)
        return
    }
    defer f2.CloseFile()

    // Send version 2.1
    buf := make([]byte, 4)
    buf[0] = 0xbe

	ioCtlReq, err := f2.NewIoCTLReq(smb.FsctlPipeTransceive, buf)
	if err != nil {
		return
	}
    ioCtlReq.MaxOutputResponse = 4

	// Send SMB IoCTL Request
    ioCtlRes, err := f2.WriteIoCtlReq(ioCtlReq)
	if err != nil {
        log.Errorln(err)
		return
	}
    //TODO Check that version matches the one we sent
    if ioCtlRes.Buffer[0] != 0xbe {
        log.Errorln(`The remote service binary is reporting an unsupported version of %d and our version if %d.
        To handle this, either choose a different name for the service and pipe, or remove the existing service
        and binary with the -clean flag.
        Future versions might support multiple versions of the psexesvc binary.
        `, ioCtlRes.Buffer[0], buf[0])
    }

    n, err := f2.WriteFile(proc.Marshal(), 0)
    if err != nil {
        log.Errorln(err)
        return
    }
    if n != int(proc.size) {
        log.Errorln("Did not write entire proc buffer")
        return
    }

    pipeCreateOpts := smb.NewCreateReqOpts()
    pipeCreateOpts.DesiredAccess = smb.FAccMaskFileWriteData|smb.FAccMaskFileWriteEA|smb.FAccMaskFileAppendData|smb.FAccMaskFileWriteAttributes|smb.FAccMaskFileReadAttributes|smb.FAccMaskSynchronize|smb.FAccMaskReadControl
    pipeCreateOpts.ShareAccess |= smb.FileShareDelete
    pipeCreateOpts.CreateOpts |= smb.FileSynchronousIONonAlert

    pipeStdinReq := PipeWaitReq{
        timeoutSpec: false,
        timeout: 0x8000000000000000,
        name: fmt.Sprintf("%s-%s-%d-stdin", *pipeName, proc.hostname, proc.pid),
    }
    ioCtlReq, err = f2.NewIoCTLReq(smb.FsctlPipeWait, pipeStdinReq.Marshal())
    if err != nil {
        log.Errorln(err)
        return
    }
    ioCtlReq.FileId = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
    ioCtlReq.MaxOutputResponse = 0
    ioCtlRes, err = f2.WriteIoCtlReq(ioCtlReq)
	if err != nil { //NOTE Might be trouble with double close if I use this same method for STDERR
        log.Errorln(err)
		return
	}
    if ioCtlRes.Header.Status != 0 {
        log.Errorln("Waiting for pipe failed")
        return
    }
    fStdin, err := session.OpenFileExt(share, pipeStdinReq.name, pipeCreateOpts)
    if err != nil {
        log.Errorln(err)
        return
    }
    defer fStdin.CloseFile()

    // Modify options for stdout and stderr pipes
    pipeCreateOpts.DesiredAccess = smb.FAccMaskFileReadData|smb.FAccMaskFileReadEA|smb.FAccMaskFileReadAttributes|smb.FAccMaskSynchronize|smb.FAccMaskReadControl

    pipeStdoutReq := PipeWaitReq{
        timeoutSpec: false,
        timeout: 0x8000000000000000,
        name: fmt.Sprintf("%s-%s-%d-stdout", *pipeName, proc.hostname, proc.pid),
    }
    ioCtlReq, err = f2.NewIoCTLReq(smb.FsctlPipeWait, pipeStdoutReq.Marshal())
    if err != nil {
        log.Errorln(err)
        return
    }
    ioCtlReq.FileId = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
    ioCtlReq.MaxOutputResponse = 0
    ioCtlRes, err = f2.WriteIoCtlReq(ioCtlReq)
	if err != nil {
        log.Errorln(err)
		return
	}
    if ioCtlRes.Header.Status != 0 {
        log.Errorln("Waiting for pipe failed")
        return
    }
    fStdout, err := session.OpenFileExt(share, pipeStdoutReq.name, pipeCreateOpts)
    if err != nil {
        log.Errorln(err)
        return
    }
    defer fStdout.CloseFile()

    pipeStderrReq := PipeWaitReq{
        timeoutSpec: false,
        timeout: 0x8000000000000000,
        name: fmt.Sprintf("%s-%s-%d-stderr", *pipeName, proc.hostname, proc.pid),
    }
    ioCtlReq, err = f2.NewIoCTLReq(smb.FsctlPipeWait, pipeStderrReq.Marshal())
    if err != nil {
        log.Errorln(err)
        return
    }
    ioCtlReq.FileId = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
    ioCtlReq.MaxOutputResponse = 0
    ioCtlRes, err = f2.WriteIoCtlReq(ioCtlReq)
	if err != nil {
        log.Errorln(err)
		return
	}
    if ioCtlRes.Header.Status != 0 {
        log.Errorln("Waiting for pipe failed")
        return
    }

    fStderr, err := session.OpenFileExt(share, pipeStderrReq.name, pipeCreateOpts)
    if err != nil {
        log.Errorln(err)
        return
    }
    defer fStderr.CloseFile()

    //7. Continuously read from stdout-pipe until pipe disconnect error.
    readBuf := make([]byte, 65536)
    stdoutStream := &stream{
        closeChan: make(chan struct{}),
    }
    stderrStream := &stream{
        closeChan: make(chan struct{}),
    }
    go stdoutStream.copyReplace(os.Stdout, fStdout)
    go stderrStream.copyReplace(os.Stderr, fStderr)
    go copyStdin(fStdin, os.Stdin)
    select {
    case <-quitChan:
    case <-stdoutStream.closeChan:
        // Wait for both streams to finish
        <-stderrStream.closeChan
    case <-stderrStream.closeChan:
        // Wait for both streams to finish
        <-stdoutStream.closeChan
    }
    //8. Close all pipes
    fStdin.CloseFile()
    fStdout.CloseFile()
    fStderr.CloseFile()
    //9. Read 19032 bytes from PSEXESVC pipe
    readBuf = make([]byte, 19032)
    f2.ReadFile(readBuf, 0)
    //10. Close PSEXESVC pipe
    f2.CloseFile()

// For newer version
//    // Send version
//    buf := make([]byte, 16)
//    buf[0] = 0xc8
//
//	ioCtlReq, err := f2.NewIoCTLReq(smb.FsctlPipeTransceive, buf)
//	if err != nil {
//		return
//	}
//    ioCtlReq.MaxOutputResponse = 16
//
//	// Send SMB IoCTL Request
//	//ioCtlRes, err := f2.WriteIoCtlReq(ioCtlReq)
//	_, err = f2.WriteIoCtlReq(ioCtlReq)
//	if err != nil {
//        log.Errorln(err)
//		return
//	}
//    // Check result header for errors?
//
//    buf = make([]byte, 4)
//    binary.LittleEndian.PutUint32(buf, 19040) // Size of key
//    _, err = f2.WriteFile(buf, 0)
}
