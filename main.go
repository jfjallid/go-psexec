package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	srand "crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"math/big"
	"math/rand"
	"syscall"
	"time"

	"golang.org/x/net/proxy"
	"golang.org/x/term"

	_ "embed"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	rundebug "runtime/debug"
	"strings"

	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/smb/dcerpc"
	"github.com/jfjallid/go-smb/spnego"
	"github.com/jfjallid/golog"
)

//go:embed psexesvc2.2.exe
var psexecbytes []byte
var log = golog.Get("")

var (
	lastCtrlC int64 = 0
	quitChan  chan struct{}
	session   *smb.Connection
	bind      *dcerpc.ServiceBind
	enc       *encryptor
	//features = make(map[byte]interface{})
	release string = "0.1.0"
)

func isFlagSet(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

//func init() {
//    features[0xc8] = createPubkeyCallback
//}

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

/*
1. Check if service exists and if it does, stop and remove it
1.5 Open session, Tree connect IPC$, OpenFile svcctl, service bind. So check if bind is not nil
2. Check if service binary exists on admin$ and if it does, remove it.
2.5 Open session, Tree Connect ADMIN$, delete file
*/
func doCleanup(serviceName, exePath string) (err error) {
	// Probably contains some logic bugs and I should take a closer look to handle edge cases.
	// If bind variable is populated, then session should be so too since the service binary
	// is not uploaded and the service is not created until after this happens.
	//if bind != nil {
	//	// 1
	//	err = uninstallService(bind, serviceName)
	//	if err != nil {
	//		log.Errorln(err)
	//		// Go on and try to remove the service binary
	//	}
	//	if session != nil {
	//		err = session.DeleteFile("ADMIN$", fmt.Sprintf("%s.exe", exePath))
	//		if err != nil {
	//			log.Errorln(err)
	//		}
	//	}
	//	return
	//}

	//	// Assume a standalone cleanup run
	//	session, err = smb.NewConnection(o)
	//	if err != nil {
	//		log.Criticalln(err)
	//		return
	//	}
	//
	//	defer session.Close()

	//	share := "IPC$"
	//	err = session.TreeConnect(share)
	//	if err != nil {
	//		log.Errorln(err)
	//		return
	//	}
	//	defer session.TreeDisconnect(share)
	//	svcctl, err := session.OpenFile(share, "svcctl")
	//	if err != nil {
	//		log.Errorln(err)
	//		return
	//	}
	//	defer svcctl.CloseFile()

	//bind, err = dcerpc.Bind(svcctl, dcerpc.MSRPCUuidSvcCtl, dcerpc.MSRPCSvcCtlMajorVersion, dcerpc.MSRPCSvcCtlMinorVersion, dcerpc.MSRPCUuidNdr)
	//if err != nil {
	//	log.Errorln("Failed to bind to service")
	//	log.Errorln(err)
	//	return
	//}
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
func installService(bind *dcerpc.ServiceBind, serviceName, displayName string, exePath string) error {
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
			err = bind.ChangeServiceConfig(serviceName, dcerpc.ServiceNoChange, dcerpc.ServiceDemandStart, dcerpc.ServiceNoChange, exePath, "LocalSystem", "", displayName)
			if err != nil {
				log.Errorln(err)
				return err
			}
		}
	}
	if create {
		// 3. Create the service
		err = bind.CreateService(serviceName, dcerpc.ServiceWin32OwnProcess, dcerpc.ServiceDemandStart, dcerpc.ServiceErrorIgnore, exePath, "LocalSystem", "", displayName, true)
		if err != nil {
			log.Errorln(err)
			return err
		}
	} else {
		// Start service
		err = bind.StartService(serviceName, nil)
		if err != nil {
			log.Errorln(err)
			return err
		}
	}

	// Wait for pipe to be created
	fmt.Println("Waiting for service to start")
	time.Sleep(time.Second * 2)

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

	/*
	   1. Check if service binary exists with the name we specified
	   2. If the binary exists, return that result to allow for reusing that binary
	   3. Else, upload the binary
	   4. If error except that it did not exist, fail hard
	*/
	f, err := session.OpenFileExt("ADMIN$", filename, createOpts)
	if err != nil {
		log.Errorln(err)
		return
	}
	if f.CreateAction == smb.FileOpened {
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

func testEncrypt(keyBlob []byte) (sessionKey, blob []byte, err error) {
	pb := PublicKeyBlob{
		BlobHeader: BlobHeader{
			bType:    keyBlob[0],
			bVersion: keyBlob[1],
			keyAlg:   binary.LittleEndian.Uint32(keyBlob[4:]),
		},
		RSAPubKey: RSAPubKey{
			magic:  binary.LittleEndian.Uint32(keyBlob[8:]),
			bitlen: binary.LittleEndian.Uint32(keyBlob[12:]),
			pubexp: binary.LittleEndian.Uint32(keyBlob[16:]),
		},
	}
	keylen := pb.bitlen / 8

	modulusBytes := make([]byte, keylen)
	copy(modulusBytes, keyBlob[20:20+keylen])
	reverse(modulusBytes)
	modulus := big.NewInt(0).SetBytes(modulusBytes)

	pubkey := rsa.PublicKey{
		E: int(pb.pubexp),
		N: modulus,
	}

	sessionKey = make([]byte, 32)
	_, err = rand.Read(sessionKey)
	if err != nil {
		fmt.Println(err)
		return
	}

	encryptedBytes, err := rsa.EncryptPKCS1v15(srand.Reader, &pubkey, sessionKey)
	if err != nil {
		fmt.Println(err)
		return
	}
	reverse(encryptedBytes)

	sblob := SimpleBlob{
		BlobHeader: BlobHeader{
			bType:    1,
			bVersion: 2,
			keyAlg:   0x6610, // Algorithm of session key or of pubkey encryption?
		},
		algid: 0xa400,
		blob:  encryptedBytes,
	}
	blob, _ = sblob.Marshal()

	return
}

func newEncryptor(sessionKey []byte) (*encryptor, error) {
	var err error
	enc := &encryptor{}
	enc.block, err = aes.NewCipher(sessionKey)
	if err != nil {
		fmt.Println(err)
		return nil, err
	}
	// CBC by default in microsoft CSP
	enc.key = make([]byte, len(sessionKey))
	copy(enc.key, sessionKey)
	return enc, nil
}

func (self *encryptor) encrypt(data []byte) (ciphertext []byte, err error) {
	// Handle padding:
	e := cipher.NewCBCEncrypter(self.block, make([]byte, self.block.BlockSize()))
	plaintext := padd(data, e.BlockSize())
	ciphertext = make([]byte, len(plaintext))

	// encrypt
	e.CryptBlocks(ciphertext, plaintext)
	return
}

func (self *encryptor) decrypt(data []byte) (plaintext []byte, err error) {

	d := cipher.NewCBCDecrypter(self.block, make([]byte, self.block.BlockSize()))
	plaintext = make([]byte, len(data))
	// decrypt
	d.CryptBlocks(plaintext, data)

	// Handle padding:
	plaintext, err = unpadd(plaintext, d.BlockSize())
	return
}

func handleV22(f2 *smb.File) (err error) {
	// Read buffer length
	readBuf := make([]byte, 4)
	_, err = f2.ReadFile(readBuf, 0)
	if err != nil {
		log.Errorln(err)
		return
	}
	buffLen := binary.LittleEndian.Uint32(readBuf)
	readBuf = make([]byte, buffLen)
	_, err = f2.ReadFile(readBuf, 0)
	if err != nil {
		log.Errorln(err)
		return
	}
	// Should expect to get CALG_RSA_KEYX algorithm specified by 0xa400 after type and version of 2 bytes  + 2 bytes reserved,
	log.Debugln("Trying to generate a session key and encrypt with received public key")

	// Parse server public key from message
	pb := PublicKeyBlob{
		BlobHeader: BlobHeader{
			bType:    readBuf[0],
			bVersion: readBuf[1],
			keyAlg:   binary.LittleEndian.Uint32(readBuf[4:]),
		},
		RSAPubKey: RSAPubKey{
			magic:  binary.LittleEndian.Uint32(readBuf[8:]),
			bitlen: binary.LittleEndian.Uint32(readBuf[12:]),
			pubexp: binary.LittleEndian.Uint32(readBuf[16:]),
		},
	}
	keylen := pb.bitlen / 8

	modulusBytes := make([]byte, keylen)
	copy(modulusBytes, readBuf[20:20+keylen])
	// modulus is sent as Little endian but math/big uses Big endian
	reverse(modulusBytes)
	modulus := big.NewInt(0).SetBytes(modulusBytes)

	pubkey := rsa.PublicKey{
		E: int(pb.pubexp),
		N: modulus,
	}

	sessionKey := make([]byte, 32)
	// TODO Seed PRNG or use srand.Read
	_, err = rand.Read(sessionKey)
	if err != nil {
		fmt.Println(err)
		return
	}

	encryptedBytes, err := rsa.EncryptPKCS1v15(srand.Reader, &pubkey, sessionKey)
	if err != nil {
		fmt.Println(err)
		return
	}
	reverse(encryptedBytes)

	sblob := SimpleBlob{
		BlobHeader: BlobHeader{
			bType:    1,
			bVersion: 2,
			keyAlg:   0x6610, // Algorithm of session key or of pubkey encryption?
		},
		algid: 0xa400,
		blob:  encryptedBytes,
	}
	returnBlob, _ := sblob.Marshal()

	enc, err = newEncryptor(sessionKey)
	if err != nil {
		fmt.Println(err)
		return
	}

	writeBuf := make([]byte, 0, 4)
	writeBuf = binary.LittleEndian.AppendUint32(writeBuf, uint32(len(returnBlob)))

	// Send size of returnBlob
	n, err := f2.WriteFile(writeBuf, 0)
	if err != nil {
		log.Errorln(err)
		return
	}
	if n != 4 {
		log.Errorln("Failed to send size of returnBlob")
		return
	}

	// Send returnBlob
	n, err = f2.WriteFile(returnBlob, 0)
	if err != nil {
		log.Errorln(err)
		return
	}
	if n != len(returnBlob) {
		log.Errorln("Failed to send returnblob")
		return
	}

	return
}

const (
	PSEXESVC_VER_21 byte = 0xbe
	PSEXESVC_VER_22 byte = 0xc8
)

func determineVersion(f *smb.File) (ver byte, err error) {
	// Start by sending version 2.2
	buf := make([]byte, 16)
	buf[0] = PSEXESVC_VER_22

	ioCtlReq, err := f.NewIoCTLReq(smb.FsctlPipeTransceive, buf)
	if err != nil {
		return
	}
	ioCtlReq.MaxOutputResponse = 16

	// Send SMB IoCTL Request
	ioCtlRes, err := f.WriteIoCtlReq(ioCtlReq)
	if err != nil {
		log.Errorln(err)
		return
	}
	ver = ioCtlRes.Buffer[0]

	switch ver {
	case PSEXESVC_VER_21:
		// Supported
		log.Infoln("PSEXEC service is running version 2.1")
		return
	case PSEXESVC_VER_22:
		// Supported
		log.Infoln("PSEXEC service is running version 2.2")
		err = handleV22(f)
		if err != nil {
			log.Errorln(err)
			return
		}
		return
	default:
		err = fmt.Errorf(`The remote service binary is reporting an unsupported version of %d and our supported versions are %v.
        To handle this, either choose a different name for the service and pipe, or remove the existing service
        and binary with the -clean flag.
        Future releases might support this version of the psexesvc binary.
        `, ioCtlRes.Buffer[0], []byte{PSEXESVC_VER_21, PSEXESVC_VER_22})
		return
	}
}

var helpMsg = `
    Usage: ` + os.Args[0] + ` [options]

    options:
          --host                Hostname or ip address of remote server. Must be hostname when using Kerberos
      -P, --port                SMB Port (default 445)
      -d, --domain              Domain name to use for login
      -u, --user                Username
      -p, --pass                Password
      -n, --no-pass             Disable password prompt and send no credentials
          --hash                Hex encoded NT Hash for user password
          --local               Authenticate as a local user instead of domain user
          --null	            Attempt null session authentication
	      --service             Name Name of service to create (default PSEXESVC)
          --display             Display name of service to create (default same as --service name)
	      --pipe                Name of pipe to create (also name of binary created in remote admin share) (default PSEXESVC)
      -c, --command             Command to execute. Delimit args with space (default ipconfig)
	      --clean               Only perform cleanup of service and service binary
	  -s, --system              Run command as NT AUTHORITY\\SYSTEM
      -w, --workdir             Working directory for remote process (default c:\Windows)
	      --noclean             Skip cleanup e.g., service will be left running
	      --altUser             Alternative username for spawning process
	      --altPass             Alternative password for spawning process. Mandatory if --pass is not specified.
          --client-name         Client computer name to send (default random name)
      -k, --kerberos            Use Kerberos authentication. (KRB5CCNAME will be checked on Linux)
          --dc-ip               Optionally specify ip of KDC when using Kerberos authentication
          --target-ip           Optionally specify ip of target when using Kerberos authentication
          --aes-key             Use a hex encoded AES128/256 key for Kerberos authentication
          --relay               Start an SMB listener that will relay incoming
                                NTLM authentications to the remote server and
                                use that connection. NOTE that this forces SMB 2.1
                                without encryption.
          --relay-port <port>   Listening port for relay (default 445)
          --socks-host <target> Establish connection via a SOCKS5 proxy server
          --socks-port <port>   SOCKS5 proxy port (default 1080)
      -t, --timeout             Dial timeout in seconds (default 5)
          --noenc               Disable smb encryption
          --smb2                Force smb 2.1
          --verbose             Enable verbose logging
          --debug               Enable debug logging
      -v, --version             Show version
`

func main() {
	var host, username, password, hash, domain, socksIP, targetIP, dcIP, aesKey, serviceName, displayName, pipeName, clientName, command, workingDir, altUser, altPass string
	var port, dialTimeout, socksPort, relayPort int
	var debug, noEnc, forceSMB2, localUser, nullSession, version, verbose, relay, noPass, kerberos, cleanup, system, skipCleanup bool
	var err error

	flag.Usage = func() {
		fmt.Println(helpMsg)
		os.Exit(0)
	}
	flag.StringVar(&host, "host", "", "")
	flag.StringVar(&username, "u", "", "")
	flag.StringVar(&username, "user", "", "")
	flag.StringVar(&password, "p", "", "")
	flag.StringVar(&password, "pass", "", "")
	flag.StringVar(&hash, "hash", "", "")
	flag.StringVar(&domain, "d", "", "")
	flag.StringVar(&domain, "domain", "", "")
	flag.IntVar(&port, "P", 445, "")
	flag.IntVar(&port, "port", 445, "")
	flag.StringVar(&serviceName, "service", "PSEXESVC", "")
	flag.StringVar(&pipeName, "pipe", "PSEXESVC", "")
	flag.StringVar(&command, "c", "ipconfig", "")
	flag.StringVar(&command, "command", "ipconfig", "")
	flag.BoolVar(&cleanup, "clean", false, "")
	flag.BoolVar(&system, "system", false, "")
	flag.BoolVar(&system, "s", false, "")
	flag.StringVar(&workingDir, "w", "C:\\Windows", "")
	flag.BoolVar(&skipCleanup, "noclean", false, "")
	flag.StringVar(&altUser, "altUser", "", "")
	flag.StringVar(&altPass, "altPass", "", "")
	flag.StringVar(&clientName, "client-name", "", "")
	flag.StringVar(&displayName, "display", "", "")
	flag.BoolVar(&debug, "debug", false, "")
	flag.BoolVar(&noEnc, "noenc", false, "")
	flag.BoolVar(&forceSMB2, "smb2", false, "")
	flag.BoolVar(&localUser, "local", false, "")
	flag.IntVar(&dialTimeout, "t", 5, "")
	flag.IntVar(&dialTimeout, "timeout", 5, "")
	flag.BoolVar(&nullSession, "null", false, "")
	flag.BoolVar(&version, "v", false, "")
	flag.BoolVar(&verbose, "verbose", false, "")
	flag.BoolVar(&version, "version", false, "")
	flag.BoolVar(&relay, "relay", false, "")
	flag.IntVar(&relayPort, "relay-port", 445, "")
	flag.StringVar(&socksIP, "socks-host", "", "")
	flag.IntVar(&socksPort, "socks-port", 1080, "")
	flag.BoolVar(&noPass, "no-pass", false, "")
	flag.BoolVar(&noPass, "n", false, "")
	flag.BoolVar(&kerberos, "k", false, "")
	flag.BoolVar(&kerberos, "kerberos", false, "")
	flag.StringVar(&targetIP, "target-ip", "", "")
	flag.StringVar(&dcIP, "dc-ip", "", "")
	flag.StringVar(&aesKey, "aes-key", "", "")

	flag.Parse()

	if debug {
		golog.Set("github.com/jfjallid/go-smb/smb", "smb", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/spnego", "spnego", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/gss", "gss", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/smb/dcerpc", "dcerpc", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/smb/dcerpc/msrrp", "msrrp", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/krb5ssp", "krb5ssp", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		log.SetFlags(golog.LstdFlags | golog.Lshortfile)
		log.SetLogLevel(golog.LevelDebug)
	} else if verbose {
		golog.Set("github.com/jfjallid/go-smb/smb", "smb", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/spnego", "spnego", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/gss", "gss", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/smb/dcerpc", "dcerpc", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/smb/dcerpc/msrrp", "msrrp", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/krb5ssp", "krb5ssp", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		log.SetLogLevel(golog.LevelInfo)
	} else {
		golog.Set("github.com/jfjallid/go-smb/smb", "smb", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/spnego", "spnego", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/smb/dcerpc", "dcerpc", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/smb/dcerpc/msrrp", "msrrp", golog.LevelNotice, golog.LstdFlags, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/gss", "gss", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/krb5ssp", "krb5ssp", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
	}

	if version {
		fmt.Printf("Version: %s\n", release)
		bi, ok := rundebug.ReadBuildInfo()
		if !ok {
			log.Errorln("Failed to read build info to locate version imported modules")
		}
		for _, m := range bi.Deps {
			fmt.Printf("Package: %s, Version: %s\n", m.Path, m.Version)
		}
		return
	}

	var hashBytes []byte
	var aesKeyBytes []byte

	if host == "" && targetIP == "" {
		log.Errorln("Must specify a hostname or ip")
		flag.Usage()
		return
	}
	if host != "" && targetIP == "" {
		targetIP = host
	} else if host == "" && targetIP != "" {
		host = targetIP
	}

	if socksIP != "" && isFlagSet("timeout") {
		log.Errorln("When a socks proxy is specified, --timeout is not supported")
		flag.Usage()
		return
	}

	if dialTimeout < 1 {
		log.Errorln("Valid value for the timeout is > 0 seconds")
		return
	}

	if hash != "" {
		hashBytes, err = hex.DecodeString(hash)
		if err != nil {
			fmt.Println("Failed to decode hash")
			log.Errorln(err)
			return
		}
	}

	if aesKey != "" {
		aesKeyBytes, err = hex.DecodeString(aesKey)
		if err != nil {
			fmt.Println("Failed to decode aesKey")
			log.Errorln(err)
			return
		}
		if len(aesKeyBytes) != 16 && len(aesKeyBytes) != 32 {
			fmt.Println("Invalid keysize of AES Key")
			return
		}
	}

	if noPass {
		password = ""
		hashBytes = nil
		aesKeyBytes = nil
	} else {
		if (password == "") && (hashBytes == nil) && (aesKeyBytes == nil) {
			if (username != "") && (!nullSession) {
				// Check if password is already specified to be empty
				if !isFlagSet("P") && !isFlagSet("pass") {
					fmt.Printf("Enter password: ")
					passBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
					fmt.Println()
					if err != nil {
						log.Errorln(err)
						return
					}
					password = string(passBytes)
				}
			}
		}
	}

	options := smb.Options{
		Host:              targetIP,
		Port:              port,
		DisableEncryption: noEnc,
		ForceSMB2:         forceSMB2,
	}

	if kerberos {
		options.Initiator = &spnego.KRB5Initiator{
			User:     username,
			Password: password,
			Domain:   domain,
			Hash:     hashBytes,
			AESKey:   aesKeyBytes,
			SPN:      "cifs/" + host,
			DCIP:     dcIP,
		}
	} else {
		options.Initiator = &spnego.NTLMInitiator{
			User:        username,
			Password:    password,
			Hash:        hashBytes,
			Domain:      domain,
			LocalUser:   localUser,
			NullSession: nullSession,
		}
	}

	// Only if not using SOCKS
	if dialTimeout != 0 && socksIP == "" {
		options.DialTimeout, err = time.ParseDuration(fmt.Sprintf("%ds", dialTimeout))
		if err != nil {
			log.Errorln(err)
			return
		}
	}

	if socksIP != "" {
		dialSocksProxy, err := proxy.SOCKS5("tcp", fmt.Sprintf("%s:%d", socksIP, socksPort), nil, proxy.Direct)
		if err != nil {
			log.Errorln(err)
			return
		}
		options.ProxyDialer = dialSocksProxy
	}

	if relay {
		options.RelayPort = relayPort
		session, err = smb.NewRelayConnection(options)
	} else {
		session, err = smb.NewConnection(options)
	}
	if err != nil {
		log.Criticalln(err)
		return
	}

	defer session.Close()

	if session.IsSigningRequired() {
		log.Noticeln("[-] Signing is required")
	} else {
		log.Noticeln("[+] Signing is NOT required")
	}

	if session.IsAuthenticated() {
		log.Noticef("[+] Login successful as %s\n", session.GetAuthUsername())
	} else {
		log.Noticeln("[-] Login failed")
		return
	}

	var encrypted bool
	quitChan = make(chan struct{})
	encSizeBuf := make([]byte, 4)

	if displayName == "" {
		displayName = serviceName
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

	if cleanup {
		err = doCleanup(serviceName, pipeName)
		if err != nil {
			log.Noticef("Cleanup did not complete successfully: %v\n", err)
		} else {
			log.Noticeln("Done with the cleanup")
		}
		return
	}

	// PsExec require a password in order to spawn a logon session, so no way around providing cleartext creds
	if password == "" && altPass == "" {
		fmt.Println("Must specify atleast one password for authentication to the psexec service.")
		flag.Usage()
		return
	}

	rand.Seed(time.Now().Unix())

	procId := uint32(rand.Intn(10000)) // Try to limit the range of numbers
	if err != nil {
		log.Errorln(err)
		return
	}

	hostId := clientName
	if clientName == "" {
		hostId = fmt.Sprintf("DESKTOP-%s", GetPsuedoRandString(7))
	}

	proc := process{
		size:     19032,
		pid:      procId,
		hostname: hostId,
		workDir:  workingDir,
		isSystem: system,
		username: session.GetAuthUsername(), // Need to include domain name if authed as domain user
		password: password,
	}
	if altUser != "" && altPass != "" {
		proc.username = altUser
		proc.password = altPass
	}

	cmdParts := strings.Split(command, " ")
	proc.procPath = cmdParts[0]
	if len(cmdParts) > 1 {
		proc.procArgs = strings.Join(cmdParts[1:], " ")
	}

	if !skipCleanup {
		defer doCleanup(serviceName, pipeName)
	}

	// Check if service is already running
	createOpts := smb.NewCreateReqOpts()
	createOpts.DesiredAccess |= smb.FAccMaskFileWriteData | smb.FAccMaskFileWriteEA | smb.FAccMaskFileAppendData | smb.FAccMaskFileWriteAttributes
	createOpts.ShareAccess |= smb.FileShareDelete
	createOpts.CreateOpts |= smb.FileSynchronousIONonAlert

	f2, err := session.OpenFileExt(share, pipeName, createOpts)
	if err != nil {
		if err != smb.StatusMap[smb.StatusObjectNameNotFound] {
			log.Errorln(err)
			return
		}
		// Seems the service is not running with that pipe name

		log.Infoln("Service is not running with specified pipename")
		//TODO Choose version to upload?

		// Transfer file if it does not already exist
		err = uploadServiceBinary(pipeName)
		if err != nil {
			log.Errorln(err)
			return
		}

		// Check that file was written correctly and exists at location?

		err = installService(bind, serviceName, displayName, fmt.Sprintf("C:\\Windows\\%s.exe", pipeName))
		if err != nil {
			log.Errorln(err)
			return
		}

		f2, err = session.OpenFileExt(share, pipeName, createOpts)
		if err != nil {
			log.Errorln(err)
			return
		}
		defer f2.CloseFile()
		log.Infoln("Service is now running and handle to pipe is opened")

	}

	//TODO Send version we decided to try?
	// Might be trouble here if we send 4 bytes when 16 bytes are expected for version 2.2
	// same if we only read 4 bytes back when 16 bytes are transmitted. Perhaps always send and read 16 bytes?
	// Send version 2.1

	ver, err := determineVersion(f2)
	if err != nil {
		log.Errorln(err)
		return
	}

	// Send version 2.2
	//buf := make([]byte, 16)
	//buf[0] = 0xc8

	//time.Sleep(time.Second * 10)
	//ioCtlReq, err := f2.NewIoCTLReq(smb.FsctlPipeTransceive, buf)
	//if err != nil {
	//	return
	//}
	////ioCtlReq.MaxOutputResponse = 4
	//ioCtlReq.MaxOutputResponse = 16

	//// Send SMB IoCTL Request
	//ioCtlRes, err := f2.WriteIoCtlReq(ioCtlReq)
	//if err != nil {
	//	log.Errorln(err)
	//	return
	//}
	//TODO Check that version matches the one we sent
	switch ver {
	case PSEXESVC_VER_21:
		// Need to close the file and reopen negotiation
		f2.CloseFile()
		f2, err = session.OpenFileExt(share, pipeName, createOpts)
		if err != nil {
			log.Errorln(err)
			return
		}
		buf := make([]byte, 4)
		buf[0] = PSEXESVC_VER_21
		ioCtlReq, err := f2.NewIoCTLReq(smb.FsctlPipeTransceive, buf)
		if err != nil {
			log.Errorln(err)
			return
		}
		ioCtlReq.MaxOutputResponse = 16
		// Send SMB IoCTL Request
		_, err = f2.WriteIoCtlReq(ioCtlReq)
		if err != nil {
			log.Errorln(err)
			return
		}
	case PSEXESVC_VER_22:
		// The version we sent, so do nothing
		encrypted = true
	default:
		log.Errorln("Unsupported version %d\n", ver)
		return
	}

	if encrypted {
		// Send proc buffer encrypted
		ciphertext, err := enc.encrypt(proc.Marshal())
		if err != nil {
			log.Errorln(err)
			return
		}
		// Send size of command
		binary.LittleEndian.PutUint32(encSizeBuf, uint32(len(ciphertext)))
		n, err := f2.WriteFile(encSizeBuf, 0)
		if err != nil {
			log.Errorln("Failed to send size of command")
			log.Errorln(err)
			return
		}
		if n != 4 {
			log.Errorln("Failed to send size of encrypted PROC")
			return
		}

		log.Debugln("Trying to send encrypted proc create information")
		n, err = f2.WriteFile(ciphertext, 0)
		if err != nil {
			log.Errorln(err)
			return
		}
		if n != len(ciphertext) {
			log.Errorln("Did not write entire encrypted proc buffer")
			return
		}
		log.Debugln("Sent encrypted proc create information")
	} else {
		n, err := f2.WriteFile(proc.Marshal(), 0)
		if err != nil {
			log.Errorln(err)
			return
		}
		if n != int(proc.size) {
			log.Errorln("Did not write entire proc buffer")
			return
		}
	}

	pipeCreateOpts := smb.NewCreateReqOpts()
	pipeCreateOpts.DesiredAccess = smb.FAccMaskFileWriteData | smb.FAccMaskFileWriteEA | smb.FAccMaskFileAppendData | smb.FAccMaskFileWriteAttributes | smb.FAccMaskFileReadAttributes | smb.FAccMaskSynchronize | smb.FAccMaskReadControl
	pipeCreateOpts.ShareAccess |= smb.FileShareDelete
	pipeCreateOpts.CreateOpts |= smb.FileSynchronousIONonAlert | smb.FileNonDirectoryFile

	log.Debugln("Trying to create stdin pipe")
	pipeStdinReq := PipeWaitReq{
		timeoutSpec: false,
		timeout:     0x8000000000000000,
		name:        fmt.Sprintf("%s-%s-%d-stdin", pipeName, proc.hostname, proc.pid),
	}
	ioCtlReq, err := f2.NewIoCTLReq(smb.FsctlPipeWait, pipeStdinReq.Marshal())
	if err != nil {
		log.Errorln(err)
		return
	}
	ioCtlReq.FileId = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	ioCtlReq.MaxOutputResponse = 0
	ioCtlRes, err := f2.WriteIoCtlReq(ioCtlReq)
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
	pipeCreateOpts.DesiredAccess = smb.FAccMaskFileReadData | smb.FAccMaskFileReadEA | smb.FAccMaskFileReadAttributes | smb.FAccMaskSynchronize | smb.FAccMaskReadControl

	log.Debugln("Trying to create stdout pipe")
	pipeStdoutReq := PipeWaitReq{
		timeoutSpec: false,
		timeout:     0x8000000000000000,
		name:        fmt.Sprintf("%s-%s-%d-stdout", pipeName, proc.hostname, proc.pid),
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

	log.Debugln("Trying to create stderr pipe")
	pipeStderrReq := PipeWaitReq{
		timeoutSpec: false,
		timeout:     0x8000000000000000,
		name:        fmt.Sprintf("%s-%s-%d-stderr", pipeName, proc.hostname, proc.pid),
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
	log.Debugln("Created stderr pipe!")

	//7. Continuously read from stdout-pipe until pipe disconnect error.
	//readBuf := make([]byte, 65536)
	stdoutStream := &stream{
		closeChan: make(chan struct{}),
	}
	stderrStream := &stream{
		closeChan: make(chan struct{}),
	}
	if encrypted {
		go stdoutStream.copyReplaceEncrypted(os.Stdout, fStdout)
		go stderrStream.copyReplaceEncrypted(os.Stderr, fStderr)
		go copyStdinEncrypted(fStdin, os.Stdin)
	} else {
		go stdoutStream.copyReplace(os.Stdout, fStdout)
		go stderrStream.copyReplace(os.Stderr, fStderr)
		go copyStdin(fStdin, os.Stdin)
	}
	select {
	case <-quitChan:
	case <-stdoutStream.closeChan:
		// Wait for both streams to finish
		<-stderrStream.closeChan
	case <-stderrStream.closeChan:
		// Wait for both streams to finish
		<-stdoutStream.closeChan
	}
	log.Debugln("Closing all pipes")
	//8. Close all pipes
	fStdin.CloseFile()
	fStdout.CloseFile()
	fStderr.CloseFile()
	//9. Read 19032 bytes from PSEXESVC pipe
	if encrypted {
		data, err := readMultiStep(f2)
		if err != nil {
			log.Errorln(err)
			return
		}
		if len(data) > 0 {
			_, err := enc.decrypt(data)
			if err != nil {
				log.Errorln(err)
				return
			}
			//fmt.Printf("Extra data sent at the end:\n%s", plaintext)
		}
		if len(data) > 0 {
			data, err = readMultiStep(f2)
			if err != nil {
				log.Errorln(err)
				return
			}
			_, err := enc.decrypt(data)
			if err != nil {
				log.Errorln(err)
				return
			}
			//var res process
			//res.Unmarshal(plaintext, uint32(len(hostId)))
			//fmt.Printf("Process: %+v\n", res)
			//fmt.Printf("Extra data sent at the end:\n%x\n", plaintext)
		}
	} else {
		readBuf := make([]byte, 19032)
		f2.ReadFile(readBuf, 0)
	}
	//10. Close PSEXESVC pipe
	f2.CloseFile()
}
