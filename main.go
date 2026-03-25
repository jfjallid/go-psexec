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
	"context"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/signal"
	rundebug "runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/proxy"
	"golang.org/x/term"

	"github.com/jfjallid/go-smb/dcerpc"
	"github.com/jfjallid/go-smb/dcerpc/msscmr"
	"github.com/jfjallid/go-smb/dcerpc/smbtransport"
	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/spnego"
	"github.com/jfjallid/golog"
)

// Either use the "embed" package or use a hex string such as in
// servicebinaries.go to add support for more or different versions of PsExec
//var psexecbytes2_0 []byte

var psexecbytes2_43 []byte

var log = golog.Get("")

const (
	LogonFailure        uint32 = 0x052E
	LogonNotGranted     uint32 = 0x0564
	LogonTypeNotGranted uint32 = 0x0569
)

var LogonStatusMap = map[uint32]error{
	LogonFailure:        fmt.Errorf("Logon failure with specified credentials"),
	LogonNotGranted:     fmt.Errorf("Logon not granted"),
	LogonTypeNotGranted: fmt.Errorf("Interactive logon type not granted to user"),
}

// Tool specific version numbers to keep track of things
const (
	Version_2_0 uint32 = iota
	Version_2_11
	Version_2_20
	Version_2_30
	Version_2_32
	Version_2_33
	Version_2_34
	Version_2_40
	Version_2_43
)

var versionStringMap = map[uint32]string{
	Version_2_0:  "2.0",
	Version_2_11: "2.11",
	Version_2_20: "2.20", //?
	Version_2_30: "2.30",
	Version_2_32: "2.32",
	Version_2_33: "2.33",
	Version_2_34: "2.34",
	Version_2_40: "2.40",
	Version_2_43: "2.43",
	0xFFFFFFFF:   "unknown",
}
var versionStringNumMap = map[string]uint32{
	"2.0":  Version_2_0,
	"2.11": Version_2_11,
	"2.20": Version_2_20,
	"2.30": Version_2_30,
	"2.32": Version_2_32,
	"2.33": Version_2_33,
	"2.34": Version_2_34,
	"2.40": Version_2_40,
	"2.43": Version_2_43,
	"auto": 0xFFFFFFFF,
}

// File size to version for PsExec service binaries
var sizeVersionMap = map[uint32]uint32{
	185160: Version_2_0,
	189792: Version_2_11,
	162464: Version_2_20,
	494976: Version_2_30,
	494992: Version_2_32,
	495992: Version_2_33,
	496016: Version_2_34,
	222632: Version_2_40,
	242064: Version_2_43,
}

// Version bytes transmitted in protocol handshake
var versionByteMap = map[uint32]byte{
	Version_2_0:  0xbe,
	Version_2_11: 0xc8,
	Version_2_20: 0xc8,
	Version_2_30: 0xc8,
	Version_2_32: 0xc8,
	Version_2_33: 0xc8,
	Version_2_34: 0xc8,
	Version_2_40: 0xd2,
	Version_2_43: 0xd3,
}

const (
	MaxChunkSize = 0xFFFF
	Salt         = "Sysinternals Rocks"
)

var (
	lastCtrlC int64 = 0
	quitChan  chan struct{}
	session   *smb.Connection
	rpccon    *msscmr.RPCCon
	enc       *encryptor
	release   string = "1.0.0"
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

func signalHandler(input chan os.Signal) {
	for sig := range input {
		log.Debugf("signalHandler received %s\n", sig.String())
		if (sig == syscall.SIGINT) || (sig == syscall.SIGTERM) {
			currTime := time.Now().Unix()
			delta := currTime - lastCtrlC
			if delta > 1 {
				fmt.Printf("\nCtrl-C received, press again within 1 second to exit.\n")
				lastCtrlC = currTime
			} else {
				close(quitChan)
			}
		}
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
          --null                Attempt null session authentication
      -k, --kerberos            Use Kerberos authentication. (KRB5CCNAME will be checked on Linux)
          --dc-ip               Optionally specify ip of KDC when using Kerberos authentication
          --target-ip           Optionally specify ip of target when using Kerberos authentication
          --aes-key             Use a hex encoded AES128/256 key for Kerberos authentication
      -c, --command             Executable to run (default cmd.exe)
          --args                Arguments to pass to the executable
      -s, --system              Run command as NT AUTHORITY\\SYSTEM
      -w, --workdir             Working directory for remote process (default c:\Windows)
          --alt-user            Username for spawning process with LogonUserW instead of CreateProcessAsUserW.
                                Requires correct logon rights.
          --alt-pass            Password for spawning process with LogonUserW
          --no-interactive      Run command detached and don't wait for it to finish
          --desktop             Spawn command window on remote console instead of locally. When used
                                with --alt-user, LOGON_INTERACTIVE, otherwise LOGON_SERVICE
          --num <n>             Specify which desktop to spawn window on (default Console 0xFFFFFFFF)
      -l, --restricted          Spawn process with a restriced token, low integrity process
      -e, --elevated            Spawn process with an elevated token, high integrity process
          --no-profile          Do not load user profile. Only relevant when using --alt-user
      -a, --affinity            Specify comma separated list of CPUs where the program can run (default all CPUs)
          --priority            Specify process priority: background,low,belownormal,normal,abovenormal,high,realtime (default normal)
          --service             Name of service to create (default PSEXESVC)
          --display             Display name of service to create (default same as --service name)
          --pipe                Name of pipe to create (also name of binary created in --service-dir and --share) (default PSEXESVC)
          --client-name         Client computer name to send (default random name)
          --share               SMB share to upload service binary to (default ADMIN$)
          --share-root          Absolute path the share maps to on the remote system (default C:\Windows\)
          --service-dir         Directory relative to share root for service binary (default "", i.e., share root)
          --svc-version <ver>   PsExecSvc protocol version: auto, 2.43 (default auto)
          --force-pubkey        Use RSA pubkey exchange for v2.43 instead of session-key derived AES
          --clean               Only perform cleanup of service and service binary
          --noclean             Skip cleanup e.g., service will be left running
          --relay               Start an SMB listener that will relay incoming
                                NTLM authentications to the remote server and
                                use that connection. NOTE that this forces SMB 2.1
                                without encryption.
          --relay-port <port>   Listening port for relay (default 445)
          --socks-host <target> Establish connection via a SOCKS5 proxy server
          --socks-port <port>   SOCKS5 proxy port (default 1080)
      -t, --timeout <duration>  Dial timeout specified in 5s, 1m, 10m format (default 5s)
          --dns-host <ip:port>  Override system's default DNS resolver
          --dns-tcp             Force DNS lookups over TCP. Default true when using --socks-host
          --noenc               Disable smb encryption
          --smb2                Force smb 2.1
          --verbose             Enable verbose logging
          --debug               Enable debug logging
      -v, --version             Show version
`

func main() {
	var host, username, password, hash, domain, socksIP, targetIP, dcIP, aesKey, serviceName, displayName, pipeName, clientName, command, commandArgs, workingDir, altUser, altPass, affinity, priority, shareName, shareRoot, serviceDir, dnsHost, svcVersionStr string
	var port, socksPort, relayPort int
	var debug, noEnc, forceSMB2, localUser, nullSession, version, verbose, relay, noPass, kerberos, cleanup, system, skipCleanup, nonInteractive, useDesktop, restrictedToken, elevatedToken, noProfile, dnsTCP, forcePubkey bool
	var svcVersion uint32
	var dialTimeout time.Duration
	var desktopNum uint64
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
	flag.StringVar(&shareName, "share", "ADMIN$", "")
	flag.StringVar(&shareRoot, "share-root", `C:\Windows\`, "")
	flag.StringVar(&serviceDir, "service-dir", "", "")
	flag.StringVar(&command, "c", "cmd.exe", "")
	flag.StringVar(&command, "command", "cmd.exe", "")
	flag.StringVar(&commandArgs, "args", "", "")
	flag.BoolVar(&cleanup, "clean", false, "")
	flag.BoolVar(&system, "system", false, "")
	flag.BoolVar(&system, "s", false, "")
	flag.BoolVar(&nonInteractive, "no-interactive", false, "")
	flag.BoolVar(&useDesktop, "desktop", false, "")
	flag.Uint64Var(&desktopNum, "num", 0xFFFFFFFF, "")
	flag.BoolVar(&restrictedToken, "l", false, "")
	flag.BoolVar(&restrictedToken, "restricted", false, "")
	flag.BoolVar(&elevatedToken, "elevated", false, "")
	flag.BoolVar(&elevatedToken, "e", false, "")
	flag.BoolVar(&noProfile, "no-profile", false, "")
	flag.StringVar(&workingDir, "w", "", "")
	flag.StringVar(&workingDir, "workdir", "", "")
	flag.BoolVar(&skipCleanup, "noclean", false, "")
	flag.StringVar(&svcVersionStr, "svc-version", "auto", "")
	flag.BoolVar(&forcePubkey, "force-pubkey", false, "")
	flag.StringVar(&altUser, "alt-user", "", "")
	flag.StringVar(&altPass, "alt-pass", "", "")
	flag.StringVar(&clientName, "client-name", "", "")
	flag.StringVar(&displayName, "display", "", "")
	flag.BoolVar(&debug, "debug", false, "")
	flag.BoolVar(&noEnc, "noenc", false, "")
	flag.BoolVar(&forceSMB2, "smb2", false, "")
	flag.BoolVar(&localUser, "local", false, "")
	flag.DurationVar(&dialTimeout, "t", 5*time.Second, "")
	flag.DurationVar(&dialTimeout, "timeout", 5*time.Second, "")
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
	flag.StringVar(&affinity, "a", "", "")
	flag.StringVar(&affinity, "affinity", "", "")
	flag.StringVar(&priority, "priority", "", "")
	flag.StringVar(&dnsHost, "dns-host", "", "")
	flag.BoolVar(&dnsTCP, "dns-tcp", false, "")

	flag.Parse()

	// Validate --svc-version
	switch svcVersionStr {
	case "auto", "2.43": // Add to this list if you've added additional service binaries
	default:
		log.Errorf("Invalid --svc-version: %s. Valid values: auto, 2.43\n", svcVersion)
		return
	}
	svcVersion = versionStringNumMap[svcVersionStr]

	if svcVersion >= Version_2_30 {
		if isFlagSet("share") {
			log.Noticeln("Note that with PsExec 2.30 and above a key file will always be written to ADMIN$ regardless of where the service binary is placed")
		}
	}
	if isFlagSet("share") && !isFlagSet("share-root") {
		log.Errorln("--share requires --share-root to specify the absolute path the share maps to (e.g., --share C$ --share-root 'C:\\')")
		return
	}
	if !strings.HasSuffix(shareRoot, `\`) {
		shareRoot += `\`
	}
	if len(shareRoot) < 3 || shareRoot[1] != ':' || shareRoot[2] != '\\' {
		log.Errorf("--share-root %q must be an absolute path with a drive letter (e.g., C:\\Windows\\)\n", shareRoot)
		return
	}
	if serviceDir != "" && !strings.HasSuffix(serviceDir, `\`) {
		serviceDir += `\`
	}

	// binaryRelPath is the path within the share for file upload/cleanup
	binaryRelPath := serviceDir
	// serviceBinPath is the absolute path for SCM service registration
	serviceBinPath := fmt.Sprintf("%s%s%s.exe", shareRoot, serviceDir, pipeName)

	if debug {
		golog.Set("github.com/jfjallid/go-smb/smb", "smb", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/spnego", "spnego", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/gss", "gss", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc", "dcerpc", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc/msscmr", "msscmr", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc/msrrp", "msrrp", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/krb5ssp", "krb5ssp", golog.LevelDebug, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		log.SetFlags(golog.LstdFlags | golog.Lshortfile)
		log.SetLogLevel(golog.LevelDebug)
	} else if verbose {
		golog.Set("github.com/jfjallid/go-smb/smb", "smb", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/spnego", "spnego", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/gss", "gss", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc", "dcerpc", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc/msscmr", "msscmr", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc/msrrp", "msrrp", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/krb5ssp", "krb5ssp", golog.LevelInfo, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		log.SetLogLevel(golog.LevelInfo)
	} else {
		golog.Set("github.com/jfjallid/go-smb/smb", "smb", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/spnego", "spnego", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc", "dcerpc", golog.LevelNotice, golog.LstdFlags|golog.Lshortfile, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc/msscmr", "msscmr", golog.LevelNotice, golog.LstdFlags, golog.DefaultOutput, golog.DefaultErrOutput)
		golog.Set("github.com/jfjallid/go-smb/dcerpc/msrrp", "msrrp", golog.LevelNotice, golog.LstdFlags, golog.DefaultOutput, golog.DefaultErrOutput)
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

	// Validate format
	if isFlagSet("dns-host") {
		parts := strings.Split(dnsHost, ":")
		if len(parts) < 2 {
			if dnsHost != "" {
				dnsHost += ":53"
				parts = append(parts, "53")
				log.Infof("No port number specified for --dns-host so assuming port 53")
			} else {
				fmt.Println("Invalid --dns-host")
				flag.Usage()
				return
			}
		}
		ip := net.ParseIP(parts[0])
		if ip == nil {
			fmt.Println("Invalid --dns-host. Not a valid ip host address")
			flag.Usage()
			return
		}
		p, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			fmt.Printf("Invalid --dns-host. Failed to parse port: %s\n", err)
			return
		}
		if p < 1 {
			fmt.Println("Invalid --dns-host port number")
			flag.Usage()
			return
		}
	}

	if useDesktop {
		if !nonInteractive {
			fmt.Println("Using non-interactive mode when --desktop is specified")
			nonInteractive = true
		}
	}
	if elevatedToken && restrictedToken {
		fmt.Println("Cannot specify both an elevated and restricted token")
		flag.Usage()
		return
	}
	if altUser != "" && system {
		fmt.Println("Cannot run as a specified user and as system. Choose one")
		flag.Usage()
		return
	}

	// Sanity check
	if affinity != "" {
		_, err = coreAffinityToString(affinity)
		if err != nil {
			log.Errorf("Failed to parse --affinity argument with error: %w", err)
		}
	}
	var processPriority procPriority
	if priority != "" {
		switch strings.ToLower(priority) {
		case "background":
			processPriority = background
		case "low":
			processPriority = low
		case "belownormal":
			processPriority = belowNormal
		case "normal":
			processPriority = normal
		case "abovenormal":
			processPriority = aboveNormal
		case "high":
			processPriority = high
		case "realtime":
			processPriority = realtime
		default:
			log.Errorf("Unknown priority value %q, using normal", priority)
			processPriority = normal
		}
	}

	if altUser != "" {
		if altPass == "" && password != "" {
			altPass = password
		} else if altPass == "" {
			fmt.Printf("Enter password for %s: ", altUser)
			passBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				log.Errorln(err)
				return
			}
			altPass = string(passBytes)
		}
	}

	// Determine which binary to upload based on --svc-version (if there are multiple available)
	var uploadVersion uint32
	switch svcVersion {
	case Version_2_43, 0xFFFFFFFF: // auto
		uploadVersion = Version_2_43
	default:
		log.Errorf("Missing service binary for --svc-version %s. Either choose another supported version to upload or use version auto\n", svcVersionStr)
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

	if dialTimeout < time.Second {
		log.Errorln("Valid value for the timeout is >= 1 seconds")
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
				if !isFlagSet("p") && !isFlagSet("pass") {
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

	if dnsHost != "" {
		protocol := "udp"
		if dnsTCP {
			protocol = "tcp"
		}
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{
					Timeout: dialTimeout,
				}
				return d.DialContext(ctx, protocol, dnsHost)
			},
		}
	}

	options := smb.Options{
		Host:              targetIP,
		Port:              port,
		DisableEncryption: noEnc,
		ForceSMB2:         forceSMB2,
	}

	options.DialTimeout = dialTimeout

	if kerberos {
		options.Initiator = &spnego.KRB5Initiator{
			User:        username,
			Password:    password,
			Domain:      domain,
			Hash:        hashBytes,
			AESKey:      aesKeyBytes,
			SPN:         "cifs/" + host,
			DialTimeout: dialTimeout,
			DCIP:        dcIP,
			DnsHost:     dnsHost,
			DnsTCP:      dnsTCP,
			Host:        host,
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

	// dialTimeout is already set on options above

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

	quitChan = make(chan struct{})

	if displayName == "" {
		displayName = serviceName
	}

	// Create ctrl-handling
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	go signalHandler(c)

	ipcShare := "IPC$"
	err = session.TreeConnect(ipcShare)
	if err != nil {
		log.Errorln(err)
		return
	}
	defer session.TreeDisconnect(ipcShare)

	svcctl, err := session.OpenFile(ipcShare, "svcctl")
	if err != nil {
		log.Errorln(err)
		return
	}
	defer svcctl.CloseFile()

	svcctlTransport, err := smbtransport.NewSMBTransport(svcctl)
	if err != nil {
		log.Errorln(err)
		return
	}

	bind, err := dcerpc.Bind(svcctlTransport, msscmr.MSRPCUuidSvcCtl, msscmr.MSRPCSvcCtlMajorVersion, msscmr.MSRPCSvcCtlMinorVersion, dcerpc.MSRPCUuidNdr)
	if err != nil {
		log.Errorln("Failed to bind to service")
		log.Errorln(err)
		return
	}
	rpccon = msscmr.NewRPCCon(bind)

	if cleanup {
		err = doCleanup(serviceName, pipeName, shareName, binaryRelPath)
		if err != nil {
			log.Noticef("Cleanup did not complete successfully: %v\n", err)
		} else {
			log.Noticeln("Done with the cleanup")
		}
		return
	}

	procId := uint32(rand.Intn(0xFFF0) + 15) // [15, 0xFFFF) interval

	hostId := clientName
	if clientName == "" {
		hostId = fmt.Sprintf("DESKTOP-%s", GetPseudoRandString(7))
	}

	weCreatedService := false
	weUploadedBinary := false
	if !skipCleanup {
		defer func() {
			if weCreatedService {
				if err := uninstallService(rpccon, serviceName); err != nil {
					if err != msscmr.ServiceResponseCodeMap[msscmr.ErrorServiceDoesNotExist] {
						log.Errorln(err)
					}
				}
			}
			if weUploadedBinary {
				if err := session.DeleteFile(shareName, fmt.Sprintf("%s%s.exe", binaryRelPath, pipeName)); err != nil {
					if err != smb.StatusMap[smb.StatusObjectNameNotFound] {
						log.Errorln(err)
					}
				}
			}
		}()
	}

	/*
		Case 1: no file, no service
		Case 2: unrecognized file version and no service
		Case 3: file but not service
		Case 4: file and disabled service
		Case 5: file and running service
	*/

	// Check if service binary exists and if so, determine version by file size
	// If not, upload our chosen binary
	fileExists, detectedVersion, err := uploadServiceBinary(pipeName, shareName, binaryRelPath, uploadVersion)
	if err != nil {
		log.Errorln(err)
		return
	}
	if !fileExists {
		// Case 1: no file, no service
		log.Infoln("Service binary uploaded")
		weUploadedBinary = true
	}
	var pipe *smb.File

	if detectedVersion != 0xFFFFFFFF { // We recognize the version of the service binary, or we uploaded it ourselves
		if (svcVersion != detectedVersion) && (svcVersion != 0xFFFFFFFF) {
			log.Errorf("Existing service binary is version %s but --svc-version %s was requested.\n", versionStringMap[detectedVersion], svcVersionStr)
			log.Errorf("Use --service and --pipe to specify a different service name, or --clean to remove the existing service.\n")
			return
		}
		// Check if service is already running
		createOpts := smb.NewCreateReqOpts()
		createOpts.DesiredAccess |= smb.FAccMaskFileWriteData | smb.FAccMaskFileWriteEA | smb.FAccMaskFileAppendData | smb.FAccMaskFileWriteAttributes
		createOpts.ShareAccess |= smb.FileShareDelete
		createOpts.CreateOpts |= smb.FileSynchronousIONonAlert

		pipe, err = session.OpenFileExt(ipcShare, pipeName, createOpts)
		if err != nil {
			if err != smb.StatusMap[smb.StatusObjectNameNotFound] {
				// Unexpected error
				log.Errorln(err)
				return
			}
			// Service is not running with that pipe name
			if !weUploadedBinary {
				log.Infoln("Service is not running with specified pipename but service binary already exists on system. Trying to reuse it.")
			}
			var serviceRunning, serviceExists bool
			serviceRunning, serviceExists, err = installService(rpccon, serviceName, displayName, serviceBinPath)
			if err != nil {
				log.Errorln(err)
				return
			}
			if serviceRunning {
				// Case 5: file and running service
				log.Infoln("Service is already running")
			} else if serviceExists {
				// Case 4: file and disabled service
				//NOTE we do not restore the service config
				log.Infoln("Service already exists. It was not running but is started now.")
			} else {
				// Case 3: file but not service
				weCreatedService = true
			}

			pipe, err = session.OpenFileExt(ipcShare, pipeName, createOpts)
			if err != nil {
				log.Errorln(err)
				return
			}
			defer pipe.CloseFile()
			log.Infoln("Service is now running and handle to pipe is opened")
		} else {
			defer pipe.CloseFile()
			log.Noticeln("Found existing PSEXESVC service running.")
		}
	} else {
		// Case 2: unrecognized file version
		// We do not recognize service binary so we stop here
		log.Errorln("We do not recognize the version of the existing service binary")
		log.Errorln("Use --service and --pipe to specify a different service name, or --clean to remove the existing service\n")
		return
	}

	// At this point we have an open handle to the pipe and we recognize the service version
	var keyfileResult keyfileResult
	if detectedVersion >= Version_2_30 {
		// Key file first
		keyfileResult, err = uploadKeyfile(hostId, detectedVersion)
		if err != nil {
			log.Errorln(err)
			return
		}
	}
	// Clean up key file on exit
	if keyfileResult.keyFileName != "" && !skipCleanup {
		defer session.DeleteFile("ADMIN$", keyfileResult.keyFileName)
	}
	// Next step is to handshake depending on version running
	if detectedVersion < Version_2_30 {
		// Simple handshake without keyfile
		err = handshakeVersionLegacy(pipe, detectedVersion, forcePubkey, hostId, ipcShare, pipeName, shareName)
		if err != nil {
			log.Errorln(err)
			return
		}

		// Handle encryption if required
		switch detectedVersion {
		case Version_2_11:
			if forcePubkey {
				err = handleV22(pipe)
			} else {
				err = handleV243(pipe)
			}
			if err != nil {
				return
			}
		case Version_2_20:
			if forcePubkey {
				err = handleV22(pipe)
			} else {
				err = handleV243(pipe)
			}
			if err != nil {
				return
			}
		default:
		}
	} else {
		err = handshakeVersion(pipe, &keyfileResult, detectedVersion, forcePubkey, hostId)
		if err != nil {
			log.Errorln(err)
			return
		}
	}

	log.Infof("PsExec service is running with version: %s\n", versionStringMap[detectedVersion])
	// Build and send process/command struct based on negotiated version
	switch detectedVersion {
	case Version_2_43:
		cmd := Command{
			structSize:      CommandSizeV2_43,
			localPid:        procId,
			processorGroup:  0xFFFF,
			srcHostname:     hostId,
			executable:      command,
			commandLine:     commandArgs,
			workingDir:      workingDir,
			flagDetached:    nonInteractive,
			flagSystem:      system,
			flagInteractive: useDesktop,
			logonUser:       !noProfile && !system,
			flagLimited:     restrictedToken,
			flagElevated:    elevatedToken,
			creationFlags:   priorityToCreationFlags(processPriority),
			desktopNum:      uint32(desktopNum),
		}
		if altUser != "" {
			cmd.hasCredentials = true
			cmd.username = altUser
			cmd.password = altPass
		}
		if affinity != "" {
			affinityBytes, _ := coreAffinityToString(affinity)
			cmd.affinityMask = uint32(affinityBytes[0]) | uint32(affinityBytes[1])<<8 | uint32(affinityBytes[2])<<16
		}

		cmdBuf, err := cmd.Marshal()
		if err != nil {
			log.Errorln(err)
			return
		}
		ciphertext, err := enc.encrypt(cmdBuf)
		if err != nil {
			log.Errorln(err)
			return
		}

		// Send size + chunked ciphertext
		encSizeBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(encSizeBuf, uint32(len(ciphertext)))
		_, err = pipe.WriteFile(encSizeBuf, 0)
		if err != nil {
			log.Errorln(err)
			return
		}
		err = writeChunked(pipe, ciphertext)
		if err != nil {
			log.Errorln(err)
			return
		}
		log.Infoln("Sent encrypted command")

		// Read acknowledgment
		data, err := readMultiStep(pipe)
		if err != nil {
			log.Errorln(err)
			return
		}
		if len(data) > 0 {
			plaintext, err := enc.decrypt(data)
			if err != nil {
				log.Errorln(err)
				return
			}
			response := le.Uint32(plaintext)
			if response != CommandSizeV2_43 {
				log.Noticef("Server acknowledged a command size of %d bytes but we sent %d\n", response, CommandSizeV2_43)
			}
		}

	case Version_2_0, Version_2_20, Version_2_11, Version_2_30, Version_2_32, Version_2_33, Version_2_34:
		proc := process{
			size:            19040,
			pid:             procId,
			hostname:        hostId,
			workDir:         workingDir,
			isSystem:        system,
			desktop:         useDesktop,
			desktopNum:      uint32(desktopNum),
			RestrictedToken: restrictedToken,
			ElevatedToken:   elevatedToken,
			nonInteractive:  nonInteractive,
			logonUser:       !noProfile && !system,
			coreAffinity:    affinity,
			priority:        processPriority,
		}
		if detectedVersion == Version_2_0 {
			proc.size = 19032
		}
		if altUser != "" {
			proc.username = altUser
			proc.password = altPass
		}
		proc.procPath = command
		proc.procArgs = commandArgs

		if enc != nil {
			ciphertext, err := enc.encrypt(proc.Marshal())
			if err != nil {
				log.Errorln(err)
				return
			}
			_, err = writeMultiStep(pipe, ciphertext)
			if err != nil {
				log.Errorln(err)
				return
			}
			log.Infoln("Sent encrypted process information")
		} else {
			n, err := pipe.WriteFile(proc.Marshal(), 0)
			if err != nil {
				log.Errorln(err)
				return
			}
			if n != int(proc.size) {
				log.Errorln("Did not write entire proc buffer")
				return
			}
		}
		if detectedVersion >= Version_2_20 {
			// Read acknowledgment
			data, err := readMultiStep(pipe)
			if err != nil {
				log.Errorln(err)
				return
			}
			if len(data) > 0 {
				// Server returns size of command struct
				//plaintext, err := enc.decrypt(data)
				//if err != nil {
				//	log.Errorln(err)
				//	return
				//}
				//response := le.Uint32(plaintext)
			}
		}
	default:
		log.Errorf("Unsupported version %s\n", versionStringMap[detectedVersion])
		return
	}

	// Open stdin/stdout/stderr pipes for interactive mode
	if !nonInteractive {
		pipeCreateOpts := smb.NewCreateReqOpts()
		pipeCreateOpts.DesiredAccess = smb.FAccMaskFileWriteData | smb.FAccMaskFileWriteEA | smb.FAccMaskFileAppendData | smb.FAccMaskFileWriteAttributes | smb.FAccMaskFileReadAttributes | smb.FAccMaskSynchronize | smb.FAccMaskReadControl
		pipeCreateOpts.ShareAccess |= smb.FileShareDelete
		pipeCreateOpts.CreateOpts |= smb.FileSynchronousIONonAlert | smb.FileNonDirectoryFile

		stdinPipeName := fmt.Sprintf("%s-%s-%d-stdin", pipeName, hostId, procId)
		log.Debugln("Trying to create stdin pipe")
		fStdin, err := waitAndOpenPipe(pipe, ipcShare, stdinPipeName, pipeCreateOpts)
		if err != nil {
			log.Errorln(err)
			return
		}
		defer fStdin.CloseFile()

		// Modify options for stdout and stderr pipes
		pipeCreateOpts.DesiredAccess = smb.FAccMaskFileReadData | smb.FAccMaskFileReadEA | smb.FAccMaskFileReadAttributes | smb.FAccMaskSynchronize | smb.FAccMaskReadControl

		stdoutPipeName := fmt.Sprintf("%s-%s-%d-stdout", pipeName, hostId, procId)
		log.Debugln("Trying to create stdout pipe")
		fStdout, err := waitAndOpenPipe(pipe, ipcShare, stdoutPipeName, pipeCreateOpts)
		if err != nil {
			log.Errorln(err)
			return
		}
		defer fStdout.CloseFile()

		stderrPipeName := fmt.Sprintf("%s-%s-%d-stderr", pipeName, hostId, procId)
		log.Debugln("Trying to create stderr pipe")
		fStderr, err := waitAndOpenPipe(pipe, ipcShare, stderrPipeName, pipeCreateOpts)
		if err != nil {
			log.Errorln(err)
			return
		}
		defer fStderr.CloseFile()

		stdoutStream := &stream{
			closeChan: make(chan struct{}),
		}
		stderrStream := &stream{
			closeChan: make(chan struct{}),
		}
		if enc != nil {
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
			<-stderrStream.closeChan
		case <-stderrStream.closeChan:
			<-stdoutStream.closeChan
		}
		log.Debugln("Closing all pipes")
		fStdin.CloseFile()
		fStdout.CloseFile()
		fStderr.CloseFile()
	}

	// Read final response from service
	var returnCode uint32
	var returnedPid uint32
	if enc != nil {
		data, err := readMultiStep(pipe)
		if err != nil {
			log.Errorln(err)
			return
		}
		if detectedVersion == Version_2_43 {
			if len(data) > 0 {
				plaintext, err := enc.decrypt(data)
				if err != nil {
					log.Errorln(err)
					return
				}
				procResponse := &Command{}
				err = procResponse.Unmarshal(plaintext)
				if err != nil {
					log.Errorln(err)
					return
				}
				log.Debugf("Server's final response: %+v\n", procResponse)
				// First we check if the login or process creation failed
				// Version 2.43 returns both error code from process creation and
				// an exit code from the spawned process
				errorCode := procResponse.errorCode
				if errorCode > 0 {
					status, found := LogonStatusMap[errorCode]
					if !found {
						err = fmt.Errorf("Received unknown return code from service binary: 0x%x\n", errorCode)
					} else {
						if (errorCode == LogonTypeNotGranted) && !useDesktop {
							err = fmt.Errorf("Service logon type not granted to user")
						} else {
							err = status
						}
					}
					log.Errorf("Process creation failed with error: %v", err)
				}
				// Now we check the returned exit code from our command
				returnCode = procResponse.status
				returnedPid = procResponse.returnedPid
				log.Debugf("Server returned command struct: %+v\n", procResponse)
			}
		} else {
			if len(data) > 0 {
				plaintext, err := enc.decrypt(data)
				if err != nil {
					log.Errorln(err)
					return
				}
				var res process
				err = res.Unmarshal(plaintext)
				if err != nil {
					log.Errorln(err)
					return
				}
				returnCode = res.returnCode
				returnedPid = res.returnedPid
				log.Debugf("Server returned command struct: %+v\n", res)
			}
		}
	} else {
		readBuf := make([]byte, 19032)
		_, err = pipe.ReadFile(readBuf, 0)
		if err != nil {
			log.Errorln(err)
			return
		}
		var res process
		err = res.Unmarshal(readBuf)
		if err != nil {
			log.Errorln(err)
			return
		}
		returnCode = res.returnCode
		returnedPid = res.returnedPid
		log.Debugf("Server returned command struct: %+v\n", res)
	}
	pipe.CloseFile()

	if (returnCode > 0) && (detectedVersion < Version_2_43) {
		// Version 2.0 and 2.20 both return a combined error and exit code
		// so we have to check against login errors again
		status, found := LogonStatusMap[returnCode]
		if !found {
			err = fmt.Errorf("Received unknown return code from service binary: 0x%x\n", returnCode)
		} else {
			if (returnCode == LogonTypeNotGranted) && !useDesktop {
				err = fmt.Errorf("Service logon type not granted to user")
			} else {
				err = status
			}
		}
		log.Errorln(err)
		return
	}
	if returnedPid > 0 {
		fmt.Printf("Process PID: %d\n", returnedPid)
	}
	log.Debugln("Command completed successfully")
}
