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
	"fmt"
	"time"

	"github.com/jfjallid/go-smb/dcerpc/msscmr"
	"github.com/jfjallid/go-smb/smb"
)

func doCleanup(serviceName, exePath, shareName, binaryRelPath string) (err error) {
	err = uninstallService(rpccon, serviceName)
	if err != nil {
		if err == msscmr.ServiceResponseCodeMap[msscmr.ErrorServiceDoesNotExist] {
			err = nil
		} else {
			log.Errorln(err)
		}
	}
	err = session.DeleteFile(shareName, fmt.Sprintf("%s%s.exe", binaryRelPath, exePath))
	if err != nil {
		if err == smb.StatusMap[smb.StatusObjectNameNotFound] {
			err = nil
		} else {
			log.Errorln(err)
		}
	}
	return
}

func installService(rpccon *msscmr.RPCCon, serviceName, displayName string, exePath string) (serviceRunning, serviceExists bool, err error) {
	create := false
	status, err := rpccon.GetServiceStatus(serviceName)
	if err != nil {
		if err == msscmr.ServiceResponseCodeMap[msscmr.ErrorServiceDoesNotExist] {
			create = true
		} else {
			log.Errorln(err)
			return
		}
	} else {
		serviceExists = true
		if status == msscmr.ServiceRunning {
			serviceRunning = true
			return
		}
		var config msscmr.ServiceConfig
		config, err = rpccon.GetServiceConfig(serviceName)
		if err != nil {
			log.Errorln(err)
			return
		}
		if config.StartType == msscmr.StartTypeStatusMap[msscmr.ServiceDisabled] {
			err = rpccon.ChangeServiceConfig(serviceName, msscmr.ServiceNoChange, msscmr.ServiceDemandStart, msscmr.ServiceNoChange, "", "", "", "", "", "", 0)
			if err != nil {
				log.Errorln(err)
				return
			}
		}
	}
	if create {
		err = rpccon.CreateService(serviceName, msscmr.ServiceWin32OwnProcess, msscmr.ServiceDemandStart, msscmr.ServiceErrorIgnore, exePath, "LocalSystem", "", displayName, true)
		if err != nil {
			log.Errorln(err)
			return
		}
		log.Infoln("Service created and started")
	} else {
		err = rpccon.StartService(serviceName, nil)
		if err != nil {
			log.Errorln(err)
			return
		}
	}

	log.Noticeln("Waiting for service to start")
	time.Sleep(time.Second * 2)

	return
}

func uninstallService(rpccon *msscmr.RPCCon, serviceName string) error {
	return rpccon.DeleteService(serviceName)
}

func uploadServiceBinary(name, shareName, binaryRelPath string, version uint32) (alreadyPresent bool, detectedVersion uint32, err error) {
	createOpts := smb.NewCreateReqOpts()
	createOpts.ShareAccess = smb.FileShareRead
	createOpts.CreateDisp = smb.FileOpenIf
	filename := fmt.Sprintf("%s%s.exe", binaryRelPath, name)

	f, err := session.OpenFileExt(shareName, filename, createOpts)
	if err != nil {
		log.Errorln(err)
		return
	}
	if f.CreateAction == smb.FileOpened {
		alreadyPresent = true
		var found bool
		detectedVersion, found = sizeVersionMap[uint32(f.EndOfFile)]
		if !found {
			log.Noticef("Unknown file size of PsExec service binary: %d bytes\n", f.EndOfFile)
			detectedVersion = 0xFFFFFFFF
		}

		log.Infof("Detected version from file size to be: %s\n", versionStringMap[detectedVersion])
		f.CloseFile()
		return
	}

	f.CloseFile()
	// Reopen file with write permission
	switch version {
	//case Version_2_20:
	//	err = session.PutFile(shareName, filename, 0, bytes.NewReader(psexecbytes2_20).Read)
	//	detectedVersion = Version_2_20
	//case Version_2_0:
	//	err = session.PutFile(shareName, filename, 0, bytes.NewReader(psexecbytes2_0).Read)
	//	detectedVersion = Version_2_0
	default:
		err = session.PutFile(shareName, filename, 0, bytes.NewReader(psexecbytes2_43).Read)
		detectedVersion = Version_2_43
	}
	if err != nil {
		log.Errorln(err)
	}
	return
}

// detectBinaryVersion opens the service binary on the share and returns the
// version inferred from its file size, or 0xFFFFFFFF if unknown/not found.
func detectBinaryVersion(shareName, binaryRelPath, name string) uint32 {
	createOpts := smb.NewCreateReqOpts()
	createOpts.ShareAccess = smb.FileShareRead
	createOpts.CreateDisp = smb.FileOpen
	filename := fmt.Sprintf("%s%s.exe", binaryRelPath, name)
	f, err := session.OpenFileExt(shareName, filename, createOpts)
	if err != nil {
		return 0
	}
	defer f.CloseFile()
	ver, found := sizeVersionMap[uint32(f.EndOfFile)]
	if !found {
		log.Noticef("Unknown file size of PsExec service binary: %d bytes\n", f.EndOfFile)
		ver = 0xFFFFFFFF
	}
	log.Infof("Detected version from file size to be: %s\n", versionStringMap[ver])
	return ver
}
