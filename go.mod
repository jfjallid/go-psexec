module github.com/jfjallid/go-psexec

go 1.19

require (
	github.com/jfjallid/go-smb v0.1.1
	github.com/jfjallid/golog v0.3.1
	golang.org/x/text v0.7.0
)

require golang.org/x/crypto v0.6.0 // indirect
replace github.com/jfjallid/go-smb => ../go-smb
