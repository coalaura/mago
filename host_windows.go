package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func checkHost() error {
	get := windows.NewLazySystemDLL("WinHvPlatform.dll").NewProc("WHvGetCapability")

	err := get.Find()
	if err != nil {
		return err
	}

	var (
		present uint32
		written uint32
	)

	result, _, _ := get.Call(0, uintptr(unsafe.Pointer(&present)), 4, uintptr(unsafe.Pointer(&written)))
	if result != 0 || written != 4 || present == 0 {
		return errors.New("enable Windows Hypervisor Platform and hardware virtualization, then restart Windows")
	}

	return nil
}

func secureDir(path string) error {
	err := os.MkdirAll(path, 0700)
	if err != nil {
		return err
	}

	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Win32FileAttributeData).FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("expected a local private directory")
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}

	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}

	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}

	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func protect(data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty secret")
	}

	input := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}

	var (
		output windows.DataBlob
		err    error
	)

	if encrypt {
		err = windows.CryptProtectData(&input, nil, nil, 0, nil, 1, &output)
	} else {
		err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, 1, &output)
	}

	if err != nil {
		return nil, err
	}

	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))

	raw := unsafe.Slice(output.Data, output.Size)
	defer clear(raw)

	return bytes.Clone(raw), nil
}

func lock(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}

	err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err != nil {
		file.Close()

		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errBusy
		}

		return nil, err
	}

	return file, nil
}

func markSparse(file *os.File) error {
	var size uint32

	return windows.DeviceIoControl(windows.Handle(file.Fd()), 0x900c4, nil, 0, nil, 0, &size, nil)
}

func pinImage(path string, temporary bool) (*os.File, string, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, "", err
	}

	var access uint32

	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)

	if temporary {
		access = windows.GENERIC_READ
		share = windows.FILE_SHARE_READ
	}

	handle, err := windows.CreateFile(ptr, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, "", err
	}

	var info windows.ByHandleFileInformation

	err = windows.GetFileInformationByHandle(handle, &info)
	if err != nil || info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_SPARSE_FILE == 0 {
		windows.CloseHandle(handle)

		return nil, "", errors.New("expected an unlinked, sparse VM image without reparse points")
	}

	token := fmt.Sprintf("ovm-tahoe-v1 %08x:%08x%08x:%08x%08x\n", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, info.CreationTime.HighDateTime, info.CreationTime.LowDateTime)
	return os.NewFile(uintptr(handle), path), digest([]byte(token)), nil
}

func prepareChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}

func bindChild(cmd *exec.Cmd) (func(), error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION

	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err != nil {
		windows.CloseHandle(job)

		return nil, err
	}

	handle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		defer windows.CloseHandle(handle)

		err = windows.AssignProcessToJobObject(job, handle)
	}

	if err != nil {
		windows.CloseHandle(job)

		return nil, err
	}

	return func() {
		windows.CloseHandle(job)
	}, nil
}
