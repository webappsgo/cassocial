//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	appPaths "github.com/webappsgo/cassocial/src/path"
	"golang.org/x/sys/windows"
)

const (
	windowsFileAddSubdirectory = 0x00000004
	windowsFileAddFile         = windows.FILE_WRITE_DATA
	windowsFileDeleteChild     = 0x00000040
)

type windowsFileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

type windowsRenameInformation struct {
	ReplaceIfExists uint8
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

type windowsDispositionInformation struct {
	DeleteFile uint8
}

func openUpdateStageDirectory(dataDir string) (*os.File, error) {
	return openWindowsUpdateDirectory(dataDir, false)
}

func openUpdateStageDirectoryForWrite(dataDir string) (*os.File, error) {
	return openWindowsUpdateDirectory(dataDir, true)
}

func openUpdateMarkerDirectory(dataDir string, create bool) (*os.File, error) {
	return openWindowsUpdateDirectory(dataDir, create)
}

func openWindowsUpdateDirectory(dataDir string, create bool) (*os.File, error) {
	access := uint32(windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES)
	if create {
		access |= windowsFileAddSubdirectory
	}
	data, err := openWindowsDirectoryPath(dataDir, access)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	disposition := uint32(windows.FILE_OPEN)
	if create {
		disposition = windows.FILE_OPEN_IF
	}
	fd, err := windowsOpenRelative(data, "update", access|windowsFileAddFile|windowsFileDeleteChild,
		disposition, windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return nil, err
	}
	if err := validateWindowsHandle(fd, true); err != nil {
		_ = fd.Close()
		return nil, err
	}
	return fd, nil
}

func openWindowsDirectoryPath(path string, access uint32) (*os.File, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(pathPtr, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	if err := validateWindowsHandle(file, true); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func windowsOpenRelative(directory *os.File, name string, access, disposition, options uint32) (*os.File, error) {
	if !safeStagedName(name) {
		return nil, errors.New("update staging filename is invalid")
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: windows.Handle(directory.Fd()),
		ObjectName:    objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var ioStatus windows.IO_STATUS_BLOCK
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, access|windows.SYNCHRONIZE, attributes, &ioStatus, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition,
		options, 0, 0)
	if err != nil {
		return nil, normalizeWindowsFileError(err)
	}
	return os.NewFile(uintptr(handle), name), nil
}

func validateWindowsHandle(file *os.File, directory bool) error {
	var info windowsFileAttributeTagInfo
	if err := windows.GetFileInformationByHandleEx(windows.Handle(file.Fd()), windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("update path is a reparse point")
	}
	isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if isDirectory != directory {
		return errors.New("update path has an unexpected file type")
	}
	return nil
}

func normalizeWindowsFileError(err error) error {
	status, ok := err.(windows.NTStatus)
	if !ok {
		return err
	}
	switch status {
	case windows.STATUS_NO_SUCH_FILE, windows.STATUS_OBJECT_NAME_NOT_FOUND, windows.STATUS_OBJECT_PATH_NOT_FOUND:
		return os.ErrNotExist
	case windows.STATUS_OBJECT_NAME_COLLISION:
		return os.ErrExist
	default:
		return err
	}
}

func stagedFileInfoAt(directory *os.File, name string) (os.FileInfo, error) {
	file, err := windowsOpenRelative(directory, name, windows.FILE_READ_ATTRIBUTES|windows.FILE_READ_DATA,
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := validateWindowsHandle(file, false); err != nil {
		return nil, err
	}
	return file.Stat()
}

func readStagedFileAt(directory *os.File, name string) ([]byte, error) {
	return readRegularFileAt(directory, name, 4096)
}

func readRegularFileAt(directory *os.File, name string, limit int64) ([]byte, error) {
	file, err := windowsOpenRelative(directory, name, windows.FILE_READ_ATTRIBUTES|windows.FILE_READ_DATA,
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := validateWindowsHandle(file, false); err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("update marker is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("update marker exceeds the size limit")
	}
	return data, nil
}

func cleanupStagedUpdateAt(directory *os.File) {
	for _, name := range []string{appPaths.InternalName() + ".new", appPaths.InternalName() + ".sha256", appPaths.InternalName() + ".version"} {
		_ = removeStagedArtifactAt(directory, name)
	}
}

func unlinkStagedFileAt(directory *os.File, name string) error {
	file, err := windowsOpenRelative(directory, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := validateWindowsHandle(file, false); err != nil {
		return err
	}
	var ioStatus windows.IO_STATUS_BLOCK
	disposition := windowsDispositionInformation{DeleteFile: 1}
	return windows.NtSetInformationFile(windows.Handle(file.Fd()), &ioStatus, (*byte)(unsafe.Pointer(&disposition)),
		uint32(unsafe.Sizeof(disposition)), windows.FileDispositionInformation)
}

func removeStagedArtifactAt(directory *os.File, name string) error {
	file, err := windowsOpenRelative(directory, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return err
	}
	defer file.Close()
	var info windowsFileAttributeTagInfo
	if err := windows.GetFileInformationByHandleEx(windows.Handle(file.Fd()), windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return errors.New("staged update artifact is a directory")
	}
	var ioStatus windows.IO_STATUS_BLOCK
	disposition := windowsDispositionInformation{DeleteFile: 1}
	return windows.NtSetInformationFile(windows.Handle(file.Fd()), &ioStatus, (*byte)(unsafe.Pointer(&disposition)),
		uint32(unsafe.Sizeof(disposition)), windows.FileDispositionInformation)
}

func createStagedTempAt(directory *os.File, prefix string, _ uint32) (*os.File, string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, "", err
	}
	name := prefix + hex.EncodeToString(nonce[:])
	file, err := windowsOpenRelative(directory, name, windows.FILE_GENERIC_WRITE|windows.DELETE,
		windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	return file, name, err
}

func renameStagedFileAt(directory *os.File, oldName, newName string) error {
	return renameWindowsFileAt(directory, oldName, newName, true)
}

func renameWindowsFileAt(directory *os.File, oldName, newName string, replace bool) error {
	if !safeStagedName(oldName) || !safeStagedName(newName) {
		return errors.New("update staging filename is invalid")
	}
	file, err := windowsOpenRelative(directory, oldName, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_READ_DATA,
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := validateWindowsHandle(file, false); err != nil {
		return err
	}
	name, err := windows.UTF16FromString(newName)
	if err != nil {
		return err
	}
	name = name[:len(name)-1]
	bufferSize := int(unsafe.Offsetof(windowsRenameInformation{}.FileName)) + len(name)*2
	buffer := make([]byte, bufferSize)
	info := (*windowsRenameInformation)(unsafe.Pointer(&buffer[0]))
	if replace {
		info.ReplaceIfExists = 1
	}
	info.RootDirectory = windows.Handle(directory.Fd())
	info.FileNameLength = uint32(len(name) * 2)
	copy((*[windows.MAX_LONG_PATH]uint16)(unsafe.Pointer(&info.FileName[0]))[:len(name):len(name)], name)
	var ioStatus windows.IO_STATUS_BLOCK
	return windows.NtSetInformationFile(windows.Handle(file.Fd()), &ioStatus, &buffer[0], uint32(bufferSize), windows.FileRenameInformation)
}

func writeFailedStagedVersionAt(directory *os.File, version string) error {
	file, name, err := createStagedTempAt(directory, ".failed-version-", 0600)
	if err != nil {
		return err
	}
	_, writeErr := io.WriteString(file, version+"\n")
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = unlinkStagedFileAt(directory, name)
		return err
	}
	return renameStagedFileAt(directory, name, appPaths.InternalName()+".failed-version")
}

func readUpdateMarkerFile(path string, limit int64) ([]byte, error) {
	directory, name, err := openMarkerDirectoryFromPath(path, false)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	return readRegularFileAt(directory, name, limit)
}

func createUpdateMarkerFile(path string, content []byte) error {
	directory, name, err := openMarkerDirectoryFromPath(path, true)
	if err != nil {
		return err
	}
	defer directory.Close()
	file, err := windowsOpenRelative(directory, name, windows.FILE_GENERIC_WRITE|windows.DELETE,
		windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(content)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = unlinkStagedFileAt(directory, name)
		return err
	}
	return nil
}

func renameUpdateMarkerFile(source, destination string) error {
	directory, oldName, err := openMarkerDirectoryFromPath(source, false)
	if err != nil {
		return err
	}
	defer directory.Close()
	newDirectory, newName, err := markerPathName(destination)
	if err != nil || filepath.Clean(newDirectory) != filepath.Clean(filepath.Dir(source)) {
		return errors.New("update markers must be renamed within one directory")
	}
	return renameWindowsFileAt(directory, oldName, newName, false)
}

func removeUpdateMarkerFile(path string) error {
	directory, name, err := openMarkerDirectoryFromPath(path, false)
	if err != nil {
		return err
	}
	defer directory.Close()
	return unlinkStagedFileAt(directory, name)
}

func setUpdateMarkerOwner(path, account string) error {
	directory, name, err := openMarkerDirectoryFromPath(path, false)
	if err != nil {
		return err
	}
	defer directory.Close()
	owner, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return fmt.Errorf("resolve update marker owner: %w", err)
	}
	file, err := windowsOpenRelative(directory, name, windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := validateWindowsHandle(file, false); err != nil {
		return err
	}
	return windows.SetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
}

func openMarkerDirectoryFromPath(path string, create bool) (*os.File, string, error) {
	directory, name, err := markerPathName(path)
	if err != nil {
		return nil, "", err
	}
	if filepath.Base(directory) != "update" {
		return nil, "", errors.New("update marker is outside the update directory")
	}
	handle, err := openUpdateMarkerDirectory(filepath.Dir(directory), create)
	return handle, name, err
}

func markerPathName(path string) (string, string, error) {
	name := filepath.Base(path)
	if !safeStagedName(name) {
		return "", "", errors.New("update marker filename is invalid")
	}
	return filepath.Dir(path), name, nil
}

func setManualStagedUpdateOwnerAt(*os.File, ...*os.File) error {
	return errors.New("manual Windows updates use the Service Control Manager transaction")
}
