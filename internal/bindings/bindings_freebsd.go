//go:build freebsd && cgo

package libjail_bindings

/*
#cgo LDFLAGS: -ljail

#include <sys/param.h>
#include <sys/jail.h>
#include <jail.h>
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"
)

type JailsInfoT struct {
	jid int,
	name string,
	ipv4 string,
	ipv6 string
}

// mu защищает глобальный буфер C.jail_errmsg при одновременных вызовах из горутин.
var mu sync.Mutex

// GetID вызывает jail_getid(3) и возвращает jid по имени джейла (или строковому jid).
func GetID(name string) (int, error) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	mu.Lock()
	defer mu.Unlock()

	jid, err := C.jail_getid(cName)
	if jid == -1 {
		return -1, lastError("jail_getid", err)
	}
	return int(jid), nil
}

// GetName вызывает jail_getname(3) и возвращает имя джейла по числовому jid.
func GetName(jid int) (string, error) {
	mu.Lock()
	defer mu.Unlock()

	cName, err := C.jail_getname(C.int(jid))
	if cName == nil {
		return "", lastError("jail_getname", err)
	}
	defer C.free(unsafe.Pointer(cName))

	return C.GoString(cName), nil
}

func lastError(fn string, errno error) error {
	if msg := C.GoString(&C.jail_errmsg[0]); msg != "" {
		return fmt.Errorf("%s: %s (%w)", fn, msg, errno)
	}
	return fmt.Errorf("%s: %w", fn, errno)
}

func JailLs() ([]JailsInfoT, OperationErrorT, error){
	const OP = "JailLs"
	var (
		err error
		rc int
		errno int
		infoItems *C.struct_JailInfoT
		infoCount C.size_t
		jailParamStatuses *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		goParamStatus *ParamStatusT
		goParamStatuses []*ParamStatusT
		operationError *OperationErrorT
	)
	mu.Lock()
	defer mu.Unlock()

	rc, errno = C.jail_ls(
		&infoItems,
		&infoCount,
		&jailParamStatuses,
		&jailParamStatusCount
	)

	defer C.jail_ls_free(infoItems, infoCount)
	defer C.jjail_param_statuses_free(jailParamStatuses, jailParamStatusCount)

	if rc == -1 {
		//TODO: Закончить обработку ошибок.
	}
}