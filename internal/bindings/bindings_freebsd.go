//go:build freebsd && cgo

package libjail_bindings

/*
#cgo LDFLAGS: -ljail

#include <sys/param.h>
#include <sys/jail.h>
#include <jail.h>
#include <stdlib.h>
#include "jail_freebsd.h"
extern char jail_errmsg[JAIL_ERRMSGLEN];
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

type JailsInfoT struct {
	Jid  int
	Name string
	Ipv4 string
	Ipv6 string
}

// mu защищает глобальный буфер C.jail_errmsg при одновременных вызовах из горутин.
var mu sync.Mutex

// GetID вызывает jail_getid(3) и возвращает jid по имени джейла (или строковому jid).
func JailGetID(name string) (int, error) {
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
func JailGetName(jid int) (string, error) {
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

func JailLs() ([]JailsInfoT, OperationErrorT, error) {
	var (
		err                  error
		errno                error
		rc                   C.int
		infoItems            *C.struct_JailLsInfoT
		infoCount            C.size_t
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
		operationError       OperationErrorT
		jailInfoResult       []JailsInfoT
	)
	mu.Lock()
	defer mu.Unlock()

	rc, errno = C.jail_ls(&infoItems, &infoCount, &jailParamStatuses, &jailParamStatusCount)
	defer C.jail_ls_free(infoItems, infoCount)
	defer C.jail_param_statuses_free(jailParamStatuses, jailParamStatusCount)

	if rc == -1 {
		paramErrors = append(paramErrors, errno)
		for _, status := range unsafe.Slice(jailParamStatuses, int(jailParamStatusCount)) {
			// No message means this stage may simply not have been reached.
			if status.error[0] == 0 {
				continue
			}
			paramError, err = NewParamError(OPERATION_JAIL_LIST, &status)
			if err != nil {
				paramErrors = append(paramErrors, err)
			} else if paramError != nil {
				paramErrors = append(paramErrors, paramError)
			}
		}
		operationError = OperationErrorT{Operation: OPERATION_JAIL_LIST, Cause: errors.Join(paramErrors...)}
		return nil, operationError, &operationError
	}

	jailInfoResult = make([]JailsInfoT, 0, int(infoCount))
	for _, item := range unsafe.Slice(infoItems, int(infoCount)) {
		jailInfoResult = append(jailInfoResult, JailsInfoT{
			Jid:  int(item.jid),
			Name: C.GoString(item.name),
			Ipv4: C.GoString(item.ip4),
			Ipv6: C.GoString(item.ip6),
		})
	}
	return jailInfoResult, OperationErrorT{}, nil
}

type GoJailParam struct {
	Name  string
	Value string
	// NullValue sends NULL instead of Value (for boolean flags).
	NullValue bool
}

// JailCreate returns JID and an operation error.
// On success Cause is nil. On failure JID is -1.
// This implementation uses jail_create without descriptor support.
func JailCreate(jailParams []GoJailParam) (int, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		createdJailID        C.int = -1
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
		ptrMemory            unsafe.Pointer
		recordMemory         unsafe.Pointer
		records              []C.JailParamInputT
		pointers             []*C.JailParamInputT
	)

	if len(jailParams) == 0 {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: syscall.EINVAL}
	}
	for _, param := range jailParams {
		if param.Name == "" || param.Name == "desc" || strings.ContainsRune(param.Name, '\x00') ||
			(!param.NullValue && strings.ContainsRune(param.Value, '\x00')) {
			err = fmt.Errorf("invalid parameter %q: %w", param.Name, syscall.EINVAL)
			return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: err}
		}
	}

	// Keep the pointer array, records and strings in C memory.
	ptrMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(unsafe.Sizeof(uintptr(0))))
	if ptrMemory == nil {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: syscall.ENOMEM}
	}
	defer C.free(ptrMemory)
	recordMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(C.sizeof_JailParamInputT))
	if recordMemory == nil {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: syscall.ENOMEM}
	}
	defer C.free(recordMemory)

	records = unsafe.Slice((*C.JailParamInputT)(recordMemory), len(jailParams))
	pointers = unsafe.Slice((**C.JailParamInputT)(ptrMemory), len(jailParams))
	for i, param := range jailParams {
		records[i].key = C.CString(param.Name)
		defer C.free(unsafe.Pointer(records[i].key))
		if param.NullValue {
			records[i].value = nil
		} else {
			records[i].value = C.CString(param.Value)
			defer C.free(unsafe.Pointer(records[i].value))
		}
		pointers[i] = &records[i]
	}

	mu.Lock()
	defer mu.Unlock()
	rc, errno = C.jail_create(
		(**C.JailParamInputT)(ptrMemory),
		C.size_t(len(jailParams)),
		&createdJailID,
		&jailParamStatuses,
		&jailParamStatusCount,
	)
	defer C.jail_param_statuses_free(jailParamStatuses, jailParamStatusCount)

	if rc == -1 {
		paramErrors = append(paramErrors, errno)
		for _, status := range unsafe.Slice(jailParamStatuses, int(jailParamStatusCount)) {
			if status.error[0] == 0 {
				continue
			}
			paramError, err = NewParamError(OPERATION_JAIL_CREATE, &status)
			if err != nil {
				paramErrors = append(paramErrors, err)
			} else if paramError != nil {
				paramErrors = append(paramErrors, paramError)
			}
		}
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: errors.Join(paramErrors...)}
	}
	return int(createdJailID), OperationErrorT{}
}

// JailUpdate returns JID and an operation error.
// Input must contain a nonempty name or jid; the C layer validates the target.
// On success Cause is nil. On failure JID is -1.
// This implementation uses jail_update without descriptor support.
func JailUpdate(jailParams []GoJailParam) (int, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		updatedJailID        C.int = -1
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
		ptrMemory            unsafe.Pointer
		recordMemory         unsafe.Pointer
		records              []C.JailParamInputT
		pointers             []*C.JailParamInputT
	)

	if len(jailParams) == 0 {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_UPDATE, Cause: syscall.EINVAL}
	}
	for _, param := range jailParams {
		if param.Name == "" || param.Name == "desc" || strings.ContainsRune(param.Name, '\x00') ||
			(!param.NullValue && strings.ContainsRune(param.Value, '\x00')) {
			err = fmt.Errorf("invalid parameter %q: %w", param.Name, syscall.EINVAL)
			return -1, OperationErrorT{Operation: OPERATION_JAIL_UPDATE, Cause: err}
		}
	}

	// Keep the pointer array, records and strings in C memory.
	ptrMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(unsafe.Sizeof(uintptr(0))))
	if ptrMemory == nil {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_UPDATE, Cause: syscall.ENOMEM}
	}
	defer C.free(ptrMemory)
	recordMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(C.sizeof_JailParamInputT))
	if recordMemory == nil {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_UPDATE, Cause: syscall.ENOMEM}
	}
	defer C.free(recordMemory)

	records = unsafe.Slice((*C.JailParamInputT)(recordMemory), len(jailParams))
	pointers = unsafe.Slice((**C.JailParamInputT)(ptrMemory), len(jailParams))
	for i, param := range jailParams {
		records[i].key = C.CString(param.Name)
		defer C.free(unsafe.Pointer(records[i].key))
		if param.NullValue {
			records[i].value = nil
		} else {
			records[i].value = C.CString(param.Value)
			defer C.free(unsafe.Pointer(records[i].value))
		}
		pointers[i] = &records[i]
	}

	mu.Lock()
	defer mu.Unlock()
	rc, errno = C.jail_update(
		(**C.JailParamInputT)(ptrMemory),
		C.size_t(len(jailParams)),
		&updatedJailID,
		&jailParamStatuses,
		&jailParamStatusCount,
	)
	defer C.jail_param_statuses_free(jailParamStatuses, jailParamStatusCount)

	if rc == -1 {
		paramErrors = append(paramErrors, errno)
		for _, status := range unsafe.Slice(jailParamStatuses, int(jailParamStatusCount)) {
			if status.error[0] == 0 {
				continue
			}
			paramError, err = NewParamError(OPERATION_JAIL_UPDATE, &status)
			if err != nil {
				paramErrors = append(paramErrors, err)
			} else if paramError != nil {
				paramErrors = append(paramErrors, paramError)
			}
		}
		return -1, OperationErrorT{Operation: OPERATION_JAIL_UPDATE, Cause: errors.Join(paramErrors...)}
	}
	return int(updatedJailID), OperationErrorT{}
}

// JailCreateOrUpdate returns JID and an operation error.
// Input must contain a nonempty name or jid; the C layer validates the target.
// On success Cause is nil. On failure JID is -1.
// This implementation uses jail_create_or_update without descriptor support.
func JailCreateOrUpdate(jailParams []GoJailParam) (int, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		resultJailID         C.int = -1
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
		ptrMemory            unsafe.Pointer
		recordMemory         unsafe.Pointer
		records              []C.JailParamInputT
		pointers             []*C.JailParamInputT
	)

	if len(jailParams) == 0 {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: syscall.EINVAL}
	}
	for _, param := range jailParams {
		if param.Name == "" || param.Name == "desc" || strings.ContainsRune(param.Name, '\x00') ||
			(!param.NullValue && strings.ContainsRune(param.Value, '\x00')) {
			err = fmt.Errorf("invalid parameter %q: %w", param.Name, syscall.EINVAL)
			return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: err}
		}
	}

	// Keep the pointer array, records and strings in C memory.
	ptrMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(unsafe.Sizeof(uintptr(0))))
	if ptrMemory == nil {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: syscall.ENOMEM}
	}
	defer C.free(ptrMemory)
	recordMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(C.sizeof_JailParamInputT))
	if recordMemory == nil {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: syscall.ENOMEM}
	}
	defer C.free(recordMemory)

	records = unsafe.Slice((*C.JailParamInputT)(recordMemory), len(jailParams))
	pointers = unsafe.Slice((**C.JailParamInputT)(ptrMemory), len(jailParams))
	for i, param := range jailParams {
		records[i].key = C.CString(param.Name)
		defer C.free(unsafe.Pointer(records[i].key))
		if param.NullValue {
			records[i].value = nil
		} else {
			records[i].value = C.CString(param.Value)
			defer C.free(unsafe.Pointer(records[i].value))
		}
		pointers[i] = &records[i]
	}

	mu.Lock()
	defer mu.Unlock()
	rc, errno = C.jail_create_or_update(
		(**C.JailParamInputT)(ptrMemory),
		C.size_t(len(jailParams)),
		&resultJailID,
		&jailParamStatuses,
		&jailParamStatusCount,
	)
	defer C.jail_param_statuses_free(jailParamStatuses, jailParamStatusCount)

	if rc == -1 {
		paramErrors = append(paramErrors, errno)
		for _, status := range unsafe.Slice(jailParamStatuses, int(jailParamStatusCount)) {
			if status.error[0] == 0 {
				continue
			}
			paramError, err = NewParamError(OPERATION_JAIL_CREATE_OR_UPDATE, &status)
			if err != nil {
				paramErrors = append(paramErrors, err)
			} else if paramError != nil {
				paramErrors = append(paramErrors, paramError)
			}
		}
		return -1, OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: errors.Join(paramErrors...)}
	}
	return int(resultJailID), OperationErrorT{}
}

// JailUpdateParam updates one parameter selected by JID, without descriptor support.
// On success Cause is nil. On failure the returned JID is -1.
func JailUpdateParam(jid int, jailParam GoJailParam) (int, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		cJailID              C.int
		updatedJailID        C.int = -1
		paramName            *C.char
		paramValue           *C.char
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
	)

	cJailID = C.int(jid)
	if jid <= 0 || int(cJailID) != jid {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_PARAM_UPDATE, Cause: syscall.EINVAL}
	}
	if jailParam.Name == "" || jailParam.Name == "jid" || jailParam.Name == "desc" ||
		strings.ContainsRune(jailParam.Name, '\x00') ||
		(!jailParam.NullValue && strings.ContainsRune(jailParam.Value, '\x00')) {
		err = fmt.Errorf("invalid parameter %q: %w", jailParam.Name, syscall.EINVAL)
		return -1, OperationErrorT{Operation: OPERATION_JAIL_PARAM_UPDATE, Cause: err}
	}

	paramName = C.CString(jailParam.Name)
	defer C.free(unsafe.Pointer(paramName))
	if jailParam.NullValue {
		paramValue = nil
	} else {
		paramValue = C.CString(jailParam.Value)
		defer C.free(unsafe.Pointer(paramValue))
	}

	mu.Lock()
	defer mu.Unlock()
	rc, errno = C.jail_update_param(
		cJailID,
		paramName,
		paramValue,
		&updatedJailID,
		&jailParamStatuses,
		&jailParamStatusCount,
	)
	defer C.jail_param_statuses_free(jailParamStatuses, jailParamStatusCount)

	if rc == -1 {
		paramErrors = append(paramErrors, errno)
		for _, status := range unsafe.Slice(jailParamStatuses, int(jailParamStatusCount)) {
			if status.error[0] == 0 {
				continue
			}
			paramError, err = NewParamError(OPERATION_JAIL_PARAM_UPDATE, &status)
			if err != nil {
				paramErrors = append(paramErrors, err)
			} else if paramError != nil {
				paramErrors = append(paramErrors, paramError)
			}
		}
		return -1, OperationErrorT{Operation: OPERATION_JAIL_PARAM_UPDATE, Cause: errors.Join(paramErrors...)}
	}
	return int(updatedJailID), OperationErrorT{}
}

// JailGetParams reads parameters selected by JID, without descriptor support.
func JailGetParams(jid int, jailParams []string) ([]GoJailParam, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		cJailID              C.int
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
		outParams            *C.JailParamOutT
		outCount             C.size_t
		ptrMemory            unsafe.Pointer
		inputNames           []*C.char
		result               []GoJailParam
	)

	cJailID = C.int(jid)
	if jid <= 0 || int(cJailID) != jid {
		return nil, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAMS, Cause: syscall.EINVAL}
	}
	if len(jailParams) == 0 {
		return nil, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAMS, Cause: syscall.EINVAL}
	}
	for _, paramName := range jailParams {
		if paramName == "" || paramName == "desc" || paramName == "lastjid" || strings.ContainsRune(paramName, '\x00') {
			err = fmt.Errorf("invalid parameter %q: %w", paramName, syscall.EINVAL)
			return nil, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAMS, Cause: err}
		}
	}

	ptrMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(unsafe.Sizeof(uintptr(0))))
	if ptrMemory == nil {
		return nil, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAMS, Cause: syscall.ENOMEM}
	}
	defer C.free(ptrMemory)
	inputNames = unsafe.Slice((**C.char)(ptrMemory), len(jailParams))
	for i, paramName := range jailParams {
		inputNames[i] = C.CString(paramName)
		defer C.free(unsafe.Pointer(inputNames[i]))
	}

	mu.Lock()
	defer mu.Unlock()
	rc, errno = C.jail_get_params(
		cJailID, (**C.char)(ptrMemory), C.size_t(len(jailParams)),
		&jailParamStatuses,
		&jailParamStatusCount,
		&outParams,
		&outCount,
	)
	defer C.jail_param_statuses_free(jailParamStatuses, jailParamStatusCount)
	defer C.free(unsafe.Pointer(outParams))
	for _, param := range unsafe.Slice(outParams, int(outCount)) {
		defer C.free(unsafe.Pointer(param.key))
		defer C.free(unsafe.Pointer(param.value))
	}

	if rc == -1 {
		paramErrors = append(paramErrors, errno)
		for i, status := range unsafe.Slice(jailParamStatuses, int(jailParamStatusCount)) {
			if status.error[0] == 0 {
				continue
			}
			paramError, err = NewParamError(OPERATION_JAIL_GET_PARAMS, &status)
			// A selector-only jid has no export stage. A requested jid does.
			if err == nil && paramError == nil && C.GoString(status.name) == "jid" && !bool(status.export_status) {
				if int(i) < len(jailParams) && jailParams[i] == "jid" {
					paramError = &ParamErrorT{ParamName: "jid", ErrorStage: STAGE_EXPORT, ErrorMessage: C.GoString(&status.error[0])}
				}
			}
			if err != nil {
				paramErrors = append(paramErrors, err)
			} else if paramError != nil {
				paramErrors = append(paramErrors, paramError)
			}
		}
		return nil, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAMS, Cause: errors.Join(paramErrors...)}
	}
	result = make([]GoJailParam, int(outCount))
	for i, param := range unsafe.Slice(outParams, int(outCount)) {
		result[i] = GoJailParam{Name: C.GoString(param.key), Value: C.GoString(param.value), NullValue: param.value == nil}
	}
	return result, OperationErrorT{}
}

// JailGetParam reads parameters selected by JID, without descriptor support.
func JailGetParam(jid int, paramName string) (GoJailParam, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		cJailID              C.int
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
		outParams            *C.JailParamOutT
		outCount             C.size_t
		inputName            *C.char
		result               GoJailParam
	)

	cJailID = C.int(jid)
	if jid <= 0 || int(cJailID) != jid {
		return GoJailParam{}, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAM, Cause: syscall.EINVAL}
	}
	if paramName == "" || paramName == "desc" || paramName == "lastjid" || strings.ContainsRune(paramName, '\x00') {
		err = fmt.Errorf("invalid parameter %q: %w", paramName, syscall.EINVAL)
		return GoJailParam{}, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAM, Cause: err}
	}

	inputName = C.CString(paramName)
	defer C.free(unsafe.Pointer(inputName))

	mu.Lock()
	defer mu.Unlock()
	rc, errno = C.jail_get_param(
		cJailID, inputName,
		&jailParamStatuses,
		&jailParamStatusCount,
		&outParams,
		&outCount,
	)
	defer C.jail_param_statuses_free(jailParamStatuses, jailParamStatusCount)
	defer C.free(unsafe.Pointer(outParams))
	for _, param := range unsafe.Slice(outParams, int(outCount)) {
		defer C.free(unsafe.Pointer(param.key))
		defer C.free(unsafe.Pointer(param.value))
	}

	if rc == -1 {
		paramErrors = append(paramErrors, errno)
		for _, status := range unsafe.Slice(jailParamStatuses, int(jailParamStatusCount)) {
			if status.error[0] == 0 {
				continue
			}
			paramError, err = NewParamError(OPERATION_JAIL_GET_PARAM, &status)
			// A selector-only jid has no export stage. A requested jid does.
			if err == nil && paramError == nil && C.GoString(status.name) == "jid" && !bool(status.export_status) {
				if paramName == "jid" {
					paramError = &ParamErrorT{ParamName: "jid", ErrorStage: STAGE_EXPORT, ErrorMessage: C.GoString(&status.error[0])}
				}
			}
			if err != nil {
				paramErrors = append(paramErrors, err)
			} else if paramError != nil {
				paramErrors = append(paramErrors, paramError)
			}
		}
		return GoJailParam{}, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAM, Cause: errors.Join(paramErrors...)}
	}
	result = GoJailParam{Name: C.GoString(outParams.key), Value: C.GoString(outParams.value), NullValue: outParams.value == nil}
	return result, OperationErrorT{}
}

func JailRemove(jid int) *OperationErrorT {
	const OP = "JailRemove"
	var (
		err     error
		rc      C.int
		cJailID C.int
	)

	cJailID = C.int(jid)
	if jid <= 0 || int(cJailID) != jid {
		return &OperationErrorT{
			Operation: OP,
			Cause:     syscall.EINVAL,
		}
	}

	rc, err = C.jail_remove(cJailID)
	if rc != 0 {
		return &OperationErrorT{
			Operation: OP,
			Cause:     err,
		}
	}
	return nil
}
