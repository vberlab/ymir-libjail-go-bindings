//go:build freebsd && cgo && jail_descriptors

package libjail

/*
#cgo CFLAGS: -DENABLE_JAILS_DESCRIPTORS
#cgo LDFLAGS: -ljail

#include <sys/param.h>
#include <sys/jail.h>
#include <jail.h>
#include <stdlib.h>
#include "jail_freebsd.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// JailFD is a jail descriptor. Zero is valid; -1 denotes an invalid descriptor.
// The caller owns descriptors returned by Create, CreateOrUpdate and Ls.
// Close them with syscall.Close(int(fd)); operations borrowing them never close them.
type JailFD int

const jailParamSelector = "desc"

type JailsInfoT struct {
	Jid  int
	Desc JailFD
	Name string
	Ipv4 string
	Ipv6 string
}

// JailLs returns owned descriptors; the caller closes each Desc.
func JailLs() ([]JailsInfoT, OperationErrorT, error) {
	var (
		err                  error
		errno                error
		rc                   C.int
		infoItems            *C.struct_JailLsInfoT
		infoCount            C.size_t
		infoRecords          []C.struct_JailLsInfoT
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
	infoRecords = unsafe.Slice(infoItems, int(infoCount))
	for i, item := range infoRecords {
		jailInfoResult = append(jailInfoResult, JailsInfoT{
			Jid:  int(item.jid),
			Desc: JailFD(item.desc),
			Name: C.GoString(item.name),
			Ipv4: C.GoString(item.ip4),
			Ipv6: C.GoString(item.ip6),
		})
		infoRecords[i].desc = -1 // Ownership transferred to the caller.
	}
	return jailInfoResult, OperationErrorT{}, nil
}

// JailCreate returns JID, an owned descriptor and an operation error.
// The caller closes the descriptor. On failure JID and descriptor are -1.
func JailCreate(jailParams []GoJailParam) (int, JailFD, OperationErrorT) {
	var (
		createdJailFD        C.int = -1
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
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: syscall.EINVAL}
	}
	for _, param := range jailParams {
		if param.Name == "" || param.Name == "desc" || strings.ContainsRune(param.Name, '\x00') ||
			(!param.NullValue && strings.ContainsRune(param.Value, '\x00')) {
			err = fmt.Errorf("invalid parameter %q: %w", param.Name, syscall.EINVAL)
			return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: err}
		}
	}

	// Keep the pointer array, records and strings in C memory.
	ptrMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(unsafe.Sizeof(uintptr(0))))
	if ptrMemory == nil {
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: syscall.ENOMEM}
	}
	defer C.free(ptrMemory)
	recordMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(C.sizeof_JailParamInputT))
	if recordMemory == nil {
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: syscall.ENOMEM}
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
		&createdJailFD,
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
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: errors.Join(paramErrors...)}
	}
	return int(createdJailID), JailFD(createdJailFD), OperationErrorT{}
}

// JailUpdate selects by a borrowed descriptor and returns JID and an operation error.
// On success Cause is nil. On failure JID is -1. The descriptor is never closed.
func JailUpdate(fd JailFD, jailParams []GoJailParam) (int, OperationErrorT) {
	var (
		cJailFD              C.int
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

	cJailFD = C.int(fd)
	if fd < 0 || JailFD(cJailFD) != fd {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_UPDATE, Cause: syscall.EBADF}
	}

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
		cJailFD,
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

// JailCreateOrUpdate selects by name or jid and returns JID and a new owned descriptor.
// The caller closes the descriptor. On failure JID and descriptor are -1.
// Use JailUpdate with an existing descriptor to update that specific jail.
func JailCreateOrUpdate(jailParams []GoJailParam) (int, JailFD, OperationErrorT) {
	var (
		resultJailFD         C.int = -1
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
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: syscall.EINVAL}
	}
	for _, param := range jailParams {
		if param.Name == "" || param.Name == "desc" || strings.ContainsRune(param.Name, '\x00') ||
			(!param.NullValue && strings.ContainsRune(param.Value, '\x00')) {
			err = fmt.Errorf("invalid parameter %q: %w", param.Name, syscall.EINVAL)
			return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: err}
		}
	}

	// Keep the pointer array, records and strings in C memory.
	ptrMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(unsafe.Sizeof(uintptr(0))))
	if ptrMemory == nil {
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: syscall.ENOMEM}
	}
	defer C.free(ptrMemory)
	recordMemory = C.calloc(C.size_t(len(jailParams)), C.size_t(C.sizeof_JailParamInputT))
	if recordMemory == nil {
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: syscall.ENOMEM}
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
		&resultJailFD,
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
		return -1, JailFD(-1), OperationErrorT{Operation: OPERATION_JAIL_CREATE_OR_UPDATE, Cause: errors.Join(paramErrors...)}
	}
	return int(resultJailID), JailFD(resultJailFD), OperationErrorT{}
}

// JailUpdateParam updates one parameter selected by a borrowed descriptor, which is never closed.
// On success Cause is nil. On failure the returned JID is -1.
func JailUpdateParam(fd JailFD, jailParam GoJailParam) (int, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		cJailFD              C.int
		updatedJailID        C.int = -1
		paramName            *C.char
		paramValue           *C.char
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
	)

	cJailFD = C.int(fd)
	if fd < 0 || JailFD(cJailFD) != fd {
		return -1, OperationErrorT{Operation: OPERATION_JAIL_PARAM_UPDATE, Cause: syscall.EBADF}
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
		cJailFD,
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

// JailGetParams reads parameters selected by a borrowed descriptor, which is never closed.
func JailGetParams(fd JailFD, jailParams []string) ([]GoJailParam, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		cJailFD              C.int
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

	cJailFD = C.int(fd)
	if fd < 0 || JailFD(cJailFD) != fd {
		return nil, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAMS, Cause: syscall.EBADF}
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
		cJailFD, (**C.char)(ptrMemory), C.size_t(len(jailParams)),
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
			paramError, err = NewParamError(OPERATION_JAIL_GET_PARAMS, &status)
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

// JailGetParam reads parameters selected by a borrowed descriptor, which is never closed.
func JailGetParam(fd JailFD, paramName string) (GoJailParam, OperationErrorT) {
	var (
		err                  error
		errno                error
		rc                   C.int
		cJailFD              C.int
		jailParamStatuses    *C.struct_JailParamStatusT
		jailParamStatusCount C.size_t
		paramError           *ParamErrorT
		paramErrors          []error
		outParams            *C.JailParamOutT
		outCount             C.size_t
		inputName            *C.char
		result               GoJailParam
	)

	cJailFD = C.int(fd)
	if fd < 0 || JailFD(cJailFD) != fd {
		return GoJailParam{}, OperationErrorT{Operation: OPERATION_JAIL_GET_PARAM, Cause: syscall.EBADF}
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
		cJailFD, inputName,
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

// JailRemove removes the jail but does not close the borrowed descriptor.
func JailRemove(fd JailFD) *OperationErrorT {
	const OP = "JailRemove"
	var (
		err     error
		rc      C.int
		cJailFD C.int
	)

	cJailFD = C.int(fd)
	if fd < 0 || JailFD(cJailFD) != fd {
		return &OperationErrorT{
			Operation: OP,
			Cause:     syscall.EBADF,
		}
	}

	rc, err = C.jail_remove_jd(cJailFD)
	if rc != 0 {
		return &OperationErrorT{
			Operation: OP,
			Cause:     err,
		}
	}
	return nil
}
