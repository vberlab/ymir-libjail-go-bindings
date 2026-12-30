//go:build jail_unit_test

package libjail

/*
#include "mock.h"
*/
import "C"

import "unsafe"

const (
	mockOK          = C.MOCK_OK
	mockSetError    = C.MOCK_SET_ERROR
	mockGetError    = C.MOCK_GET_ERROR
	mockExportError = C.MOCK_EXPORT_ERROR
	mockListEmpty   = C.MOCK_LIST_EMPTY
	mockListError   = C.MOCK_LIST_ERROR
	mockErrnoOnly   = C.MOCK_ERRNO_ONLY
	callCreate      = C.MOCK_CREATE
	callUpdate      = C.MOCK_UPDATE
	callUpsert      = C.MOCK_UPSERT
	callUpdateParam = C.MOCK_UPDATE_PARAM
	callGetParams   = C.MOCK_GET_PARAMS
	callGetParam    = C.MOCK_GET_PARAM
	callList        = C.MOCK_LIST
	callRemove      = C.MOCK_REMOVE
	callRemoveFD    = C.MOCK_REMOVE_FD
)

type mockSnapshot struct {
	calls, call, ref, statusesFreed int
	params                          []GoJailParam
	listFDs                         [2]int
}

func resetMock(mode int) { C.mock_reset(C.int(mode)) }
func snapshotMock() mockSnapshot {
	var result mockSnapshot
	result.calls = int(C.mock_state.calls)
	result.call = int(C.mock_state.call)
	result.ref = int(C.mock_state.ref)
	result.statusesFreed = int(C.mock_state.statuses_freed)
	for i := 0; i < int(C.mock_state.count); i++ {
		result.params = append(result.params, GoJailParam{
			Name:      C.GoString(&C.mock_state.keys[i][0]),
			Value:     C.GoString(&C.mock_state.values[i][0]),
			NullValue: C.mock_state.nulls[i] != 0,
		})
	}
	for i := range result.listFDs {
		result.listFDs[i] = int(C.mock_state.list_fd[i])
	}
	return result
}

// cgo cannot be imported directly by a _test.go file. This bridge exists only
// inside the temporary test module, never in the published library.
func checkStatus(operation, name string, completed ParamStages, message string) (ParamStages, *ParamErrorT, error) {
	var status C.struct_JailParamStatusT
	status.name = C.CString(name)
	defer C.free(unsafe.Pointer(status.name))
	status.init_status = C.bool(completed&STAGE_INIT != 0)
	status.import_status = C.bool(completed&STAGE_IMPORT != 0)
	status.export_status = C.bool(completed&STAGE_EXPORT != 0)
	status.param_set_status = C.bool(completed&STAGE_SET != 0)
	status.param_get_status = C.bool(completed&STAGE_GET != 0)
	for i := 0; i < len(message) && i < len(status.error)-1; i++ {
		status.error[i] = C.char(message[i])
	}
	mask := ParamStatusMask(&status)
	paramError, err := NewParamError(operation, &status)
	return mask, paramError, err
}
