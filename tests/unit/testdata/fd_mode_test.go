//go:build jail_unit_test && jail_descriptors

package libjail

import (
	"syscall"
	"testing"
)

const descriptorMode = true
const expectedRemoveCall = callRemoveFD
const invalidRefError = syscall.EBADF

func createForTest(params []GoJailParam) (int, int, OperationErrorT) {
	jid, fd, err := JailCreate(params)
	return jid, int(fd), err
}
func upsertForTest(params []GoJailParam) (int, int, OperationErrorT) {
	jid, fd, err := JailCreateOrUpdate(params)
	return jid, int(fd), err
}
func updateForTest(ref int, params []GoJailParam) (int, OperationErrorT) {
	return JailUpdate(JailFD(ref), params)
}
func updateParamForTest(ref int, param GoJailParam) (int, OperationErrorT) {
	return JailUpdateParam(JailFD(ref), param)
}
func getParamsForTest(ref int, names []string) ([]GoJailParam, OperationErrorT) {
	return JailGetParams(JailFD(ref), names)
}
func getParamForTest(ref int, name string) (GoJailParam, OperationErrorT) {
	return JailGetParam(JailFD(ref), name)
}
func removeForTest(ref int) *OperationErrorT { return JailRemove(JailFD(ref)) }
func listFDsForTest(items []JailsInfoT) []int {
	var fds []int
	for _, item := range items {
		fds = append(fds, int(item.Desc))
	}
	return fds
}

func TestFDZeroAccepted(t *testing.T) {
	params := []GoJailParam{{Name: "name", Value: "demo"}}
	for _, run := range []func() OperationErrorT{
		func() OperationErrorT { _, e := JailUpdate(0, params); return e },
		func() OperationErrorT { _, e := JailUpdateParam(0, params[0]); return e },
		func() OperationErrorT { _, e := JailGetParams(0, []string{"name"}); return e },
		func() OperationErrorT { _, e := JailGetParam(0, "name"); return e },
	} {
		resetMock(mockOK)
		if e := run(); e.Cause != nil {
			t.Fatal(e)
		}
		if s := snapshotMock(); s.calls != 1 || s.ref != 0 {
			t.Fatalf("%+v", s)
		}
	}
	resetMock(mockOK)
	if e := JailRemove(0); e != nil {
		t.Fatal(e)
	}
	if s := snapshotMock(); s.calls != 1 || s.ref != 0 || s.call != callRemoveFD {
		t.Fatalf("%+v", s)
	}
}

func TestFDReadJIDRequiresExportNotImport(t *testing.T) {
	for _, op := range []string{OPERATION_JAIL_GET_PARAM, OPERATION_JAIL_GET_PARAMS} {
		_, pe, err := checkStatus(op, "jid", STAGE_INIT|STAGE_GET, "export failed")
		if err != nil || pe == nil || pe.ErrorStage != STAGE_EXPORT {
			t.Fatalf("%v %v", pe, err)
		}
		_, pe, err = checkStatus(op, "jid", STAGE_INIT|STAGE_GET|STAGE_EXPORT, "")
		if err != nil || pe != nil {
			t.Fatalf("%v %v", pe, err)
		}
	}
}
