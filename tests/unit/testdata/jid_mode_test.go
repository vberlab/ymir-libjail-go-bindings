//go:build jail_unit_test && !jail_descriptors

package libjail

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

const descriptorMode = false
const expectedRemoveCall = callRemove
const invalidRefError = syscall.EINVAL

func createForTest(params []GoJailParam) (int, int, OperationErrorT) {
	jid, err := JailCreate(params)
	return jid, -1, err
}
func upsertForTest(params []GoJailParam) (int, int, OperationErrorT) {
	jid, err := JailCreateOrUpdate(params)
	return jid, -1, err
}
func updateForTest(ref int, params []GoJailParam) (int, OperationErrorT) { return JailUpdate(params) }
func updateParamForTest(ref int, param GoJailParam) (int, OperationErrorT) {
	return JailUpdateParam(ref, param)
}
func getParamsForTest(ref int, names []string) ([]GoJailParam, OperationErrorT) {
	return JailGetParams(ref, names)
}
func getParamForTest(ref int, name string) (GoJailParam, OperationErrorT) {
	return JailGetParam(ref, name)
}
func removeForTest(ref int) *OperationErrorT  { return JailRemove(ref) }
func listFDsForTest(items []JailsInfoT) []int { return nil }

func TestJIDLookups(t *testing.T) {
	resetMock(mockOK)
	if jid, err := JailGetID("demo"); jid != 42 || err != nil {
		t.Fatalf("%d %v", jid, err)
	}
	if name, err := JailGetName(42); name != "demo" || err != nil {
		t.Fatalf("%q %v", name, err)
	}
	resetMock(mockErrnoOnly)
	if jid, err := JailGetID("missing"); jid != -1 || !errors.Is(err, syscall.ENOENT) || !strings.Contains(err.Error(), "lookup failure") {
		t.Fatalf("%d %v", jid, err)
	}
	if name, err := JailGetName(42); name != "" || !errors.Is(err, syscall.ENOENT) || !strings.Contains(err.Error(), "lookup failure") {
		t.Fatalf("%q %v", name, err)
	}
}
