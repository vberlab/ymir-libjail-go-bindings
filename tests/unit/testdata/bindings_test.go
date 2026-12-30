//go:build jail_unit_test

package libjail

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func assertOpen(t *testing.T, fd int) {
	t.Helper()
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		t.Fatalf("fd %d was closed: %v", fd, err)
	}
}
func assertOperation(t *testing.T, err OperationErrorT, op string, cause error) {
	t.Helper()
	if err.Operation != op || !errors.Is(&err, cause) {
		t.Fatalf("got %v; want %s wrapping %v", err, op, cause)
	}
}

func TestWriteConversionAndCalls(t *testing.T) {
	input := []GoJailParam{{Name: "name", Value: "demo"}, {Name: "empty", Value: ""}, {Name: "persist", Value: "ignored\x00value", NullValue: true}}
	expected := []GoJailParam{{Name: "name", Value: "demo"}, {Name: "empty", Value: ""}, {Name: "persist", NullValue: true}}
	for _, tc := range []struct {
		name string
		call int
		run  func([]GoJailParam) (int, int, OperationErrorT)
	}{
		{"create", callCreate, createForTest}, {"upsert", callUpsert, upsertForTest},
		{"update", callUpdate, func(p []GoJailParam) (int, int, OperationErrorT) { jid, e := updateForTest(17, p); return jid, -1, e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetMock(mockOK)
			jid, fd, e := tc.run(input)
			if fd >= 0 {
				defer syscall.Close(fd)
				assertOpen(t, fd)
			}
			if jid != 42 || e.Cause != nil {
				t.Fatalf("%d %v", jid, e)
			}
			if descriptorMode && tc.call != callUpdate && fd < 0 {
				t.Fatal("missing owned descriptor")
			}
			s := snapshotMock()
			if s.calls != 1 || s.call != tc.call || !reflect.DeepEqual(s.params, expected) {
				t.Fatalf("%+v", s)
			}
			if descriptorMode && tc.call == callUpdate && s.ref != 17 {
				t.Fatalf("wrong fd: %d", s.ref)
			}
		})
	}
	// Verify the single-parameter call also preserves NULL and empty strings.
	for _, param := range input[1:] {
		resetMock(mockOK)
		jid, e := updateParamForTest(17, param)
		if jid != 42 || e.Cause != nil {
			t.Fatal(e)
		}
		if param.NullValue {
			param.Value = ""
		}
		s := snapshotMock()
		if s.call != callUpdateParam || s.ref != 17 || !reflect.DeepEqual(s.params, []GoJailParam{param}) {
			t.Fatalf("%+v", s)
		}
	}
}

func TestWriteValidationBeforeC(t *testing.T) {
	invalid := [][]GoJailParam{nil, {}, {{Name: ""}}, {{Name: "desc"}}, {{Name: "na\x00me"}}, {{Name: "name", Value: "a\x00b"}}}
	for _, tc := range []struct {
		op  string
		run func([]GoJailParam) (int, int, OperationErrorT)
	}{
		{OPERATION_JAIL_CREATE, createForTest}, {OPERATION_JAIL_CREATE_OR_UPDATE, upsertForTest},
		{OPERATION_JAIL_UPDATE, func(p []GoJailParam) (int, int, OperationErrorT) { jid, e := updateForTest(17, p); return jid, -1, e }},
	} {
		for i, params := range invalid {
			t.Run(fmt.Sprintf("%s/%d", tc.op, i), func(t *testing.T) {
				resetMock(mockOK)
				jid, fd, e := tc.run(params)
				if jid != -1 || fd != -1 {
					t.Fatalf("invalid result: %d %d", jid, fd)
				}
				assertOperation(t, e, tc.op, syscall.EINVAL)
				if snapshotMock().calls != 0 {
					t.Fatal("invalid input reached C")
				}
			})
		}
	}
	for _, param := range []GoJailParam{{Name: ""}, {Name: "jid"}, {Name: "desc"}, {Name: "a\x00b"}, {Name: "name", Value: "a\x00b"}} {
		resetMock(mockOK)
		jid, e := updateParamForTest(17, param)
		if jid != -1 {
			t.Fatal(jid)
		}
		assertOperation(t, e, OPERATION_JAIL_PARAM_UPDATE, syscall.EINVAL)
		if snapshotMock().calls != 0 {
			t.Fatal("invalid single parameter reached C")
		}
	}
}

func TestWriteErrorAggregation(t *testing.T) {
	params := []GoJailParam{{Name: "name", Value: "demo"}}
	for _, tc := range []struct {
		op  string
		run func() (int, int, OperationErrorT)
	}{
		{OPERATION_JAIL_CREATE, func() (int, int, OperationErrorT) { return createForTest(params) }},
		{OPERATION_JAIL_CREATE_OR_UPDATE, func() (int, int, OperationErrorT) { return upsertForTest(params) }},
		{OPERATION_JAIL_UPDATE, func() (int, int, OperationErrorT) { jid, e := updateForTest(17, params); return jid, -1, e }},
		{OPERATION_JAIL_PARAM_UPDATE, func() (int, int, OperationErrorT) { jid, e := updateParamForTest(17, params[0]); return jid, -1, e }},
	} {
		for _, mode := range []int{mockSetError, mockErrnoOnly} {
			resetMock(mode)
			jid, fd, e := tc.run()
			if jid != -1 || fd != -1 {
				t.Fatalf("error results: %d %d", jid, fd)
			}
			if mode == mockErrnoOnly {
				assertOperation(t, e, tc.op, syscall.ENOMEM)
				continue
			}
			assertOperation(t, e, tc.op, syscall.EIO)
			if !strings.Contains(e.Error(), "first set failure") || !strings.Contains(e.Error(), "second set failure") || strings.Contains(e.Error(), "persist") {
				t.Fatal(e)
			}
			var pe *ParamErrorT
			if !errors.As(&e, &pe) || pe.ErrorStage != STAGE_SET {
				t.Fatal(e)
			}
			if snapshotMock().statusesFreed != 1 {
				t.Fatal("statuses not freed")
			}
		}
	}
}

func TestInvalidReferencesBeforeC(t *testing.T) {
	refs := []int{-1}
	if !descriptorMode {
		refs = append(refs, 0)
	}
	if strconv.IntSize > 32 {
		large := int64(1) << 32
		refs = append(refs, int(large))
	}
	for _, ref := range refs {
		for _, run := range []func() OperationErrorT{
			func() OperationErrorT { _, e := getParamForTest(ref, "name"); return e },
			func() OperationErrorT { _, e := getParamsForTest(ref, []string{"name"}); return e },
			func() OperationErrorT { _, e := updateParamForTest(ref, GoJailParam{Name: "name"}); return e },
		} {
			resetMock(mockOK)
			e := run()
			if !errors.Is(&e, invalidRefError) || snapshotMock().calls != 0 {
				t.Fatalf("ref=%d err=%v", ref, e)
			}
		}
		resetMock(mockOK)
		e := removeForTest(ref)
		if e == nil || !errors.Is(e, invalidRefError) || snapshotMock().calls != 0 {
			t.Fatalf("ref=%d err=%v", ref, e)
		}
		if descriptorMode {
			resetMock(mockOK)
			_, e := updateForTest(ref, []GoJailParam{{Name: "name"}})
			if !errors.Is(&e, syscall.EBADF) || snapshotMock().calls != 0 {
				t.Fatal(e)
			}
		}
	}
}

func TestReadConversionAndValidation(t *testing.T) {
	resetMock(mockOK)
	got, e := getParamsForTest(17, []string{"name", "jid"})
	want := []GoJailParam{{Name: "name", Value: "demo"}, {Name: "jid", Value: "42"}}
	if e.Cause != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", got, e)
	}
	if s := snapshotMock(); s.call != callGetParams || s.ref != 17 || len(s.params) != 2 || s.params[0].Name != "name" || s.params[1].Name != "jid" {
		t.Fatalf("%+v", s)
	}
	resetMock(mockOK)
	one, e := getParamForTest(17, "jid")
	if e.Cause != nil || one != want[1] {
		t.Fatalf("%v %v", one, e)
	}
	if s := snapshotMock(); s.call != callGetParam || s.ref != 17 || s.params[0].Name != "jid" {
		t.Fatalf("%+v", s)
	}
	for _, name := range []string{"", "desc", "lastjid", "na\x00me"} {
		resetMock(mockOK)
		one, e := getParamForTest(17, name)
		if one != (GoJailParam{}) {
			t.Fatal(one)
		}
		assertOperation(t, e, OPERATION_JAIL_GET_PARAM, syscall.EINVAL)
		got, e := getParamsForTest(17, []string{name})
		if got != nil {
			t.Fatal(got)
		}
		assertOperation(t, e, OPERATION_JAIL_GET_PARAMS, syscall.EINVAL)
		if snapshotMock().calls != 0 {
			t.Fatal("invalid names reached C")
		}
	}
	resetMock(mockOK)
	if _, e := getParamsForTest(17, nil); !errors.Is(&e, syscall.EINVAL) || snapshotMock().calls != 0 {
		t.Fatal(e)
	}
}

func TestReadErrorStages(t *testing.T) {
	for _, name := range []string{"name", "jid"} {
		for _, tc := range []struct {
			mode  int
			stage ParamStages
		}{{mockGetError, STAGE_GET}, {mockExportError, STAGE_EXPORT}, {mockErrnoOnly, 0}} {
			for _, single := range []bool{false, true} {
				resetMock(tc.mode)
				var e OperationErrorT
				op := OPERATION_JAIL_GET_PARAMS
				if single {
					op = OPERATION_JAIL_GET_PARAM
					var got GoJailParam
					got, e = getParamForTest(17, name)
					if got != (GoJailParam{}) {
						t.Fatal(got)
					}
				} else {
					var got []GoJailParam
					got, e = getParamsForTest(17, []string{name})
					if got != nil {
						t.Fatal(got)
					}
				}
				if tc.mode == mockErrnoOnly {
					assertOperation(t, e, op, syscall.ENOMEM)
					continue
				}
				assertOperation(t, e, op, syscall.EIO)
				var pe *ParamErrorT
				if !errors.As(&e, &pe) || pe.ErrorStage != tc.stage || pe.ParamName != name {
					t.Fatalf("%s/%s: %v", op, name, e)
				}
				if snapshotMock().statusesFreed != 1 {
					t.Fatal("statuses not freed")
				}
			}
		}
	}
}

func TestListOwnershipAndFailures(t *testing.T) {
	resetMock(mockOK)
	items, op, err := JailLs()
	fds := listFDsForTest(items)
	for _, fd := range fds {
		defer syscall.Close(fd)
	}
	if err != nil || op.Cause != nil || len(items) != 2 {
		t.Fatalf("%v %v %v", items, op, err)
	}
	if items[0].Jid != 42 || items[0].Name != "first" || items[1].Jid != 43 || items[1].Name != "second" || items[0].Ipv4 != "192.0.2.1" || items[0].Ipv6 != "" {
		t.Fatal(items)
	}
	for _, fd := range fds {
		assertOpen(t, fd)
	}
	if descriptorMode && len(fds) != 2 {
		t.Fatal("missing descriptors")
	}
	resetMock(mockListEmpty)
	items, op, err = JailLs()
	if len(items) != 0 || op.Cause != nil || err != nil {
		t.Fatalf("%v %v %v", items, op, err)
	}
	resetMock(mockListError)
	items, op, err = JailLs()
	if items != nil || !errors.Is(err, syscall.EIO) {
		t.Fatalf("%v %v", items, err)
	}
	assertOperation(t, op, OPERATION_JAIL_LIST, syscall.EIO)
	var pe *ParamErrorT
	if !errors.As(err, &pe) || pe.ErrorStage != STAGE_GET {
		t.Fatal(err)
	}
	s := snapshotMock()
	if s.statusesFreed != 1 {
		t.Fatal("statuses not freed")
	}
	if descriptorMode {
		for _, fd := range s.listFDs {
			var stat syscall.Stat_t
			if e := syscall.Fstat(fd, &stat); e != syscall.EBADF {
				t.Fatalf("partial fd %d leaked: %v", fd, e)
			}
		}
	}
}

func TestBorrowedDescriptorAndRemoval(t *testing.T) {
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	ref := int(file.Fd())
	for _, mode := range []int{mockOK, mockGetError, mockSetError} {
		resetMock(mode)
		_, _ = getParamsForTest(ref, []string{"name"})
		assertOpen(t, ref)
		_, _ = getParamForTest(ref, "name")
		assertOpen(t, ref)
		_, _ = updateForTest(ref, []GoJailParam{{Name: "name"}})
		assertOpen(t, ref)
		_, _ = updateParamForTest(ref, GoJailParam{Name: "name"})
		assertOpen(t, ref)
		resetMock(mode)
		e := removeForTest(ref)
		assertOpen(t, ref)
		if mode == mockOK && e != nil {
			t.Fatal(e)
		}
		if mode != mockOK && (e == nil || e.Operation != "JailRemove" || !errors.Is(e, syscall.EPERM)) {
			t.Fatal(e)
		}
		if s := snapshotMock(); s.calls != 1 || s.call != expectedRemoveCall || s.ref != ref {
			t.Fatalf("%+v", s)
		}
	}
}
