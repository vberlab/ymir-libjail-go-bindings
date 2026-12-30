//go:build jail_unit_test

package libjail

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestOperationMasks(t *testing.T) {
	cases := []struct {
		operation, name string
		stages          []ParamStages
	}{
		{OPERATION_JAIL_LIST, "lastjid", []ParamStages{STAGE_INIT, STAGE_IMPORT, STAGE_GET}},
		{OPERATION_JAIL_LIST, "desc", []ParamStages{STAGE_INIT, STAGE_IMPORT, STAGE_GET}},
		{OPERATION_JAIL_LIST, "jid", []ParamStages{STAGE_INIT, STAGE_GET}},
	}
	for _, name := range []string{"name", "ip4.addr", "ip6.addr"} {
		cases = append(cases, struct {
			operation, name string
			stages          []ParamStages
		}{OPERATION_JAIL_LIST, name, []ParamStages{STAGE_INIT, STAGE_GET, STAGE_EXPORT}})
	}
	for _, op := range []string{OPERATION_JAIL_CREATE, OPERATION_JAIL_UPDATE, OPERATION_JAIL_CREATE_OR_UPDATE, OPERATION_JAIL_PARAM_UPDATE} {
		for _, name := range []string{"name", "jid", "desc", "persist"} {
			cases = append(cases, struct {
				operation, name string
				stages          []ParamStages
			}{op, name, []ParamStages{STAGE_INIT, STAGE_IMPORT, STAGE_SET}})
		}
	}
	for _, op := range []string{OPERATION_JAIL_GET_PARAMS, OPERATION_JAIL_GET_PARAM} {
		cases = append(cases, struct {
			operation, name string
			stages          []ParamStages
		}{op, jailParamSelector, []ParamStages{STAGE_INIT, STAGE_IMPORT, STAGE_GET}})
		cases = append(cases, struct {
			operation, name string
			stages          []ParamStages
		}{op, "name", []ParamStages{STAGE_INIT, STAGE_GET, STAGE_EXPORT}})
	}
	for _, tc := range cases {
		t.Run(tc.operation+"/"+tc.name, func(t *testing.T) {
			var expected ParamStages
			for _, stage := range tc.stages {
				expected |= stage
			}
			mask, stages, err := OperationParamsStageMask(tc.operation, tc.name)
			if err != nil || mask != expected || !reflect.DeepEqual(stages, tc.stages) {
				t.Fatalf("mask=%b stages=%v err=%v", mask, stages, err)
			}
		})
	}
	for _, tc := range []struct{ op, name string }{{"unknown", "name"}, {OPERATION_JAIL_LIST, "unknown"}, {OPERATION_JAIL_CREATE, ""}, {OPERATION_JAIL_UPDATE, ""}, {OPERATION_JAIL_CREATE_OR_UPDATE, ""}, {OPERATION_JAIL_PARAM_UPDATE, ""}, {OPERATION_JAIL_GET_PARAM, ""}, {OPERATION_JAIL_GET_PARAMS, ""}} {
		if _, _, err := OperationParamsStageMask(tc.op, tc.name); err == nil {
			t.Fatalf("accepted %q/%q", tc.op, tc.name)
		}
	}
}

func TestStatusMaskAllCombinations(t *testing.T) {
	for bits := 0; bits < 32; bits++ {
		for _, name := range []string{"name", "jid", "desc", ""} {
			mask, _, _ := checkStatus(OPERATION_JAIL_CREATE, name, ParamStages(bits), "")
			if mask != ParamStages(bits) {
				t.Fatalf("%q: got %05b want %05b", name, mask, bits)
			}
		}
	}
}

func TestFirstMissingStage(t *testing.T) {
	for _, op := range []string{OPERATION_JAIL_CREATE, OPERATION_JAIL_UPDATE, OPERATION_JAIL_CREATE_OR_UPDATE, OPERATION_JAIL_PARAM_UPDATE, OPERATION_JAIL_LIST, OPERATION_JAIL_GET_PARAM, OPERATION_JAIL_GET_PARAMS} {
		_, stages, err := OperationParamsStageMask(op, "name")
		if err != nil {
			t.Fatal(err)
		}
		var completed ParamStages
		for _, stage := range stages {
			_, got, err := checkStatus(op, "name", completed, "original C error")
			if err != nil || got == nil || got.ErrorStage != stage || got.ParamName != "name" || got.ErrorMessage != "original C error" {
				t.Fatalf("%s: %v %v", op, got, err)
			}
			completed |= stage
		}
		// Extra completed stages do not make a successful parameter fail.
		for _, mask := range []ParamStages{completed, 31} {
			_, got, err := checkStatus(op, "name", mask, "stale message")
			if err != nil || got != nil {
				t.Fatalf("successful %s: %v %v", op, got, err)
			}
		}
	}
	if _, _, err := checkStatus("unknown", "name", 0, ""); err == nil {
		t.Fatal("unknown operation accepted")
	}
}

func TestErrorFormattingAndUnwrap(t *testing.T) {
	for _, tc := range []struct {
		stage ParamStages
		text  string
	}{{STAGE_INIT, "init"}, {STAGE_IMPORT, "import"}, {STAGE_EXPORT, "export"}, {STAGE_SET, "set"}, {STAGE_GET, "get"}, {0, ""}} {
		e := &ParamErrorT{ParamName: "name", ErrorStage: tc.stage, ErrorMessage: "details"}
		if e.MaskToString() != tc.text || e.Error() != fmt.Sprintf("jail parameter %q failed at %s: details", "name", tc.text) {
			t.Fatal(e)
		}
	}
	pe := &ParamErrorT{ParamName: "name", ErrorStage: STAGE_SET, ErrorMessage: "details"}
	op := &OperationErrorT{Operation: OPERATION_JAIL_CREATE, Cause: errors.Join(syscall.EPERM, pe)}
	var got *ParamErrorT
	if !errors.Is(op, syscall.EPERM) || !errors.As(op, &got) || got != pe || !strings.HasPrefix(op.Error(), OPERATION_JAIL_CREATE+": ") {
		t.Fatal(op)
	}
	empty := &OperationErrorT{Operation: "JailRemove"}
	if empty.Unwrap() != nil || empty.Error() != "JailRemove" {
		t.Fatal(empty)
	}
}
