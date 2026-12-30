//go:build freebsd && cgo && jail_integration && !jail_descriptors

package integration_test

import (
	"strconv"
	"testing"

	"ymir-libjail-go-bindings/lib"
)

type jailRef = int

func createJail(params []libjail.GoJailParam) (*testJail, libjail.OperationErrorT) {
	jid, op := libjail.JailCreate(params)
	if op.Cause != nil {
		return nil, op
	}
	return &testJail{jid: jid, ref: jid}, op
}
func createOrUpdate(params []libjail.GoJailParam) (*testJail, libjail.OperationErrorT) {
	jid, op := libjail.JailCreateOrUpdate(params)
	if op.Cause != nil {
		return nil, op
	}
	return &testJail{jid: jid, ref: jid}, op
}
func updateJail(h *testJail, params []libjail.GoJailParam) (int, libjail.OperationErrorT) {
	input := make([]libjail.GoJailParam, 0, len(params)+1)
	input = append(input, libjail.GoJailParam{Name: "jid", Value: strconv.Itoa(h.jid)})
	input = append(input, params...)
	return libjail.JailUpdate(input)
}
func removeJail(h *testJail) *libjail.OperationErrorT        { return libjail.JailRemove(h.ref) }
func closeRef(h *testJail) error                             { return nil }
func assertRefOpen(t *testing.T, h *testJail)                {}
func assertDistinctRefs(t *testing.T, a, b *testJail)        {}
func trackListRefs(t *testing.T, items []libjail.JailsInfoT) {}
func handleFromList(item libjail.JailsInfoT) *testJail {
	return &testJail{jid: item.Jid, ref: item.Jid}
}

func TestJIDLookups(t *testing.T) {
	name := uniqueName(t)
	h := createNamed(t, name, false)
	jid, err := libjail.JailGetID(name)
	if err != nil || jid != h.jid {
		t.Fatalf("lookup jid=%d: %v", jid, err)
	}
	actual, err := libjail.JailGetName(h.jid)
	if err != nil || actual != name {
		t.Fatalf("lookup name=%q: %v", actual, err)
	}
}
