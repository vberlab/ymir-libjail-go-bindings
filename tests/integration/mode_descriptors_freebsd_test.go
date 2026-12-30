//go:build freebsd && cgo && jail_integration && jail_descriptors

package integration_test

import (
	"errors"
	"syscall"
	"testing"

	"ymir-libjail-go-bindings/lib"
)

type jailRef = libjail.JailFD

func createJail(params []libjail.GoJailParam) (*testJail, libjail.OperationErrorT) {
	jid, fd, op := libjail.JailCreate(params)
	if op.Cause != nil {
		return nil, op
	}
	return &testJail{jid: jid, ref: fd}, op
}
func createOrUpdate(params []libjail.GoJailParam) (*testJail, libjail.OperationErrorT) {
	jid, fd, op := libjail.JailCreateOrUpdate(params)
	if op.Cause != nil {
		return nil, op
	}
	return &testJail{jid: jid, ref: fd}, op
}
func updateJail(h *testJail, params []libjail.GoJailParam) (int, libjail.OperationErrorT) {
	return libjail.JailUpdate(h.ref, params)
}
func removeJail(h *testJail) *libjail.OperationErrorT { return libjail.JailRemove(h.ref) }
func closeRef(h *testJail) error                      { return syscall.Close(int(h.ref)) }
func assertRefOpen(t *testing.T, h *testJail) {
	t.Helper()
	if h.ref < 0 {
		t.Fatalf("invalid fd=%d", h.ref)
	}
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(h.ref), syscall.F_GETFD, 0)
	if errno != 0 {
		t.Fatalf("fd=%d was closed: %v", h.ref, errno)
	}
}
func assertDistinctRefs(t *testing.T, a, b *testJail) {
	t.Helper()
	if a.ref == b.ref {
		t.Fatalf("upsert must return a newly owned fd, got %d twice", a.ref)
	}
}
func trackListRefs(t *testing.T, items []libjail.JailsInfoT) {
	t.Helper()
	t.Cleanup(func() {
		for _, item := range items {
			if err := syscall.Close(int(item.Desc)); err != nil {
				t.Errorf("close list fd=%d: %v", item.Desc, err)
			}
		}
	})
}
func handleFromList(item libjail.JailsInfoT) *testJail {
	return &testJail{jid: item.Jid, ref: item.Desc}
}

func TestDescriptorIdentity(t *testing.T) {
	name, renamed := uniqueName(t), uniqueName(t)
	original := createNamed(t, name, false)
	jid, op := libjail.JailUpdateParam(original.ref, libjail.GoJailParam{Name: "name", Value: renamed})
	if op.Cause != nil || jid != original.jid {
		t.Fatalf("rename: jid=%d %v", jid, &op)
	}
	replacement := createNamed(t, name, false)
	if replacement.jid == original.jid {
		t.Fatal("distinct live jails share JID")
	}

	// Reusing the name must not redirect operations on the original descriptor.
	jid, op = libjail.JailUpdateParam(original.ref, libjail.GoJailParam{Name: "host.hostname", Value: "original.invalid"})
	if op.Cause != nil || jid != original.jid {
		t.Fatalf("update original: %v", &op)
	}
	assertValue(t, original, "name", renamed)
	assertJls(t, original, renamed, "original.invalid")
	assertJls(t, replacement, name, name+".invalid")

	if err := removeJail(original); err != nil {
		t.Fatal(err)
	}
	original.removed = true
	assertRefOpen(t, original) // Removing a jail does not close the borrowed fd.
	_, op = libjail.JailGetParam(original.ref, "name")
	if !errors.Is(&op, syscall.ENOENT) {
		t.Fatalf("read removed jail: %v", &op)
	}
	_, op = libjail.JailUpdateParam(original.ref, libjail.GoJailParam{Name: "host.hostname", Value: "must-not-apply.invalid"})
	if !errors.Is(&op, syscall.ENOENT) {
		t.Fatalf("update removed jail: %v", &op)
	}
	assertJls(t, replacement, name, name+".invalid")
	assertAbsent(t, renamed)
}
