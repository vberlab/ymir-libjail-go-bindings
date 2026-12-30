//go:build freebsd && cgo && jail_integration

package integration_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"ymir-libjail-go-bindings/lib"
)

// Tests use the public package and real libjail. No mocks or source rewriting.
// They intentionally run sequentially; no t.Parallel calls.
type testJail struct {
	jid     int
	ref     jailRef
	removed bool
}

func TestMain(m *testing.M) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "jail integration tests require root on a FreeBSD host")
		os.Exit(1)
	}
	jailed, err := syscall.SysctlUint32("security.jail.jailed")
	if err != nil || jailed != 0 {
		fmt.Fprintf(os.Stderr, "run jail integration tests on the host, not inside a jail (jailed=%d, error=%v)\n", jailed, err)
		os.Exit(1)
	}
	if _, err := os.Stat("/usr/sbin/jls"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func uniqueName(t *testing.T) string {
	t.Helper()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	return "ymir_it_" + hex.EncodeToString(suffix[:])
}

func jailParams(name, root string) []libjail.GoJailParam {
	return []libjail.GoJailParam{
		{Name: "name", Value: name},
		{Name: "path", Value: root},
		{Name: "persist", NullValue: true},
		{Name: "ip4", Value: "disable"},
		{Name: "ip6", Value: "disable"},
		{Name: "host.hostname", Value: name + ".invalid"},
	}
}

// Register removal before making assertions, so Fatal also triggers cleanup.
// Root directories are allocated before this registration and removed afterwards.
func trackJail(t *testing.T, h *testJail, remove bool) {
	t.Helper()
	t.Cleanup(func() {
		if remove && !h.removed {
			if err := removeJail(h); err != nil {
				t.Errorf("cleanup jail jid=%d ref=%d: %v", h.jid, h.ref, err)
			} else {
				h.removed = true
			}
		}
		if err := closeRef(h); err != nil {
			t.Errorf("close jail ref=%d: %v", h.ref, err)
		}
	})
}

func createNamed(t *testing.T, name string, upsert bool) *testJail {
	t.Helper()
	var (
		h    *testJail
		op   libjail.OperationErrorT
		root = t.TempDir()
	)
	if upsert {
		h, op = createOrUpdate(jailParams(name, root))
	} else {
		h, op = createJail(jailParams(name, root))
	}
	if h != nil {
		trackJail(t, h, true)
	}
	if op.Cause != nil {
		t.Fatalf("create %s: %v", name, &op)
	}
	if h == nil || h.jid <= 0 {
		t.Fatalf("invalid create result: %+v", h)
	}
	t.Logf("created jail name=%s jid=%d", name, h.jid)
	assertRefOpen(t, h)
	return h
}

func getOne(t *testing.T, h *testJail, name string) string {
	t.Helper()
	param, op := libjail.JailGetParam(h.ref, name)
	if op.Cause != nil {
		t.Fatalf("get %s from jid=%d: %v", name, h.jid, &op)
	}
	if param.Name != name || param.NullValue {
		t.Fatalf("unexpected result: %+v", param)
	}
	return param.Value
}

func assertValue(t *testing.T, h *testJail, name, want string) {
	t.Helper()
	if got := getOne(t, h, name); got != want {
		t.Fatalf("jid=%d %s: got %q want %q", h.jid, name, got, want)
	}
}

func jls(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/sbin/jls", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("jls %v: %v\n%s", args, err, output)
	}
	return string(output)
}

// Names/hostnames used by this suite contain no whitespace or shell quotes.
func assertJls(t *testing.T, h *testJail, name, hostname string) {
	t.Helper()
	output := jls(t, "-n", "-j", name, "jid", "name", "host.hostname")
	fields := make(map[string]string)
	for _, field := range strings.Fields(output) {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			t.Fatalf("unexpected jls output: %q", output)
		}
		fields[key] = value
	}
	for key, want := range map[string]string{"jid": strconv.Itoa(h.jid), "name": name, "host.hostname": hostname} {
		if fields[key] != want {
			t.Fatalf("jls %s: got %q want %q; output=%q", key, fields[key], want, output)
		}
	}
}

func assertAbsent(t *testing.T, name string) {
	t.Helper()
	for _, line := range strings.Split(jls(t, "-n", "name"), "\n") {
		if strings.TrimSpace(line) == "name="+name {
			t.Fatalf("jail %s still exists", name)
		}
	}
}

func TestJailLifecycle(t *testing.T) {
	name := uniqueName(t)
	h := createNamed(t, name, false)
	assertValue(t, h, "name", name)
	assertValue(t, h, "jid", strconv.Itoa(h.jid))
	assertJls(t, h, name, name+".invalid")

	names := []string{"host.hostname", "jid", "name"}
	params, op := libjail.JailGetParams(h.ref, names)
	if op.Cause != nil {
		t.Fatal(&op)
	}
	if len(params) != len(names) {
		t.Fatalf("got %d parameters", len(params))
	}
	want := []string{name + ".invalid", strconv.Itoa(h.jid), name}
	for i, param := range params {
		if param.Name != names[i] || param.Value != want[i] || param.NullValue {
			t.Fatalf("parameter %d: %+v", i, param)
		}
	}

	jid, op := updateJail(h, []libjail.GoJailParam{
		{Name: "host.hostname", Value: "updated.invalid"},
		{Name: "host.domainname", Value: "integration.invalid"},
	})
	if op.Cause != nil || jid != h.jid {
		t.Fatalf("update returned jid=%d: %v", jid, &op)
	}
	assertValue(t, h, "host.hostname", "updated.invalid")
	assertValue(t, h, "host.domainname", "integration.invalid")
	assertRefOpen(t, h)

	renamed := uniqueName(t)
	jid, op = libjail.JailUpdateParam(h.ref, libjail.GoJailParam{Name: "name", Value: renamed})
	if op.Cause != nil || jid != h.jid {
		t.Fatalf("rename returned jid=%d: %v", jid, &op)
	}
	assertValue(t, h, "name", renamed)
	assertJls(t, h, renamed, "updated.invalid")
	assertAbsent(t, name)

	if err := removeJail(h); err != nil {
		t.Fatal(err)
	}
	h.removed = true // Never remove a potentially recycled JID during cleanup.
	assertRefOpen(t, h)
	assertAbsent(t, renamed)
}

func TestCreateOrUpdate(t *testing.T) {
	name := uniqueName(t)
	first := createNamed(t, name, true)
	second, op := createOrUpdate([]libjail.GoJailParam{
		{Name: "name", Value: name},
		{Name: "host.hostname", Value: "upserted.invalid"},
	})
	// This call owns a new fd, but the original handle owns removal of the jail.
	if second != nil {
		trackJail(t, second, second.jid != first.jid)
	}
	if op.Cause != nil {
		t.Fatal(&op)
	}
	if second == nil || second.jid != first.jid {
		t.Fatalf("upsert created another jail: first=%+v second=%+v", first, second)
	}
	assertRefOpen(t, first)
	assertRefOpen(t, second)
	assertDistinctRefs(t, first, second)
	assertValue(t, first, "host.hostname", "upserted.invalid")
	assertValue(t, second, "name", name)
	assertJls(t, first, name, "upserted.invalid")
}

func TestJailList(t *testing.T) {
	firstName, secondName := uniqueName(t), uniqueName(t)
	first, second := createNamed(t, firstName, false), createNamed(t, secondName, false)
	items, op, err := libjail.JailLs()
	// Every returned descriptor belongs to us, including those of unrelated jails.
	trackListRefs(t, items)
	if err != nil || op.Cause != nil {
		t.Fatalf("list: %v / %v", err, &op)
	}
	found := make(map[int]bool)
	for _, item := range items {
		expectedName := ""
		if item.Jid == first.jid {
			expectedName = firstName
		}
		if item.Jid == second.jid {
			expectedName = secondName
		}
		if expectedName == "" {
			continue
		}
		if found[item.Jid] {
			t.Fatalf("duplicate jid=%d in list", item.Jid)
		}
		found[item.Jid] = true
		if item.Name != expectedName {
			t.Fatalf("jid=%d: name=%q", item.Jid, item.Name)
		}
		listed := handleFromList(item)
		assertRefOpen(t, listed)
		// In fd mode this also catches closing the descriptor in jail_ls_free.
		assertValue(t, listed, "name", expectedName)
	}
	if !found[first.jid] || !found[second.jid] {
		t.Fatalf("test jails absent from list: %v", found)
	}
}

func TestLibjailDiagnostics(t *testing.T) {
	name := uniqueName(t)
	h := createNamed(t, name, false)
	for _, tc := range []struct {
		name, value string
		stage       libjail.ParamStages
	}{
		{"ymir_integration_unknown_parameter", "x", libjail.STAGE_INIT},
		{"children.max", "not-a-number", libjail.STAGE_IMPORT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jid, op := libjail.JailUpdateParam(h.ref, libjail.GoJailParam{Name: tc.name, Value: tc.value})
			if jid != -1 || op.Cause == nil {
				t.Fatalf("invalid update succeeded: jid=%d", jid)
			}
			var paramError *libjail.ParamErrorT
			var errno syscall.Errno
			if !errors.As(&op, &paramError) || paramError.ParamName != tc.name || paramError.ErrorStage != tc.stage || paramError.ErrorMessage == "" {
				t.Fatalf("parameter diagnostics missing: %v", &op)
			}
			if !errors.As(&op, &errno) || errno == 0 {
				t.Fatalf("errno missing: %v", &op)
			}
		})
	}
	_, op := libjail.JailGetParams(h.ref, []string{"name", "name"})
	if !errors.Is(&op, syscall.EINVAL) {
		t.Fatalf("duplicate names: %v", &op)
	}
	_, op = libjail.JailGetParam(h.ref, "ymir_integration_unknown_parameter")
	var paramError *libjail.ParamErrorT
	if !errors.As(&op, &paramError) || paramError.ErrorStage != libjail.STAGE_INIT {
		t.Fatalf("get diagnostics: %v", &op)
	}
	assertValue(t, h, "host.hostname", name+".invalid")
	assertRefOpen(t, h)

	// A real kernel SET error; creating the same name must not replace the jail.
	root := t.TempDir()
	duplicate, op := createJail(jailParams(name, root))
	if duplicate != nil {
		trackJail(t, duplicate, duplicate.jid != h.jid)
	}
	if !errors.Is(&op, syscall.EEXIST) {
		t.Fatalf("duplicate create: %v", &op)
	}
	if !errors.As(&op, &paramError) || paramError.ErrorStage != libjail.STAGE_SET {
		t.Fatalf("set diagnostics: %v", &op)
	}
	assertJls(t, h, name, name+".invalid")
}
