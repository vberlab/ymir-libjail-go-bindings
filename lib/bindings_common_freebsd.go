//go:build freebsd && cgo

package libjail

import "sync"

// mu защищает глобальный буфер C.jail_errmsg при одновременных вызовах из горутин.
var mu sync.Mutex

type GoJailParam struct {
	Name  string
	Value string
	// NullValue sends NULL instead of Value (for boolean flags).
	NullValue bool
}
