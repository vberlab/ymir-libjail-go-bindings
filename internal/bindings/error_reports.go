package libjail_bindings

type ParamStatusT struct {
	Name     string
	InitOK   bool
	ImportOK bool
	ExportOK bool
	SetOK    bool
	Message  string
}

type OperationErrorT struct {
	Operation string
	Cause     error // errno
	Params    []ParamStatusT
}
