//go:build freebsd && cgo

package libjail

/*
#include "jail_freebsd.h"
*/
import "C"

import "fmt"

/* Define operation names who required jailparams */
const (
	OPERATION_JAIL_LIST             = "JailLs"
	OPERATION_JAIL_CREATE           = "JailCreate"
	OPERATION_JAIL_UPDATE           = "JailUpdate"
	OPERATION_JAIL_CREATE_OR_UPDATE = "JailCreateOrUpdate"
	OPERATION_JAIL_PARAM_UPDATE     = "JailParamUpdate"
	OPERATION_JAIL_GET_PARAMS       = "JailGetParams"
	OPERATION_JAIL_GET_PARAM        = "JailGetParam"
)

type ParamStages uint8

const (
	STAGE_INIT ParamStages = 1 << iota
	STAGE_IMPORT
	STAGE_EXPORT
	STAGE_SET
	STAGE_GET
)

// OperationParamsStageMask returns the stages required for a parameter on the
// successful processing path. An empty successful List needs no GET/EXPORT check.
func OperationParamsStageMask(operationName string, paramName string) (ParamStages, []ParamStages, error) {
	switch operationName {
	case OPERATION_JAIL_LIST:
		switch paramName {
		case "lastjid", "desc":
			return STAGE_INIT | STAGE_IMPORT | STAGE_GET, []ParamStages{STAGE_INIT, STAGE_IMPORT, STAGE_GET}, nil
		case "jid":
			return STAGE_INIT | STAGE_GET, []ParamStages{STAGE_INIT, STAGE_GET}, nil
		case "name", "ip4.addr", "ip6.addr":
			return STAGE_INIT | STAGE_GET | STAGE_EXPORT, []ParamStages{STAGE_INIT, STAGE_GET, STAGE_EXPORT}, nil
		default:
			return 0, nil, fmt.Errorf("unsupported parameter %q for operation %s", paramName, operationName)
		}
	case OPERATION_JAIL_GET_PARAMS, OPERATION_JAIL_GET_PARAM:
		if paramName == "" {
			return 0, nil, fmt.Errorf("empty parameter name for operation %s", operationName)
		}
		if paramName == jailParamSelector {
			// A JID selector is exported only when requested; desc is never exported.
			return STAGE_INIT | STAGE_IMPORT | STAGE_GET, []ParamStages{STAGE_INIT, STAGE_IMPORT, STAGE_GET}, nil
		}
		return STAGE_INIT | STAGE_GET | STAGE_EXPORT, []ParamStages{STAGE_INIT, STAGE_GET, STAGE_EXPORT}, nil
	case OPERATION_JAIL_CREATE, OPERATION_JAIL_UPDATE, OPERATION_JAIL_CREATE_OR_UPDATE, OPERATION_JAIL_PARAM_UPDATE:
		if paramName == "" {
			return 0, nil, fmt.Errorf("empty parameter name for operation %s", operationName)
		}
		return STAGE_INIT | STAGE_IMPORT | STAGE_SET, []ParamStages{STAGE_INIT, STAGE_IMPORT, STAGE_SET}, nil
	default:
		return 0, nil, fmt.Errorf("unsupported operation %s", operationName)
	}
}

func ParamStatusMask(paramStatus *C.struct_JailParamStatusT) ParamStages {
	var completed ParamStages
	if bool(paramStatus.init_status) {
		completed |= STAGE_INIT
	}
	if bool(paramStatus.import_status) {
		completed |= STAGE_IMPORT
	}
	if bool(paramStatus.export_status) {
		completed |= STAGE_EXPORT
	}
	if bool(paramStatus.param_set_status) {
		completed |= STAGE_SET
	}
	if bool(paramStatus.param_get_status) {
		completed |= STAGE_GET
	}
	return completed
}

type ParamErrorT struct {
	ParamName    string
	ErrorStage   ParamStages
	ErrorMessage string
}

func (self *ParamErrorT) MaskToString() string {
	switch self.ErrorStage {
	case STAGE_INIT:
		return "init"
	case STAGE_IMPORT:
		return "import"
	case STAGE_EXPORT:
		return "export"
	case STAGE_SET:
		return "set"
	case STAGE_GET:
		return "get"
	default:
		return ""
	}
}

func (self *ParamErrorT) Error() string {
	return fmt.Sprintf("jail parameter %q failed at %s: %s",
		self.ParamName, self.MaskToString(), self.ErrorMessage)
}

func NewParamError(operationName string, cParamStatus *C.struct_JailParamStatusT) (*ParamErrorT, error) {
	var (
		err            error
		requiredMask   ParamStages
		requiredStages []ParamStages
		completedMask  ParamStages
		missing        ParamStages
		missingStage   ParamStages
		errorMessage   string = ""
		paramName      string
	)
	paramName = C.GoString(cParamStatus.name)
	requiredMask, requiredStages, err = OperationParamsStageMask(operationName, paramName)
	if err != nil {
		return nil, err
	}
	completedMask = ParamStatusMask(cParamStatus)
	missing = requiredMask &^ completedMask

	if missing == 0 {
		return nil, nil
	}
	for _, stage := range requiredStages {
		if missing&stage != 0 {
			missingStage = stage
			break
		}
	}
	errorMessage = C.GoString(&cParamStatus.error[0])
	return &ParamErrorT{
		ParamName:    paramName,
		ErrorStage:   missingStage,
		ErrorMessage: errorMessage,
	}, nil
}

type OperationErrorT struct {
	Operation string
	Cause     error
}

func (e *OperationErrorT) Error() string {
	if e.Cause == nil {
		return e.Operation
	}
	return fmt.Sprintf("%s: %v", e.Operation, e.Cause)
}

func (e *OperationErrorT) Unwrap() error { return e.Cause }
