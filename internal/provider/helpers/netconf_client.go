// Copyright © 2025 Cisco Systems, Inc. and its affiliates.
// All rights reserved.
//
// Licensed under the Mozilla Public License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://mozilla.org/MPL/2.0/
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: MPL-2.0

package helpers

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/netascode/go-netconf"
)

// NetconfTransport is the subset of go-netconf used by the provider.
type NetconfTransport interface {
	Open() error
	Close() error
	ServerHasCapability(string) bool
	GetConfig(context.Context, string, netconf.Filter, ...func(*netconf.Req)) (netconf.Res, error)
	RPC(context.Context, string, ...func(*netconf.Req)) (netconf.Res, error)
	EditConfig(context.Context, string, string, ...func(*netconf.Req)) (netconf.Res, error)
	Lock(context.Context, string, ...func(*netconf.Req)) (netconf.Res, error)
	Unlock(context.Context, string, ...func(*netconf.Req)) (netconf.Res, error)
	Commit(context.Context, ...func(*netconf.Req)) (netconf.Res, error)
}

// NetconfClient keeps raw transport errors inside helpers. Resources need
// the original response for processing, but must never log it or its errors.
type NetconfClient struct {
	transport NetconfTransport
}

func NewNetconfClient(transport NetconfTransport) *NetconfClient {
	return &NetconfClient{transport: transport}
}

func (c *NetconfClient) GetConfig(ctx context.Context, source string, filter netconf.Filter, mods ...func(*netconf.Req)) (netconf.Res, error) {
	return diagnosticResult(c.transport.GetConfig(ctx, source, filter, mods...))
}

func (c *NetconfClient) RPC(ctx context.Context, body string, mods ...func(*netconf.Req)) (netconf.Res, error) {
	return diagnosticResult(c.transport.RPC(ctx, body, mods...))
}

func diagnosticResult(res netconf.Res, err error) (netconf.Res, error) {
	if err != nil {
		return res, errors.New(FormatNetconfError(err))
	}
	return res, nil
}

// Only protocol constants are safe to copy from a device or dependency.
// Unknown extensions, arbitrary paths and command echoes stay private.
func safeNetconfToken(key, value string) bool {
	switch key {
	case "operation":
		switch value {
		case "get", "get-config", "edit-config", "copy-config", "delete-config", "lock", "unlock", "commit", "discard", "validate", "rpc":
			return true
		}
	case "target":
		return value == "candidate" || value == "running" || value == "startup"
	case "errorType":
		return value == "application" || value == "protocol" || value == "transport" || value == "rpc"
	case "errorSeverity":
		return value == "error" || value == "warning"
	case "errorTag":
		switch value {
		case "in-use", "invalid-value", "too-big", "missing-attribute", "bad-attribute", "unknown-attribute",
			"missing-element", "bad-element", "unknown-element", "unknown-namespace", "access-denied",
			"lock-denied", "resource-denied", "rollback-failed", "data-exists", "data-missing",
			"operation-not-supported", "operation-failed", "partial-operation", "malformed-message":
			return true
		}
	}
	return false
}

// FormatNetconfError builds a diagnostic without rendering the error chain.
// Even transport errors can contain request data or arbitrary server text.
func FormatNetconfError(err error) string {
	var rpc *netconf.NetconfError
	if !errors.As(err, &rpc) || rpc == nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return "NETCONF operation timed out"
		case errors.Is(err, context.Canceled):
			return "NETCONF operation canceled"
		default:
			return "NETCONF operation failed"
		}
	}
	var details strings.Builder
	details.WriteString("NETCONF ")
	if safeNetconfToken("operation", rpc.Operation) {
		details.WriteString(rpc.Operation)
	} else {
		details.WriteString("operation")
	}
	details.WriteString(" failed")
	if len(rpc.Errors) > 0 {
		fmt.Fprintf(&details, " (%d RPC errors)", len(rpc.Errors))
	}
	for _, e := range rpc.Errors {
		var fields []string
		if safeNetconfToken("errorType", e.ErrorType) {
			fields = append(fields, "type="+e.ErrorType)
		}
		if safeNetconfToken("errorTag", e.ErrorTag) {
			fields = append(fields, "tag="+e.ErrorTag)
		}
		if safeNetconfToken("errorSeverity", e.ErrorSeverity) {
			fields = append(fields, "severity="+e.ErrorSeverity)
		}
		if len(fields) > 0 {
			fmt.Fprintf(&details, " [%s]", strings.Join(fields, ", "))
		}
	}
	return details.String()
}
