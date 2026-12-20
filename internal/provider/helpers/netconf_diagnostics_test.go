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
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-log/tflogtest"
	"github.com/hashicorp/terraform-plugin-log/tfsdklog"
	"github.com/netascode/go-netconf"
)

const diagnosticMarker = "IOSXE_SYNTH_74f9"
const encodedMarker = "SU9TWEVfU1lOVEhfNzRmOQ=="

func checkDiagnostics(t *testing.T, output string, want ...string) {
	t.Helper()
	for _, forbidden := range []string{diagnosticMarker, encodedMarker, "<config", "rpc-reply", "errorMessage", "errorPath", "request XML", "response XML"} {
		if strings.Contains(output, forbidden) {
			t.Error("diagnostics exposed synthetic data or RPC content")
			break
		}
	}
	for _, field := range want {
		if !strings.Contains(output, field) {
			t.Errorf("missing safe diagnostic %q", field)
		}
	}
}

func TestNetconfLogBoundary(t *testing.T) {
	for _, level := range []string{"DEBUG", "TRACE"} {
		t.Run(level, func(t *testing.T) {
			t.Setenv("TF_LOG_PROVIDER", level)
			file := filepath.Join(t.TempDir(), "provider.log")
			t.Setenv("TF_LOG_PATH", file)
			t.Setenv("TF_LOG_PATH_MASK", "")
			t.Setenv("TF_ACC_LOG_PATH", "")
			t.Setenv("TF_LOG", "JSON")
			ctx := tfsdklog.ContextWithTestLogging(t.Context(), t.Name())
			ctx = tfsdklog.NewRootProviderLogger(ctx, tfsdklog.WithLevelFromEnv("TF_LOG_PROVIDER"))
			logger := &TflogAdapter{}
			logger.Debug(ctx, "NETCONF RPC request", "operation", "edit-config", "target", "candidate", "sessionID", diagnosticMarker)
			logger.Debug(ctx, "NETCONF RPC response", "operation", "get-config", "ok", true, "errorCount", 0, "messageID", diagnosticMarker)
			logger.Warn(ctx, "NETCONF operation retry", "attempt", 2, "error", diagnosticMarker)
			logger.Info(ctx, "NETCONF waiting for lock release", "timeout", "15s")
			logger.Error(ctx, "NETCONF RPC error", "errorType", "application", "errorTag", "invalid-value", "errorMessage", "command "+diagnosticMarker)
			request := fmt.Sprintf(`<config xmlns:x="urn:iosxe">
  <key>%[1]s&amp;&lt;</key>
  <x:authentication-key><x:md5-cfg>%[1]s</x:md5-cfg></x:authentication-key>
  <wlan-cfg-entry><psk>%[1]s</psk></wlan-cfg-entry>
  <community-config><name>%[1]s</name></community-config>
</config>`, diagnosticMarker)
			response := fmt.Sprintf(`<rpc-reply><data><unknown attr="%[1]s">
  <hash>$9$%[1]s</hash><clear>%[1]s</clear>
</unknown></data></rpc-reply>`, diagnosticMarker)
			logger.Debug(ctx, "NETCONF RPC request XML", "operation", "edit-config", "xml", request)
			logger.Debug(ctx, "NETCONF RPC response XML", "operation", "get-config", "xml", response)

			// Unknown messages, keys and wrong types for otherwise allowed fields.
			logger.Error(ctx, "NETCONF operation failed",
				"error", fmt.Errorf("echo: %w", errors.New(diagnosticMarker)),
				"operation", diagnosticMarker, "target", diagnosticMarker,
				"errorTag", diagnosticMarker, "errorType", diagnosticMarker, "elapsed", diagnosticMarker,
				"ok", []string{diagnosticMarker}, "attempt", map[string]string{"nested": diagnosticMarker},
				diagnosticMarker, encodedMarker, "odd")
			logger.Debug(ctx, diagnosticMarker, "xml", "<broken"+diagnosticMarker)
			logger.Debug(ctx, "NETCONF RPC response XML (truncated)", "xml", diagnosticMarker)
			logger.Error(ctx, "NETCONF RPC error", "errorMessage", encodedMarker)
			logs, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			checkDiagnostics(t, string(logs), "NETCONF RPC request", "edit-config", "candidate", "get-config",
				`"ok":true`, `"errorCount":0`, `"attempt":2`, "15s",
				"application", "invalid-value", "NETCONF operation failed")
		})
	}
}

func syntheticRPCError() *netconf.NetconfError {
	return &netconf.NetconfError{
		Operation: "edit-config", Message: "command failed " + diagnosticMarker, InternalMsg: diagnosticMarker,
		Errors: []netconf.ErrorModel{
			{
				ErrorType: "application", ErrorTag: "invalid-value", ErrorSeverity: "error",
				ErrorPath: "/community-config[name='" + diagnosticMarker + "']", ErrorInfo: "<unclosed>" + diagnosticMarker,
				ErrorMessage: "username example secret " + diagnosticMarker, ErrorAppTag: diagnosticMarker,
			},
			{ErrorType: diagnosticMarker, ErrorTag: diagnosticMarker, ErrorSeverity: diagnosticMarker},
		},
	}
}

func TestNetconfDiagnosticBoundary(t *testing.T) {
	rpc := syntheticRPCError()
	for name, err := range map[string]error{"rpc": rpc, "wrapped": fmt.Errorf("RPC %s: %w", diagnosticMarker, rpc)} {
		t.Run(name, func(t *testing.T) {
			checkDiagnostics(t, FormatNetconfError(err), "edit-config", "application", "invalid-value", "severity=error")
		})
	}
	for name, err := range map[string]error{
		"unknown":   errors.New("<malformed " + diagnosticMarker),
		"operation": &netconf.NetconfError{Operation: diagnosticMarker, Message: diagnosticMarker},
		"timeout":   fmt.Errorf("%s: %w", diagnosticMarker, context.DeadlineExceeded),
	} {
		t.Run(name, func(t *testing.T) { checkDiagnostics(t, FormatNetconfError(err), "NETCONF") })
	}
	if !strings.Contains(rpc.Errors[0].ErrorInfo, diagnosticMarker) {
		t.Fatal("RPC response mutated")
	}
}

type failingNetconfTransport struct {
	NetconfTransport
	openErr error
	rpcBody string
}

func (f *failingNetconfTransport) Open() error { return f.openErr }
func (*failingNetconfTransport) Close() error  { return errors.New(diagnosticMarker) }
func (f *failingNetconfTransport) RPC(_ context.Context, body string, _ ...func(*netconf.Req)) (netconf.Res, error) {
	f.rpcBody = body
	return netconf.Res{Errors: syntheticRPCError().Errors}, fmt.Errorf("echo %s: %w", body, syntheticRPCError())
}

func TestNetconfTransportDiagnostics(t *testing.T) {
	var logs bytes.Buffer
	ctx := tflogtest.RootLogger(t.Context(), &logs)
	transport := &failingNetconfTransport{openErr: fmt.Errorf("%s: %w", diagnosticMarker, context.DeadlineExceeded)}
	client := NewNetconfClient(transport)
	for _, err := range []error{EditConfig(ctx, client, diagnosticMarker, true), Commit(ctx, client), SaveConfig(ctx, client)} {
		if err == nil {
			t.Fatal("expected open failure")
		}
		checkDiagnostics(t, err.Error(), "open", "timed out")
	}
	CloseNetconfConnection(ctx, client, false)
	checkDiagnostics(t, logs.String(), "Failed to close NETCONF connection")
	transport.openErr = nil
	body := "<cli>username example secret " + diagnosticMarker + "</cli>"
	res, err := client.RPC(ctx, body)
	if err == nil || transport.rpcBody != body || len(res.Errors) != 2 || !strings.Contains(res.Errors[0].ErrorMessage, diagnosticMarker) {
		t.Fatal("RPC request or response changed")
	}
	checkDiagnostics(t, err.Error(), "invalid-value")
	if err := SaveConfig(ctx, client); err == nil {
		t.Fatal("expected save failure")
	} else {
		checkDiagnostics(t, err.Error(), "save config", "invalid-value")
	}
}
