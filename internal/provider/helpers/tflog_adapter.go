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
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/netascode/go-netconf"
)

// TflogAdapter only forwards known NETCONF events and typed metadata. XML,
// device identifiers, free-form messages and even field names can contain
// credentials. Never format arbitrary values or rely on XML redaction.
type TflogAdapter struct{}

var _ netconf.Logger = (*TflogAdapter)(nil)

func (*TflogAdapter) Debug(ctx context.Context, msg string, fields ...any) {
	logNetconf(ctx, tflog.SubsystemDebug, msg, fields)
}

func (*TflogAdapter) Info(ctx context.Context, msg string, fields ...any) {
	logNetconf(ctx, tflog.SubsystemInfo, msg, fields)
}

func (*TflogAdapter) Warn(ctx context.Context, msg string, fields ...any) {
	logNetconf(ctx, tflog.SubsystemWarn, msg, fields)
}

func (*TflogAdapter) Error(ctx context.Context, msg string, fields ...any) {
	logNetconf(ctx, tflog.SubsystemError, msg, fields)
}

func logNetconf(ctx context.Context, emit func(context.Context, string, string, ...map[string]any), msg string, fields []any) {
	if ctx == nil {
		return
	}
	switch msg {
	case "NETCONF connection established", "NETCONF capabilities discovered", "NETCONF connection closed",
		"NETCONF driver close timeout, connection may leak", "NETCONF reconnecting",
		"NETCONF driver close error during reconnect ignored", "NETCONF driver close timeout during reconnect",
		"NETCONF transport error detected, reconnecting", "NETCONF operation retry",
		"NETCONF RPC request", "NETCONF RPC response", "NETCONF transient error detected",
		"NETCONF reconnection successful", "NETCONF waiting for lock release",
		"NETCONF lock release timeout exceeded", "NETCONF RPC error", "NETCONF operation failed",
		"NETCONF retry backoff":
	default:
		// This includes all XML events, even malformed and truncated bodies.
		return
	}
	safe := map[string]any{}
	for i := 0; i+1 < len(fields); i += 2 {
		key, _ := fields[i].(string)
		value := fields[i+1]
		switch key {
		case "attempt", "maxRetries", "retries", "index", "errorCount", "count":
			if n, ok := value.(int); ok && n >= 0 {
				safe[key] = n
			}
		case "ok", "transient", "lockDenied", "lockPolling":
			if b, ok := value.(bool); ok {
				safe[key] = b
			}
		case "elapsed", "timeout", "delay":
			if s, ok := value.(string); ok {
				if duration, err := time.ParseDuration(s); err == nil {
					safe[key] = duration.String()
				}
			}
		default:
			if s, ok := value.(string); ok && safeNetconfToken(key, s) {
				safe[key] = s
			}
		}
	}
	emit(tflog.NewSubsystem(ctx, "netconf"), "netconf", msg, safe)
}
