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

package provider

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/CiscoDevNet/terraform-provider-iosxe/internal/provider/helpers"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
	"github.com/netascode/go-netconf"
)

const rpcMarker = "SYNTH_IOSXE_RPC_2857"

// No network. Exercise the generated and handwritten resource paths with
// the same logger events and error types used by go-netconf.
type diagnosticTransport struct {
	helpers.NetconfTransport
	logger helpers.TflogAdapter
	body   string
	filter netconf.Filter
	reply  netconf.Res
	err    error
}

func (*diagnosticTransport) Open() error                     { return nil }
func (*diagnosticTransport) ServerHasCapability(string) bool { return true }

func (d *diagnosticTransport) GetConfig(ctx context.Context, source string, filter netconf.Filter, _ ...func(*netconf.Req)) (netconf.Res, error) {
	d.filter = filter
	d.logger.Debug(ctx, "NETCONF RPC request XML", "xml", filter.Content)
	d.logger.Debug(ctx, "NETCONF RPC response XML", "xml", d.reply.Res.String())
	d.logger.Debug(ctx, "NETCONF RPC response", "operation", "get-config", "ok", d.err == nil)
	return d.reply, d.err
}

func (d *diagnosticTransport) EditConfig(ctx context.Context, target, body string, _ ...func(*netconf.Req)) (netconf.Res, error) {
	d.body = body
	d.logger.Debug(ctx, "NETCONF RPC request", "operation", "edit-config", "target", target)
	d.logger.Debug(ctx, "NETCONF RPC request XML", "xml", body)
	d.logger.Error(ctx, "NETCONF operation failed", "error", d.err)
	return d.reply, d.err
}

func (d *diagnosticTransport) provider() *IosxeProviderData {
	return &IosxeProviderData{Devices: map[string]*IosxeProviderDataDevice{"": {Managed: true, ReuseConnection: true, NetconfClient: helpers.NewNetconfClient(d)}}}
}

func checkRPCFailure(t *testing.T, logs *bytes.Buffer, diags diag.Diagnostics, op string) {
	t.Helper()
	if len(diags) != 1 || !diags.HasError() || !strings.Contains(diags[0].Detail(), "access-denied") || !strings.Contains(logs.String(), op) {
		t.Fatal("missing operation log or classified RPC failure")
	}
	if strings.Contains(logs.String()+diags[0].Summary()+diags[0].Detail(), rpcMarker) {
		t.Fatal("synthetic marker in logs or Terraform diagnostics")
	}
}

func TestNetconfResourceDiagnostics(t *testing.T) {
	rpc := &netconf.NetconfError{Message: rpcMarker, Errors: []netconf.ErrorModel{{ErrorTag: "access-denied", ErrorPath: "/server[name='" + rpcMarker + "']", ErrorMessage: "key " + rpcMarker}}}
	transport := &diagnosticTransport{err: fmt.Errorf("device echoed %s: %w", rpcMarker, rpc)}
	r := &TACACSResource{data: transport.provider()}
	f := newSecretFixture(t, r, writeOnlyTACACS)
	model := TACACS{Name: types.StringValue(rpcMarker + "-name"), Id: types.StringValue(rpcMarker + "-id")}
	for _, wo := range []bool{false, true} {
		t.Run(fmt.Sprintf("write_only=%t", wo), func(t *testing.T) {
			var logs bytes.Buffer
			ctx := tflogtest.RootLogger(t.Context(), &logs)
			plan, config := model, model
			secret := types.StringValue(rpcMarker + "<&")
			if wo {
				config.KeyWO = secret
			} else {
				plan.Key = secret
				config.Key = secret
			}
			req := resource.CreateRequest{Plan: f.raw(t, plan), Config: tfsdk.Config{Schema: f.schema.Schema, Raw: f.raw(t, config).Raw}}
			var resp resource.CreateResponse
			transport.body = ""
			r.Create(ctx, req, &resp)
			checkRPCFailure(t, &logs, resp.Diagnostics, "edit-config")
			if transport.body != plan.toBodyXML(ctx, config) || !strings.Contains(transport.body, rpcMarker+"&lt;&amp;") {
				t.Fatal("secret missing or payload changed")
			}
		})
	}
	t.Run("refresh", func(t *testing.T) {
		var logs bytes.Buffer
		ctx := tflogtest.RootLogger(t.Context(), &logs)
		req := resource.ReadRequest{State: tfsdk.State{Schema: f.schema.Schema, Raw: f.raw(t, model).Raw}}
		var resp resource.ReadResponse
		r.Read(ctx, req, &resp)
		checkRPCFailure(t, &logs, resp.Diagnostics, "get-config")
		if transport.filter != helpers.GetXpathFilter(model.getXPath()) {
			t.Fatal("request filter changed")
		}
	})
}

func TestNetconfYangReadDiagnostics(t *testing.T) {
	var logs bytes.Buffer
	ctx := tflogtest.RootLogger(t.Context(), &logs)
	path := "/native/community-config[name=" + rpcMarker + "]"
	xml := "<native><community-config><name>" + rpcMarker + "</name><unexpected>$9$" + rpcMarker + "</unexpected></community-config></native>"
	transport := &diagnosticTransport{reply: netconf.Res{Res: yangReply(xml)}}
	ds := &YangDataSource{data: transport.provider()}
	var schema datasource.SchemaResponse
	ds.Schema(ctx, datasource.SchemaRequest{}, &schema)
	config := tfsdk.State{Schema: schema.Schema}
	if diags := config.Set(ctx, YangDataSourceModel{Path: types.StringValue(path), Attributes: types.MapNull(types.StringType)}); diags.HasError() {
		t.Fatal("invalid test config")
	}
	req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schema.Schema, Raw: config.Raw}}
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: schema.Schema}}
	ds.Read(ctx, req, &resp)
	var got YangDataSourceModel
	if resp.Diagnostics.HasError() || resp.State.Get(ctx, &got).HasError() || !types.StringValue("$9$"+rpcMarker).Equal(got.Attributes.Elements()["unexpected"]) {
		t.Fatal("device response did not reach normal data source processing")
	}
	if strings.Contains(logs.String(), rpcMarker) || !strings.Contains(logs.String(), "Read finished successfully") {
		t.Fatal("unexpected YANG read diagnostics")
	}
}
