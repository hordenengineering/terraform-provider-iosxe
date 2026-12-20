// Copyright © 2026 Cisco Systems, Inc. and its affiliates.
// All rights reserved.
//
// Licensed under the Mozilla Public License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://mozilla.org/MPL/2.0/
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
	"encoding/json"
	"strings"
	"testing"

	"github.com/CiscoDevNet/terraform-provider-iosxe/internal/provider/helpers"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
)

const validationMarker = "SYNTH_IOSXE_79a4"

func TestWriteOnlyValidation(t *testing.T) {
	server, err := testAccProtoV6ProviderFactories["iosxe"]()
	if err != nil {
		t.Fatal(err)
	}
	root := tftypes.NewAttributePath()
	check := func(t *testing.T, resource string, config any, want *tftypes.AttributePath, constraint string) {
		t.Helper()
		var logs bytes.Buffer
		ctx := tflogtest.RootLogger(t.Context(), &logs)
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
			TypeName: "iosxe_" + resource, Config: &tfprotov6.DynamicValue{JSON: raw},
			ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: true},
		})
		if err != nil {
			t.Fatal("validation RPC failed")
		}
		matched := false
		for _, d := range resp.Diagnostics {
			if strings.Contains(d.Summary+d.Detail+d.Attribute.String(), validationMarker) {
				t.Error("diagnostic disclosed synthetic input")
			}
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				if want == nil || !want.Equal(d.Attribute) || !strings.Contains(d.Detail, constraint) || matched {
					t.Errorf("unexpected validation error, expected path %v and constraint %q", want, constraint)
				}
				matched = true
			}
		}
		if want != nil && !matched {
			t.Errorf("missing validation at %v", want)
		}
		if strings.Contains(logs.String(), validationMarker) {
			t.Error("provider log disclosed synthetic input")
		}
	}
	for _, attr := range []string{"password", "password_wo"} {
		t.Run("BGP_"+attr, func(t *testing.T) {
			for _, value := range []any{nil, "a", strings.Repeat("a", 52), "", validationMarker + strings.Repeat("b", 53)} {
				var want *tftypes.AttributePath
				if value != nil && (value == "" || len(value.(string)) > 52) {
					want = root.WithAttributeName(attr)
				}
				check(t, "bgp_neighbor", map[string]any{"asn": "64512", "ip": "192.0.2.1", attr: value}, want, "52")
			}
		})
		t.Run("CTS_"+attr, func(t *testing.T) {
			const peers = "sxp_connection_peers_ipv4"
			for _, value := range []string{"default", "none", "key-chain", validationMarker} {
				var want *tftypes.AttributePath
				if value == validationMarker {
					want = root.WithAttributeName(peers).WithElementKeyInt(1).WithAttributeName(attr)
				}
				check(t, "cts", map[string]any{peers: []any{map[string]string{"ip": "192.0.2.1", attr: "none"}, map[string]string{"ip": "192.0.2.2", attr: value}}}, want, "key-chain")
			}
		})
	}
	t.Run("independent HSRP entries", func(t *testing.T) {
		for _, field := range []string{"authentication_word_wo", "authentication_text_wo"} {
			rows := []map[string]any{{"group_number": 1, "authentication_word_wo": "12345678"}, {"group_number": 2, field: validationMarker}}
			cfg := map[string]any{"type": "Vlan", "name": "1", "standby_list": rows}
			check(t, "interface_hsrp", cfg, root.WithAttributeName("standby_list").WithElementKeyInt(1).WithAttributeName(field), "8")
			rows[1][field] = ""
			check(t, "interface_hsrp", cfg, nil, "")
		}
	})
	t.Run("both", func(t *testing.T) {
		check(t, "cts", map[string]any{"sxp_default_password": "regular", "sxp_default_password_wo": "replacement", "sxp_default_password_wo_version": 0}, nil, "")
		check(t, "cts", map[string]any{"sxp_default_password": "regular", "sxp_default_password_wo": strings.Repeat(validationMarker, 11)}, root.WithAttributeName("sxp_default_password_wo"), "162")
	})
	for _, tc := range []struct{ list, key string }{{"hosts", "community_or_user"}, {"vrf_hosts", "community_or_user"}, {"snmp_communities", "name"}} {
		t.Run(tc.list, func(t *testing.T) {
			row := map[string]string{tc.key: validationMarker}
			if tc.list != "snmp_communities" {
				row["ip_address"] = "192.0.2.1"
			}
			if tc.list == "vrf_hosts" {
				row["vrf"] = "blue"
			}
			cfg := map[string]any{tc.list: []any{row}}
			check(t, "snmp_server", cfg, nil, "")
			row[tc.key+"_wo"] = validationMarker
			check(t, "snmp_server", cfg, nil, "")
			row[tc.key+"_wo"] = validationMarker + "-other"
			check(t, "snmp_server", cfg, root.WithAttributeName(tc.list).WithElementKeyInt(0).WithAttributeName(tc.key+"_wo"), "match")
		})
	}
}

func TestWriteOnlyStableSNMPIdentity(t *testing.T) {
	ctx := t.Context()
	a, b := types.StringValue("first"), types.StringValue("second")
	row := func(name, wo types.String) SNMPServerSnmpCommunities {
		return SNMPServerSnmpCommunities{Name: name, NameWO: wo}
	}
	state := SNMPServer{SnmpCommunities: []SNMPServerSnmpCommunities{row(a, types.StringNull()), row(b, types.StringNull())}}
	config := SNMPServer{SnmpCommunities: []SNMPServerSnmpCommunities{row(b, types.StringValue(validationMarker)), row(a, a)}}
	body := state.toBodyXML(ctx, config)
	if strings.Contains(body, validationMarker) || !strings.Contains(body, "<name>second</name>") {
		t.Error("alias changed the device identity")
	}
	plan := SNMPServer{SnmpCommunities: state.SnmpCommunities[:1]}
	deletion := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, config))
	if !strings.Contains(deletion, "<name>second</name>") || !strings.Contains(deletion, `operation="remove"`) {
		t.Error("missing removed entry")
	}
	var imported SNMPServer
	imported.fromBodyXML(ctx, yangReply(body))
	if len(imported.SnmpCommunities) != 2 || !imported.SnmpCommunities[1].Name.Equal(b) || !imported.SnmpCommunities[1].NameWO.IsNull() {
		t.Fatal("full read must import only regular identifiers")
	}
	imported.updateFromBodyXML(ctx, yangReply("<native><snmp-server/></native>"))
	if len(imported.SnmpCommunities) != 2 || !imported.SnmpCommunities[1].Name.Equal(b) {
		t.Fatal("refresh lost the state-backed identifier")
	}
	destroy := state.addDeletePathsXML(ctx, "")
	if !strings.Contains(destroy, "<name>first</name>") || !strings.Contains(destroy, "<name>second</name>") {
		t.Error("missing state-backed delete keys")
	}
}

func TestWriteOnlySNMPIdentityApply(t *testing.T) {
	ctx := t.Context()
	r := &SNMPServerResource{} // Deliberately no provider. Rejected requests must return before device lookup.
	f := newSecretFixture(t, r, writeOnlySNMPServer)
	server, err := testAccProtoV6ProviderFactories["iosxe"]()
	if err != nil {
		t.Fatal(err)
	}
	model := func(id, alias types.String) SNMPServer {
		return SNMPServer{EnableTrapsBgpCbgp2StateChanges: types.ListNull(types.StringType),
			SnmpCommunities: []SNMPServerSnmpCommunities{{Name: id, NameWO: alias}}}
	}
	id := types.StringValue(validationMarker)
	unknown, none := types.StringUnknown(), types.StringNull()
	prior := f.raw(t, model(id, none))
	for _, tc := range []struct {
		name                    string
		regular, alias, planned types.String
		field                   string
	}{
		{"divergent", id, types.StringValue("different"), id, "name_wo"},
		{"unresolved alias", id, unknown, id, "name_wo"},
		{"unresolved key", unknown, id, id, "name"},
		{"unresolved plan", id, none, unknown, "name"},
		{"different plan", id, id, types.StringValue("another"), "name_wo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tfsdk.Config{Schema: prior.Schema, Raw: f.raw(t, model(tc.regular, tc.alias)).Raw}
			plan := f.raw(t, model(tc.planned, none))
			if tc.alias.IsUnknown() || tc.regular.IsUnknown() {
				value, err := tfprotov6.NewDynamicValue(cfg.Raw.Type(), cfg.Raw)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
					TypeName: "iosxe_snmp_server", Config: &value, ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: true},
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range resp.Diagnostics {
					if d.Severity == tfprotov6.DiagnosticSeverityError || strings.Contains(d.Summary+d.Detail, validationMarker) {
						t.Error("validation must defer unknown identity safely")
					}
				}
			}
			var create resource.CreateResponse
			r.Create(ctx, resource.CreateRequest{Config: cfg, Plan: plan}, &create)
			var update resource.UpdateResponse
			r.Update(ctx, resource.UpdateRequest{Config: cfg, Plan: plan, State: tfsdk.State{Schema: prior.Schema, Raw: prior.Raw}}, &update)
			for _, ds := range []diag.Diagnostics{create.Diagnostics, update.Diagnostics} {
				if !ds.HasError() {
					t.Fatal("apply accepted invalid identity")
				}
				d, ok := ds[0].(diag.DiagnosticWithPath)
				if !ok || !d.Path().Equal(path.Root("snmp_communities").AtListIndex(0).AtName(tc.field)) || !strings.Contains(d.Summary(), "sensitive identifier") {
					t.Error("missing targeted identity diagnostic")
				}
				for _, item := range ds {
					if strings.Contains(item.Summary()+item.Detail(), validationMarker) {
						t.Error("apply disclosed synthetic identity")
					}
				}
			}
		})
	}
	cfg := model(id, id)
	cfg.SnmpCommunities = append(cfg.SnmpCommunities, SNMPServerSnmpCommunities{Name: types.StringValue("other")})
	cfg.Hosts = []SNMPServerHosts{{IpAddress: types.StringValue("192.0.2.1"), CommunityOrUser: id, CommunityOrUserWO: id}}
	cfg.VrfHosts = []SNMPServerVrfHosts{{IpAddress: types.StringValue("192.0.2.1"), Vrf: types.StringValue("blue"), CommunityOrUser: id, CommunityOrUserWO: id}}
	f.create(t, cfg)
	for _, data := range f.private {
		if bytes.Contains(data, []byte(validationMarker)) {
			t.Fatal("identity persisted in private state")
		}
	}
	plan := model(id, none)
	plan.SnmpCommunities = append([]SNMPServerSnmpCommunities{cfg.SnmpCommunities[1]}, plan.SnmpCommunities...)
	if d := helpers.ValidateSensitiveIdentity(ctx, tfsdk.Config{Schema: prior.Schema, Raw: f.raw(t, cfg).Raw}, f.raw(t, plan), "snmp_communities", "name"); d.HasError() {
		t.Fatal("reordered keys did not match")
	}
}

func TestWriteOnlyVTPCompatibility(t *testing.T) {
	f := newSecretFixture(t, &VTPResource{}, writeOnlyVTP)
	attrs := f.schema.Schema.Attributes
	alias := attrs["password_secret_wo"].(schema.StringAttribute)
	version := attrs["password_secret_wo_version"].(schema.Int64Attribute)
	if !alias.Optional || !alias.WriteOnly || alias.DeprecationMessage == "" || !version.Optional || version.DeprecationMessage == "" {
		t.Fatal("legacy alias and version must remain optional and deprecated")
	}
	ctx := t.Context()
	cfg := VTP{PasswordSecretWO: types.StringValue(validationMarker)}
	if (VTP{}).toBodyXML(ctx, cfg) != "" {
		t.Fatal("legacy alias emitted a payload")
	}
	body := (VTP{PasswordSecret: types.BoolValue(true)}).toBodyXML(ctx, cfg)
	if !strings.Contains(body, "<secret") || strings.Contains(body, validationMarker) {
		t.Fatal("expected only the Boolean secret flag")
	}
}

func TestWriteOnlySNMPDestroy(t *testing.T) {
	ctx := t.Context()
	transport := &diagnosticTransport{}
	r := &SNMPServerResource{data: transport.provider()}
	f := newSecretFixture(t, r, writeOnlySNMPServer)
	for _, mode := range []string{"attributes", "all"} {
		model := SNMPServer{DeleteMode: types.StringValue(mode), EnableTrapsBgpCbgp2StateChanges: types.ListNull(types.StringType),
			Hosts: []SNMPServerHosts{{IpAddress: types.StringValue("192.0.2.1"), CommunityOrUser: types.StringValue(validationMarker)}}}
		p := f.raw(t, model)
		req := resource.DeleteRequest{State: tfsdk.State{Schema: p.Schema, Raw: p.Raw}}
		resp := resource.DeleteResponse{State: req.State}
		transport.body = ""
		r.Delete(ctx, req, &resp)
		if resp.Diagnostics.HasError() || !strings.Contains(transport.body, `operation="remove"`) {
			t.Fatalf("%s destroy failed", mode)
		}
		if mode == "attributes" {
			if !strings.Contains(transport.body, "<community-or-user>"+validationMarker+"</community-or-user>") || !strings.Contains(transport.body, "<ip-address>192.0.2.1</ip-address>") {
				t.Fatal("missing composite key on entry deletion")
			}
		} else if strings.Contains(transport.body, validationMarker) || !strings.Contains(transport.body, "<snmp-server") {
			t.Fatal("full delete must target the container")
		}
	}
}

func TestWriteOnlyFrameworkSetConstraint(t *testing.T) {
	s := schema.Schema{Attributes: map[string]schema.Attribute{
		"rows": schema.SetNestedAttribute{Optional: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"credential_wo": schema.StringAttribute{Optional: true, WriteOnly: true},
		}}},
	}}
	for _, d := range s.ValidateImplementation(t.Context()) {
		if d.Severity() == diag.SeverityError && strings.Contains(d.Detail(), "rows") && strings.Contains(d.Detail(), "WriteOnly child") {
			return
		}
	}
	t.Fatal("expected the framework to reject write-only values in set entries")
}
