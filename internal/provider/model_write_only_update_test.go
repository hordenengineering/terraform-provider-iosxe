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
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netascode/xmldot"
)

// A leaf can survive serialization even though a remove on an ancestor cancels the write.
func checkSecretWrite(t *testing.T, body, path, want string) {
	t.Helper()
	if leaf := xmldot.Get(body, path); !leaf.Exists() || leaf.String() != want {
		t.Errorf("expected %q at %s in %s", want, path, body)
	}
	for path != "" {
		if op := xmldot.Get(body, path+".@operation").String(); op == "remove" || op == "delete" {
			t.Errorf("unexpected %s at %s in %s", op, path, body)
		}
		i := strings.LastIndexByte(path, '.')
		if i < 0 {
			break
		}
		path = path[:i]
	}
}

func TestWriteOnlyTACACSSelector(t *testing.T) {
	ctx := t.Context()
	const key = "native.tacacs.server.key"
	state := TACACS{Name: types.StringValue("test"), Key: types.StringValue("old"), Encryption: types.StringValue("0"), Timeout: types.Int64Value(10)}
	for _, tc := range []struct {
		name       string
		encryption types.String
	}{
		{"retained", types.StringValue("0")},
		{"removed", types.StringNull()},
		{"changed", types.StringValue("7")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := TACACS{Name: state.Name, Encryption: tc.encryption, Timeout: state.Timeout}
			body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, TACACS{KeyWO: types.StringValue("new")}))
			checkSecretWrite(t, body, key+".key", "new")
			checkSecretWrite(t, body, "native.tacacs.server.timeout", "10")
			if tc.encryption.IsNull() {
				if xmldot.Get(body, key+".encryption.@operation").String() != "remove" {
					t.Fatalf("missing encryption removal in %s", body)
				}
			} else {
				checkSecretWrite(t, body, key+".encryption", tc.encryption.ValueString())
			}
		})
	}
	t.Run("return to regular without selector", func(t *testing.T) {
		previous := TACACS{Name: state.Name, KeyWOVersion: types.Int64Value(1), Encryption: state.Encryption}
		plan := TACACS{Name: state.Name, Key: types.StringValue("regular")}
		body := plan.addDeletedItemsXML(ctx, previous, plan.toBodyXML(ctx, plan))
		checkSecretWrite(t, body, key+".key", "regular")
		if xmldot.Get(body, key+".encryption.@operation").String() != "remove" {
			t.Fatalf("missing encryption removal in %s", body)
		}
	})
	t.Run("remove entire key", func(t *testing.T) {
		plan := TACACS{Name: state.Name, Timeout: state.Timeout}
		body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, plan))
		if xmldot.Get(body, key+".@operation").String() != "remove" || xmldot.Get(body, key+".key").Exists() {
			t.Fatalf("expected key container removal in %s", body)
		}
	})
}

func TestWriteOnlySelectorRemoval(t *testing.T) {
	ctx := t.Context()
	old, replacement := types.StringValue("old"), types.StringValue("new")
	zero := types.StringValue("0")
	asn, ip := types.StringValue("65000"), types.StringValue("192.0.2.1")
	check := func(t *testing.T, body, parent, secret, selector string) {
		t.Helper()
		checkSecretWrite(t, body, parent+"."+secret, "new")
		if xmldot.Get(body, parent+"."+selector+".@operation").String() != "remove" {
			t.Errorf("expected %s removal under %s in %s", selector, parent, body)
		}
	}
	t.Run("global TACACS", func(t *testing.T) {
		state := TACACSServer{Key: old, Encryption: zero}
		plan := TACACSServer{}
		body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, TACACSServer{KeyWO: replacement}))
		check(t, body, "native.tacacs-server.key", "key", "encryption")
	})
	t.Run("RADIUS and PAC", func(t *testing.T) {
		plan := Radius{Name: types.StringValue("test")}
		state := Radius{Name: plan.Name, Key: old, KeyEncryption: zero, PacKey: old, PacKeyEncryption: zero}
		config := Radius{KeyWO: types.StringValue("standard"), PacKeyWO: replacement}
		body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, config))
		check(t, body, "native.radius.server.pac.key", "key", "encryption")
		checkSecretWrite(t, body, "native.radius.server.key.key", "standard")
		if xmldot.Get(body, "native.radius.server.key.encryption.@operation").String() != "remove" {
			t.Errorf("expected independent RADIUS encryption removal in %s", body)
		}
	})
	t.Run("BGP", func(t *testing.T) {
		plan := BGPNeighbor{Asn: asn, Ip: ip}
		state := BGPNeighbor{Asn: asn, Ip: ip, Password: old, PasswordType: types.Int64Value(0), TimersHoldtime: types.Int64Value(90)}
		body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, BGPNeighbor{PasswordWO: replacement}))
		check(t, body, "native.router.bgp.neighbor.password", "text", "enctype")
		if xmldot.Get(body, "native.router.bgp.neighbor.timers.@operation").String() != "remove" {
			t.Errorf("missing unrelated timers removal in %s", body)
		}
	})
	t.Run("BGP VRF", func(t *testing.T) {
		plan := BGPIPv4UnicastVRFNeighbor{Asn: asn, Vrf: types.StringValue("blue"), Ip: ip}
		state := plan
		state.Password, state.PasswordType = old, types.Int64Value(0)
		body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, BGPIPv4UnicastVRFNeighbor{PasswordWO: replacement}))
		check(t, body, "native.router.bgp.address-family.with-vrf.ipv4.vrf.ipv4-unicast.neighbor.password", "text", "enctype")
	})
}

func TestWriteOnlyAAAClientMigration(t *testing.T) {
	ctx := t.Context()
	const parent = "native.aaa.server.radius.dynamic-author"
	first, second, dropped := types.StringValue("192.0.2.1"), types.StringValue("192.0.2.2"), types.StringValue("192.0.2.3")
	state := AAA{ServerRadiusDynamicAuthor: types.BoolValue(true), ServerRadiusDynamicAuthorClients: []AAAServerRadiusDynamicAuthorClients{
		{Ip: second, ServerKey: types.StringValue("old")}, {Ip: first}, {Ip: dropped},
	}}
	plan := AAA{ServerRadiusDynamicAuthorClients: []AAAServerRadiusDynamicAuthorClients{{Ip: first}, {Ip: second}}}
	config := AAA{ServerRadiusDynamicAuthorClients: []AAAServerRadiusDynamicAuthorClients{{Ip: second, ServerKeyWO: types.StringValue("new")}, {Ip: first}}}
	body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, config))
	checkSecretWrite(t, body, parent+".client.1.server-key.string", "new")
	if xmldot.Get(body, parent+".client.1.ip").String() != second.ValueString() ||
		xmldot.Get(body, parent+".client.0.ip").String() != first.ValueString() ||
		xmldot.Get(body, parent+".client.0.server-key").Exists() ||
		xmldot.Get(body, parent+".client.2.ip").String() != dropped.ValueString() ||
		xmldot.Get(body, parent+".client.2.@operation").String() != "remove" {
		t.Fatalf("unexpected client edits in %s", body)
	}
	plan = AAA{}
	body = plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, AAA{}))
	if xmldot.Get(body, parent+".@operation").String() != "remove" {
		t.Fatalf("expected entire dynamic-author removal in %s", body)
	}
}

func TestWriteOnlySNMPSharedCredentials(t *testing.T) {
	ctx := t.Context()
	user := func(group string) SNMPServerUsers {
		return SNMPServerUsers{
			Username: types.StringValue("test"), Grpname: types.StringValue(group),
			V3AuthAlgorithm: types.StringValue("sha"), V3AuthPrivAesAlgorithm: types.StringValue("128"),
		}
	}
	state := SNMPServer{Users: []SNMPServerUsers{user("second"), user("first")}}
	for i := range state.Users {
		state.Users[i].V3AuthPassword = types.StringValue("old-auth")
		state.Users[i].V3AuthPrivAesPassword = types.StringValue("old-privacy")
	}
	state.Users[0].V3AuthPrivAesAccessAclName = types.StringValue("old-acl")
	plan := SNMPServer{Users: []SNMPServerUsers{user("first"), user("second")}}
	config := SNMPServer{Users: []SNMPServerUsers{user("second"), user("first")}}
	for i, item := range config.Users {
		config.Users[i].V3AuthPasswordWO = types.StringValue(item.Grpname.ValueString() + "-auth")
		config.Users[i].V3AuthPrivAesPasswordWO = types.StringValue(item.Grpname.ValueString() + "-privacy")
	}
	body := plan.addDeletedItemsXML(ctx, state, plan.toBodyXML(ctx, config))
	const users = "native.snmp-server.user.names"
	checkSecretWrite(t, body, users+".0.v3.auth-config.password", "first-auth")
	checkSecretWrite(t, body, users+".0.v3.auth-config.priv-config.aes.password", "first-privacy")
	checkSecretWrite(t, body, users+".1.v3.auth-config.password", "second-auth")
	checkSecretWrite(t, body, users+".1.v3.auth-config.priv-config.aes.password", "second-privacy")
	const acl = ".v3.auth-config.priv-config.aes.access-config.acl-name"
	if xmldot.Get(body, users+".0.grpname").String() != "first" || xmldot.Get(body, users+".1.grpname").String() != "second" ||
		xmldot.Get(body, users+".0"+acl).Exists() || xmldot.Get(body, users+".1"+acl+".@operation").String() != "remove" {
		t.Fatalf("expected only the second group's privacy ACL to be removed in %s", body)
	}
}

func TestWriteOnlyRejectedUpdates(t *testing.T) {
	offline := &IosxeProviderData{Devices: map[string]*IosxeProviderDataDevice{"": {Managed: false}}}
	t.Run("unknown key", func(t *testing.T) {
		plan := TACACS{Name: types.StringValue("test")}
		state, config := plan, plan
		state.Key = types.StringValue("old")
		config.KeyWO = types.StringUnknown()
		checkRejectedUpdate(t, &TACACSResource{data: offline}, state, plan, config, "key_wo")
	})
	t.Run("unknown nested password", func(t *testing.T) {
		vrf, addr := types.StringValue("blue"), types.StringValue("192.0.2.1")
		model := func(password, writeOnly types.String) MSDP {
			return MSDP{Vrfs: []MSDPVrfs{{Vrf: vrf, Passwords: []MSDPVrfsPasswords{
				{Addr: addr, Password: password, PasswordWO: writeOnly},
			}}}}
		}
		state := model(types.StringValue("old"), types.StringNull())
		plan := model(types.StringNull(), types.StringNull())
		config := model(types.StringNull(), types.StringUnknown())
		checkRejectedUpdate(t, &MSDPResource{data: offline}, state, plan, config, "password_wo")
	})
	t.Run("explicitly disabled parent", func(t *testing.T) {
		ip := types.StringValue("192.0.2.1")
		state := AAA{ServerRadiusDynamicAuthor: types.BoolValue(true), ServerRadiusDynamicAuthorClients: []AAAServerRadiusDynamicAuthorClients{{Ip: ip, ServerKey: types.StringValue("old")}}}
		plan := AAA{ServerRadiusDynamicAuthor: types.BoolValue(false), ServerRadiusDynamicAuthorClients: []AAAServerRadiusDynamicAuthorClients{{Ip: ip}}}
		config := AAA{ServerRadiusDynamicAuthor: plan.ServerRadiusDynamicAuthor, ServerRadiusDynamicAuthorClients: []AAAServerRadiusDynamicAuthorClients{{Ip: ip, ServerKeyWO: types.StringValue("new")}}}
		checkRejectedUpdate(t, &AAAResource{data: offline}, state, plan, config, "server_radius_dynamic_author")
	})
}

// Exercise Update with an unmanaged device so no NETCONF connection is possible.
func checkRejectedUpdate(t *testing.T, r resource.Resource, state, plan, config any, field string) {
	t.Helper()
	ctx := t.Context()
	var schema resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schema)
	raw := func(value any) tfsdk.Plan {
		t.Helper()
		p := tfsdk.Plan{Schema: schema.Schema}
		if diags := p.Set(ctx, value); diags.HasError() {
			t.Fatal(diags)
		}
		return p
	}
	req := resource.UpdateRequest{
		Plan:   raw(plan),
		State:  tfsdk.State{Schema: schema.Schema, Raw: raw(state).Raw},
		Config: tfsdk.Config{Schema: schema.Schema, Raw: raw(config).Raw},
	}
	resp := resource.UpdateResponse{State: req.State}
	r.Update(ctx, req, &resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), field) || !resp.State.Raw.Equal(req.State.Raw) {
		t.Fatalf("expected %s to stop the update before state changes, got %v", field, resp.Diagnostics)
	}
}
