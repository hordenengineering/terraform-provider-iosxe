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
	"fmt"
	"maps"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netascode/xmldot"
)

func TestWriteOnlyUsernameSecret(t *testing.T) {
	for _, tc := range []struct {
		name               string
		regular, writeOnly types.String
		want               types.String
	}{
		{"write-only", types.StringNull(), types.StringValue("wo"), types.StringValue("wo")},
		{"XML metacharacters", types.StringNull(), types.StringValue("a<&>b"), types.StringValue("a<&>b")},
		{"regular", types.StringValue("regular"), types.StringNull(), types.StringValue("regular")},
		{"both", types.StringValue("regular"), types.StringValue("wo"), types.StringValue("wo")},
		{"unknown regular", types.StringUnknown(), types.StringValue("wo"), types.StringValue("wo")},
		{"unknown regular alone", types.StringUnknown(), types.StringNull(), types.StringNull()},
		{"neither", types.StringNull(), types.StringNull(), types.StringNull()},
		{"unknown write-only", types.StringNull(), types.StringUnknown(), types.StringNull()},
		{"unknown write-only masks regular", types.StringValue("regular"), types.StringUnknown(), types.StringNull()},
		{"empty regular", types.StringValue(""), types.StringNull(), types.StringValue("")},
		{"empty write-only", types.StringNull(), types.StringValue(""), types.StringValue("")},
		{"empty write-only overrides regular", types.StringValue("regular"), types.StringValue(""), types.StringValue("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := Username{Name: types.StringValue("test"), SecretEncryption: types.StringValue("8"), Secret: tc.regular}
			body := plan.toBodyXML(t.Context(), Username{SecretWO: tc.writeOnly})
			leaf := xmldot.Get(body, "native.username.secret.secret")
			if leaf.Exists() != !tc.want.IsNull() || leaf.String() != tc.want.ValueString() {
				t.Fatalf("unexpected secret leaf in %s", body)
			}
		})
	}
}

func TestWriteOnlyUsernameRefresh(t *testing.T) {
	// The device can return an encrypted value even when the secret is write-only.
	res := xmldot.Result{Type: xmldot.Element, Raw: `<data><native><username><name>test</name><privilege>15</privilege><secret><secret>device-value</secret></secret></username></native></data>`}
	for _, tc := range []struct {
		name    string
		secret  types.String
		version types.Int64
	}{
		{"write-only", types.StringNull(), types.Int64Value(2)},
		{"regular", types.StringValue("configured"), types.Int64Null()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := Username{Name: types.StringValue("test"), Privilege: types.Int64Value(1), Secret: tc.secret, SecretWOVersion: tc.version}
			state.updateFromBodyXML(t.Context(), res)
			if state.Privilege.ValueInt64() != 15 {
				t.Fatal("refresh did not read the username")
			}
			if !state.SecretWO.IsNull() || !state.Secret.Equal(tc.secret) || !state.SecretWOVersion.Equal(tc.version) {
				t.Fatal("refresh changed the configured secret or its version")
			}
		})
	}
}

func TestWriteOnlyTACACSUpdate(t *testing.T) {
	plan := TACACS{Name: types.StringValue("test")}
	state := plan
	state.Key = types.StringValue("old")
	for _, tc := range []struct {
		name   string
		key    types.String
		remove bool
	}{
		{"switch to write-only", types.StringValue("new"), false},
		{"remove regular key", types.StringNull(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := plan.toBodyXML(t.Context(), TACACS{KeyWO: tc.key})
			body = plan.addDeletedItemsXML(t.Context(), state, body)
			const path = "native.tacacs.server.key"
			removed := xmldot.Get(body, path+".@operation").String() == "remove"
			if removed != tc.remove || xmldot.Get(body, path+".key").String() != tc.key.ValueString() {
				t.Fatalf("unexpected key update in %s", body)
			}
		})
	}
}

func TestWriteOnlyTACACSRotation(t *testing.T) {
	state := TACACS{Name: types.StringValue("test"), KeyWOVersion: types.Int64Value(1)}
	plan := state
	plan.KeyWOVersion = types.Int64Value(2)
	config := plan
	config.KeyWO = types.StringValue("rotated")
	const path = "native.tacacs.server.key"
	body := plan.addDeletedItemsXML(t.Context(), state, plan.toBodyXML(t.Context(), config))
	if xmldot.Get(body, path+".key").String() != "rotated" || xmldot.Get(body, path+".@operation").Exists() {
		t.Fatalf("unexpected rotation in %s", body)
	}

	// Switch back to a state-backed key after rotation.
	regular := TACACS{Name: state.Name, Key: types.StringValue("regular")}
	body = regular.addDeletedItemsXML(t.Context(), plan, regular.toBodyXML(t.Context(), regular))
	if xmldot.Get(body, path+".key").String() != "regular" || xmldot.Get(body, path+".@operation").Exists() {
		t.Fatalf("unexpected regular key update in %s", body)
	}
}

func TestWriteOnlyCompositePeerUpdate(t *testing.T) {
	// Each key component is shared with another peer. Only the pair identifies the secret.
	first, second := types.StringValue("192.0.2.1"), types.StringValue("192.0.2.2")
	blue, red := types.StringValue("blue"), types.StringValue("red")
	state := CTS{SxpConnectionPeersIpv4Vrf: []CTSSxpConnectionPeersIpv4Vrf{
		{Ip: first, Vrf: red, Password: types.StringValue("default")},
		{Ip: first, Vrf: blue, Password: types.StringValue("none")},
		{Ip: second, Vrf: red, PasswordWOVersion: types.Int64Value(1)},
	}}
	plan := CTS{SxpConnectionPeersIpv4Vrf: []CTSSxpConnectionPeersIpv4Vrf{
		{Ip: first, Vrf: blue}, {Ip: first, Vrf: red}, {Ip: second, Vrf: blue},
	}}
	config := CTS{SxpConnectionPeersIpv4Vrf: []CTSSxpConnectionPeersIpv4Vrf{
		{Ip: second, Vrf: blue, PasswordWO: types.StringValue("default")},
		{Ip: first, Vrf: red},
		{Ip: first, Vrf: blue, PasswordWO: types.StringValue("key-chain")},
	}}
	body := plan.addDeletedItemsXML(t.Context(), state, plan.toBodyXML(t.Context(), config))
	const path = "native.cts.sxp.connection.peer.ipv4-with-vrf"
	type peerKey struct{ ip, vrf string }
	type edit struct{ password, passwordOp, peerOp string }
	want := map[peerKey]edit{
		{first.ValueString(), blue.ValueString()}:  {password: "key-chain"},
		{first.ValueString(), red.ValueString()}:   {passwordOp: "remove"},
		{second.ValueString(), blue.ValueString()}: {password: "default"},
		{second.ValueString(), red.ValueString()}:  {peerOp: "remove"},
	}
	n := xmldot.Get(body, path+".#").Int()
	if n != int64(len(want)) {
		t.Fatalf("expected three peers and a removal in %s", body)
	}
	got := make(map[peerKey]edit)
	for i := range n {
		peer := fmt.Sprintf("%s.%d", path, i)
		key := peerKey{xmldot.Get(body, peer+".ipv4").String(), xmldot.Get(body, peer+".vrf").String()}
		got[key] = edit{
			password:   xmldot.Get(body, peer+".password").String(),
			passwordOp: xmldot.Get(body, peer+".password.@operation").String(),
			peerOp:     xmldot.Get(body, peer+".@operation").String(),
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("expected peer edits %+v, got %+v in %s", want, got, body)
	}
}

func TestWriteOnlyNestedPasswords(t *testing.T) {
	first, second := types.StringValue("192.0.2.1"), types.StringValue("192.0.2.2")
	vrf, other := types.StringValue("blue"), types.StringValue("red")
	plan := MSDP{
		Passwords: []MSDPPasswords{{Addr: first}, {Addr: second}},
		Vrfs: []MSDPVrfs{
			{Vrf: vrf, Passwords: []MSDPVrfsPasswords{{Addr: second}, {Addr: first}}},
			{Vrf: other, Passwords: []MSDPVrfsPasswords{{Addr: second}}},
		},
	}
	config := MSDP{
		Passwords: []MSDPPasswords{
			{Addr: second, PasswordWO: types.StringValue("second")},
			{Addr: first, PasswordWO: types.StringValue("first")},
		},
		Vrfs: []MSDPVrfs{
			{Vrf: other, Passwords: []MSDPVrfsPasswords{{Addr: second, PasswordWO: types.StringValue("other")}}},
			{Vrf: vrf, Passwords: []MSDPVrfsPasswords{
				{Addr: first, PasswordWO: types.StringValue("nested-first")},
				{Addr: second, PasswordWO: types.StringValue("nested")},
			}},
		},
	}
	body := plan.toBodyXML(t.Context(), config)
	state := MSDP{
		Passwords: []MSDPPasswords{{Addr: first, Password: types.StringValue("old")}},
		Vrfs:      []MSDPVrfs{{Vrf: vrf, Passwords: []MSDPVrfsPasswords{{Addr: second, Password: types.StringValue("old")}}}},
	}
	body = plan.addDeletedItemsXML(t.Context(), state, body)
	for path, want := range map[string]string{
		"password.peer-list.0.password":       "first",
		"password.peer-list.1.password":       "second",
		"vrf.0.password.peer-list.0.password": "nested",
		"vrf.0.password.peer-list.1.password": "nested-first",
		"vrf.1.password.peer-list.password":   "other",
	} {
		fullPath := "native.ip.msdp." + path
		if xmldot.Get(body, fullPath).String() != want || xmldot.Get(body, fullPath+".@operation").Exists() {
			t.Errorf("%s: expected %q without a removal in %s", path, want, body)
		}
	}
}

func TestWriteOnlyLineUpdate(t *testing.T) {
	first := types.Int64Value(5)
	plan := Line{Vty: []LineVty{{First: first}}}
	config := Line{Vty: []LineVty{{First: first, PasswordWO: types.StringValue("new")}}}
	state := Line{Vty: []LineVty{{First: first, Password: types.StringValue("old")}}}
	body := plan.toBodyXML(t.Context(), config)
	body = plan.addDeletedItemsXML(t.Context(), state, body)
	const path = "native.line.vty.password.secret"
	if xmldot.Get(body, path).String() != "new" || xmldot.Get(body, path+".@operation").Exists() {
		t.Fatalf("unexpected VTY password update in %s", body)
	}
}

func TestWriteOnlyRequiredPasswordValidation(t *testing.T) {
	server, err := testAccProtoV6ProviderFactories["iosxe"]()
	if err != nil {
		t.Fatal(err)
	}
	root := tftypes.NewAttributePath()
	for _, tc := range []struct {
		name, resource, config string
		wantErrorAt            *tftypes.AttributePath
	}{
		{"SNMP write-only", "iosxe_snmp_server", `{"users":[{"username":"test","grpname":"group","v3_auth_password_wo":"fixture"}]}`, nil},
		{"SNMP regular", "iosxe_snmp_server", `{"users":[{"username":"test","grpname":"group","v3_auth_password":"fixture"}]}`, nil},
		{"SNMP missing", "iosxe_snmp_server", `{"users":[{"username":"test","grpname":"group"}]}`, root.WithAttributeName("users").WithElementKeyInt(0).WithAttributeName("v3_auth_password_wo")},
		{"SNMP sensitive identifier required", "iosxe_snmp_server", `{"snmp_communities":[{"name_wo":"fixture"}]}`, root.WithAttributeName("snmp_communities").WithElementKeyInt(0).WithAttributeName("name")},
		{"OSPF interface reference required", "iosxe_interface_ospf", `{"name":"1"}`, root.WithAttributeName("type")},
		{"MSDP write-only", "iosxe_msdp", `{"passwords":[{"addr":"192.0.2.1","password_wo":"fixture"}]}`, nil},
		{"MSDP both", "iosxe_msdp", `{"passwords":[{"addr":"192.0.2.1","password":"regular","password_wo":"fixture"}]}`, nil},
		{"MSDP version alone", "iosxe_msdp", `{"passwords":[{"addr":"192.0.2.1","password_wo_version":1}]}`, root.WithAttributeName("passwords").WithElementKeyInt(0).WithAttributeName("password_wo")},
		{"MSDP nested write-only", "iosxe_msdp", `{"vrfs":[{"vrf":"blue","passwords":[{"addr":"192.0.2.1","password_wo":"fixture"}]}]}`, nil},
		{"MSDP nested regular", "iosxe_msdp", `{"vrfs":[{"vrf":"blue","passwords":[{"addr":"192.0.2.1","password":"fixture"}]}]}`, nil},
		{"MSDP nested missing", "iosxe_msdp", `{"vrfs":[{"vrf":"blue","passwords":[{"addr":"192.0.2.1","password_wo":"fixture"},{"addr":"192.0.2.2"}]}]}`, root.WithAttributeName("vrfs").WithElementKeyInt(0).WithAttributeName("passwords").WithElementKeyInt(1).WithAttributeName("password_wo")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := server.ValidateResourceConfig(t.Context(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName:           tc.resource,
				Config:             &tfprotov6.DynamicValue{JSON: []byte(tc.config)},
				ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: true},
			})
			if err != nil {
				t.Fatal(err)
			}
			var errors []string
			for _, diagnostic := range resp.Diagnostics {
				if diagnostic.Severity == tfprotov6.DiagnosticSeverityError {
					if tc.wantErrorAt != nil && !tc.wantErrorAt.Equal(diagnostic.Attribute) {
						t.Errorf("expected validation error at %s, got %s: %s", tc.wantErrorAt, diagnostic.Attribute, diagnostic.Detail)
					}
					errors = append(errors, diagnostic.Detail)
				}
			}
			wantErrors := 0
			if tc.wantErrorAt != nil {
				wantErrors = 1
			}
			if len(errors) != wantErrors {
				t.Fatalf("expected %d validation errors, got %v", wantErrors, errors)
			}
		})
	}
}
