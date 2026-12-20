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
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CiscoDevNet/terraform-provider-iosxe/internal/provider/helpers"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netascode/xmldot"
)

// Round-trip the provider's private bytes between operations just as the
// framework does. A missing key represents state predating ownership tracking.
type secretPrivate map[string][]byte

func (p secretPrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return p[key], nil
}
func (p secretPrivate) SetKey(_ context.Context, key string, v []byte) diag.Diagnostics {
	p[key] = v
	return nil
}

type secretFixture struct {
	schema  resource.SchemaResponse
	fields  helpers.WriteOnlySchema
	private secretPrivate
}

func newSecretFixture(t *testing.T, r resource.Resource, fields helpers.WriteOnlySchema) secretFixture {
	t.Helper()
	f := secretFixture{fields: fields, private: secretPrivate{}}
	r.Schema(t.Context(), resource.SchemaRequest{}, &f.schema)
	if f.schema.Diagnostics.HasError() {
		t.Fatal(f.schema.Diagnostics)
	}
	return f
}

func (f secretFixture) raw(t *testing.T, model any) tfsdk.Plan {
	t.Helper()
	p := tfsdk.Plan{Schema: f.schema.Schema}
	if d := p.Set(t.Context(), model); d.HasError() {
		t.Fatal(d)
	}
	return p
}

func (f secretFixture) save(t *testing.T, owners helpers.WriteOnlyOwnership, d *diag.Diagnostics) {
	t.Helper()
	owners.Save(t.Context(), f.private, d)
	if d.HasError() {
		t.Fatal(*d)
	}
	for _, data := range f.private {
		if !json.Valid(data) || strings.Contains(string(data), "synthetic") {
			t.Fatalf("unexpected private data: %s", data)
		}
	}
}

func (f secretFixture) create(t *testing.T, model any) {
	t.Helper()
	var d diag.Diagnostics
	config := tfsdk.Config{Schema: f.schema.Schema, Raw: f.raw(t, model).Raw}
	f.save(t, f.fields.Create(config, &d), &d)
}

// Decode the request-local XML inputs, checking that prior state, plan and
// original config are still suitable for use by the framework.
func secretUpdate[T any](t *testing.T, f secretFixture, prior, plan, config T) (T, T) {
	t.Helper()
	ctx := t.Context()
	var d diag.Diagnostics
	state := tfsdk.State{Schema: f.schema.Schema, Raw: f.raw(t, prior).Raw}
	cfg := tfsdk.Config{Schema: f.schema.Schema, Raw: f.raw(t, config).Raw}
	planned := f.raw(t, plan)
	savedState, savedConfig := state, cfg
	owners := f.fields.PrepareUpdate(ctx, f.private, &state, planned, &cfg, &d)
	if d.HasError() {
		t.Fatal(d)
	}
	if !savedState.Raw.Equal(f.raw(t, prior).Raw) || !savedConfig.Raw.Equal(f.raw(t, config).Raw) || !planned.Raw.Equal(f.raw(t, plan).Raw) {
		t.Fatal("modified framework input")
	}
	var old, write T
	d.Append(state.Get(ctx, &old)...)
	d.Append(cfg.Get(ctx, &write)...)
	f.save(t, owners, &d)
	return old, write
}

func secretDelete[T any](t *testing.T, f secretFixture, model T) T {
	t.Helper()
	var d diag.Diagnostics
	state := tfsdk.State{Schema: f.schema.Schema, Raw: f.raw(t, model).Raw}
	f.fields.PrepareDelete(t.Context(), f.private, &state, &d)
	var view T
	d.Append(state.Get(t.Context(), &view)...)
	if d.HasError() {
		t.Fatal(d)
	}
	return view
}

func TestWriteOnlyVersionLifecycle(t *testing.T) {
	ctx := t.Context()
	const key = "native.tacacs.server.key"
	one, two, none := types.Int64Value(1), types.Int64Value(2), types.Int64Null()
	for _, tc := range []struct {
		name          string
		before, after types.Int64
		write         bool
	}{
		{"same version", one, one, false},
		{"increased", one, two, true},
		{"decreased", two, one, true},
		{"add version", none, one, true},
		{"remove version", one, none, false},
		{"unversioned", none, none, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSecretFixture(t, &TACACSResource{}, writeOnlyTACACS)
			prior := TACACS{Name: types.StringValue("test"), Encryption: types.StringValue("0"), KeyWOVersion: tc.before}
			config := prior
			config.KeyWO = types.StringValue("synthetic-initial")
			checkSecretWrite(t, prior.toBodyXML(ctx, config), key+".key", "synthetic-initial")
			f.create(t, config)
			plan := TACACS{Name: prior.Name, Timeout: types.Int64Value(9), KeyWOVersion: tc.after}
			config = plan
			config.KeyWO = types.StringValue("synthetic-changed")
			old, write := secretUpdate(t, f, prior, plan, config)
			body := plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
			if tc.write {
				checkSecretWrite(t, body, key+".key", "synthetic-changed")
			} else if xmldot.Get(body, key+".key").Exists() {
				t.Fatalf("resent unchanged secret in %s", body)
			}
			if xmldot.Get(body, key+".@operation").Exists() || xmldot.Get(body, key+".encryption.@operation").String() != "remove" || xmldot.Get(body, "native.tacacs.server.timeout").Int() != 9 {
				t.Fatalf("unexpected selector or timeout edit in %s", body)
			}
			destroy := secretDelete(t, f, plan)
			if body = destroy.addDeletePathsXML(ctx, ""); xmldot.Get(body, key+".@operation").String() != "remove" {
				t.Fatalf("attribute destroy missed managed key in %s", body)
			}
			// Relinquish only the secret, retaining any version.
			old, write = secretUpdate(t, f, plan, plan, plan)
			body = plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
			if xmldot.Get(body, key+".@operation").String() != "remove" {
				t.Fatalf("missing key removal in %s", body)
			}
			destroy = secretDelete(t, f, plan)
			if body = destroy.addDeletePathsXML(ctx, ""); xmldot.Get(body, key).Exists() {
				t.Fatalf("destroy still owns removed secret in %s", body)
			}
		})
	}
}

func TestWriteOnlyLegacyOwnership(t *testing.T) {
	ctx := t.Context()
	const key = "native.tacacs.server.key"
	prior := TACACS{Name: types.StringValue("test"), KeyWOVersion: types.Int64Value(7), Encryption: types.StringValue("0")}
	plan := TACACS{Name: prior.Name}
	f := newSecretFixture(t, &TACACSResource{}, writeOnlyTACACS)
	for _, tracked := range []bool{false, true} {
		// A version alone never establishes ownership.
		if tracked {
			f.create(t, prior)
		}
		destroy := secretDelete(t, f, prior)
		body := destroy.addDeletePathsXML(ctx, "")
		if xmldot.Get(body, key+".@operation").Exists() || xmldot.Get(body, key+".encryption.@operation").String() != "remove" {
			t.Fatalf("destroy targeted unowned key in %s", body)
		}
		old, write := secretUpdate(t, f, prior, plan, plan)
		body = plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
		if xmldot.Get(body, key+".@operation").Exists() {
			t.Fatalf("removed an unowned key in %s", body)
		}
	}
	f = newSecretFixture(t, &TACACSResource{}, writeOnlyTACACS)
	config := prior
	config.KeyWO = types.StringValue("synthetic-legacy")
	old, write := secretUpdate(t, f, prior, prior, config)
	body := prior.addDeletedItemsXML(ctx, old, prior.toBodyXML(ctx, write))
	if xmldot.Get(body, key+".key").Exists() {
		t.Fatalf("replayed legacy secret in %s", body)
	}
	destroy := secretDelete(t, f, prior)
	if !destroy.Key.IsNull() {
		t.Fatal("claimed ownership without a write")
	}
	plan.KeyWOVersion = types.Int64Value(8)
	config.KeyWOVersion = plan.KeyWOVersion
	old, write = secretUpdate(t, f, prior, plan, config)
	checkSecretWrite(t, plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write)), key+".key", "synthetic-legacy")
	regular := TACACS{Name: prior.Name, Key: types.StringValue("regular")}
	old, write = secretUpdate(t, f, plan, regular, regular)
	checkSecretWrite(t, regular.addDeletedItemsXML(ctx, old, regular.toBodyXML(ctx, write)), key+".key", "regular")
	old, write = secretUpdate(t, f, regular, plan, config)
	checkSecretWrite(t, plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write)), key+".key", "synthetic-legacy")
}

func TestWriteOnlyNestedOwnership(t *testing.T) {
	ctx := t.Context()
	f := newSecretFixture(t, &MSDPResource{}, writeOnlyMSDP)
	vrf := func(name string, v int64, secret types.String) MSDPVrfs {
		return MSDPVrfs{Vrf: types.StringValue(name), Passwords: []MSDPVrfsPasswords{{Addr: types.StringValue("192.0.2.1"), PasswordWOVersion: types.Int64Value(v), PasswordWO: secret}}}
	}
	null := types.StringNull()
	prior := MSDP{Vrfs: []MSDPVrfs{vrf("red", 1, null), vrf("blue", 2, null)}}
	for _, item := range prior.Vrfs {
		item.Passwords[0].Password = types.StringValue("regular")
	}
	plan := MSDP{Vrfs: []MSDPVrfs{vrf("blue", 2, null), vrf("red", 1, null)}}
	config := MSDP{Vrfs: []MSDPVrfs{vrf("red", 1, types.StringValue("synthetic-red")), vrf("blue", 2, types.StringValue("synthetic-blue"))}}
	old, write := secretUpdate(t, f, prior, plan, config)
	const path = "native.ip.msdp.vrf."
	body := plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
	checkSecretWrite(t, body, path+"0.password.peer-list.password", "synthetic-blue")
	checkSecretWrite(t, body, path+"1.password.peer-list.password", "synthetic-red")
	prior = plan
	plan = MSDP{Vrfs: []MSDPVrfs{vrf("red", 1, null), vrf("blue", 3, null)}}
	config = MSDP{Vrfs: []MSDPVrfs{vrf("blue", 3, types.StringValue("synthetic-rotated")), vrf("red", 1, types.StringValue("synthetic-ignore"))}}
	old, write = secretUpdate(t, f, prior, plan, config)
	body = plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
	checkSecretWrite(t, body, path+"1.password.peer-list.password", "synthetic-rotated")
	if xmldot.Get(body, path+"0.password.peer-list.password").Exists() {
		t.Fatalf("rewrote neighbouring VRF in %s", body)
	}
}

func TestWriteOnlyCompositeOwnership(t *testing.T) {
	ctx := t.Context()
	f := newSecretFixture(t, &CTSResource{}, writeOnlyCTS)
	peer := func(ip, vrf string, v int64, secret types.String) CTSSxpConnectionPeersIpv4Vrf {
		return CTSSxpConnectionPeersIpv4Vrf{Ip: types.StringValue(ip), Vrf: types.StringValue(vrf), PasswordWOVersion: types.Int64Value(v), PasswordWO: secret}
	}
	model := func(peers ...CTSSxpConnectionPeersIpv4Vrf) CTS {
		return CTS{SxpConnectionPeersIpv4Vrf: peers, RoleBasedEnforcementVlanLists: types.ListNull(types.Int64Type), RoleBasedPermissionsDefaultAclName: types.ListNull(types.StringType)}
	}
	const first, second = "192.0.2.1", "192.0.2.2"
	null, secret := types.StringNull(), types.StringValue("synthetic-peer")
	f.create(t, model(peer(first, "red", 1, secret), peer(first, "blue", 2, secret), peer(second, "red", 3, secret)))
	prior := model(peer(first, "red", 1, null), peer(first, "blue", 2, null), peer(second, "red", 3, null))
	plan := model(peer(second, "red", 3, null), peer(first, "red", 1, null))
	config := model(peer(first, "red", 1, null), peer(second, "red", 3, secret))
	old, write := secretUpdate(t, f, prior, plan, config)
	body := plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
	const path = "native.cts.sxp.connection.peer.ipv4-with-vrf."
	if xmldot.Get(body, path+"0.password").Exists() || xmldot.Get(body, path+"1.password.@operation").String() != "remove" || xmldot.Get(body, path+"2.@operation").String() != "remove" || xmldot.Get(body, path+"2.vrf").String() != "blue" {
		t.Fatalf("unexpected composite-key removals in %s", body)
	}
	prior = plan
	plan = model(peer(first, "blue", 2, null), peer(second, "red", 3, null), peer(first, "red", 1, null))
	config = model(peer(second, "red", 3, secret), peer(first, "blue", 2, secret), peer(first, "red", 1, null))
	old, write = secretUpdate(t, f, prior, plan, config)
	body = plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
	checkSecretWrite(t, body, path+"0.password", "synthetic-peer")
	if xmldot.Get(body, path+"1.password").Exists() || xmldot.Get(body, path+"2.password").Exists() {
		t.Fatalf("replayed neighbouring password in %s", body)
	}
}

func TestWriteOnlyIndependentPeerSecrets(t *testing.T) {
	ctx := t.Context()
	f := newSecretFixture(t, &CryptoIKEv2KeyringResource{}, writeOnlyCryptoIKEv2Keyring)
	model := func(version int64, local, remote types.String) CryptoIKEv2Keyring {
		return CryptoIKEv2Keyring{Name: types.StringValue("fixture"), Peers: []CryptoIKEv2KeyringPeers{{
			Name: types.StringValue("peer"), PreSharedKeyLocalWO: local, PreSharedKeyLocalWOVersion: types.Int64Value(version), PreSharedKeyRemoteWO: remote, PreSharedKeyRemoteWOVersion: types.Int64Value(1),
		}}}
	}
	null := types.StringNull()
	f.create(t, model(1, types.StringValue("synthetic-local"), types.StringValue("synthetic-remote")))
	prior, plan := model(1, null, null), model(2, null, null)
	old, write := secretUpdate(t, f, prior, plan, model(2, types.StringValue("synthetic-new"), types.StringValue("synthetic-ignore")))
	body := plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
	const path = "native.crypto.ikev2.keyring.peer.pre-shared-key."
	checkSecretWrite(t, body, path+"local-option.key", "synthetic-new")
	if xmldot.Get(body, path+"remote-option.key").Exists() {
		t.Fatalf("rewrote remote key in %s", body)
	}
	old, write = secretUpdate(t, f, plan, plan, model(2, types.StringValue("synthetic-ignore"), null))
	body = plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
	if xmldot.Get(body, path+"local-option.key").Exists() || xmldot.Get(body, path+"remote-option.key.@operation").String() != "remove" {
		t.Fatalf("wrong peer key removal in %s", body)
	}
}

func TestWriteOnlyLineAttributeDestroy(t *testing.T) {
	f := newSecretFixture(t, &LineResource{}, writeOnlyLine)
	first := types.StringValue("0")
	f.create(t, Line{Aux: []LineAux{{First: first, PasswordWO: types.StringValue("synthetic-aux")}}})
	state := Line{Aux: []LineAux{{First: first}}}
	view := secretDelete(t, f, state)
	body := view.addDeletePathsXML(t.Context(), "")
	if xmldot.Get(body, "native.line.aux.password.secret.@operation").String() != "remove" || xmldot.Get(body, "native.line.aux.@operation").Exists() {
		t.Fatalf("expected only the line credential to be removed in %s", body)
	}
}

// Exercise the real framework plan RPC without configuring a device. Private
// data is seeded from the same Save path used after a successful edit.
func TestWriteOnlyPresencePlan(t *testing.T) {
	ctx := t.Context()
	server, err := testAccProtoV6ProviderFactories["iosxe"]()
	if err != nil {
		t.Fatal(err)
	}
	f := newSecretFixture(t, &TACACSResource{}, writeOnlyTACACS)
	state := TACACS{Id: types.StringValue("fixture"), Name: types.StringValue("test"), KeyWOVersion: types.Int64Value(1)}
	prior := f.raw(t, state).Raw
	dynamic := func(value tftypes.Value) *tfprotov6.DynamicValue {
		t.Helper()
		v, err := tfprotov6.NewDynamicValue(value.Type(), value)
		if err != nil {
			t.Fatal(err)
		}
		return &v
	}
	for _, tc := range []struct {
		name                      string
		owned, configured, update bool
	}{
		{"unchanged presence", true, true, false},
		{"remove with retained version", true, false, true},
		{"add with existing version", false, true, true},
		{"version without secret", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := state
			if tc.owned {
				model.KeyWO = types.StringValue("synthetic-initial")
			}
			f.create(t, model)
			private, err := json.Marshal(f.private)
			if err != nil {
				t.Fatal(err)
			}
			config := state
			config.Id = types.StringNull()
			if tc.configured {
				config.KeyWO = types.StringValue("synthetic-ephemeral")
			}
			res, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
				TypeName: "iosxe_tacacs", PriorState: dynamic(prior), ProposedNewState: dynamic(prior), Config: dynamic(f.raw(t, config).Raw), PriorPrivate: private,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range res.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Fatal(d.Summary, d.Detail)
				}
			}
			raw, err := res.PlannedState.Unmarshal(prior.Type())
			if err != nil {
				t.Fatal(err)
			}
			var plan TACACS
			p := tfsdk.Plan{Schema: f.schema.Schema, Raw: raw}
			if d := p.Get(ctx, &plan); d.HasError() {
				t.Fatal(d)
			}
			if !plan.KeyWO.IsNull() || !plan.Key.IsNull() || plan.Id.IsUnknown() != tc.update || !plan.KeyWOVersion.Equal(state.KeyWOVersion) || string(res.PlannedPrivate) != string(private) {
				t.Fatalf("unexpected plan or ownership change: %v", raw)
			}
		})
	}
}

func TestWriteOnlyZeroGroupRemoval(t *testing.T) {
	ctx := t.Context()
	f := newSecretFixture(t, &InterfaceHSRPResource{}, writeOnlyInterfaceHSRP)
	model := func(password types.String) InterfaceHSRP {
		return InterfaceHSRP{Type: types.StringValue("GigabitEthernet"), Name: types.StringValue("1"), StandbyList: []InterfaceHSRPStandbyList{{GroupNumber: types.Int64Value(0), AuthenticationWordWO: password}}}
	}
	f.create(t, model(types.StringValue("synthetic-hsrp")))
	plan := model(types.StringNull())
	old, write := secretUpdate(t, f, plan, plan, plan)
	body := plan.addDeletedItemsXML(ctx, old, plan.toBodyXML(ctx, write))
	const group = "native.interface.GigabitEthernet.standby.standby-list"
	if xmldot.Get(body, group+".group-number").String() != "0" || xmldot.Get(body, group+".authentication.word.@operation").String() != "remove" || xmldot.Get(body, group+".@operation").Exists() {
		t.Fatalf("expected only group zero's authentication word removal in %s", body)
	}
}
