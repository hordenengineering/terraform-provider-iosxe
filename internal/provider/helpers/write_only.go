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

package helpers

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// ValidateWriteOnlyUpdate runs at apply time. An unresolved write-only value
// would be omitted from the edit and mistaken for an intentional deletion.
func ValidateWriteOnlyUpdate(ctx context.Context, config tfsdk.Config) diag.Diagnostics {
	if config.Raw.IsFullyKnown() {
		return nil
	}

	var diags diag.Diagnostics
	err := tftypes.Walk(config.Raw, func(p *tftypes.AttributePath, value tftypes.Value) (bool, error) {
		if value.IsKnown() {
			return true, nil
		}
		name, ok := p.LastStep().(tftypes.AttributeName)
		if !ok {
			return false, nil
		}
		attribute, err := config.Schema.AttributeAtTerraformPath(ctx, p)
		if err != nil {
			return false, err
		}
		if attribute.IsWriteOnly() {
			diags.AddError("Unknown write-only value", fmt.Sprintf("The write-only attribute %q must be known before updating the device.", name))
		}
		return false, nil
	})
	if err != nil {
		diags.AddError("Unable to validate write-only attributes", "Cannot inspect the write-only configuration.")
	}
	return diags
}

// WriteOnlySchema describes only the branches containing manageable secret
// leaves. The generator excludes sensitive identifiers and their descendants.
type WriteOnlySchema struct {
	Fields   []string
	Keys     []string
	Children map[string]WriteOnlySchema
}

const ownershipKey = "write_only_v1"

// A true entry means we wrote this field. False records an existing configured
// field whose ownership is unconfirmed after upgrading from an older provider.
// No entry means unconfigured. A missing private key means pre-tracking state.
type WriteOnlyOwnership map[string]bool

type privateReader interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}

func readOwnership(ctx context.Context, private privateReader, diags *diag.Diagnostics) WriteOnlyOwnership {
	raw, d := private.GetKey(ctx, ownershipKey)
	diags.Append(d...)
	if len(raw) == 0 {
		return nil
	}
	var owners WriteOnlyOwnership
	if err := json.Unmarshal(raw, &owners); err != nil || owners == nil {
		diags.AddError("Invalid write-only ownership", "Unable to read private write-only ownership information.")
	}
	return owners
}

func (o WriteOnlyOwnership) Save(ctx context.Context, private SetKeyer, diags *diag.Diagnostics) {
	if diags.HasError() {
		return
	}
	raw, err := json.Marshal(o)
	if err != nil {
		diags.AddError("Invalid write-only ownership", "Unable to encode private write-only ownership information.")
		return
	}
	diags.Append(private.SetKey(ctx, ownershipKey, raw)...)
}

type secretField struct {
	name   string
	object map[string]tftypes.Value
}

func (f secretField) value() tftypes.Value   { return f.object[f.name+"_wo"] }
func (f secretField) version() tftypes.Value { return f.object[f.name+"_wo_version"] }

func (s WriteOnlySchema) index(raw tftypes.Value, diags *diag.Diagnostics) map[string]secretField {
	fields := make(map[string]secretField)
	if err := s.collect(raw, nil, fields); err != nil {
		diags.AddError("Invalid write-only configuration", "Check that collection keys are known, supported and unique.")
	}
	return fields
}

// Identity is a JSON tuple of collection names, non-sensitive keys and field
// name. Neither list ordering nor separators inside individual keys matter.
func (s WriteOnlySchema) collect(raw tftypes.Value, prefix []string, fields map[string]secretField) error {
	if raw.IsNull() || !raw.IsKnown() {
		return nil
	}
	var obj map[string]tftypes.Value
	if err := raw.As(&obj); err != nil {
		return err
	}
	for _, key := range s.Keys {
		v := obj[key]
		if !v.IsKnown() || v.IsNull() {
			return fmt.Errorf("unresolved write-only collection key %s", key)
		}
		var part string
		switch {
		case v.Type().Is(tftypes.String):
			if err := v.As(&part); err != nil {
				return err
			}
		case v.Type().Is(tftypes.Number):
			var number big.Float
			if err := v.As(&number); err != nil {
				return err
			}
			part = number.Text('f', -1)
		case v.Type().Is(tftypes.Bool):
			var flag bool
			if err := v.As(&flag); err != nil {
				return err
			}
			part = strconv.FormatBool(flag)
		default:
			return fmt.Errorf("unsupported write-only collection key %s", key)
		}
		prefix = append(prefix, part)
	}
	for _, name := range s.Fields {
		id, err := json.Marshal(append(prefix, name))
		if err != nil {
			return err
		}
		if _, ok := fields[string(id)]; ok {
			return fmt.Errorf("duplicate collection key for %s_wo", name)
		}
		fields[string(id)] = secretField{name, obj}
	}
	for name, child := range s.Children {
		v := obj[name]
		if v.IsNull() || !v.IsKnown() {
			continue
		}
		if _, ok := v.Type().(tftypes.Map); ok {
			var items map[string]tftypes.Value
			if err := v.As(&items); err != nil {
				return err
			}
			for k, item := range items {
				if err := child.collect(item, append(prefix, name, k), fields); err != nil {
					return err
				}
			}
			continue
		}
		var items []tftypes.Value
		if err := v.As(&items); err != nil {
			return err
		}
		for _, item := range items {
			if err := child.collect(item, append(prefix, name), fields); err != nil {
				return err
			}
		}
	}
	return nil
}

// ModifyPlan schedules a presence-only change (including unversioned removal).
// The framework nulls write-only fields in plans. Mark the computed ID unknown
// only when no ordinary attribute already schedules Update, then restore it in
// Update. Never use the secret value itself to decide whether a plan changed.
func (s WriteOnlySchema) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() || !req.State.Raw.Equal(req.Plan.Raw) || !req.Config.Raw.IsFullyKnown() {
		return
	}
	owners := readOwnership(ctx, req.Private, &resp.Diagnostics)
	if owners == nil {
		return
	}
	for id, f := range s.index(req.Config.Raw, &resp.Diagnostics) {
		_, configured := owners[id]
		present := !f.value().IsNull()
		if configured != present {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("id"), types.StringUnknown())...)
			return
		}
	}
}

func (s WriteOnlySchema) Create(config tfsdk.Config, diags *diag.Diagnostics) WriteOnlyOwnership {
	owners := WriteOnlyOwnership{}
	for id, f := range s.index(config.Raw, diags) {
		if !f.value().IsNull() {
			owners[id] = true
		}
	}
	return owners
}

// PrepareUpdate operates on request-local copies for XML generation. The
// actual Terraform plan and response state are never modified here.
func (s WriteOnlySchema) PrepareUpdate(ctx context.Context, private privateReader, state *tfsdk.State, plan tfsdk.Plan, config *tfsdk.Config, diags *diag.Diagnostics) WriteOnlyOwnership {
	diags.Append(ValidateWriteOnlyUpdate(ctx, *config)...)
	if diags.HasError() {
		return nil
	}
	owners := readOwnership(ctx, private, diags)
	state.Raw = state.Raw.Copy()
	config.Raw = config.Raw.Copy()
	prior := s.index(state.Raw, diags)
	planned := s.index(plan.Raw, diags)
	configuredFields := s.index(config.Raw, diags)
	next := WriteOnlyOwnership{}
	for id, f := range configuredFields {
		if f.value().IsNull() {
			continue
		}
		target, ok := planned[id]
		if !ok || !target.version().IsKnown() {
			diags.AddError("Unresolved write-only configuration", fmt.Sprintf("Cannot match %s_wo and its version to a planned entry.", f.name))
			continue
		}
		old, exists := prior[id]
		owned, configured := owners[id]
		// Pre-tracking state cannot distinguish an existing write-only
		// secret from an unmanaged field. Only an explicit write claims it.
		legacy := owners == nil && exists && old.object[f.name].IsNull()
		rotate := exists && !target.version().IsNull() && !target.version().Equal(old.version())
		if exists && (configured || legacy) && !rotate {
			// Unknown here is an internal skip signal for the existing
			// serializer. Null would fall back to the regular value.
			f.object[f.name+"_wo"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
			old.object[f.name] = tftypes.NewValue(tftypes.String, nil)
			next[id] = owned
			continue
		}
		next[id] = true
	}
	for id, f := range prior {
		if owners[id] && !next[id] {
			f.markManaged()
		}
	}
	return next
}

// The deletion routines only need to know whether the regular field was
// managed. Represent a managed but unavailable value in the deletion view,
// including for handwritten Line logic. This view never enters state.
func (f secretField) markManaged() {
	if f.object[f.name].IsNull() {
		f.object[f.name] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
}

func (s WriteOnlySchema) PrepareDelete(ctx context.Context, private privateReader, state *tfsdk.State, diags *diag.Diagnostics) {
	owners := readOwnership(ctx, private, diags)
	if len(owners) == 0 {
		return
	}
	state.Raw = state.Raw.Copy()
	for id, f := range s.index(state.Raw, diags) {
		if owners[id] {
			f.markManaged()
		}
	}
}
