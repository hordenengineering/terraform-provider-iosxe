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
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// SensitiveString runs a value-local schema constraint without forwarding its
// diagnostic. The framework's OneOf and RegexMatches include rejected input.
// Only use validators whose description depends solely on the schema.
func SensitiveString(rule validator.String) validator.String {
	return sensitiveString{rule}
}

type sensitiveString struct{ validator.String }

func (v sensitiveString) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	var result validator.StringResponse
	v.String.ValidateString(ctx, req, &result)
	if result.Diagnostics.HasError() {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid sensitive attribute", v.Description(ctx))
	}
}

// MatchingIdentifier is for legacy aliases of state-backed list keys.
// Unknown values are checked again at apply, before any device operation.
type MatchingIdentifier string

func (v MatchingIdentifier) Description(context.Context) string {
	return fmt.Sprintf("The write-only alias must match the required %s identifier, which remains in state.", v)
}

func (v MatchingIdentifier) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v MatchingIdentifier) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var id types.String
	if d := req.Config.GetAttribute(ctx, req.Path.ParentPath().AtName(string(v)), &id); d.HasError() {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid sensitive identifier", "Unable to read the regular identifier.")
		return
	}
	// The schema reports a missing required regular value.
	if !id.IsUnknown() && !id.IsNull() && !id.Equal(req.ConfigValue) {
		resp.Diagnostics.AddAttributeError(req.Path, "Inconsistent sensitive identifier", v.Description(ctx))
	}
}

// ValidateSensitiveIdentity checks each row independently. Config contains the
// alias, while the plan contains the authoritative keys used to build XML.
// Never put key values in diagnostic paths or private ownership metadata.
func ValidateSensitiveIdentity(ctx context.Context, config tfsdk.Config, plan tfsdk.Plan, list, key string, otherKeys ...string) diag.Diagnostics {
	var diags diag.Diagnostics
	root := path.Root(list)
	var configured, planned types.List
	if config.GetAttribute(ctx, root, &configured).HasError() || plan.GetAttribute(ctx, root, &planned).HasError() || configured.IsUnknown() || planned.IsUnknown() {
		diags.AddAttributeError(root, "Unresolved sensitive identifiers", "List entries must be known before applying the configuration.")
		return diags
	}
	keys := append([]string{key}, otherKeys...)
	for _, rows := range []types.List{planned, configured} {
		for i, entry := range rows.Elements() {
			row := root.AtListIndex(i)
			obj, ok := entry.(types.Object)
			if !ok || obj.IsUnknown() || obj.IsNull() {
				diags.AddAttributeError(row, "Unresolved sensitive identifier", "The list entry must be known before applying the configuration.")
				continue
			}
			attrs := obj.Attributes()
			for _, k := range keys {
				value := attrs[k]
				if value == nil || value.IsUnknown() || value.IsNull() {
					diags.AddAttributeError(row.AtName(k), "Unresolved sensitive identifier", "Each part of the list key must be known before applying the configuration.")
				}
			}
			alias := attrs[key+"_wo"]
			if alias == nil || alias.IsNull() {
				continue
			}
			if alias.IsUnknown() || !alias.Equal(attrs[key]) || !hasPlannedIdentity(planned, attrs, keys) {
				diags.AddAttributeError(row.AtName(key+"_wo"), "Inconsistent sensitive identifier", MatchingIdentifier(key).Description(ctx))
			}
		}
	}
	return diags
}

func hasPlannedIdentity(planned types.List, configured map[string]attr.Value, keys []string) bool {
	for _, entry := range planned.Elements() {
		obj, ok := entry.(types.Object)
		if !ok || obj.IsUnknown() || obj.IsNull() {
			continue
		}
		attrs := obj.Attributes()
		match := true
		for _, key := range keys {
			if attrs[key] == nil || !attrs[key].Equal(configured[key]) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
