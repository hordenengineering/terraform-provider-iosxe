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

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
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
		diags.AddError("Unable to validate write-only attributes", err.Error())
	}
	return diags
}
