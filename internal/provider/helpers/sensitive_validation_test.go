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
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
)

func TestSensitiveStringFormat(t *testing.T) {
	const marker = "IOSXE_SYNTH_3852"
	var logs bytes.Buffer
	ctx := tflogtest.RootLogger(t.Context(), &logs)
	rule := SensitiveString(stringvalidator.RegexMatches(regexp.MustCompile("^[a-z]+$"), ""))
	for _, value := range []types.String{types.StringUnknown(), types.StringNull(), types.StringValue("valid"), types.StringValue(marker)} {
		p := path.Root("entries").AtListIndex(1).AtName("credential_wo")
		var resp validator.StringResponse
		rule.ValidateString(ctx, validator.StringRequest{Path: p, ConfigValue: value}, &resp)
		if value.ValueString() != marker {
			if resp.Diagnostics.HasError() {
				t.Fatal("valid, null or unknown value rejected")
			}
			continue
		}
		if !resp.Diagnostics.HasError() {
			t.Fatal("missing format validation")
		}
		d, ok := resp.Diagnostics[0].(diag.DiagnosticWithPath)
		if !ok || !d.Path().Equal(p) || !strings.Contains(d.Detail(), "^[a-z]+$") {
			t.Fatal("missing safe format constraint or path")
		}
		if strings.Contains(d.Summary()+d.Detail()+logs.String(), marker) {
			t.Fatal("sensitive input in diagnostics or logs")
		}
	}
}
