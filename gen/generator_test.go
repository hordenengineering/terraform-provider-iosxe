// Copyright © 2023 Cisco Systems, Inc. and its affiliates.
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

//go:build ignore

package main

// Run with go test gen/generator.go gen/generator_test.go.

import (
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteOnlyEligibility(t *testing.T) {
	key := YamlConfigAttribute{TfName: "id", XPath: "id", Type: "String", Id: true}
	leaf := YamlConfigAttribute{TfName: "credential", XPath: "credential", Type: "String", Sensitive: true}
	list := func(typ string, children ...YamlConfigAttribute) YamlConfigAttribute {
		return YamlConfigAttribute{TfName: "rows", XPath: "rows", Type: typ, Attributes: children}
	}
	id, ref, legacy := leaf, leaf, leaf
	id.Id = true
	ref.Reference = true
	legacy.LegacyAlias = true
	badKey := key
	badKey.Type = "Float64"
	nested := list("List", key, list("List", key, leaf))
	for _, tc := range []struct {
		name      string
		attribute YamlConfigAttribute
		problem   string
	}{
		{"string", leaf, ""},
		{"two lists", nested, ""},
		{"set", list("Set", key, leaf), "require a List"},
		{"set ancestor", list("Set", key, list("List", key, leaf)), "require a List"},
		{"unkeyed", list("List", leaf), "stable list keys"},
		{"unkeyed parent", list("List", nested), "stable list keys"},
		{"unsupported key", list("List", badKey, leaf), "collection key"},
		{"third level", list("List", key, nested), "at most two"},
		{"sensitive key", list("List", id, leaf), "sensitive collection keys"},
		{"resource key", id, "non-identifier"},
		{"reference", ref, "non-reference"},
		{"new compatibility exception", legacy, "unsupported legacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := YamlConfig{Name: "Synthetic", Attributes: []YamlConfigAttribute{tc.attribute}}
			err := validateWriteOnlyConfig(cfg)
			if tc.problem == "" {
				if err != nil || !strings.Contains(WriteOnlySchema(cfg.Attributes), "credential") {
					t.Fatal("supported credential omitted", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("expected %q, got %v", tc.problem, err)
			}
		})
	}
	for _, typ := range []string{"Bool", "Int64", "Float64", "StringList", "StringSet", "List", "Set"} {
		a := leaf
		a.Type = typ
		if a.HasWriteOnlyAlias() || validateWriteOnlyConfig(YamlConfig{Attributes: []YamlConfigAttribute{a}}) == nil {
			t.Errorf("accepted sensitive %s", typ)
		}
	}
}

func TestWriteOnlyResourceTemplates(t *testing.T) {
	t.Chdir("..")
	cfg := YamlConfig{Name: "Synthetic", BulkName: "Synthetics", Path: "/native/item[id=%v]", BulkResource: true, Attributes: []YamlConfigAttribute{
		{TfName: "id_key", XPath: "id", Id: true, Type: "String"},
		{TfName: "credential", XPath: "credential", Sensitive: true, WriteOnly: true, Type: "String", Mandatory: true, StringMinLength: 1, StringMaxLength: 9, StringPatterns: []string{"^[a-z]+$"}},
	}}
	if err := validateWriteOnlyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"resource.go", "bulk/resource.go"} {
		output := filepath.Join(t.TempDir(), "resource.go")
		renderTemplate("gen/templates/"+file, output, cfg)
		src, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := format.Source(src); err != nil {
			t.Fatal(file, err)
		}
		for want, n := range map[string]int{`"credential_wo": schema.StringAttribute`: 1, `"credential_wo_version": schema.Int64Attribute`: 1, "helpers.SensitiveString(stringvalidator.LengthBetween(1, 9))": 2, "helpers.SensitiveString(stringvalidator.RegexMatches": 2, "stringvalidator.AtLeastOneOf": 1} {
			if got := strings.Count(string(src), want); got != n {
				t.Errorf("%s: %q occurs %d times, want %d", file, want, got, n)
			}
		}
	}
}
