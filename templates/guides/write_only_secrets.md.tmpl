---
subcategory: ""
page_title: "Write-Only Secrets"
description: |-
    Configure, rotate and remove write-only secrets.
---

# Write-Only Secrets

Terraform 1.11 and later support [write-only arguments](https://developer.hashicorp.com/terraform/language/manage-sensitive-data/write-only). Use the `_wo` argument for a credential that must stay out of Terraform plans and state. For example, provide `key_wo` and omit `key`. A regular sensitive argument is still stored in state if you configure it.

```terraform
variable "tacacs_key" {
  ephemeral = true
  sensitive = true
  type      = string
}

resource "iosxe_tacacs" "example" {
  name           = "example"
  key_wo         = var.tacacs_key
  key_wo_version = 1
}
```

## Rotation

The provider writes a secret on creation, when adding it to a tracked resource or a new collection entry, and when migrating from a regular attribute. To rotate it, supply the replacement and change the corresponding `_wo_version` to a different number. Increasing the number is a convenient convention. Decreasing it also requests a write.

The version is optional. Without a version, the provider preserves the installed secret until you set a version or remove the secret. Adding a version requests a write. Dropping only the version leaves the secret in place. Changing an ephemeral value alone does not request a write, even during an unrelated update. Refresh cannot detect changes to the secret on the device.

## Removal and migration

To stop managing and remove an optional secret, omit the write-only argument or set it to null. Keep that choice consistent through plan and apply. An empty string is a supplied value. A version by itself does not manage a secret. When removing a required secret, provide its regular alternative or remove the containing entry as appropriate.

To switch back to regular management, remove the write-only argument and set the regular one. Existing replacement rules still apply. Previous state snapshots may retain a secret originally supplied through a regular argument.

The provider records non-secret field names and collection keys in private resource state. A change in the presence of a write-only argument can show the computed resource ID as known after apply. The ID is preserved on update. Reordering keyed entries does not rotate their secrets. Removing an entire managed entry follows the resource's collection deletion policy.

When [destroying resources](destroying_resources), attribute-only deletion includes owned credentials where the resource permits their removal. Full deletion removes the object, including any settings on that object.

## Existing resources

Import does not claim existing device secrets. A configured write-only argument can be applied after import. Older state without ownership information cannot establish whether the provider wrote an existing secret, even when a version is present. To establish ownership explicitly after upgrading, supply the secret and add or change its version. Until a write establishes ownership, the provider conservatively skips removal of that individual secret. Whole-object and whole-entry removals still apply.

These rules cover credential values with non-sensitive keys. They do not change how sensitive identifiers, such as SNMP community names used as list keys, identify device entries.
