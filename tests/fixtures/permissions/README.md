# Shared v1 contract vectors

Load mail.json as a valid version 1 configuration.
Load legacy.json and expect config.permissions to be None. The second valid provider is
[Example Drive](../../../samples/permission-groups/config.json).

Reject duplicate.json and malformed.txt directly from raw bytes. For each
invalid.json entry start with a fresh mail.json. Follow the JSON Pointer
path. Set the final field to value when present, including explicit null.
Delete the final field when value is absent. Each variant must fail load.
