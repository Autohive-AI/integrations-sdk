# Permission groups demo

This development-only sample uses the SDK source in this repository. No released
SDK version is selected by this example. Do not publish it until the platform
supports the versioned permission contract and enforces a suitable SDK minimum.
The provider resource and scope strings are fictional. No requests are made.

The sample separates file reads and edits. `copy_file` needs BOTH groups.
The read group accepts either read access or write access. The platform selects
one supported scope plan; it must not request all alternatives by default.
`get_permission_groups()` supplies labels, actions, full action requirements,
scope options, and provider scope definitions for a selection UI.

From the SDK repository root, with Python 3.13+ and the development SDK installed:

```sh
python -m pytest samples/permission-groups/tests/test_permissions_unit.py -q
```

The tests cover a read workspace with a broader provider token, both groups for
copying, and one selected write scope that supports reading and editing. The
sample-local `pytest.ini` is for standalone use. Remove it when copying into an
integrations monorepo. This is a contract example, not a complete publishable
integration package. See [the author guide](../../docs/manual/permissions.md)
for runtime, error, migration, and platform requirements.

The Documents control offers Off and Basic. Team accounts also support
Manage. These choices describe the UI. The trusted runtime supplies the
effective policy. The changes poll requires file read access. The local
account lookup uses no data scopes but still requires a policy.
Use integration.get_permission_manifest() to inspect all declarations.
