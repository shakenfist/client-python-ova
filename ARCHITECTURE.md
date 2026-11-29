# Architecture

## Overview

`shakenfist_client_ova` is an `sf-client` plugin. `pyproject.toml`
registers its `load()` function in the `shakenfist_client.plugin`
entry point group, and `sf-client` calls it at startup to attach the
`ova` Click group. The command is in
`shakenfist_client_ova/__init__.py`; the OVF descriptor and manifest
parser is the subpackage `shakenfist_client_ova/ovf/`, described
below.

The plugin talks to Shaken Fist only through `shakenfist_client`: an
`apiclient.Client` for the API, and the upload and checksum helpers in
`shakenfist_client.util`. The 0.8.4 floor on that dependency comes
from `namespace=` on `Client.get_artifact()`, which every import
passes; the util helpers themselves need only 0.7.6. `pyproject.toml`
records which release each keyword the import passes arrived in.

## Import pipeline

`ova import` is one Click command that never extracts the archive to
disk: it reads members through the `Package` that
`ovf.open_package()` returns, and never through `tarfile` itself. It
works in stages, and the first rule broken is the refusal reported.

1. **Open.** `open_package()` checks the layout (one descriptor, at
   most one manifest and certificate), reads the manifest first and
   checks the descriptor's digest against it, and only then parses the
   descriptor.
2. **Check the references.** Each `File` the descriptor names must
   map to a regular member of the right size, uncompressed and
   unchunked, and listed in the manifest; no disk may be a delta disk.
3. **Describe.** The command prints the archive summary and the VM
   description, handles the licence, and refuses an artifact name
   Shaken Fist would refuse. It then looks up every artifact name
   (`_existing_artifacts()`) before any disk is read, and refuses a
   same-named artifact of the namespace being imported into that no
   upload made.
4. **Verify and upload.** Two passes run over the disks. The first,
   `_verify()`, reads every disk once, computing its manifest digest
   and, when the server supports `blob-search-by-hash`, its SHA-512 in
   the same read. It stops on a mismatch before any disk is uploaded
   or looked up. Without a manifest it reads a disk only when blob
   search is available. The second, `_upload()`, uploads each disk, or
   reuses an existing blob found by its SHA-512, as one artifact,
   then sets its `ova_file` and `ova_member` metadata.

The manifest detects corruption and accidental mismatch, not
tampering; see `docs/usage.md`. The hardware description is not yet
turned into an instance, which is where the import is expected to
grow.

## The OVF subpackage

`shakenfist_client_ova/ovf/` holds everything that reads an OVF
descriptor, a manifest or an OVA: `descriptor.py` and `manifest.py` are
the parsers, `package.py` the archive reader that checks an OVA
against its descriptor and manifest, `model.py` the dataclasses they
return, `errors.py` the errors they raise, and `prose.py` the list of
prose elements shared with `tools/trim-ovf-descriptor.py`. It is built
to be spun out of this repository, so it imports only the standard
library and its parsing dependencies, never `click` or
`shakenfist_client`. It never prints and never exits. `shakenfist_client_ova/tests/test_ovf_boundary.py`
reads the source of every module in it and fails on a forbidden
import, a `print` or an exit. That boundary covers the code inside
`ovf/` only: importing `shakenfist_client_ova.ovf` still runs the parent
package's `__init__.py`, which imports `click` and `shakenfist_client`,
so the subpackage cannot yet be used without the plugin's dependencies.

Every failure is an `OVFError` subclass, and the command prints its
message and exits 1: one line, or for `UnparsedContentError` a heading
and one unread path per line. `errors.py` lists them, and
`docs/usage.md` says what each one means for a person. The parser
returns an `Envelope` (a tree of plain dataclasses, serialised by
`ovf.to_json()`), with sizes in bytes. The command does all the
talking: it catches `OVFError`, prints its message and exits, and
prints the summary of the model.

## Reading with ElementTree

`ovf/descriptor.py` parses the descriptor with `defusedxml` and
ElementTree, addressing every element by its full namespace, so a
producer's choice of prefix does not matter. `namespaces.py` holds
the namespaces and `units.py` converts DSP0004 allocation units to
bytes. Virtual hardware items are dispatched on their CIM
`ResourceAllocationSettingData` resource type, and storage
controllers are recorded by instance id so that disk drives, which
name their controller as a parent, land on the right bus.

The parser marks each element and attribute it reads. When it has
finished, it walks the tree, and anything unmarked is either ignored
for a stated reason or refused with `UnparsedContentError`. This
makes support for a new appliance an explicit decision about each
piece of it, rather than a silent omission. The rule is in
`docs/usage.md`.

Two tables keep producer and standard knowledge out of the parser's
logic. `ovf/cim.py` lists, for each CIM class, the standard properties
the parser uses, the ones it deliberately leaves unused and the few it
refuses because they change what the guest sees. `ovf/quirks.py`
names each producer deviation from the schema that the parser
accepts, with the evidence for it; it is the authority, and
`docs/usage.md` summarises it for users. What is not yet read is
tracked as Future work in [the OVF parser
plan](docs/plans/PLAN-ovf-parser.md).

## Build and packaging

Packaging is `pyproject.toml` with setuptools, the version derived
from `v*` tags by setuptools_scm. `specifications/` holds the DMTF OVF
standards for reference and ships in neither the wheel nor the sdist.
Releases, CI and linting are described in `docs/development.md`.
