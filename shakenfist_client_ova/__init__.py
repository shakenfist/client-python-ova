import click
import contextlib
import humanize
import json
import math
import os
from shakenfist_client import apiclient, util
import sys
from tqdm import tqdm
import unicodedata

from shakenfist_client_ova import ovf
from shakenfist_client_ova.ovf import namespaces


@click.group(help='OVA commands (via the shakenfist-client-ova plugin)')
def ova():
    ...


def _printable(text):
    """Text from the OVA made safe to print to a terminal.

    Archive member names and everything read from a descriptor are untrusted,
    and a terminal acts on the control characters in what it is given: an
    escape sequence can clear the screen, retitle the window or rewrite what
    was printed before. So every C0 and C1 control character (U+0000 to
    U+001F and U+007F to U+009F), except a newline and a tab, is written as a
    visible escape instead, such as \\x1b for ESC. A format character
    (Unicode category Cf), which covers the bidirectional overrides and the
    zero-width characters that make text read differently from how it is
    stored, is written as \\uXXXX. So is a lone surrogate (category Cs),
    which is how a member name that is not valid UTF-8 is read, and which
    could not be printed at all. A backslash is written as two, so that text
    cannot pass for one of these escapes.
    """
    return ''.join(_printable_character(character) for character in str(text))


def _printable_character(character):
    if character == '\\':
        return '\\\\'
    if character in '\n\t':
        return character
    code = ord(character)
    if code < 0x20 or 0x7f <= code <= 0x9f:
        return '\\x%02x' % code
    if unicodedata.category(character) in ('Cf', 'Cs'):
        return '\\u%04x' % code if code <= 0xffff else '\\U%08x' % code
    return character


def _mib(size):
    mib = size / 1024 / 1024
    if mib == int(mib):
        return '%d' % mib
    return '%.2f' % mib


def _hardware_summary(hardware):
    """The lines describing one VirtualHardware, for the summary."""
    lines = [
        '    vCPUs: %s' % ('not stated' if hardware.vcpus is None else hardware.vcpus),
        '    Memory: %s' % ('not stated' if hardware.memory_bytes is None
                            else '%s MiB' % _mib(hardware.memory_bytes)),
    ]
    for controller in hardware.controllers:
        lines.append('    Controller %s: %s' % (controller.instance_id, controller.bus))
    for nic in hardware.nics:
        lines.append('    NIC: %s on %s' % (nic.resource_subtype, nic.connection))
    for drive in hardware.disk_drives:
        lines.append('    Disk drive: %s at address %d on controller %s'
                     % (drive.element_name, drive.address_on_parent, drive.parent))
    return lines


def _operating_system_summary(operating_system):
    """The line describing the guest operating system: its id, its type and its description."""
    parts = ['id %d' % operating_system.id]
    if operating_system.os_type:
        parts.append('type %s' % operating_system.os_type)
    if operating_system.description:
        parts.append(operating_system.description)
    return '    Operating system: %s' % ', '.join(parts)


def _product_summary(product):
    """The line describing a product by name and version only, or None if it has neither."""
    parts = []
    if product.product:
        parts.append(product.product)
    if product.version:
        parts.append('version %s' % product.version)
    if not parts:
        return None
    return '    Product: %s' % ', '.join(parts)


def _unset_properties(envelope):
    """The properties a user is expected to set that the descriptor gives no value for."""
    return [prop
            for product in envelope.virtual_system.products
            for prop in product.properties
            if prop.user_configurable and not prop.value]


# The OVF version each envelope namespace the parser reads stands for. The
# namespace names only the major version, so a minor one is never inferred.
# _version_summary() indexes this table without a fallback, so a test pins it
# to namespaces.OVF_ENVELOPES: an envelope namespace the parser reads always
# has an entry here.
_NAMESPACE_VERSIONS = {
    namespaces.OVF_1: '1.x',
    namespaces.OVF_2: '2.x',
}


def _version_summary(envelope):
    """The OVF version as the descriptor states it, or else as its envelope namespace implies it."""
    if envelope.version is not None:
        return envelope.version
    return 'not stated (%s, from the envelope namespace)' % _NAMESPACE_VERSIONS[envelope.namespace]


def _envelope_summary(envelope):
    """The lines describing a parsed descriptor, printed after the parse."""
    lines = [
        '    Version: %s' % _version_summary(envelope),
        '    System id: %s' % envelope.virtual_system.id,
    ]
    if envelope.virtual_system.operating_system is not None:
        lines.append(_operating_system_summary(envelope.virtual_system.operating_system))
    for product in envelope.virtual_system.products:
        line = _product_summary(product)
        if line is not None:
            lines.append(line)
    for file in envelope.files:
        lines.append('    File %s: %s' % (file.id, file.href))
    for disk in envelope.disks:
        lines.append('    Disk %s: %d GiB, file %s, format %s'
                     % (disk.disk_id, math.ceil(disk.capacity_bytes / 1024 ** 3), disk.file_ref, disk.format))
    for network in envelope.networks:
        lines.append('    Network: %s' % network.name)
    lines.extend(_hardware_summary(envelope.virtual_system.hardware[0]))
    return lines


def _archive_summary(package):
    """The lines describing an opened OVA: which member is which, and what the import leaves alone."""
    lines = [
        '    Descriptor: %s' % package.descriptor_member,
        '    Manifest: %s' % ('none' if package.manifest_member is None else package.manifest_member),
        '    Certificate: %s' % ('none' if package.certificate_member is None else package.certificate_member),
    ]
    unused = set(file.id for file in package.unused_files)
    for file in package.envelope.files:
        line = '    File %s: %s' % (file.id, package.file_members[file.id])
        if file.id in unused:
            line += ', which no disk uses, so it is neither verified nor uploaded'
        lines.append(line)
    for disk in package.blank_disks:
        lines.append('    Disk %s: no file, so it is created empty at deployment and not uploaded' % disk.disk_id)
    for member in package.unreferenced_members:
        lines.append('    Ignored, as nothing references it: %s' % member)
    return lines


def _archive_warnings(package):
    """The warnings and notices about an opened OVA's manifest and certificate, as lines."""
    lines = []
    if package.manifest_member is None:
        lines.append('Warning: the OVA has no manifest, so the disks cannot be checked for corruption.')
    elif package.manifest_name_differs:
        lines.append('Warning: the manifest %s is not named after the descriptor %s, as an OVA\'s manifest should be.'
                     % (package.manifest_member, package.descriptor_member))
    if package.unreferenced_entries:
        lines.append('Warning: the manifest has entries for members the descriptor does not reference, which are '
                     'not checked:')
        lines.extend('    %s' % entry.name for entry in package.unreferenced_entries)
    if package.certificate_member is not None:
        lines.append('Notice: the OVA has the certificate %s, whose signature was not checked.'
                     % package.certificate_member)
    return lines


def _refuse(message):
    """Print why the import stops, as untrusted text, and exit 1."""
    print(_printable(message))
    sys.exit(1)


def _artifact_names(package, system_id):
    """Each upload's artifact name, in order, refusing a name that Shaken Fist would refuse only after the upload."""
    names = []
    for upload in package.uploads:
        name = '%s-%s' % (system_id, upload.disk.disk_id)
        if '/' in name:
            print()
            _refuse('The artifact name "%s", made from the VirtualSystem\'s ovf:id and the Disk\'s ovf:diskId, '
                    'contains a /, which an artifact name may not' % name)
        names.append(name)
    return names


def _verify(package, blob_search):
    """Read each disk that needs reading once, checking it against the manifest, and return each upload's digests.

    With a manifest, every disk is read for its manifest algorithm. When the
    server can search for a blob by hash, every disk is read for SHA-512 as
    well, in the same read. Otherwise a disk is not read until it is uploaded.
    """
    if package.manifest is not None or blob_search:
        print()
        print('Checking disk images...')

    digests = []
    for upload in package.uploads:
        entry = package.manifest_entry(upload.member)
        algorithms = [] if entry is None else [entry.algorithm]
        if blob_search and 'sha512' not in algorithms:
            algorithms.append('sha512')
        if not algorithms:
            digests.append({})
            continue

        with tqdm(total=package.member_size(upload.member), unit='B', unit_scale=True,
                  desc=_printable('Reading %s' % upload.member)) as progress:
            computed = package.digests(upload.member, algorithms, progress.update)
        if entry is not None:
            package.check_digest(upload.member, computed)
            print(_printable('    %s: its %s digest matches the manifest' % (upload.member, entry.algorithm.upper())))
        digests.append(computed)
    return digests


def _one_line(value):
    """value with its whitespace collapsed to single spaces, or '' when it is not text."""
    if isinstance(value, bytes):
        value = value.decode('utf-8', 'replace')
    if not isinstance(value, str):
        return ''
    return ' '.join(value.split())


def _api_error(e):
    """What the server said when it refused a request, on one line.

    That is the error a JSON body gives, the body itself when it gives none,
    or the client's own message when the body is empty, absent or not text.
    """
    try:
        body = json.loads(e.text)
    except (TypeError, ValueError, RecursionError):
        body = None
    reason = ''
    if isinstance(body, dict):
        reason = _one_line(body.get('error'))
    if not reason:
        reason = _one_line(e.text)
    if not reason:
        reason = _one_line(e.message) or 'no reason given'
    return 'the server answered %s: %s' % (e.status_code, reason)


@contextlib.contextmanager
def _server_call(description):
    """Report a server refusal as description and what the server said, and exit 1.

    Every call the import makes to the server goes through here, or through a
    handler of its own where it has something else to say. Without one, a
    status sf-client maps itself, such as a 403, reaches the terminal as that
    mapping's own sentence, which does not say which step of the import
    failed; a status it does not map, such as a 502 from a proxy in front of
    the cluster, raises the base APIException, which nothing catches, and the
    user gets a traceback.
    """
    try:
        yield
    except apiclient.APIException as e:
        print()
        _refuse('%s: %s' % (description, _api_error(e)))


def _upload_source_url(namespace, name):
    """The source URL the server gives an artifact an upload made under name in namespace.

    Written once because two places must agree on it exactly: the comparison
    in _existing_artifacts() that decides whether an upload may add to an
    artifact already of that name, and the URL _upload() sends with an import
    into another namespace. Were the two to differ, the import would make
    artifacts its own next run would not recognise by name.
    """
    return 'sf://upload/%s/%s' % (namespace, name)


def _existing_artifacts(client, names, namespace):
    """For each artifact name, the existing artifact an upload under it goes into, or None for a new one.

    An artifact is identified by its name in the namespace the disks are
    imported into: the caller's own, or the one --namespace named. Without a
    namespace, a name is looked up across every artifact the caller can see,
    which includes shared artifacts and those of namespaces that trust the
    caller, but the caller's own namespace is searched first. So an artifact
    found anywhere else is not the one an upload goes into, and the upload
    makes a new artifact instead. With a namespace, the server looks the name
    up in that namespace alone.

    The server finds the artifact an upload goes into by the source URL it
    gives uploads, made from the namespace and the name. An artifact of that
    namespace's with the name but another source URL, such as one cached from
    a URL, would not be found, and the upload would make a second artifact of
    that name, which the name would then no longer look up. So that is refused.
    """
    target = namespace or client.namespace
    existing = []
    for name in names:
        try:
            artifact = client.get_artifact(name, namespace=namespace)
        except apiclient.ResourceNotFoundException:
            artifact = None
        except apiclient.APIException as e:
            print()
            _refuse('Could not look up the artifact %s: %s' % (name, _api_error(e)))
        # A server that leaves either field out is answered as for any other
        # value: an artifact without a namespace is not the target's, and one
        # of the target's without a source URL was not created by an upload.
        if artifact is not None and artifact.get('namespace') != target:
            artifact = None
        if artifact is not None and artifact.get('source_url') != _upload_source_url(target, name):
            print()
            _refuse('An artifact named %s already exists in the namespace %s, but was not created by an upload, '
                    'so the import cannot add to it: rename or delete the artifact %s first'
                    % (name, target, artifact['uuid']))
        existing.append(artifact)
    return existing


def _upload(client, package, path, names, existing, digests, blob_search, namespace):
    """Upload each disk, or reuse the blob already holding it, as one artifact per disk.

    The server gives each artifact its source URL. Where the disk came from is
    recorded in the artifact's metadata instead, as ova_file, the OVA's real
    path, and ova_member, the disk's member name.

    An import into another namespace sends that namespace with each artifact
    call, and with it the source URL. The server builds a source URL from the
    *caller's* namespace, so an admin's import would otherwise leave the
    namespace an artifact that namespace's own next import would not find, and
    a second artifact of the same name would be made. The URL sent is the one
    the server would have written had the namespace uploaded the disk itself.
    """
    print()
    print('Uploading disk images...')

    for upload, name, artifact, computed in zip(package.uploads, names, existing, digests):
        size = package.member_size(upload.member)
        print()
        if artifact is None:
            destination = 'a new artifact'
        else:
            destination = 'into the existing artifact %s' % artifact['uuid']
        print(_printable('%s with size %s, as the artifact %s, %s'
                         % (upload.member, humanize.naturalsize(size), name, destination)))

        source_url = None if namespace is None else _upload_source_url(namespace, name)

        blob = None
        if blob_search:
            print('Searching for a pre-existing blob with this hash...')
            with _server_call('Could not search for a blob holding the disk %s' % upload.member):
                try:
                    blob = client.get_blob_by_sha512(computed['sha512'])
                except apiclient.ResourceNotFoundException:
                    # A miss. The cluster answers one with an empty body
                    # today, but its own API documents a 404 for 'blob not
                    # found', and ResourceNotFoundException is an APIException,
                    # so _server_call alone would turn the ordinary case -- a
                    # disk the cluster has never seen -- into a refusal. The
                    # search only saves an upload the import is ready to do
                    # anyway, so a miss must never stop it, whichever shape it
                    # arrives in.
                    blob = None

        if blob:
            print('Disk is already present in the cluster')
            with _server_call('The disk %s is already in the cluster, but the artifact %s was not created from it'
                              % (upload.member, name)):
                artifact = client.blob_artifact(name, blob['uuid'], source_url=source_url, namespace=namespace)
        else:
            with package.open_member(upload.member) as f, \
                    _server_call('The disk %s was not uploaded as the artifact %s' % (upload.member, name)):
                artifact = util.upload_artifact_with_progress_file_like_object(
                    client, name, f, size, source_url, namespace=namespace)
        print('Disk artifact is %s' % artifact['uuid'])

        try:
            client.set_artifact_metadata_item(artifact['uuid'], 'ova_file', path)
            client.set_artifact_metadata_item(artifact['uuid'], 'ova_member', upload.member)
        except apiclient.APIException as e:
            print()
            _refuse('The disk %s is in the artifact %s, but the artifact\'s metadata was not set: %s'
                    % (upload.member, artifact['uuid'], _api_error(e)))


def _import_package(client, package, path, accept_eula, namespace):
    """Describe an opened OVA, stop if it cannot be imported as it is, and then verify and upload its disks."""
    print('Archive members:')
    for line in _archive_summary(package):
        print(_printable(line))
    warnings = _archive_warnings(package)
    if warnings:
        print()
        for line in warnings:
            print(_printable(line))
    print()

    envelope = package.envelope
    name = envelope.virtual_system.id

    print('VM description:')
    for line in _envelope_summary(envelope):
        print(_printable(line))

    eulas = envelope.virtual_system.eulas
    for eula in eulas:
        print()
        print('Licence agreement:')
        print(_printable(eula.license))
    if eulas and not accept_eula:
        print()
        print('This appliance has a licence agreement, printed above. '
              'Re-run with --accept-eula to accept it.')
        sys.exit(1)

    unset = _unset_properties(envelope)
    if unset:
        print()
        print('Warning: this appliance expects the following properties to be set at first boot, '
              'and Shaken Fist cannot deliver them yet:')
        for prop in unset:
            print(_printable(
                '    %s' % (prop.key if not prop.label else '%s (%s)' % (prop.key, prop.label))))

    names = _artifact_names(package, name)
    with _server_call('Could not ask the server what it can do'):
        blob_search = client.check_capability('blob-search-by-hash')
    existing = _existing_artifacts(client, names, namespace)
    try:
        # Every disk is checked before any is uploaded, so that a corrupt
        # second disk does not leave the first behind as an artifact.
        digests = _verify(package, blob_search)
        _upload(client, package, path, names, existing, digests, blob_search, namespace)
    except ovf.OVFError as e:
        print()
        _refuse(e)


@ova.command(name='import', help='Import an OVA file')
@click.argument('source', type=click.Path(exists=True, dir_okay=False, readable=True))
@click.option('--namespace', type=click.STRING,
              help=('Import the OVA into a different namespace. You must be '
                    'authenticated against the system namespace to do this.'))
@click.option('--accept-eula', is_flag=True,
              help=('Accept the licence agreement of an appliance that has one. Without this the '
                    'licence is printed and the import stops.'))
@click.pass_context
def ova_import(ctx, source=None, namespace=None, accept_eula=False):
    # An empty --namespace is not a namespace. Click accepts one, and the two
    # places that read it would then disagree: the lookup's fallback to the
    # caller's namespace treats '' as absent, while the upload's test for None
    # treats it as a real namespace and sends sf://upload//<name>, a source
    # URL no later lookup reconstructs -- the duplicate artifact this command
    # exists to avoid. Normalised at the one place the option enters, so both
    # sites read it the same way.
    namespace = namespace or None

    # The caller's own credentials, whatever --namespace says. Authenticating
    # as the target namespace would need that namespace's own key, which an
    # admin's system key is not, so the server would refuse it. The target
    # namespace travels with each artifact call instead, which the server
    # allows a system caller.
    ctx.obj['CLIENT'] = apiclient.Client(async_strategy=apiclient.ASYNC_CONTINUE)

    try:
        package = ovf.open_package(source)
    except ovf.OVFError as e:
        _refuse(e)
    with package:
        _import_package(ctx.obj['CLIENT'], package, os.path.realpath(source), accept_eula, namespace)


ova.add_command(ova_import)


def load(cli):
    cli.add_command(ova)
