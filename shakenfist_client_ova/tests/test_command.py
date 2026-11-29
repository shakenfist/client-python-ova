import contextlib
import inspect
import itertools
import os
import tarfile
import tempfile
from unittest import mock

from click.testing import CliRunner
from shakenfist_client import apiclient
from shakenfist_client import util as shakenfist_util
import testtools

import shakenfist_client_ova as ova
from shakenfist_client_ova import _envelope_summary, _hardware_summary, _NAMESPACE_VERSIONS, ovf
from shakenfist_client_ova.ovf import namespaces
from shakenfist_client_ova.tests import synthetic


FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures', 'ovf')

STREAM_OPTIMIZED = 'http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized'


def _fixture(name):
    with open(os.path.join(FIXTURES, name), 'rb') as f:
        return f.read()


class SummaryTestCase(testtools.TestCase):
    def test_envelope_summary_of_a_vendor_descriptor(self):
        envelope = ovf.parse_descriptor(_fixture('vendor/wazuh-4.9.1.ovf'))
        self.assertEqual(
            ['    Version: not stated (1.x, from the envelope namespace)',
             '    System id: Wazuh v4.9.1 OVA',
             '    Operating system: id 101, type otherLinux64Guest, Linux - Amazon Linux 2',
             '    Product: TRIMMED, version 4.9.1',
             '    File file1: wazuh-4.9.1-disk-1.vmdk',
             '    Disk vmdisk1: 50 GiB, file file1, format ' + STREAM_OPTIMIZED,
             '    Network: VM Network',
             '    vCPUs: 4',
             '    Memory: 8192 MiB',
             '    Controller 3: ide',
             '    Controller 4: ide',
             '    NIC: E1000 on VM Network',
             '    Disk drive: Hard Disk 1 at address 0 on controller 4'],
            _envelope_summary(envelope))

    def test_envelope_summary_with_two_controllers(self):
        envelope = ovf.parse_descriptor(_fixture('handwritten/two-controllers.ovf'))
        self.assertEqual(
            ['    Version: 1.0',
             '    System id: example-vm',
             '    Operating system: id 36, Linux',
             '    File file1: disk1.vmdk',
             '    File file2: disk2.vmdk',
             '    Disk vmdisk1: 10 GiB, file file1, format ' + STREAM_OPTIMIZED,
             '    Disk vmdisk2: 10 GiB, file file2, format ' + STREAM_OPTIMIZED,
             '    Network: VM Network',
             '    vCPUs: 1',
             '    Memory: 1024 MiB',
             '    Controller 3: scsi',
             '    Controller 6: ide',
             '    NIC: E1000 on VM Network',
             '    Disk drive: Hard disk 1 at address 0 on controller 3',
             '    Disk drive: Hard disk 2 at address 0 on controller 6'],
            _envelope_summary(envelope))

    def test_envelope_summary_states_the_version_given(self):
        envelope = ovf.parse_descriptor(_fixture('handwritten/ovf2-envelope.ovf'))
        self.assertEqual('2.0', envelope.version)
        self.assertEqual('    Version: 2.0', _envelope_summary(envelope)[0])

    def test_envelope_summary_infers_a_2_x_version_from_the_namespace(self):
        data = _fixture('handwritten/ovf2-envelope.ovf')
        self.assertEqual(1, data.count(b' ovf:version="2.0"'))
        envelope = ovf.parse_descriptor(data.replace(b' ovf:version="2.0"', b''))
        self.assertIsNone(envelope.version)
        self.assertEqual('    Version: not stated (2.x, from the envelope namespace)', _envelope_summary(envelope)[0])

    def test_every_envelope_namespace_the_parser_reads_has_a_version(self):
        # _NAMESPACE_VERSIONS is indexed without a fallback, so an envelope
        # namespace added to the parser's OVF_ENVELOPES without an entry here
        # would make the summary of a descriptor that states no ovf:version
        # raise KeyError, and the user would see a traceback where the summary
        # should be.
        self.assertEqual(namespaces.OVF_ENVELOPES, frozenset(_NAMESPACE_VERSIONS))

    def test_envelope_summary_names_the_product_but_not_its_prose(self):
        envelope = ovf.parse_descriptor(_fixture('handwritten/product-and-eula.ovf'))
        lines = _envelope_summary(envelope)
        self.assertEqual(
            ['    Operating system: id 36, Linux',
             '    Product: Example Appliance, version 1.0'],
            [line for line in lines if line.startswith(('    Operating', '    Product'))])
        self.assertNotIn('licence', '\n'.join(lines))

    def test_hardware_summary_shows_both_disk_drives(self):
        envelope = ovf.parse_descriptor(_fixture('handwritten/two-controllers.ovf'))
        lines = _hardware_summary(envelope.virtual_system.hardware[0])
        self.assertEqual(
            ['    Disk drive: Hard disk 1 at address 0 on controller 3',
             '    Disk drive: Hard disk 2 at address 0 on controller 6'],
            [line for line in lines if line.startswith('    Disk drive:')])


def _text(descriptor_name, old, new):
    """A hand-written descriptor, as bytes, with every occurrence of one string replaced."""
    return synthetic.replace(_fixture(descriptor_name), old, new)


PRODUCT_AND_EULA = 'handwritten/product-and-eula.ovf'
TWO_CONTROLLERS = 'handwritten/two-controllers.ovf'

GLANCE = os.path.join(os.path.dirname(__file__), 'fixtures', 'ova', 'imported', 'glance')

LICENCE = 'This is invented licence text for a test fixture. It grants nothing and binds no one.'
REFUSAL = 'This appliance has a licence agreement, printed above. Re-run with --accept-eula to accept it.'
PROPERTY_WARNING = 'Warning: this appliance expects the following properties to be set at first boot'
NO_MANIFEST = 'Warning: the OVA has no manifest, so the disks cannot be checked for corruption.'

# The two-disk descriptor with its files cut to five bytes, so that its disks
# are small and can differ from each other.
SMALL = synthetic.SMALL_TWO_CONTROLLERS
DISK1 = synthetic.DISK1
DISK2 = synthetic.DISK2
DISKS = [('disk1.vmdk', DISK1), ('disk2.vmdk', DISK2)]
FILE1 = synthetic.FILE1

# The caller's namespace, which the mocked client is authenticated to.
NAMESPACE = 'mine'

# The largest member _referenced() writes, so that a test never writes a real disk's size.
LARGEST_MEMBER = 16 * 1024 * 1024


def _referenced(descriptor):
    """A member of zeros, of its ovf:size, for each File the descriptor references, or none if it does not parse."""
    try:
        envelope = ovf.descriptor.parse_descriptor(descriptor)
    except ovf.OVFError:
        return []
    members = []
    for file in envelope.files:
        size = file.size or 0
        assert size <= LARGEST_MEMBER, '%s is %d bytes: cut its ovf:size' % (file.href, size)
        members.append((file.href, bytes(size)))
    return members


def _members(descriptor, disks=None, algorithm='SHA256', manifest_name='x.mf', certificate=False, extra=()):
    """The members of an OVA of descriptor, in ovftool's order.

    These are x.ovf, then a manifest of the descriptor and the disks unless
    algorithm is None, then x.cert if certificate is set, then the disks, by
    default a member of zeros for each File, then the extra members.
    """
    if disks is None:
        disks = _referenced(descriptor)
    members = [('x.ovf', descriptor)]
    if algorithm is not None:
        members.append((manifest_name, synthetic.manifest(members + list(disks), algorithm)))
    if certificate:
        members.append(('x.cert', b'An invented certificate, which nothing checks.\n'))
    return members + list(disks) + list(extra)


def _raise(error):
    raise error


def _archive(members, **kwargs):
    """A function writing an OVA of members at the path it is given, with synthetic.build()'s options."""
    return lambda path: synthetic.build(path, members, **kwargs)


def _not_found(artifact_ref, namespace=None):
    """The client's lookup of an artifact that does not exist."""
    raise apiclient.ResourceNotFoundException('API request failed', 'GET', '/artifacts/' + artifact_ref, 404,
                                              '{"error": "artifact not found", "status": 404}')


class ClientFloorTestCase(testtools.TestCase):
    """The keywords the import passes exist on the installed shakenfist_client.

    Every test below mocks apiclient.Client and shakenfist_client.util, so on
    their own they confirm only what the import sends. The patches are made
    with autospec, which checks each call against the installed client's real
    signature, so a keyword the client does not have fails the test that makes
    the call -- but with a TypeError from inside a CLI run, which does not say
    that the pin in pyproject.toml is the thing to change. These assertions do.

    What they catch is a keyword the *installed* client does not have: one a
    later release drops or renames. They cannot catch a floor set too low,
    because CI installs the package with tox, which resolves
    shakenfist_client >= 0.8.4 to the newest release rather than to 0.8.4. So
    the floor itself is a hand check against the client's release history,
    which pyproject.toml records keyword by keyword.
    """

    def assertKeyword(self, keyword, callable_):
        self.assertIn(keyword, inspect.signature(callable_).parameters,
                      '%s has no %s parameter: raise the shakenfist_client floor in pyproject.toml'
                      % (callable_.__qualname__, keyword))

    def test_get_artifact_takes_a_namespace(self):
        self.assertKeyword('namespace', apiclient.Client.get_artifact)

    def test_blob_artifact_takes_a_source_url_and_a_namespace(self):
        self.assertKeyword('source_url', apiclient.Client.blob_artifact)
        self.assertKeyword('namespace', apiclient.Client.blob_artifact)

    def test_the_upload_helper_takes_a_namespace(self):
        self.assertKeyword('namespace', shakenfist_util.upload_artifact_with_progress_file_like_object)


class CommandTestCase(testtools.TestCase):
    def _import(self, descriptor, args=(), disks=None, algorithm='SHA256', manifest_name='x.mf', certificate=False,
                extra=(), **kwargs):
        """Run ova import on an OVA of descriptor, as _members() builds it, with options as given."""
        return self._run(_members(descriptor, disks=disks, algorithm=algorithm, manifest_name=manifest_name,
                                  certificate=certificate, extra=extra), args, **kwargs)

    def _run(self, archive, args=(), **kwargs):
        """Run ova import on an OVA, a list of members or a function writing one at a path, in a temporary directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, 'x.ova')
            if callable(archive):
                archive(path)
            else:
                synthetic.build(path, archive)
            return self._invoke(path, args, **kwargs)

    def _invoke(self, path, args=(), blob_search=False, blob=None, upload=None, progress=True, configure=None):
        """Run ova import on the OVA at path, with the client and the upload helper mocked.

        The server has blob-search-by-hash if blob_search is set, and finds
        blob for every SHA-512. It has no artifact of any name, unless
        configure, which is given the client before the import, says
        otherwise. upload replaces the upload helper, which by default reads
        the disk to its end. With progress, tqdm is replaced by a recorder,
        so that no bar is drawn, and each bar is in self.bars. Every member
        the archive opens for reading is named in self.reads, every upload is
        in self.uploads, and path is self.path.
        """
        self.path = path
        self.reads = []
        self.uploads = []
        self.bars = []
        real_extractfile = tarfile.TarFile.extractfile

        def recording_extractfile(archive, member, *args, **kwargs):
            self.reads.append(member.name if isinstance(member, tarfile.TarInfo) else member)
            return real_extractfile(archive, member, *args, **kwargs)

        test = self

        class Progress:
            """A stand-in for tqdm, recording its arguments and how far it got."""

            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.n = 0
                test.bars.append(self)

            def __enter__(self):
                return self

            def __exit__(self, *exc_info):
                pass

            def update(self, n):
                self.n += n

        with contextlib.ExitStack() as stack:
            client_class = stack.enter_context(mock.patch('shakenfist_client_ova.apiclient.Client', autospec=True))
            util = stack.enter_context(mock.patch('shakenfist_client_ova.util', autospec=True))
            stack.enter_context(mock.patch.object(tarfile.TarFile, 'extractfile', recording_extractfile))
            if progress:
                stack.enter_context(mock.patch('shakenfist_client_ova.tqdm', Progress))
            client = client_class.return_value
            client.namespace = NAMESPACE
            client.check_capability.return_value = blob_search
            client.get_blob_by_sha512.return_value = blob
            client.get_artifact.side_effect = _not_found
            client.blob_artifact.side_effect = (
                lambda name, blob_uuid, source_url=None, namespace=None: {'uuid': 'blob-' + name})
            util.upload_artifact_with_progress_file_like_object.side_effect = upload or self._upload
            if configure is not None:
                configure(client)
            result = CliRunner().invoke(ova.ova, ['import', path] + list(args), obj={})
        return result, client, util

    def _upload(self, client, name, f, size, source_url, namespace=None):
        """The upload helper's stand-in, which reads the disk as the helper does and records what it read."""
        data = b''
        while True:
            chunk = f.read(4096)
            if not chunk:
                break
            data += chunk
        self.uploads.append((name, data, size, source_url, namespace))
        return {'uuid': 'uploaded-' + name}

    def assertNothingUploaded(self, client, util):
        """Nothing was uploaded or looked up, and the server was not even asked what it can do."""
        client.check_capability.assert_not_called()
        self.assertNoArtifacts(client, util)

    def assertNoArtifacts(self, client, util):
        """No disk was uploaded or looked up, and no artifact was made."""
        client.get_blob_by_sha512.assert_not_called()
        client.blob_artifact.assert_not_called()
        client.create_upload.assert_not_called()
        client.upload_artifact.assert_not_called()
        util.upload_artifact_with_progress_file_like_object.assert_not_called()

    def assertNoDiskRead(self):
        """No member but the descriptor and manifest was opened for reading."""
        self.assertEqual([], [name for name in self.reads if name not in ('x.ovf', 'x.mf')])

    def _lines(self, output):
        """The non-blank lines of output."""
        return [line for line in output.split('\n') if line.strip()]


class ImportCommandTestCase(CommandTestCase):
    def test_refused_descriptor_is_one_line(self):
        result, _, _ = self._import(_fixture('vendor/tails-202607.ovf'))
        self.assertEqual(1, result.exit_code)
        lines = [line for line in result.output.split('\n') if line.startswith('The descriptor is an OVF 0.9 envelope')]
        self.assertEqual(1, len(lines), result.output)
        self.assertNotIn('Traceback', result.output)

    def test_parseable_descriptor_prints_the_summary(self):
        descriptor = _text('vendor/wazuh-4.9.1.ovf', 'ovf:size="3950369280"', 'ovf:size="5"')
        result, client, util = self._import(descriptor)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('VM description:', result.output)
        self.assertIn('    Operating system: id 101, type otherLinux64Guest, Linux - Amazon Linux 2', result.output)
        self.assertIn('    Product: TRIMMED, version 4.9.1', result.output)
        self.assertNotIn('Licence agreement', result.output)
        self.assertNotIn('Warning', result.output)
        self.assertEqual(['Wazuh v4.9.1 OVA-vmdisk1'], [upload[0] for upload in self.uploads])

    def test_unaccepted_licence_is_printed_and_refuses_the_import(self):
        result, client, util = self._import(_fixture(PRODUCT_AND_EULA))
        self.assertEqual(1, result.exit_code, result.output)
        self.assertIn(LICENCE, result.output)
        self.assertEqual(1, result.output.count('--accept-eula'), result.output)
        self.assertIn(REFUSAL, result.output)
        self.assertLess(result.output.index(LICENCE), result.output.index(REFUSAL))
        self.assertNotIn('Uploading disk images', result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertNothingUploaded(client, util)
        self.assertNoDiskRead()

    def test_unaccepted_licence_refuses_before_the_property_warning(self):
        result, _, _ = self._import(_fixture(PRODUCT_AND_EULA))
        self.assertNotIn(PROPERTY_WARNING, result.output)

    def test_accepted_licence_is_printed_and_the_import_continues(self):
        result, client, util = self._import(_fixture(PRODUCT_AND_EULA), ['--accept-eula'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn(LICENCE, result.output)
        self.assertNotIn(REFUSAL, result.output)
        self.assertIn('Uploading disk images...', result.output)

    def test_every_licence_is_printed(self):
        second = 'A second invented licence.'
        descriptor = _text(PRODUCT_AND_EULA, '</EulaSection>',
                           '</EulaSection><EulaSection><Info>Another</Info><License>%s</License></EulaSection>'
                           % second)
        result, client, util = self._import(descriptor)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertIn(LICENCE, result.output)
        self.assertIn(second, result.output)
        self.assertNothingUploaded(client, util)

    def test_property_without_a_value_is_warned_of_by_key_and_label(self):
        result, _, _ = self._import(_fixture(PRODUCT_AND_EULA), ['--accept-eula'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(1, result.output.count('Warning'), result.output)
        self.assertIn(PROPERTY_WARNING, result.output)
        self.assertIn('Shaken Fist cannot deliver them yet', result.output)
        self.assertIn('    hostname (Host name)', result.output)

    def test_property_with_an_empty_value_is_warned_of(self):
        descriptor = _text(PRODUCT_AND_EULA, 'ovf:userConfigurable="true"', 'ovf:userConfigurable="true" ovf:value=""')
        result, _, _ = self._import(descriptor, ['--accept-eula'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('    hostname (Host name)', result.output)

    def test_property_with_a_value_is_not_warned_of(self):
        descriptor = _text(PRODUCT_AND_EULA, 'ovf:userConfigurable="true"',
                           'ovf:userConfigurable="true" ovf:value="appliance"')
        result, _, _ = self._import(descriptor, ['--accept-eula'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertNotIn('Warning', result.output)

    def test_property_the_user_cannot_configure_is_not_warned_of(self):
        descriptor = _text(PRODUCT_AND_EULA, 'ovf:userConfigurable="true"', 'ovf:userConfigurable="false"')
        result, _, _ = self._import(descriptor, ['--accept-eula'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertNotIn('Warning', result.output)

    def test_property_without_a_label_is_warned_of_by_key(self):
        descriptor = _text(PRODUCT_AND_EULA, '<Label>Host name</Label>', '')
        result, _, _ = self._import(descriptor, ['--accept-eula'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('\n    hostname\n', result.output)

    def test_properties_of_every_product_are_warned_of_in_one_block(self):
        second = ('<ProductSection ovf:class="second"><Info>More</Info><Product>Second</Product>'
                  '<Property ovf:key="dns" ovf:type="string" ovf:userConfigurable="true"><Label>DNS</Label>'
                  '</Property></ProductSection>')
        descriptor = _text(PRODUCT_AND_EULA, '<EulaSection>', second + '<EulaSection>')
        result, _, _ = self._import(descriptor, ['--accept-eula'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(1, result.output.count('Warning'), result.output)
        self.assertIn('    hostname (Host name)', result.output)
        self.assertIn('    dns (DNS)', result.output)

    def test_the_import_leaves_nothing_in_the_click_context(self):
        # The command builds its own client and hands it to the import, so the
        # only thing it leaves in the context is that client. A namespace key
        # was written here and read nowhere.
        with mock.patch('shakenfist_client_ova.apiclient.Client', autospec=True) as client_class, \
                mock.patch('shakenfist_client_ova.ovf.open_package'), \
                mock.patch('shakenfist_client_ova._import_package'):
            obj = {}
            with tempfile.NamedTemporaryFile(suffix='.ova') as f:
                result = CliRunner().invoke(ova.ova, ['import', f.name, '--namespace', 'theirs'], obj=obj)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual({'CLIENT': client_class.return_value}, obj)


class ArchiveSummaryTestCase(CommandTestCase):
    def test_two_disks_with_a_manifest_and_a_certificate(self):
        result, client, util = self._import(SMALL, disks=DISKS, certificate=True)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(
            ['Archive members:',
             '    Descriptor: x.ovf',
             '    Manifest: x.mf',
             '    Certificate: x.cert',
             '    File file1: disk1.vmdk',
             '    File file2: disk2.vmdk',
             '',
             'Notice: the OVA has the certificate x.cert, whose signature was not checked.',
             '',
             'VM description:'],
            result.output.split('\n')[:10])
        self.assertEqual(
            ['Uploading disk images...',
             '',
             'disk1.vmdk with size 5 Bytes, as the artifact example-vm-vmdisk1, a new artifact',
             'Disk artifact is uploaded-example-vm-vmdisk1',
             '',
             'disk2.vmdk with size 5 Bytes, as the artifact example-vm-vmdisk2, a new artifact',
             'Disk artifact is uploaded-example-vm-vmdisk2',
             ''],
            result.output.split('\n')[-8:])
        self.assertIn('Checking disk images...\n'
                      '    disk1.vmdk: its SHA256 digest matches the manifest\n'
                      '    disk2.vmdk: its SHA256 digest matches the manifest\n', result.output)
        self.assertNotIn('Warning', result.output)
        # The hardware is described once, in the VM description.
        self.assertEqual(1, result.output.count('    vCPUs: 1'), result.output)

    def test_what_the_import_leaves_alone(self):
        descriptor = synthetic.replace(SMALL, '</References>',
                                       '  <File ovf:id="file3" ovf:href="tools.iso"/>\n  </References>')
        descriptor = synthetic.replace(descriptor, '</DiskSection>',
                                       '  <Disk ovf:diskId="vmdisk3" ovf:capacity="1" '
                                       'ovf:capacityAllocationUnits="byte * 2^30"/>\n  </DiskSection>')
        disks = DISKS + [('tools.iso', b'an iso')]
        result, client, util = self._import(descriptor, disks=disks, extra=[
            ('README.txt', b'Read me.'), synthetic.directory('docs')])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('    File file3: tools.iso, which no disk uses, so it is neither verified nor uploaded\n'
                      '    Disk vmdisk3: no file, so it is created empty at deployment and not uploaded\n'
                      '    Ignored, as nothing references it: README.txt\n\n', result.output)
        self.assertNotIn('docs', result.output)
        self.assertNotIn('tools.iso', self.reads)
        self.assertEqual(['example-vm-vmdisk1', 'example-vm-vmdisk2'], [upload[0] for upload in self.uploads])

    def test_no_manifest(self):
        result, client, util = self._import(SMALL, disks=DISKS, algorithm=None)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('    Manifest: none\n    Certificate: none\n', result.output)
        self.assertEqual(1, result.output.count(NO_MANIFEST), result.output)
        self.assertEqual(1, result.output.count('Warning'), result.output)
        # Nothing can be checked and nothing looked up, so each disk is read only to upload it.
        self.assertNotIn('Checking disk images', result.output)
        self.assertEqual([], self.bars)
        self.assertEqual(['disk1.vmdk', 'disk2.vmdk'], [name for name in self.reads if name.endswith('.vmdk')])
        self.assertEqual([DISK1, DISK2], [upload[1] for upload in self.uploads])

    def test_no_manifest_with_blob_search(self):
        result, client, util = self._import(SMALL, disks=DISKS, algorithm=None, blob_search=True)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn(NO_MANIFEST, result.output)
        self.assertIn('Checking disk images...\n', result.output)
        self.assertNotIn('matches the manifest', result.output)
        self.assertEqual([mock.call(synthetic.digest('sha512', DISK1)), mock.call(synthetic.digest('sha512', DISK2))],
                         client.get_blob_by_sha512.call_args_list)

    def test_manifest_named_differently(self):
        result, client, util = self._import(SMALL, disks=DISKS, manifest_name='y.mf')
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('    Manifest: y.mf\n', result.output)
        self.assertIn('\nWarning: the manifest y.mf is not named after the descriptor x.ovf, as an OVA\'s manifest '
                      'should be.\n', result.output)
        self.assertEqual(1, result.output.count('Warning'), result.output)

    def test_manifest_entries_naming_nothing(self):
        members = _members(SMALL, disks=DISKS + [('notes.txt', b'notes')])
        # notes.txt is in the manifest, but no File names it.
        result, client, util = self._run(members)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('Warning: the manifest has entries for members the descriptor does not reference, which are '
                      'not checked:\n    notes.txt\n', result.output)
        self.assertIn('    Ignored, as nothing references it: notes.txt\n', result.output)
        self.assertNotIn('notes.txt', self.reads)


class VerificationTestCase(CommandTestCase):
    def test_digest_mismatch_on_the_second_disk_uploads_nothing(self):
        manifest = synthetic.manifest([('x.ovf', SMALL), ('disk1.vmdk', DISK1), ('disk2.vmdk', b'disk3')])
        result, client, util = self._run([('x.ovf', SMALL), ('x.mf', manifest)] + DISKS, blob_search=True)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertNotIn('Uploading disk images', result.output)
        self.assertEqual(
            ['Checking disk images...',
             '    disk1.vmdk: its SHA256 digest matches the manifest',
             'The SHA256 digest of "disk2.vmdk" is %s, but the manifest "x.mf" gives %s'
             % (synthetic.digest('sha256', DISK2), synthetic.digest('sha256', b'disk3'))],
            self._lines(result.output)[-3:])
        self.assertNoArtifacts(client, util)

    def test_one_read_per_disk_with_a_manifest_and_blob_search(self):
        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True, blob={'uuid': 'blob-uuid'})
        self.assertEqual(0, result.exit_code, result.output)
        # Each disk is read once, for both its manifest digest and the SHA-512
        # to look its blob up by, and the blob is reused, so it is not read again.
        self.assertEqual(['x.mf', 'x.ovf', 'disk1.vmdk', 'disk2.vmdk'], self.reads)
        self.assertEqual([mock.call(synthetic.digest('sha512', DISK1)), mock.call(synthetic.digest('sha512', DISK2))],
                         client.get_blob_by_sha512.call_args_list)
        self.assertIn('    disk2.vmdk: its SHA256 digest matches the manifest\n', result.output)
        self.assertEqual(
            [{'total': 5, 'unit': 'B', 'unit_scale': True, 'desc': 'Reading disk1.vmdk'},
             {'total': 5, 'unit': 'B', 'unit_scale': True, 'desc': 'Reading disk2.vmdk'}],
            [bar.kwargs for bar in self.bars])
        self.assertEqual([5, 5], [bar.n for bar in self.bars])

    def test_a_sha512_manifest_is_read_for_both_at_once(self):
        result, client, util = self._import(SMALL, disks=DISKS, algorithm='SHA512', blob_search=True)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('    disk1.vmdk: its SHA512 digest matches the manifest\n', result.output)
        self.assertEqual([mock.call(synthetic.digest('sha512', DISK1)), mock.call(synthetic.digest('sha512', DISK2))],
                         client.get_blob_by_sha512.call_args_list)

    def test_a_disk_with_no_blob_is_read_again_to_upload_it(self):
        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(['x.mf', 'x.ovf', 'disk1.vmdk', 'disk2.vmdk', 'disk1.vmdk', 'disk2.vmdk'], self.reads)
        self.assertEqual(2, client.get_blob_by_sha512.call_count)
        self.assertEqual([DISK1, DISK2], [upload[1] for upload in self.uploads])
        client.blob_artifact.assert_not_called()

    def test_without_blob_search_nothing_is_looked_up(self):
        result, client, util = self._import(SMALL, disks=DISKS)
        self.assertEqual(0, result.exit_code, result.output)
        client.check_capability.assert_called_once_with('blob-search-by-hash')
        client.get_blob_by_sha512.assert_not_called()
        self.assertNotIn('Searching for a pre-existing blob', result.output)
        self.assertEqual([DISK1, DISK2], [upload[1] for upload in self.uploads])

    def test_blob_reuse(self):
        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True, blob={'uuid': 'blob-uuid'})
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(2, result.output.count('Searching for a pre-existing blob with this hash...\n'
                                                'Disk is already present in the cluster\n'), result.output)
        # The server gives the artifact its source URL, so none is passed.
        self.assertEqual(
            [mock.call('example-vm-vmdisk1', 'blob-uuid', source_url=None, namespace=None),
             mock.call('example-vm-vmdisk2', 'blob-uuid', source_url=None, namespace=None)],
            client.blob_artifact.call_args_list)
        self.assertIn('Disk artifact is blob-example-vm-vmdisk2\n', result.output)
        util.upload_artifact_with_progress_file_like_object.assert_not_called()
        self.assertEqual(
            [mock.call('blob-example-vm-vmdisk1', 'ova_file', os.path.realpath(self.path)),
             mock.call('blob-example-vm-vmdisk1', 'ova_member', 'disk1.vmdk'),
             mock.call('blob-example-vm-vmdisk2', 'ova_file', os.path.realpath(self.path)),
             mock.call('blob-example-vm-vmdisk2', 'ova_member', 'disk2.vmdk')],
            client.set_artifact_metadata_item.call_args_list)

    def test_artifact_names_and_no_source_url(self):
        result, client, util = self._import(SMALL, disks=DISKS)
        self.assertEqual(0, result.exit_code, result.output)
        # The helper takes a source URL, and None leaves it to the server.
        self.assertEqual(
            [('example-vm-vmdisk1', DISK1, 5, None, None),
             ('example-vm-vmdisk2', DISK2, 5, None, None)],
            self.uploads)
        self.assertEqual([mock.call(client, 'example-vm-vmdisk1', mock.ANY, 5, None, namespace=None),
                          mock.call(client, 'example-vm-vmdisk2', mock.ANY, 5, None, namespace=None)],
                         util.upload_artifact_with_progress_file_like_object.call_args_list)
        client.blob_artifact.assert_not_called()

    def test_metadata_names_the_real_path_and_the_member(self):
        # The OVA is named by a relative path through a symlinked directory.
        with tempfile.TemporaryDirectory() as tmpdir:
            real = os.path.realpath(tmpdir)
            os.mkdir(os.path.join(real, 'real'))
            path = synthetic.build(os.path.join(real, 'real', 'x.ova'), _members(SMALL, disks=DISKS))
            os.symlink(os.path.join(real, 'real'), os.path.join(real, 'link'))
            relative = os.path.relpath(os.path.join(real, 'link', 'x.ova'))
            self.assertFalse(os.path.isabs(relative))
            result, client, util = self._invoke(relative)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(
            [mock.call('uploaded-example-vm-vmdisk1', 'ova_file', path),
             mock.call('uploaded-example-vm-vmdisk1', 'ova_member', 'disk1.vmdk'),
             mock.call('uploaded-example-vm-vmdisk2', 'ova_file', path),
             mock.call('uploaded-example-vm-vmdisk2', 'ova_member', 'disk2.vmdk')],
            client.set_artifact_metadata_item.call_args_list)

    def test_an_existing_artifact_is_uploaded_into(self):
        def configure(client):
            client.get_artifact.side_effect = lambda name, namespace=None: (
                {'uuid': 'existing-uuid', 'namespace': NAMESPACE, 'source_url': 'sf://upload/%s/%s' % (NAMESPACE, name)}
                if name.endswith('vmdisk1') else _not_found(name))

        result, client, util = self._import(SMALL, disks=DISKS, configure=configure)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual([mock.call('example-vm-vmdisk1', namespace=None),
                          mock.call('example-vm-vmdisk2', namespace=None)],
                         client.get_artifact.call_args_list)
        self.assertIn('\ndisk1.vmdk with size 5 Bytes, as the artifact example-vm-vmdisk1, into the existing '
                      'artifact existing-uuid\n', result.output)
        self.assertIn('\ndisk2.vmdk with size 5 Bytes, as the artifact example-vm-vmdisk2, a new artifact\n',
                      result.output)
        self.assertEqual(['example-vm-vmdisk1', 'example-vm-vmdisk2'], [upload[0] for upload in self.uploads])

    def test_an_artifact_of_another_namespace_is_not_added_to(self):
        # A name is looked up across everything the caller can see, but an
        # upload only adds to an artifact in the caller's own namespace.
        def configure(client):
            client.get_artifact.side_effect = lambda name, namespace=None: {
                'uuid': 'shared-uuid', 'namespace': 'system', 'source_url': 'sf://upload/system/%s' % name}

        result, client, util = self._import(SMALL, disks=DISKS, configure=configure)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(2, result.output.count(', a new artifact\n'), result.output)
        self.assertNotIn('shared-uuid', result.output)

    def test_an_artifact_without_a_namespace_is_not_added_to(self):
        def configure(client):
            client.get_artifact.side_effect = lambda name, namespace=None: {
                'uuid': 'unowned-uuid', 'source_url': 'sf://upload/%s/%s' % (NAMESPACE, name)}

        result, client, util = self._import(SMALL, disks=DISKS, configure=configure)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual(2, result.output.count(', a new artifact\n'), result.output)
        self.assertNotIn('unowned-uuid', result.output)

    def test_an_artifact_without_a_source_url_is_refused(self):
        for artifact in ({'uuid': 'bare-uuid', 'namespace': NAMESPACE},
                         {'uuid': 'bare-uuid', 'namespace': NAMESPACE, 'source_url': None}):
            def configure(client, artifact=artifact):
                client.get_artifact.side_effect = lambda name, namespace=None: artifact

            result, client, util = self._import(SMALL, disks=DISKS, configure=configure)
            self.assertEqual(1, result.exit_code, result.output)
            self.assertNotIn('Traceback', result.output)
            self.assertEqual('An artifact named example-vm-vmdisk1 already exists in the namespace mine, but was not '
                             'created by an upload, so the import cannot add to it: rename or delete the artifact '
                             'bare-uuid first', self._lines(result.output)[-1])
            self.assertNoArtifacts(client, util)

    def test_an_artifact_not_made_by_an_upload_is_refused_before_any_read(self):
        # An upload would make a second artifact of the name, rather than go into this one.
        def configure(client):
            client.get_artifact.side_effect = lambda name, namespace=None: (
                _not_found(name) if name.endswith('vmdisk1') else
                {'uuid': 'cached-uuid', 'namespace': NAMESPACE, 'source_url': 'https://example.com/disk2.qcow2'})

        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True, configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('An artifact named example-vm-vmdisk2 already exists in the namespace mine, but was not '
                         'created by an upload, so the import cannot add to it: rename or delete the artifact '
                         'cached-uuid first', self._lines(result.output)[-1])
        self.assertNotIn('Checking disk images', result.output)
        self.assertEqual([], self.bars)
        self.assertNoDiskRead()
        self.assertNoArtifacts(client, util)
        client.set_artifact_metadata_item.assert_not_called()

    def test_an_upload_artifact_of_another_name_is_refused(self):
        # The source URL must be the one the server gives an upload under this name, in this namespace.
        def configure(client):
            client.get_artifact.side_effect = lambda name, namespace=None: {
                'uuid': 'other-uuid', 'namespace': NAMESPACE, 'source_url': 'sf://upload/%s/other' % NAMESPACE}

        result, client, util = self._import(SMALL, disks=DISKS, configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertIn('rename or delete the artifact other-uuid first', self._lines(result.output)[-1])
        self.assertNoArtifacts(client, util)

    def test_a_failed_lookup_is_one_line_before_any_read(self):
        def configure(client):
            client.get_artifact.side_effect = lambda name, namespace=None: (
                _not_found(name) if name.endswith('vmdisk1') else _raise(apiclient.UnauthorizedException(
                    'API request failed', 'GET', '/artifacts/' + name, 403, '{"error": "not\\nauthorized"}')))

        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True, configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('Could not look up the artifact example-vm-vmdisk2: the server answered 403: not authorized',
                         self._lines(result.output)[-1])
        self.assertNotIn('Checking disk images', result.output)
        self.assertNoDiskRead()
        self.assertNoArtifacts(client, util)
        client.set_artifact_metadata_item.assert_not_called()

    def test_a_failed_capability_check_is_one_line_before_any_read(self):
        def configure(client):
            client.check_capability.side_effect = apiclient.ServiceUnavailableException(
                'API request failed', 'GET', '/', 503, '{"error": "the cluster is starting up"}')

        result, client, util = self._import(SMALL, disks=DISKS, configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('Could not ask the server what it can do: the server answered 503: '
                         'the cluster is starting up', self._lines(result.output)[-1])
        self.assertNoDiskRead()
        self.assertNoArtifacts(client, util)

    def test_a_failed_blob_search_is_one_line(self):
        # A 502, which sf-client does not map to an exception of its own, so
        # this is the status that used to reach the terminal as a traceback.
        def configure(client):
            client.get_blob_by_sha512.side_effect = apiclient.APIException(
                'API request failed', 'GET', '/blob_checksums/sha512/x', 502, '<html>Bad gateway</html>')

        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True, configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('Could not search for a blob holding the disk disk1.vmdk: the server answered 502: '
                         '<html>Bad gateway</html>', self._lines(result.output)[-1])
        self.assertEqual([], self.uploads)
        client.blob_artifact.assert_not_called()

    def test_a_blob_search_miss_as_a_404_uploads_the_disk(self):
        # The search only saves an upload the import is ready to do anyway, so
        # a miss must not stop it. The cluster answers a miss with an empty
        # body today, but its own API documents a 404 for 'blob not found',
        # and that arrives as a ResourceNotFoundException, which is an
        # APIException: without its own handler it would refuse every import
        # of a disk the cluster has not seen, on every cluster that can search
        # by hash.
        def configure(client):
            client.get_blob_by_sha512.side_effect = apiclient.ResourceNotFoundException(
                'API request failed', 'GET', '/blob_checksums/sha512/x', 404,
                '{"error": "blob not found", "status": 404}')

        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True, configure=configure)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertNotIn('Could not search for a blob', result.output)
        self.assertNotIn('Disk is already present in the cluster', result.output)
        self.assertEqual(['example-vm-vmdisk1', 'example-vm-vmdisk2'], [upload[0] for upload in self.uploads])
        client.blob_artifact.assert_not_called()

    def test_a_failed_artifact_from_a_blob_is_one_line(self):
        def configure(client):
            client.blob_artifact.side_effect = apiclient.APIException(
                'API request failed', 'POST', '/artifacts/upload/example-vm-vmdisk1', 429, '')

        result, client, util = self._import(SMALL, disks=DISKS, blob_search=True, blob={'uuid': 'blob-uuid'},
                                            configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('The disk disk1.vmdk is already in the cluster, but the artifact example-vm-vmdisk1 was '
                         'not created from it: the server answered 429: API request failed',
                         self._lines(result.output)[-1])
        self.assertEqual([], self.uploads)
        client.set_artifact_metadata_item.assert_not_called()

    def test_a_failed_upload_is_one_line(self):
        def upload(client, name, f, size, source_url, namespace=None):
            raise apiclient.APIException('API request failed', 'POST', '/uploads/x/data', 502,
                                         '<html>Bad gateway</html>')

        result, client, util = self._import(SMALL, disks=DISKS, upload=upload)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('The disk disk1.vmdk was not uploaded as the artifact example-vm-vmdisk1: the server '
                         'answered 502: <html>Bad gateway</html>', self._lines(result.output)[-1])
        client.set_artifact_metadata_item.assert_not_called()

    def test_a_failed_metadata_update_is_one_line(self):
        def configure(client):
            client.set_artifact_metadata_item.side_effect = apiclient.InternalServerError(
                'API request failed', 'PUT', '/artifacts/uploaded-example-vm-vmdisk1/metadata/ova_member', 500, '')

        result, client, util = self._import(SMALL, disks=DISKS, configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual(
            ['Disk artifact is uploaded-example-vm-vmdisk1',
             'The disk disk1.vmdk is in the artifact uploaded-example-vm-vmdisk1, but the artifact\'s metadata was '
             'not set: the server answered 500: API request failed'],
            self._lines(result.output)[-2:])
        # The first disk's upload landed, and the import stopped there.
        self.assertEqual(['example-vm-vmdisk1'], [upload[0] for upload in self.uploads])

    def test_a_directory_is_refused_by_click_before_the_archive_is_opened(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch('shakenfist_client_ova.apiclient.Client', autospec=True), \
                    mock.patch('shakenfist_client_ova.ovf.open_package') as open_package:
                result = CliRunner().invoke(ova.ova, ['import', tmpdir], obj={})
        self.assertEqual(2, result.exit_code, result.output)
        open_package.assert_not_called()

    def test_slash_in_an_artifact_name_is_refused_before_any_read(self):
        descriptor = synthetic.replace(
            SMALL, '<VirtualSystem ovf:id="example-vm">', '<VirtualSystem ovf:id="example/vm">')
        result, client, util = self._import(descriptor, disks=DISKS, blob_search=True)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('The artifact name "example/vm-vmdisk1", made from the VirtualSystem\'s ovf:id and the '
                         'Disk\'s ovf:diskId, contains a /, which an artifact name may not',
                         self._lines(result.output)[-1])
        self.assertNoDiskRead()
        self.assertEqual([], self.bars)
        self.assertNothingUploaded(client, util)

    def test_archive_failing_during_the_upload(self):
        # The OVA loses its end after it has been checked, part way through
        # the second disk's upload.
        disk2 = b'0123456789' * 300000
        descriptor = synthetic.replace(SMALL, 'ovf:href="disk2.vmdk" ovf:size="5"', 'ovf:href="disk2.vmdk"')

        def shrinking_upload(client, name, f, size, source_url, namespace=None):
            if name.endswith('vmdisk2'):
                os.truncate(self.path, os.path.getsize(self.path) // 2)
            return self._upload(client, name, f, size, source_url)

        result, client, util = self._import(descriptor, disks=[('disk1.vmdk', DISK1), ('disk2.vmdk', disk2)],
                                            algorithm=None, upload=shrinking_upload)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertTrue(self._lines(result.output)[-1].startswith(
            'Could not read "disk2.vmdk" from the OVA: ReadError: '), result.output)
        self.assertEqual(['example-vm-vmdisk1'], [upload[0] for upload in self.uploads])

    def test_upload_helper_seeks_back_for_a_retried_chunk(self):
        # shakenfist_client's own helper, which seeks the disk back to the
        # last chunk the server has when a chunk fails.
        disk2 = bytes(range(256)) * 64
        descriptor = synthetic.replace(SMALL, 'ovf:href="disk2.vmdk" ovf:size="5"', 'ovf:href="disk2.vmdk"')
        received = []
        failures = []

        def send_upload(upload_uuid, data):
            if len(received) == 1 and not failures:
                failures.append(data)
                raise apiclient.APIException('Failed', 'POST', '/upload', 500, '')
            received.append(data)
            return sum(len(chunk) for chunk in received)

        def upload(client, name, f, size, source_url, namespace=None):
            client.create_upload.return_value = {'uuid': 'upload-uuid', 'node': 'node'}
            client.send_upload.side_effect = send_upload
            client.upload_artifact.return_value = {'uuid': 'uploaded-' + name}
            received.clear()
            # The helper times each chunk, and a clock that does not move would make it divide by zero.
            with mock.patch.object(shakenfist_util, 'time') as clock:
                clock.time.side_effect = itertools.count()
                return shakenfist_util.upload_artifact_with_progress_file_like_object(
                    client, name, f, size, source_url)

        result, client, util = self._import(descriptor, disks=[('disk1.vmdk', DISK1), ('disk2.vmdk', disk2)],
                                            upload=upload)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(1, len(failures))
        self.assertEqual(disk2, b''.join(received))
        client.truncate_upload.assert_called_once_with('upload-uuid', len(received[0]))
        self.assertEqual(mock.call('example-vm-vmdisk2', 'upload-uuid', source_url=None, shared=False,
                                   namespace=None), client.upload_artifact.call_args)

    def test_progress_is_drawn_by_tqdm(self):
        result, client, util = self._import(SMALL, disks=DISKS, progress=False)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('Reading disk1.vmdk', result.stderr)
        self.assertNotIn('Reading disk1.vmdk', result.stdout)

    def test_glance_not_tar(self):
        result, client, util = self._invoke(os.path.join(GLANCE, 'testserver-not-tar.ova'))
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        lines = self._lines(result.output)
        self.assertEqual(1, len(lines), result.output)
        self.assertTrue(lines[0].startswith(
            'The OVA cannot be read as an uncompressed tar archive, which an OVA must be: ReadError: '), lines[0])
        self.assertNothingUploaded(client, util)


class NamespaceTestCase(CommandTestCase):
    """--namespace imports into another namespace as the caller, not as that namespace."""

    def _admin_import(self, args=('--namespace', 'theirs'), artifact=None, **kwargs):
        """Run the import as the system namespace, with artifact as the lookup's answer for the first disk."""
        def configure(client):
            client.namespace = 'system'
            if artifact is not None:
                client.get_artifact.side_effect = lambda name, namespace=None: (
                    artifact if name.endswith('vmdisk1') else _not_found(name))

        return self._import(SMALL, disks=DISKS, args=list(args), configure=configure, **kwargs)

    def test_the_client_keeps_the_callers_credentials(self):
        # Authenticating as the target namespace would take that namespace's
        # own key, and an admin's system key is not one of its keys, so the
        # server would refuse the authentication. The namespace travels with
        # each artifact call instead.
        with mock.patch('shakenfist_client_ova.apiclient.Client', autospec=True) as client_class, \
                mock.patch('shakenfist_client_ova.ovf.open_package'), \
                mock.patch('shakenfist_client_ova._import_package') as import_package:
            with tempfile.NamedTemporaryFile(suffix='.ova') as f:
                result = CliRunner().invoke(ova.ova, ['import', f.name, '--namespace', 'theirs'], obj={})
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(mock.call(async_strategy=apiclient.ASYNC_CONTINUE), client_class.call_args)
        self.assertEqual('theirs', import_package.call_args[0][-1])

    def test_every_artifact_call_names_the_namespace(self):
        result, client, util = self._admin_import()
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual([mock.call('example-vm-vmdisk1', namespace='theirs'),
                          mock.call('example-vm-vmdisk2', namespace='theirs')],
                         client.get_artifact.call_args_list)
        # The source URL is the one the server would have written had the
        # target namespace uploaded the disk itself. The server builds it from
        # the caller's namespace, which here is system, and the target's own
        # next import would then not find the artifact by name.
        self.assertEqual(
            [('example-vm-vmdisk1', DISK1, 5, 'sf://upload/theirs/example-vm-vmdisk1', 'theirs'),
             ('example-vm-vmdisk2', DISK2, 5, 'sf://upload/theirs/example-vm-vmdisk2', 'theirs')],
            self.uploads)
        self.assertEqual(
            [mock.call('uploaded-example-vm-vmdisk1', 'ova_file', os.path.realpath(self.path)),
             mock.call('uploaded-example-vm-vmdisk1', 'ova_member', 'disk1.vmdk'),
             mock.call('uploaded-example-vm-vmdisk2', 'ova_file', os.path.realpath(self.path)),
             mock.call('uploaded-example-vm-vmdisk2', 'ova_member', 'disk2.vmdk')],
            client.set_artifact_metadata_item.call_args_list)

    def test_an_artifact_made_from_a_blob_names_the_namespace(self):
        result, client, util = self._admin_import(blob_search=True, blob={'uuid': 'blob-uuid'})
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(
            [mock.call('example-vm-vmdisk1', 'blob-uuid',
                       source_url='sf://upload/theirs/example-vm-vmdisk1', namespace='theirs'),
             mock.call('example-vm-vmdisk2', 'blob-uuid',
                       source_url='sf://upload/theirs/example-vm-vmdisk2', namespace='theirs')],
            client.blob_artifact.call_args_list)
        util.upload_artifact_with_progress_file_like_object.assert_not_called()

    def test_an_artifact_the_namespace_uploaded_is_added_to(self):
        result, client, util = self._admin_import(
            artifact={'uuid': 'existing-uuid', 'namespace': 'theirs',
                      'source_url': 'sf://upload/theirs/example-vm-vmdisk1'})
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('as the artifact example-vm-vmdisk1, into the existing artifact existing-uuid',
                      result.output)
        self.assertIn('as the artifact example-vm-vmdisk2, a new artifact', result.output)

    def test_an_artifact_of_the_callers_own_namespace_is_not_added_to(self):
        # Ownership is tested against the namespace being written to, not the
        # caller's, so an artifact of the admin's own namespace with the name
        # is not the one the upload goes into.
        result, client, util = self._admin_import(
            artifact={'uuid': 'mine-uuid', 'namespace': 'system',
                      'source_url': 'sf://upload/system/example-vm-vmdisk1'})
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(2, result.output.count(', a new artifact\n'), result.output)
        self.assertNotIn('mine-uuid', result.output)
        self.assertEqual(['example-vm-vmdisk1', 'example-vm-vmdisk2'], [upload[0] for upload in self.uploads])

    def test_an_artifact_not_made_by_an_upload_names_the_target_namespace(self):
        # The refusal names the namespace being written to, which with
        # --namespace is not the caller's.
        result, client, util = self._admin_import(
            artifact={'uuid': 'cached-uuid', 'namespace': 'theirs',
                      'source_url': 'https://example.com/disk1.qcow2'})
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('An artifact named example-vm-vmdisk1 already exists in the namespace theirs, but was not '
                         'created by an upload, so the import cannot add to it: rename or delete the artifact '
                         'cached-uuid first', self._lines(result.output)[-1])
        self.assertNoArtifacts(client, util)

    def test_a_403_on_the_first_lookup_is_one_line(self):
        # What a caller who is not authenticated against system actually
        # meets: the server refuses the namespace on the first artifact call.
        def configure(client):
            client.namespace = 'mine'
            client.get_artifact.side_effect = lambda name, namespace=None: _raise(
                apiclient.UnauthorizedException('API request failed', 'GET', '/artifacts/' + name, 403,
                                                '{"error": "you cannot read artifacts in that namespace"}'))

        result, client, util = self._import(SMALL, disks=DISKS, args=['--namespace', 'theirs'], configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('Could not look up the artifact example-vm-vmdisk1: the server answered 403: '
                         'you cannot read artifacts in that namespace', self._lines(result.output)[-1])
        self.assertNoDiskRead()
        self.assertNoArtifacts(client, util)

    def test_an_empty_namespace_is_no_namespace(self):
        # Click accepts --namespace '', and the two places that read it would
        # disagree about it: the lookup's fallback treats it as absent, while
        # the upload's test for None would treat it as a real namespace and
        # send a source URL of sf://upload//<name>, which no later lookup
        # reconstructs. It is normalised to None where the option enters, so
        # the run is the ordinary one in every respect.
        result, client, util = self._import(SMALL, disks=DISKS, args=['--namespace', ''])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual([mock.call('example-vm-vmdisk1', namespace=None),
                          mock.call('example-vm-vmdisk2', namespace=None)],
                         client.get_artifact.call_args_list)
        self.assertEqual([('example-vm-vmdisk1', DISK1, 5, None, None),
                          ('example-vm-vmdisk2', DISK2, 5, None, None)],
                         self.uploads)

    def test_a_namespace_with_a_slash_is_refused(self):
        # The namespace is interpolated into the source URL the import sends,
        # where a / would make a URL naming a different namespace and artifact
        # than the one it was given. Refused where the option enters, before
        # the archive is opened: the server refuses it too, but only as a
        # namespace it cannot find, which does not tell a mistyped separator
        # from a namespace that is genuinely absent.
        result, client, util = self._import(SMALL, disks=DISKS, args=['--namespace', 'theirs/sub'])
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual(['The namespace "theirs/sub" contains a /, which a namespace name may not'],
                         self._lines(result.output))
        self.assertNothingUploaded(client, util)

    def test_the_callers_own_namespace_is_sent_as_it_was_given(self):
        # The server refuses a namespace that is neither the caller's own nor
        # named by a system key, so a caller naming their own namespace is
        # allowed, and the source URL sent is the one the server would have
        # written itself. So --namespace mine for a key in mine is the
        # ordinary run with the namespace stated, and nothing special-cases
        # it into the no-namespace path.
        result, client, util = self._import(SMALL, disks=DISKS, args=['--namespace', NAMESPACE])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual([mock.call('example-vm-vmdisk1', namespace=NAMESPACE),
                          mock.call('example-vm-vmdisk2', namespace=NAMESPACE)],
                         client.get_artifact.call_args_list)
        self.assertEqual(
            [('example-vm-vmdisk1', DISK1, 5, 'sf://upload/mine/example-vm-vmdisk1', NAMESPACE),
             ('example-vm-vmdisk2', DISK2, 5, 'sf://upload/mine/example-vm-vmdisk2', NAMESPACE)],
            self.uploads)

    def test_an_awkward_artifact_name_reaches_the_source_url_as_it_is(self):
        # The server builds the same URL by plain interpolation of its own
        # namespace and the artifact name, with no percent-encoding and no
        # other normalisation, so a name holding a space or a character
        # outside ASCII round-trips. Pinned because with --namespace the URL
        # is sent rather than compared: were the two sides to normalise
        # differently, the next import's lookup would miss and add a second
        # artifact of the name, which is the failure this option exists to
        # remove. Only a / is refused, and _artifact_names() does that.
        descriptor = synthetic.replace(SMALL, 'ovf:id="example-vm"', 'ovf:id="café vm"')
        result, client, util = self._import(descriptor, disks=DISKS, args=['--namespace', 'theirs'])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(['café vm-vmdisk1', 'café vm-vmdisk2'],
                         [upload[0] for upload in self.uploads])
        self.assertEqual(['sf://upload/theirs/café vm-vmdisk1', 'sf://upload/theirs/café vm-vmdisk2'],
                         [upload[3] for upload in self.uploads])

    def test_an_empty_namespace_reaches_the_import_as_none(self):
        with mock.patch('shakenfist_client_ova.apiclient.Client', autospec=True), \
                mock.patch('shakenfist_client_ova.ovf.open_package'), \
                mock.patch('shakenfist_client_ova._import_package') as import_package:
            with tempfile.NamedTemporaryFile(suffix='.ova') as f:
                result = CliRunner().invoke(ova.ova, ['import', f.name, '--namespace', ''], obj={})
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIsNone(import_package.call_args[0][-1])


class UntrustedTextTestCase(CommandTestCase):
    """Text from the OVA reaches the terminal with its control characters made visible."""

    def _licence_import(self, licence):
        envelope = ovf.parse_descriptor(_fixture(PRODUCT_AND_EULA))
        envelope.virtual_system.eulas[0].license = licence
        with mock.patch('shakenfist_client_ova.ovf.package.parse_descriptor', return_value=envelope):
            return self._import(_fixture(PRODUCT_AND_EULA))

    def assertNoControlCharacters(self, output):
        for character in output:
            if character not in '\n\t':
                self.assertFalse(ord(character) < 0x20 or 0x7f <= ord(character) <= 0x9f,
                                 'U+%04X in %r' % (ord(character), output))

    def test_printable(self):
        self.assertEqual('a\\x1b[2Jb\\x07\\x9b\\x00\\x7f\\x0d\nc\td\u00a0', ova._printable(
            'a\x1b[2Jb\x07\x9b\x00\x7f\r\nc\td\u00a0'))

    def test_printable_escapes_backslashes(self):
        # Otherwise text could pass for one of the escapes.
        self.assertEqual('a\\\\x1b[2Jb \\\\u202e', ova._printable('a\\x1b[2Jb \\u202e'))
        self.assertEqual('C:\\\\Windows\\\\System32', ova._printable('C:\\Windows\\System32'))

    def test_printable_escapes_format_characters(self):
        for character, expected in (('\u202e', '\\u202e'), ('\u202a', '\\u202a'), ('\u2066', '\\u2066'),
                                    ('\u2069', '\\u2069'), ('\u200b', '\\u200b'), ('\ufeff', '\\ufeff'),
                                    ('\U000e0001', '\\U000e0001')):
            self.assertEqual('a%sb' % expected, ova._printable('a%sb' % character), repr(character))
        # A visible character is left alone, and so is an ordinary space.
        self.assertEqual('caf\u00e9 \u65e5\u672c', ova._printable('caf\u00e9 \u65e5\u672c'))

    def test_printable_escapes_lone_surrogates(self):
        # A member name that is not valid UTF-8 is read with each bad byte as
        # a lone surrogate, which cannot be encoded to print.
        for character, expected in (('\udcff', '\\udcff'), ('\udc80', '\\udc80'), ('\ud800', '\\ud800')):
            printable = ova._printable('a%sb' % character)
            self.assertEqual('a%sb' % expected, printable, repr(character))
            printable.encode('utf-8')
        # A character outside the Basic Multilingual Plane is not a surrogate.
        self.assertEqual('\U0001f600', ova._printable('\U0001f600'))

    def test_licence_escape_sequences_are_made_visible(self):
        result, _, _ = self._licence_import('Terms\x1b[2J and \x1b]0;evil\x07 more\nterms')
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('\x1b', result.output)
        self.assertNotIn('\x07', result.output)
        self.assertIn('Terms\\x1b[2J and \\x1b]0;evil\\x07 more\nterms', result.output)
        self.assertNoControlCharacters(result.output)

    def test_c1_controls_and_carriage_returns_from_the_descriptor_are_made_visible(self):
        # XML 1.0 refuses ESC and BEL in a document, but allows the C1
        # controls, and a carriage return given as a character reference.
        descriptor = _text(PRODUCT_AND_EULA, LICENCE, 'Terms&#x9b;2J&#x9d;0;evil&#x9c;&#13;over')
        result, _, _ = self._import(descriptor)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertIn('Terms\\x9b2J\\x9d0;evil\\x9c\\x0dover', result.output)
        self.assertNoControlCharacters(result.output)

    def test_error_messages_are_made_visible(self):
        error = ovf.InvalidValueError('Envelope/References/File@ovf:size is "\x1b]0;evil\x07", which is bad')
        with mock.patch('shakenfist_client_ova.ovf.package.parse_descriptor', side_effect=error):
            result, client, util = self._import(_fixture(PRODUCT_AND_EULA))
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('\x1b', result.output)
        self.assertNotIn('\x07', result.output)
        self.assertIn('ovf:size is "\\x1b]0;evil\\x07", which is bad', result.output)
        self.assertNothingUploaded(client, util)

    def test_member_names_are_made_visible(self):
        # XML refuses ESC in an href, but not a C1 control; a member nothing
        # references can be named anything.
        descriptor = synthetic.replace(SMALL, 'ovf:href="disk1.vmdk"', 'ovf:href="evil&#x9b;2J.vmdk"')
        result, _, _ = self._import(descriptor, disks=[('evil\x9b2J.vmdk', DISK1), ('disk2.vmdk', DISK2)],
                                    extra=[('evil\x1b[2J.txt', b'x')])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn('    File file1: evil\\x9b2J.vmdk\n', result.output)
        self.assertIn('    Ignored, as nothing references it: evil\\x1b[2J.txt\n', result.output)
        self.assertIn('    evil\\x9b2J.vmdk: its SHA256 digest matches the manifest\n', result.output)
        self.assertIn('evil\\x9b2J.vmdk with size 5 Bytes', result.output)
        self.assertEqual('Reading evil\\x9b2J.vmdk', self.bars[0].kwargs['desc'])
        self.assertNoControlCharacters(result.output)

    def test_member_name_that_is_not_utf8(self):
        # tarfile reads each byte of a name that is not valid UTF-8 as a lone
        # surrogate, and writes a name holding one back as that byte.
        result, _, _ = self._import(SMALL, disks=DISKS, extra=[('bad\udcff.txt', b'x')])
        self.assertEqual(0, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertIn('    Ignored, as nothing references it: bad\\udcff.txt\n', result.output)


class ApiErrorTestCase(CommandTestCase):
    """How a refusal from the server is put on one line."""

    def _error(self, text, message='API request failed', status_code=500):
        return ova._api_error(apiclient.InternalServerError(message, 'PUT', '/artifacts/x/metadata/y', status_code,
                                                            text))

    def test_the_error_a_json_body_gives(self):
        self.assertEqual('the server answered 500: disk on fire',
                         self._error('{"error": "disk\\n  on fire", "status": 500}'))

    def test_a_body_that_is_not_json(self):
        self.assertEqual('the server answered 500: Internal Server Error', self._error('Internal\n Server Error'))

    def test_no_body(self):
        self.assertEqual('the server answered 500: API request failed', self._error(None))

    def test_an_empty_body(self):
        self.assertEqual('the server answered 500: API request failed', self._error(''))

    def test_a_blank_body(self):
        self.assertEqual('the server answered 500: API request failed', self._error(' \n\t '))

    def test_a_json_body_without_an_error(self):
        self.assertEqual('the server answered 500: {"status": 500}', self._error('{"status": 500}'))

    def test_a_json_body_whose_error_is_not_text(self):
        self.assertEqual('the server answered 500: {"error": null}', self._error('{"error": null}'))
        self.assertEqual('the server answered 500: {"error": ["a"]}', self._error('{"error": ["a"]}'))

    def test_json_that_is_not_an_object(self):
        self.assertEqual('the server answered 500: "a string"', self._error('"a string"'))
        self.assertEqual('the server answered 500: [1, 2]', self._error('[1, 2]'))

    def test_neither_a_body_nor_a_message(self):
        self.assertEqual('the server answered 500: no reason given', self._error(None, message=None))
        self.assertEqual('the server answered 500: no reason given', self._error('', message=''))

    def test_no_status_code(self):
        self.assertEqual('the server answered None: API request failed', self._error(None, status_code=None))

    def test_a_metadata_failure_without_a_body_is_one_line(self):
        def configure(client):
            client.set_artifact_metadata_item.side_effect = apiclient.InternalServerError(
                'API request failed', 'PUT', '/artifacts/uploaded-example-vm-vmdisk1/metadata/ova_file', 500, None)

        result, _, _ = self._import(SMALL, disks=DISKS, configure=configure)
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        self.assertEqual('The disk disk1.vmdk is in the artifact uploaded-example-vm-vmdisk1, but the artifact\'s '
                         'metadata was not set: the server answered 500: API request failed',
                         self._lines(result.output)[-1])


# What each OVFError subclass is raised by: a function writing, at the path it
# is given, an OVA that open_package() refuses with exactly that error.
def _described(descriptor):
    """An OVA of a descriptor that the parser refuses, with a SHA256 manifest and a member for each File."""
    return _archive(_members(descriptor))


def _synthetic(old, new, name=TWO_CONTROLLERS):
    return _described(_text(name, old, new))


def _small(descriptor=SMALL, disks=DISKS, **kwargs):
    """An OVA of the small two-disk descriptor and its disks, as _members() builds it."""
    return _archive(_members(descriptor, disks=disks), **kwargs)


RAISERS = {
    ovf.ManifestError: _archive([('x.ovf', SMALL), ('x.mf', b'this is not a manifest line\n')] + DISKS),
    ovf.UnknownAllocationUnitError: _synthetic('byte * 2^30', 'hertz * 2^30'),
    ovf.UnsupportedHardwareError: _synthetic(
        '<rasd:ResourceType>10</rasd:ResourceType>', '<rasd:ResourceType>99</rasd:ResourceType>'),
    ovf.UnparsedContentError: _described(_fixture('handwritten/unknown-ovf-attribute.ovf')),
    ovf.MalformedDescriptorError: _described(_fixture(TWO_CONTROLLERS)[:400]),
    ovf.EntityDeclarationError: _described(_fixture('handwritten/entity-declaration.ovf')),
    ovf.UnsupportedEnvelopeError: _described(_fixture('vendor/tails-202607.ovf')),
    ovf.VirtualSystemCollectionError: _described(_fixture('handwritten/virtual-system-collection.ovf')),
    ovf.UnsupportedProducerError: _described(_fixture('vendor/oracle-linux-9.8-olvm.ovf')),
    ovf.MissingContentError: _synthetic('<VirtualSystem ovf:id="example-vm">', '<VirtualSystem>'),
    ovf.InvalidValueError: _synthetic('ovf:capacity="10"', 'ovf:capacity="ten"'),
    ovf.BrokenReferenceError: _synthetic('ovf:fileRef="file1"', 'ovf:fileRef="nowhere"'),
    ovf.NotAnArchiveError: _small(compressed=True),
    ovf.PackageLayoutError: _archive(_members(SMALL, disks=DISKS) + [('y.ovf', SMALL)]),
    ovf.FileReferenceError: _small(synthetic.replace(SMALL, FILE1, 'ovf:href="/disk1.vmdk" ovf:size="5"')),
    ovf.ChunkedFileError: _small(synthetic.replace(SMALL, FILE1, FILE1 + ' ovf:chunkSize="2"')),
    ovf.MissingMemberError: _small(disks=DISKS[:1]),
    ovf.MemberTypeError: _small(disks=DISKS[:1] + [synthetic.symlink('disk2.vmdk', 'disk1.vmdk')]),
    ovf.FileSizeError: _small(disks=[('disk1.vmdk', b'disk'), ('disk2.vmdk', DISK2)]),
    ovf.CompressedFileError: _small(synthetic.replace(SMALL, FILE1, FILE1 + ' ovf:compression="gzip"')),
    ovf.UnlistedFileError: _archive(
        [('x.ovf', SMALL), ('x.mf', synthetic.manifest([('x.ovf', SMALL), ('disk1.vmdk', DISK1)]))] + DISKS),
    ovf.DigestMismatchError: _archive(
        [('x.ovf', SMALL), ('x.mf', synthetic.manifest([('x.ovf', SMALL + b'\n')] + DISKS))] + DISKS),
    ovf.DeltaDiskError: _small(synthetic.replace(SMALL, '<Disk ovf:diskId="vmdisk2"',
                                                 '<Disk ovf:diskId="vmdisk2" ovf:parentRef="vmdisk1"')),
}


class ErrorsTestCase(CommandTestCase):
    def _refusal(self, raiser):
        """The OVFError open_package() raises for the OVA raiser writes."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, 'x.ova')
            raiser(path)
            try:
                ovf.open_package(path).close()
            except ovf.OVFError as e:
                return e
        self.fail('nothing was raised')

    def test_every_error_has_a_raiser(self):
        subclasses = set()
        pending = [ovf.OVFError]
        while pending:
            for subclass in pending.pop().__subclasses__():
                subclasses.add(subclass)
                pending.append(subclass)
        self.assertEqual(subclasses, set(RAISERS))

    def test_every_error_raises_its_error(self):
        for error, raiser in RAISERS.items():
            self.assertIs(error, type(self._refusal(raiser)), error.__name__)

    def test_every_error_is_a_line_and_an_exit(self):
        for error, raiser in sorted(RAISERS.items(), key=lambda item: item[0].__name__):
            if error is ovf.UnparsedContentError:
                continue
            result, client, util = self._run(raiser)
            self.assertEqual(1, result.exit_code, '%s: %s' % (error.__name__, result.output))
            self.assertNotIn('Traceback', result.output)
            self.assertNotIn('VM description', result.output)
            lines = self._lines(result.output)
            self.assertEqual(1, len(lines), '%s: %s' % (error.__name__, result.output))
            self.assertEqual(str(self._refusal(raiser)), lines[0])
            self.assertNothingUploaded(client, util)

    def test_unparsed_content_names_each_path_on_its_own_line(self):
        result, client, util = self._run(RAISERS[ovf.UnparsedContentError])
        self.assertEqual(1, result.exit_code, result.output)
        self.assertNotIn('Traceback', result.output)
        lines = self._lines(result.output)
        self.assertEqual(ovf.descriptor.UNPARSED_HEADING, lines[0])
        self.assertEqual(['    Envelope/VirtualSystem@ovf:exampleUnknownAttribute'], lines[1:])
        self.assertNothingUploaded(client, util)
