"""Packaging contract tests; fixtures never execute host services."""
import importlib.util
import json
import argparse
import hashlib
import shutil
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('release', Path(__file__).with_name('release.py'))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        files = ['usr/local/bin/' + b for b in release.BINS]
        files += ['usr/share/xhelix/ruleset/' + g + '/a.yaml'
                  for g in ('core', 'dlcf', 'correlator', 'correlations')]
        files += ['usr/share/xhelix/ruleset/runtime_categories.yaml',
                  'usr/share/xhelix/ruleset/iocs/static.yaml',
                  'usr/share/xhelix/correlator.d/a.yaml',
                  'usr/share/xhelix/sbom-modules.json', 'usr/share/xhelix/sbom.cdx.json']
        for name in files:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture\n')

    def manifest(self):
        release.manifest(self.root, 'limited-telemetry', '1.0', 'abc', 123)

    def test_deterministic_manifest(self):
        self.manifest()
        first = (self.root / release.META).read_bytes()
        self.manifest()
        self.assertEqual(first, (self.root / release.META).read_bytes())

    def test_tampering_add_remove_change_and_chmod(self):
        for operation in ('add', 'remove', 'change', 'chmod'):
            with self.subTest(operation=operation):
                self.manifest()
                target = self.root / 'usr/local/bin/xhelix'
                if operation == 'add':
                    target = self.root / 'unexpected'
                    target.write_text('extra')
                elif operation == 'remove':
                    target.unlink()
                elif operation == 'change':
                    target.write_text('tampered')
                else:
                    target.chmod(0o777)
                with self.assertRaisesRegex(ValueError, 'actual payload'):
                    release.verify(self.root)
                if operation == 'add':
                    target.unlink()
                else:
                    target.write_text('fixture\n')
                    target.chmod(0o644)

    def test_full_mode_requires_all_objects(self):
        with self.assertRaisesRegex(ValueError, 'required payload'):
            release.manifest(self.root, 'full', '1.0', 'abc', 123)
        for name in release.OBJECTS:
            path = self.root / 'usr/lib/xhelix' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'BPF fixture')
        release.manifest(self.root, 'full', '1.0', 'abc', 123)

    def test_full_mode_cannot_omit_native_task_probe(self):
        for name in release.OBJECTS:
            if name == 'xhelix-taskprobe.o':
                continue
            path = self.root / 'usr/lib/xhelix' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'BPF fixture')
        with self.assertRaisesRegex(ValueError, 'required payload'):
            release.manifest(self.root, 'full', '1.0', 'abc', 123)

    def test_full_mode_cannot_omit_egressguard_object(self):
        for name in release.OBJECTS:
            if name == 'xhelix-egressguard.o':
                continue
            path = self.root / 'usr/lib/xhelix' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'BPF fixture')
        with self.assertRaisesRegex(ValueError, 'required payload'):
            release.manifest(self.root, 'full', '1.0', 'abc', 123)

    def test_full_mode_cannot_omit_dpiscoped_object(self):
        for name in release.OBJECTS:
            if name == 'xhelix-dpiscoped.o':
                continue
            path = self.root / 'usr/lib/xhelix' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'BPF fixture')
        with self.assertRaisesRegex(ValueError, 'required payload'):
            release.manifest(self.root, 'full', '1.0', 'abc', 123)

    def test_bpf_compiler_includes_egressguard_as_fourth_object(self):
        calls = []

        def fake_run(*args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, stdout='ELF Header: Linux BPF\n')

        with patch.object(release.shutil, 'which', return_value='/usr/bin/clang'), \
             patch.object(release, 'run', side_effect=fake_run):
            release.compile_bpf(self.root, 'clang')
        compile_calls = [call for call in calls if '-c' in call]
        self.assertEqual(len(compile_calls), 5)
        self.assertIn('sensors/ebpf/progs/egressguard.bpf.c', compile_calls[3])
        self.assertEqual(compile_calls[3][-1], self.root / 'xhelix-egressguard.o')
        self.assertIn('sensors/ebpf/progs/dpiscoped.bpf.c', compile_calls[4])
        self.assertEqual(compile_calls[4][-1], self.root / 'xhelix-dpiscoped.o')

    def test_egressguard_has_connect_sendmsg_and_packet_egress_hooks(self):
        source = (release.ROOT / 'sensors/ebpf/progs/egressguard.bpf.c').read_text()
        for section, symbol in (('cgroup/connect4', 'xh_egress_connect4'),
                                ('cgroup/connect6', 'xh_egress_connect6'),
                                ('cgroup/sendmsg4', 'xh_egress_sendmsg4'),
                                ('cgroup/sendmsg6', 'xh_egress_sendmsg6'),
                                ('cgroup_skb/egress', 'xh_egress_skb'),
                                ('sockops', 'xh_egress_sockops')):
            with self.subTest(section=section):
                self.assertIn(f'SEC("{section}")', source)
                self.assertIn(f'int {symbol}(', source)
        self.assertIn('ihl + 2, &key->user_port', source)
        self.assertIn('offset + 2, &key->user_port', source)

    def test_cannot_hide_missing_binary_by_rehashing(self):
        (self.root / 'usr/local/bin/xhub').unlink()
        with self.assertRaisesRegex(ValueError, 'required payload'):
            self.manifest()

    def test_explicit_limited_mode_cannot_contain_objects(self):
        path = self.root / 'usr/lib/xhelix/xhelix-lsm.o'
        path.parent.mkdir(parents=True)
        path.write_text('stale')
        with self.assertRaisesRegex(ValueError, 'omit BPF'):
            self.manifest()

    def test_missing_compiler_never_reuses_objects(self):
        with patch.object(release.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(ValueError, 'no cached objects'):
                release.compile_bpf(self.root, 'missing-clang')

    def test_unsupported_go_target_is_not_silently_overridden(self):
        with patch.object(release, 'run', return_value=subprocess.CompletedProcess([], 0, stdout='linux\narm64\n')):
            with self.assertRaisesRegex(ValueError, 'Linux amd64 only.*linux/arm64'):
                release.environment()

    def test_all_command_packages_included(self):
        commands = sorted(p.name for p in (release.ROOT / 'cmd').iterdir()
                          if p.is_dir() and list(p.glob('*.go')))
        self.assertEqual(release.BINS, commands)

    def test_fixed_helper_rejects_parent_or_provider_dependencies(self):
        allowed = '\n'.join(('golang.org/x/sys/unix',
                            'github.com/xhelix/xhelix/pkg/rolelauncher',
                            'github.com/xhelix/xhelix/cmd/xhelix-launch-helper'))
        with patch.object(release, 'environment', return_value={}):
            with patch.object(release, 'run', return_value=subprocess.CompletedProcess([], 0, stdout=allowed)):
                release.check_helper_dependencies()
            for extra in ('github.com/xhelix/xhelix/pkg/secretrelease',
                          'github.com/xhelix/xhelix/pkg/credbroker'):
                with patch.object(release, 'run', return_value=subprocess.CompletedProcess([], 0, stdout=allowed + '\n' + extra)):
                    with self.assertRaisesRegex(ValueError, 'dependency boundary changed'):
                        release.check_helper_dependencies()

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debian_isolation_actual_payload_and_reproducibility(self):
        source = self.root / 'source'
        template = source / 'packaging/deb'
        for relative, body in {
            'etc/xhelix/xhelix.yaml': 'fixture: true\n',
            'DEBIAN/control': 'Package: xhelix\nVersion: 0.0.1\nArchitecture: amd64\nMaintainer: test <test@example.org>\nDescription: packaging test\n',
            'DEBIAN/postinst': '#!/bin/sh\nexit 0\n',
            'DEBIAN/prerm': '#!/bin/sh\nexit 0\n',
            'usr/local/bin/xhelix': 'dirty tracked binary\n',
            'usr/share/xhelix/ruleset/core/dirty.yaml': 'dirty tracked rule\n',
            'usr/share/xhelix/correlator.d/stale.yaml': 'stale rule\n',
        }.items():
            path = template / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        for family in ('core', 'dlcf', 'correlator', 'correlations', 'iocs'):
            path = source / 'ruleset' / family / 'nested/rule.yml'
            path.parent.mkdir(parents=True)
            path.write_text('release rule\n')
        (source / 'ruleset/iocs/static.yaml').write_text('IOCs\n')
        (source / 'ruleset/runtime_categories.yaml').write_text('categories\n')
        (source / 'LICENSE').write_text('license fixture\n')
        before = {str(p): p.read_bytes() for p in source.rglob('*') if p.is_file()}

        def fake_build(dest, *_):
            dest.mkdir(parents=True)
            for binary in release.BINS:
                (dest / binary).write_bytes(b'deterministic binary fixture')
                (dest / binary).chmod(0o755)

        def fake_bpf(dest, *_):
            dest.mkdir(parents=True)
            for name in release.OBJECTS:
                (dest / name).write_bytes(b'fresh BPF fixture')

        real_run = release.run

        def package_run(*args, **kwargs):
            if args[:4] == ('go', 'list', '-m', '-json'):
                return subprocess.CompletedProcess(args, 0, stdout=b'{"Path":"test/module","Main":true,"Dir":"/not/shipped"}')
            if args == ('go', 'version'):
                return subprocess.CompletedProcess(args, 0, stdout='go version fixture\n')
            return real_run(*args, **kwargs)

        args = argparse.Namespace(action='deb', mode='full', version='1.2.3',
                                  commit='abc', epoch=1234567890, clang='true',
                                  output=self.root / 'output')
        with patch.object(release, 'ROOT', source), patch.object(release, 'build', side_effect=fake_build), \
             patch.object(release, 'compile_bpf', side_effect=fake_bpf), \
             patch.object(release, 'lint'), patch.object(release, 'run', side_effect=package_run):
            release.package(args)
            artifact = args.output / 'xhelix_1.2.3_amd64.deb'
            first = hashlib.sha256(artifact.read_bytes()).hexdigest()
            release.package(args)
            self.assertEqual(first, hashlib.sha256(artifact.read_bytes()).hexdigest())
        self.assertEqual(before, {str(p): p.read_bytes() for p in source.rglob('*') if p.is_file()})
        extracted = self.root / 'verify-extracted'
        release.run('dpkg-deb', '-x', artifact, extracted)
        release.verify(extracted)
        self.assertFalse((extracted / 'usr/share/xhelix/ruleset/core/dirty.yaml').exists())
        self.assertFalse((extracted / 'usr/share/xhelix/correlator.d/stale.yaml').exists())
        self.assertTrue((extracted / 'usr/share/xhelix/correlator.d/correlations-nested-rule.yml').is_file())


if __name__ == '__main__':
    unittest.main()
