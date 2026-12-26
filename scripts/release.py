#!/usr/bin/env python3
"""Isolated, deterministic Linux amd64 releases. Never installs or starts anything.

Builds/packages support Linux amd64 only and reject other Go targets.
Payload hashes are integrity metadata, not cryptographic release signatures.

Full mode requires a fresh BPF compile. --mode limited-telemetry explicitly
omits BPF; the artifact name and embedded manifest record that limitation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
BINS = sorted(('xhelix xhelixctl xhelix-verify xhelix-launch-helper xhelix-honeysh xhelix-sinkhole '
               'xhelix-dnspoison xhelix-watchdog xhelix-replay xhub mynetgate '
               'xhelix-bridge xhelix-graph-server').split())
META = 'usr/share/xhelix/release-manifest.json'
BPF_SOURCES = ('all.bpf.c', 'bpflsm.bpf.c', 'taskprobe.bpf.c', 'egressguard.bpf.c', 'dpiscoped.bpf.c')
OBJECTS = ('xhelix-progs.o', 'xhelix-lsm.o', 'xhelix-taskprobe.o', 'xhelix-egressguard.o', 'xhelix-dpiscoped.o')


def run(*args, **kw):
    return subprocess.run([str(a) for a in args], cwd=ROOT, check=True, **kw)


def environment():
    target = run('go', 'env', 'GOOS', 'GOARCH', capture_output=True, text=True).stdout.split()
    if target != ['linux', 'amd64']:
        raise ValueError('build/release supports Linux amd64 only; requested Go target: ' + '/'.join(target))
    return dict(os.environ, CGO_ENABLED='0', GOOS='linux', GOARCH='amd64',
                LC_ALL='C', TZ='UTC')


def build(dest, version, commit):
    dest.mkdir(parents=True, exist_ok=True)
    check_helper_dependencies()
    for name in BINS:
        flags = ['-trimpath', '-buildvcs=false']
        if name == 'xhelix-launch-helper':
            # Exclude the parent's approval/key/loading code and its dependency
            # initialization from the fixed child image.
            flags += ['-tags', 'xhelix_launch_helper']
        run('go', 'build', *flags,
            '-ldflags=-s -w -X github.com/xhelix/xhelix/pkg/version.Version=' + version
            + ' -X github.com/xhelix/xhelix/pkg/version.Commit=' + commit,
            '-o', dest / name, './cmd/' + name, env=environment())
    static_check(dest)


def check_helper_dependencies():
    graph = run('go', 'list', '-deps', '-tags', 'xhelix_launch_helper',
                '-f', '{{if not .Standard}}{{.ImportPath}}{{end}}',
                './cmd/xhelix-launch-helper', env=environment(),
                capture_output=True, text=True).stdout.split()
    allowed = {'golang.org/x/sys/unix',
               'github.com/xhelix/xhelix/pkg/rolelauncher',
               'github.com/xhelix/xhelix/cmd/xhelix-launch-helper'}
    if set(graph) != allowed:
        raise ValueError('fixed helper dependency boundary changed: ' +
                         ', '.join(sorted(set(graph) ^ allowed)))


def static_check(dest):
    for name in BINS:
        desc = run('readelf', '-l', dest / name, capture_output=True, text=True).stdout
        dynamic = run('readelf', '-d', dest / name, capture_output=True, text=True).stdout
        if 'INTERP' in desc or '(NEEDED)' in dynamic:
            raise ValueError(f'{name}: dynamically linked')
    print(f'PASS: all {len(BINS)} binaries are static')


def lint(binary, rules):
    for group in ('core', 'dlcf'):
        run(binary, 'rules', 'lint', '--strict', rules / group)
    run('go', 'run', './scripts/release-lint.go', rules)


def compile_bpf(dest, clang):
    if not shutil.which(clang):
        raise ValueError(f'full release requires clang with BPF backend: {clang}; '
                         'set CLANG=/path/to/clang (no cached objects accepted)')
    dest.mkdir(parents=True, exist_ok=True)
    for source, obj in zip(BPF_SOURCES, OBJECTS):
        run(clang, '-O2', '-g', '-Wall', '-Werror', '-target', 'bpfel',
            '-D__TARGET_ARCH_x86', '-ffile-prefix-map=' + str(ROOT) + '=.',
            '-fdebug-prefix-map=' + str(ROOT) + '=.', '-I', 'sensors/ebpf/progs',
            *shlex.split(os.environ.get('BPF_CPPFLAGS', '')),
            '-c', 'sensors/ebpf/progs/' + source, '-o', dest / obj)
        header = run('readelf', '-h', dest / obj, capture_output=True, text=True).stdout
        if 'Linux BPF' not in header:
            raise ValueError(f'{obj}: compiler did not produce a BPF ELF object')


def inventory(stage):
    result = []
    for path in sorted(stage.rglob('*')):
        rel = path.relative_to(stage).as_posix()
        if rel == META or rel.startswith('DEBIAN/'):
            continue
        if path.is_symlink():
            raise ValueError(f'unsupported payload entry: {rel}')
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError(f'unsupported payload entry: {rel}')
        result.append(dict(path=rel, sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                           size=path.stat().st_size, mode=oct(path.stat().st_mode & 0o777)))
    return result


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')


def manifest(stage, mode, version, commit, epoch):
    write_json(stage / META, dict(schema=1, mode=mode, version=version, commit=commit,
               source_date_epoch=epoch, architecture='amd64', binaries=BINS,
               limitations=[] if mode == 'full' else ['No sensor, BPF-LSM or native task-probe objects; kernel telemetry, task measurement and enforcement unavailable'],
               files=inventory(stage)))
    verify(stage)


def verify(stage):
    data = json.loads((stage / META).read_text())
    if data['schema'] != 1 or data['mode'] not in ('full', 'limited-telemetry'):
        raise ValueError('invalid manifest schema/mode')
    if data['binaries'] != BINS or data['files'] != inventory(stage):
        raise ValueError('manifest does not match actual payload')
    paths = {f['path'] for f in data['files']}
    required = {'usr/local/bin/' + n for n in BINS}
    required |= {'usr/share/xhelix/ruleset/runtime_categories.yaml',
                 'usr/share/xhelix/ruleset/iocs/static.yaml',
                 'usr/share/xhelix/sbom-modules.json', 'usr/share/xhelix/sbom.cdx.json'}
    for group in ('core', 'dlcf', 'correlator', 'correlations'):
        if not any(p.startswith('usr/share/xhelix/ruleset/' + group + '/') for p in paths):
            raise ValueError('missing rules: ' + group)
    if not any(p.startswith('usr/share/xhelix/correlator.d/') for p in paths):
        raise ValueError('missing runtime correlator rules')
    objects = {'usr/lib/xhelix/' + n for n in OBJECTS}
    if data['mode'] == 'full':
        required |= objects
        if data['limitations']:
            raise ValueError('full package declares limitations')
    elif not data['limitations'] or paths & objects:
        raise ValueError('limited mode must declare limitations and omit BPF')
    if not required <= paths:
        raise ValueError('missing required payload: ' + str(sorted(required - paths)))
    print(f"PASS: {data['mode']} manifest validates {len(paths)} payload files")


def package(args):
    if not re.fullmatch(r'[0-9][A-Za-z0-9.+~]*', args.version):
        raise ValueError('version must be a portable Debian/RPM version')
    tool = 'dpkg-deb' if args.action == 'deb' else 'rpmbuild'
    if not shutil.which(tool):
        raise ValueError(f'{args.action} requires external tool {tool}')
    if args.action == 'rpm':
        for prerequisite in ('rpm2cpio', 'cpio'):
            if not shutil.which(prerequisite):
                raise ValueError(f'rpm payload verification requires external tool {prerequisite}')
    # Preflight before spending time compiling Go, and never accept stale .o.
    if args.mode == 'full' and not shutil.which(args.clang):
        raise ValueError('full release requires clang with BPF backend; set CLANG=/path/to/clang')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='xhelix-release-') as temp:
        work = Path(temp)
        stage = work / 'payload'
        stage.mkdir()
        # Copy only packaging assets, never tracked binaries or stale rules/objects.
        shutil.copytree(ROOT / 'packaging/deb/etc', stage / 'etc')
        shutil.copytree(ROOT / 'packaging/deb/usr/share/xhelix', stage / 'usr/share/xhelix',
                        ignore=shutil.ignore_patterns('ruleset', 'correlator.d', 'release-manifest.json', 'sbom*'))
        shutil.copytree(ROOT / 'ruleset', stage / 'usr/share/xhelix/ruleset')
        license_dir = stage / 'usr/share/doc/xhelix'
        license_dir.mkdir(parents=True)
        shutil.copy2(ROOT / 'LICENSE', license_dir / 'LICENSE')
        for state_dir in ('var/lib/xhelix', 'var/log/xhelix', 'run/xhelix'):
            (stage / state_dir).mkdir(parents=True, mode=0o750)
        corr = stage / 'usr/share/xhelix/correlator.d'
        corr.mkdir()
        for group in ('correlator', 'correlations'):
            for src in sorted((ROOT / 'ruleset' / group).rglob('*')):
                if not src.is_file() or src.suffix not in ('.yaml', '.yml'):
                    continue
                # Flatten runtime loader's nonrecursive directory with unique names.
                name = group + '-' + src.relative_to(ROOT / 'ruleset' / group).as_posix().replace('/', '-')
                if (corr / name).exists():
                    raise ValueError('correlator filename collision: ' + name)
                shutil.copy2(src, corr / name)
        build(stage / 'usr/local/bin', args.version, args.commit)
        lint(stage / 'usr/local/bin/xhelixctl', stage / 'usr/share/xhelix/ruleset')
        if args.mode == 'full':
            compile_bpf(stage / 'usr/lib/xhelix', args.clang)
        modules = run('go', 'list', '-m', '-json', 'all', capture_output=True, env=environment()).stdout
        # go list emits a JSON stream; remove checkout-specific Main.Dir/GoMod paths.
        decoder, pos, items = json.JSONDecoder(), 0, []
        text = modules.decode()
        while text[pos:].strip():
            pos += len(text[pos:]) - len(text[pos:].lstrip())
            obj, pos = decoder.raw_decode(text, pos)
            items.append({k: obj[k] for k in ('Path', 'Version', 'Sum', 'GoVersion', 'Main', 'Replace') if k in obj})
        if any('Replace' in item for item in items):
            raise ValueError('release SBOM refuses module replacements')
        write_json(stage / 'usr/share/xhelix/sbom-modules.json',
                   dict(format='xhelix-go-module-sbom-v1', modules=items,
                        go_version=run('go', 'version', capture_output=True, text=True).stdout.strip()))
        write_json(stage / 'usr/share/xhelix/sbom.cdx.json', {
            'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
            'metadata': {'component': {'type': 'application', 'name': 'xhelix', 'version': args.version}},
            'components': [dict(type='library', name=item['Path'],
                                version=item.get('Version', args.version),
                                purl='pkg:golang/' + quote(item['Path'], safe='/') + '@' +
                                quote(item.get('Version', args.version), safe='')) for item in items]})
        manifest(stage, args.mode, args.version, args.commit, args.epoch)
        env = dict(environment(), SOURCE_DATE_EPOCH=str(args.epoch))
        suffix = '' if args.mode == 'full' else '-limited-telemetry'
        if args.action == 'deb':
            shutil.copytree(ROOT / 'packaging/deb/DEBIAN', stage / 'DEBIAN')
            control = stage / 'DEBIAN/control'
            control.write_text(re.sub(r'^Version:.*$', 'Version: ' + args.version,
                               control.read_text(), flags=re.M))
            for script in ('postinst', 'prerm'):
                (stage / 'DEBIAN' / script).chmod(0o755)
            target = work / f'xhelix{suffix}_{args.version}_amd64.deb'
            for path in sorted(stage.rglob('*'), reverse=True):
                os.utime(path, (args.epoch, args.epoch), follow_symlinks=False)
            os.utime(stage, (args.epoch, args.epoch))
            run('dpkg-deb', '--root-owner-group', '-Zxz', '--threads-max=1', '--build', stage, target, env=env)
            extracted = work / 'extracted'
            run('dpkg-deb', '-x', target, extracted)
            verify(extracted)
            shutil.copy2(target, output / target.name)
        else:
            rpmout = work / 'rpmout'
            run('rpmbuild', '-bb', '--define', f'_topdir {work}/rpm', '--define', '_buildhost xhelix-release',
                '--define', f'_rpmdir {rpmout}', '--define', f'release_payload {stage}',
                '--define', f'release_version {args.version}', '--define', f'release_epoch {args.epoch}',
                '--define', 'full_bpf 1' if args.mode == 'full' else 'limited_telemetry 1',
                ROOT / 'packaging/rpm/xhelix.spec', env=env)
            rpms = list(rpmout.rglob('*.rpm'))
            if len(rpms) != 1:
                raise ValueError('expected exactly one freshly built RPM')
            extracted = work / 'extracted'
            extracted.mkdir()
            cpio = run('rpm2cpio', rpms[0], capture_output=True).stdout
            subprocess.run(['cpio', '-idm', '--quiet', '--no-absolute-filenames'],
                           input=cpio, cwd=extracted, check=True)
            verify(extracted)
            shutil.copy2(rpms[0], output / (rpms[0].stem + suffix + '.rpm'))
        print(f'Artifacts: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('build', 'static', 'lint', 'deb', 'rpm', 'verify', 'bpf'))
    parser.add_argument('--output', type=Path, default=ROOT / 'dist')
    parser.add_argument('--stage', type=Path)
    parser.add_argument('--mode', choices=('full', 'limited-telemetry'), default='full')
    parser.add_argument('--clang', default=os.environ.get('CLANG', 'clang'))
    parser.add_argument('--version', default=os.environ.get('VERSION', '0.0.2'))
    parser.add_argument('--commit', default=run('git', 'rev-parse', 'HEAD', capture_output=True, text=True).stdout.strip())
    parser.add_argument('--epoch', type=int, default=int(os.environ.get('SOURCE_DATE_EPOCH',
                        run('git', 'show', '-s', '--format=%ct', 'HEAD', capture_output=True, text=True).stdout.strip())))
    args = parser.parse_args()
    if args.action in ('deb', 'rpm'):
        package(args)
    elif args.action == 'build':
        build(args.output.resolve(), args.version, args.commit)
    elif args.action == 'static':
        static_check(args.output.resolve())
    elif args.action == 'lint':
        lint(args.output.resolve() / 'xhelixctl', ROOT / 'ruleset')
    elif args.action == 'bpf':
        compile_bpf(args.output.resolve(), args.clang)
    elif args.stage is None:
        parser.error('verify requires --stage EXTRACTED_PAYLOAD')
    else:
        verify(args.stage)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit('release: ' + str(error))
