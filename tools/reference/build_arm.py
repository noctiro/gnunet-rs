#!/usr/bin/env python3
"""Build unchanged official ARM CLI/service and their normal Meson libraries.

This is an external interoperability reference. No production Rust code links
libgnunet and no installed system tree, existing reference or C input is changed.
"""
import argparse
import json
from pathlib import Path
import platform
import shlex
import sys

import build_reference as common

ROOT = Path(__file__).resolve().parents[2]


def stage(build, prefix):
    prefix.mkdir(parents=True, exist_ok=False)
    arm = common.OPTIONAL_ACTORS["arm"]
    return (common.stage_executables(build, prefix, arm.executables),
            common.stage_libraries(build, prefix, (common.UTIL_LIBRARY, *arm.libraries)),
            common.stage_configurations(build, prefix, (common.UTIL_CONFIG, *arm.generated_configs)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['source', 'output', 'prefix', 'deps-prefix', 'meson', 'ninja']:
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    source, output, prefix = args.source.resolve(), args.output.resolve(), args.prefix.resolve()
    if args.jobs < 1:
        parser.error('jobs must be positive')
    for immutable in [source, ROOT, args.deps_prefix.resolve()]:
        for writable in [output, prefix]:
            if writable.is_relative_to(immutable) or immutable.is_relative_to(writable):
                parser.error('output/prefix and source/repository/dependencies must be disjoint')
    if output.is_relative_to(prefix) or prefix.is_relative_to(output) or output.exists() or prefix.exists():
        parser.error('output and prefix must be fresh disjoint paths')
    output.mkdir(parents=True)
    build = output/'build'
    report = {'kind': 'unmodified-official-c-arm-reference-build', 'status': 'failed',
              'scope': 'Normal Meson ARM CLI/service/util/arm libraries; does not certify a Rust implementation or whole GNUnet',
              'builder_sha256': common.sha256(Path(__file__)),
              'shared_builder_sha256': common.sha256(Path(common.__file__)),
              'host': {'system': platform.system(), 'machine': platform.machine()},
              'build': str(build), 'prefix': str(prefix), 'commands': []}
    try:
        report['upstream'] = common.source_state(source)
        env, report['build_environment'] = common.meson_environment(args.deps_prefix, args.ninja)
        commands = [
            ('meson-version', [str(args.meson), '--version']),
            ('compiler-version', [*shlex.split(env.get('CC','cc')), '--version']),
            *common.build_commands(args.meson, build, source, prefix, args.jobs,
                                   common.OPTIONAL_ACTORS["arm"].executables.values()),
        ]
        for name, argv in commands:
            row = common.run_logged(output, name, argv, env)
            report['commands'].append(row)
            if row['exit_code']:
                raise RuntimeError(name+' failed: '+row['log'])
        report['artifacts'], report['libraries'], report['default_configurations'] = stage(build,prefix)
        report['generated_config'] = {'path':str(build/common.CONFIG_HEADER),'sha256':common.sha256(build/common.CONFIG_HEADER)}
        report['compile_commands'] = {'path':str(build/'compile_commands.json'),'sha256':common.sha256(build/'compile_commands.json')}
        report['source_unchanged'] = common.source_state(source) == report['upstream']
        if not report['source_unchanged']:
            raise RuntimeError('fixed C source changed')
        report['runtime_environment'] = common.loader_environment(prefix)
        report['status'] = 'passed'
    except Exception as error:
        report['failure'] = type(error).__name__+': '+str(error)
    common.save(output/'build-result.json',report)
    print(json.dumps({'status':report['status'],'receipt':str(output/'build-result.json'),'failure':report.get('failure')}))
    return 0 if report['status']=='passed' else 1


if __name__ == '__main__':
    sys.exit(main())
