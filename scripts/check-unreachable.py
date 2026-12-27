#!/usr/bin/env python3
"""Prove that a program cannot reach what only the library's own tests may use.

Each probe is a small program that imports the built library and names one such
thing. The compiler has to refuse it, and for no other reason. The control shows
that a program of the same kind compiles when what it names is public.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
CONTROL = '''_ = try BatchRequest(customId: "one", body: ["input": "Hello."])
_ = Batches.self
_ = TrustedRouter.init(options:)'''
# With one of these a program could choose the randomness of an encrypted batch,
# put another check in the place of production's, or seal text that was not checked.
PROBES = {
    'SealedSender': '_ = SealedSender.self',
    'SealedDraws': '_ = SealedDraws.self',
    'SealedMachine': '_ = SealedMachine.self',
    'SealedHPKE': '_ = SealedHPKE.self',
    'SealingKeyChecker': 'func probe(_ checker: some SealingKeyChecker) {}',
    'ProductionSealingKeyChecker': '_ = ProductionSealingKeyChecker.self',
    'TrustSources': '_ = TrustSources.self',
    'leavingProductionTrustForTests': '_ = Batches.init(_:leavingProductionTrustForTests:)',
    'itemForTests': '_ = BatchRequest.init(customId:itemForTests:)',
}
REFUSAL = re.compile(r"cannot find (type )?'\w+' in scope|.* is inaccessible due to 'internal' protection level")


def errors_of(modules, scratch, code):
    source = scratch / 'main.swift'
    source.write_text(f'import TrustedRouter\n\n{code}\n')
    command = ['swiftc', '-typecheck', '-I', str(modules), '-module-cache-path',
               os.environ.get('CLANG_MODULE_CACHE_PATH', str(scratch / 'module-cache')), str(source)]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    # The compiler's own line for an error starts with the path. It repeats the text below, beside the code.
    errors = [match.group(1) for match in re.finditer(r'^/.*?: error: (.*)$', result.stdout, re.M)]
    if bool(result.returncode) != bool(errors):
        raise SystemExit(f'The compiler failed:\n{result.stdout}')
    return errors


def check(modules, scratch):
    if errors := errors_of(modules, scratch, CONTROL):
        raise SystemExit(f'The control does not compile: {errors}')
    sources = '\n'.join(path.read_text() for path in (ROOT / 'Sources').rglob('*.swift'))
    for name, code in PROBES.items():
        if not re.search(rf'\b{name}\b', sources):
            raise SystemExit(f'STALE {name}: the library has nothing of this name')
        errors = errors_of(modules, scratch, code)
        if not errors:
            raise SystemExit(f'REACHABLE {name}')
        if not all(map(REFUSAL.fullmatch, errors)):
            raise SystemExit(f'Refused for another reason: {name}: {errors}')
    print(f'Refused {len(PROBES)} programs that name what only tests may use')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--modules', required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='tr-unreachable-') as tmp:
        check(args.modules.resolve(), Path(tmp))
