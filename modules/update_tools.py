# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a candidate Hextopsy image; reuse the real isolation probe."""
import json
from pathlib import Path
from . import image_update
from .sandbox import Sandbox, SandboxError, StagedSample

PROJECT = Path(__file__).resolve().parents[1]
EXPECTED = {'PEFRAME_SPEC': 'peframe-ds', 'FLOSS_SPEC': 'flare-floss',
            'PLATFORMDIRS_SPEC': 'platformdirs'}


def construct(podman, role, tag, root):
    config = image_update.specs(PROJECT / 'containers/versions.json', EXPECTED)
    directory = root / role
    for name in ('Containerfile', 'guard.py', 'pecheck.py'):
        image_update.copy_input(PROJECT / 'containers' / name, directory / name)
    return podman.build(tag, directory, config)


def verify(role, image, root, candidate):
    box = Sandbox(image=image)
    output = box.probe()
    print(output, end='', flush=True)
    # Independent production dispatch, using only a benign synthetic text.
    sample = root / 'safe-test.txt'
    original = b'HEXTOPSY_SMOKE_TEST\n'
    sample.write_bytes(original)
    with StagedSample(sample) as staged:
        result = box.run(staged.input, 'strings', [staged.container_path], timeout=30)
        if result.status != 'COMPLETED' or 'HEXTOPSY_SMOKE_TEST' not in result.stdout:
            raise SandboxError('Production strings smoke test failed.')
        result = box.run(staged.input, 'binwalk', [staged.container_path], timeout=60)
        if result.status != 'COMPLETED':
            raise SandboxError(f'Binwalk smoke test failed: {result.status}: {result.stderr}')
        if staged.path.read_bytes() != original or sample.read_bytes() != original:
            raise SandboxError('The smoke test sample was modified.')
    if sample.read_bytes() != original:
        raise SandboxError('The original smoke test sample was modified.')
    if candidate:
        lines = [line[len('HEXTOPSY VERSIONS '):] for line in output.splitlines()
                 if line.startswith('HEXTOPSY VERSIONS ')]
        if len(lines) != 1:
            raise SandboxError('Missing candidate version inventory.')
        versions = json.loads(lines[0])
        if not versions.get('binwalk', '').startswith('2.4.'):
            raise SandboxError('Unexpected Binwalk version; review its CLI compatibility.')
    else:
        versions = {}
    print('[OK] Independent production runs, original unchanged and containers removed.', flush=True)
    return versions


if __name__ == '__main__':
    raise SystemExit(image_update.main(construct, verify, description='Hextopsy transactional image updater'))
