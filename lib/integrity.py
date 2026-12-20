"""Verify individual streams and the saved evaluation, including on a different host."""
import hashlib


def steps_digest(run):
    digest = hashlib.sha256()
    for path in sorted((run / 'steps').rglob('*')):
        if path.is_file():
            digest.update(str(path.relative_to(run)).encode() + b'\0')
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def verify_steps(run, meta):
    if 'steps_sha256' in meta and steps_digest(run) != meta['steps_sha256']:
        raise ValueError('step evidence changed or missing')
