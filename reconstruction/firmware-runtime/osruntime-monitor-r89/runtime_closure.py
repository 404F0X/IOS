"""Finite Linux process file identity; preload explicitly before freeze()."""
import hashlib
import importlib.util
import os
import sys
from pathlib import Path


class ClosureError(RuntimeError):
    def __init__(self, result):
        self.result = result
        super().__init__(repr(result))


def _digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _path(path):
    return str(Path(path).absolute().resolve())


def _observe(inputs):
    files = {}
    modules = {}
    errors = []
    def add(path, role):
        path = _path(path)
        files.setdefault(path, set()).add(role)
        return path
    add(sys.executable, 'interpreter')
    for role, paths in inputs.items():
        for path in paths:
            add(path, 'input:' + role)
    for name, module in list(sys.modules.items()):
        path = getattr(module, '__file__', None)
        if path:
            modules[name] = add(path, 'module')
            # Bind source as well as executed bytecode when both exist.
            if path.endswith(('.pyc', '.pyo')):
                try:
                    add(importlib.util.source_from_cache(path), 'module-source')
                except ValueError:
                    # Legacy adjacent .pyc convention.
                    add(path[:-1], 'module-source')
    mappings = []
    anonymous_exec = []
    for line in Path('/proc/self/maps').read_text().splitlines():
        parts = line.split(None, 5)
        region, perms, offset, dev, inode = parts[:5]
        path = parts[5] if len(parts) == 6 else ''
        if path.startswith('/'):
            # All file-backed mappings, not just executable segments: dlopen
            # dependencies and read-only ELF segments participate in identity.
            mappings.append((perms, offset, dev, inode, path))
            if path.endswith(' (deleted)'):
                errors.append('deleted mapping: ' + path)
            else:
                add(path, 'mapped-file')
        elif 'x' in perms:
            anonymous_exec.append((region, perms, path))
    hashes = {}
    for path in sorted(files):
        try:
            hashes[path] = _digest(path)
        except OSError as exc:
            errors.append(f'{path}: {type(exc).__name__}: {exc}')
    return dict(files={p: sorted(r) for p, r in sorted(files.items())},
                hashes=hashes, modules=modules, mappings=sorted(set(mappings)),
                anonymous_exec=anonymous_exec, errors=errors)


class Binding:
    def __init__(self, inputs, profile):
        self.inputs = {k: tuple(_path(p) for p in v) for k, v in inputs.items()}
        # Copy caller metadata without treating it as independently queried fact.
        import json
        self.profile = json.loads(json.dumps(profile))
        self.before = _observe(self.inputs)
        self.after = None
        self.result = None
        if self.before['errors']:
            raise ClosureError({'ok': False, 'phase': 'before', 'before': self.before})

    def check(self):
        self.after = _observe(self.inputs)
        before, after = self.before, self.after
        new = sorted(set(after['files']) - set(before['files']))
        missing = sorted(set(before['files']) - set(after['files']))
        changed = sorted(p for p, h in before['hashes'].items()
                         if after['hashes'].get(p) != h)
        module_change = before['modules'] != after['modules']
        maps_change = before['mappings'] != after['mappings']
        anonymous_change = before['anonymous_exec'] != after['anonymous_exec']
        self.result = dict(ok=not (new or missing or changed or module_change or
                                  maps_change or anonymous_change or after['errors']),
                           new=new, missing=missing, changed=changed,
                           modules_changed=module_change, mappings_changed=maps_change,
                           anonymous_exec_changed=anonymous_change,
                           profile=self.profile, before=before, finally_after=after)
        return self.result

    def assert_unchanged(self):
        result = self.check()
        if not result['ok']:
            raise ClosureError(result)
        return result

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        result = self.check()
        if not result['ok']:
            error = ClosureError(result)
            raise error from value
        return False


def freeze(*, inputs, profile):
    """inputs: role -> paths; profile: caller queried CPU/config JSON metadata."""
    return Binding(inputs, profile)
