"""Regenerate only the original R26 normal-before.bin, without request checks.

Execute the unchanged R25 fixture-construction AST, the unchanged R26 real
750dc..7511c initialization prefix and R26 fixture-construction AST. Omit the
old main functions' build/hash bookkeeping, unrelated file dumps and business
execution loops. R25's intermediate bytes are supplied in memory at the exact
original R26 input path; all original fixture values and machine hooks remain
unchanged. Publish one output with exclusive creation only after the historical
normal-before.bin digest matches. No 4-MiB mapped-view checkpoint is generated.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path

NORMAL_SHA256 = '78559a313ef0aeda74f6d012b40b0c3bd7266165f5f7cf4f7736334e59df54a5'
SPTM_SHA256 = '2a45de8e6a054ea774b19dd9d7420dd5f03b6e492bde65f99bd47cf280f165b2'


def execute_nodes(nodes, namespace, source):
    tree = ast.Module(body=nodes, type_ignores=[])
    ast.fix_missing_locations(tree)
    exec(compile(tree, str(source), 'exec'), namespace)


def definitions(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    namespace = {'__name__': 'legacy_fixture_definitions', '__file__': str(path)}
    # Exact original module definitions/imports, excluding only its main guard.
    body = [node for node in tree.body if not isinstance(node, ast.If)]
    execute_nodes(body, namespace, path)
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    return namespace, main


def assigned_name(node, name):
    return isinstance(node, ast.Assign) and any(
        isinstance(target, ast.Name) and target.id == name for target in node.targets)


def for_names(node, names):
    return isinstance(node, ast.For) and isinstance(node.target, ast.Tuple) and [
        item.id for item in node.target.elts if isinstance(item, ast.Name)] == names


def create(root):
    monitors = root / 'reconstruction/monitors'
    output = monitors / 'sptm-interface-r26/normal-before.bin'
    if output.exists():
        raise FileExistsError(f'refusing to overwrite existing input: {output}')
    firmware = root / 'firmware/sptm.t8132.release.im4p.payload'
    firmware_digest = hashlib.sha256(firmware.read_bytes()).hexdigest()
    if firmware_digest != SPTM_SHA256:
        raise ValueError(('original firmware mismatch', firmware_digest))

    owner_source = monitors / 'sptm-owner-r25/run-a2.py'
    owner, main = definitions(owner_source)
    loop = next(node for node in main.body if for_names(node, ['pa', 'kind']))
    fixtures = next(node for node in main.body if assigned_name(node, 'fixtures'))
    execute_nodes([fixtures, loop], owner, owner_source)
    owner_bytes = bytes(owner['fixtures'][0][0])

    route_source = monitors / 'sptm-interface-r26/run.py'
    route, main = definitions(route_source)

    class InputPath:
        """Path-only input adapter for the original in-memory R25 intermediate."""
        def __init__(self, path):
            self.path = path

        @property
        def parent(self):
            return InputPath(self.path.parent)

        def __truediv__(self, value):
            return InputPath(self.path / value)

        def read_bytes(self):
            expected = monitors / 'sptm-owner-r25/a2-before-0.bin'
            if self.path != expected:
                raise ValueError(('unexpected generator input', str(self.path)))
            return owner_bytes

    route['D'] = InputPath(route_source.parent)
    start = next(i for i, node in enumerate(main.body) if assigned_name(node, 'b'))
    end = next(i for i, node in enumerate(main.body) if assigned_name(node, 'initialized'))
    prefix = []
    for node in main.body[start:end + 1]:
        if any(isinstance(child, ast.Attribute) and child.attr in {'write_bytes', 'write_text'}
               for child in ast.walk(node)):
            continue
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                and target.value.id == 'inputs' for target in node.targets):
            continue
        prefix.append(node)
    execute_nodes(prefix, route, route_source)
    trace = list(route['trace'])
    if route['u'].reg_read(route['UC_ARM64_REG_PC']) != route['B'] + 0x7511c:
        raise ValueError('original initializer did not reach its original boundary')

    fixtures = next(node for node in main.body if assigned_name(node, 'fixtures'))
    loop = next(node for node in main.body if for_names(
        node, ['name', 'pa', 'request', 'permissions', 'nesting']))
    body = []
    for node in loop.body:
        if any(isinstance(child, ast.Attribute) and child.attr == 'write_bytes' for child in ast.walk(node)):
            continue
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                and target.value.id == 'inputs' for target in node.targets):
            continue
        body.append(node)
    selected_loop = ast.For(target=loop.target, iter=loop.iter, body=body, orelse=loop.orelse)
    ast.copy_location(selected_loop, loop)
    execute_nodes([fixtures, selected_loop], route, route_source)
    normal, = [bytes(data) for name, data, _ in route['fixtures'] if name == 'normal']
    actual = hashlib.sha256(normal).hexdigest()
    if actual != NORMAL_SHA256:
        raise ValueError(('historical fixture mismatch; output was not written', actual))
    with output.open('xb') as stream:
        stream.write(normal)
    return dict(result='ORIGINAL_LAB_INPUT_BYTE_IDENTICAL', output=str(output),
                bytes=len(normal), sha256=actual, firmware_sha256=firmware_digest,
                r25_input_bytes=len(owner_bytes), r25_fixture_values_changed=False,
                r26_fixture_values_changed=False, original_initializer_trace=trace,
                generated_outputs=1, request_business_cases_run=0,
                mapped_physical_generated=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(create(args.artifact_root.resolve()), indent=2))


if __name__ == '__main__':
    main()
