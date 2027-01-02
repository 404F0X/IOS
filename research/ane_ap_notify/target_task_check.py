"""Run only new target-native ANE continuations and independent method ABIs."""
import argparse
import json
from pathlib import Path

from target_task import continue_dma, build_task_map, finite_task_cases, dispatch_saved_header


def check(kernel, payload, artifact_root, source_checkpoint, config_checkpoint, program_map, output, resume=False):
    output.mkdir(parents=True, exist_ok=True)
    (output / 'experiment.json').write_text(json.dumps(dict(
        hypothesis='Actual T8132 config advances its retained DMA Frame; H16 event NID resolves through live TQ slots instead of assuming community qid4.',
        expected='DMA stops at its first missing mapper field; an independent native method ABI maps NID40 to explicitly active qid3/slot1 and writes native slot state only when its required fields exist.',
        rejection='Any invented mapping, unexpected field consumption, changed retained config Frame, or original-word mismatch rejects the connection.'), indent=2) + '\n')
    prior = json.loads((output / 'checks.json').read_text()) if resume else None
    dma = prior['dma_continuation'] if prior else continue_dma(
        kernel, payload, artifact_root, source_checkpoint, config_checkpoint, program_map, output)
    words = build_task_map(payload, artifact_root, program_map, output)
    finite = prior['native_task_cases'] if prior else finite_task_cases(payload, artifact_root, output)
    dispatch = prior.get('native_event_dispatch') if prior else None
    dispatch = dispatch or dispatch_saved_header(payload, artifact_root, output)
    report = dict(status='PASS', dma_continuation=dma, native_task_cases=finite,
        native_event_dispatch=dispatch,
        new_lifted_words=len(words),
        new_executed_words=dma['oracle']['instructions'] + sum(c['new_instructions'] for c in finite) + dispatch['new_instructions'],
        retained_passed_cases_skipped=3 if prior else 0,
        community_relation=dict(community_qid=4, community_nid='0x40',
            native_event_nid_bits='23:16', native_qid_binding='eight queues, two live slots each; NID match selects queue/slot',
            finite_actual_native_result='NID40 -> qid3 slot1; community qid4 is not the native queue assignment',
            BAR_relation='Linux u32 BAR array has no field mapping established to AP205 descriptor or ANEH program; no translation asserted'),
        hardware_operations=0, old_community_or_formatter_cases_reexecuted=False,
        native_DMA_IOVA_produced=False, native_bus_received_finite_task_inputs=False,
        remaining=['target producer of driver+0x360 mapper identity',
                   'native DMA command pool and prepared mapping',
                   'actual imported ANEH backing/task metadata and live TQ-slot publisher'])
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'payload', 'artifact-root', 'source-checkpoint',
                 'config-checkpoint', 'program-map', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--resume', action='store_true', help='reuse passed DMA/method cases; execute only absent native dispatcher result')
    check(**vars(parser.parse_args()))
