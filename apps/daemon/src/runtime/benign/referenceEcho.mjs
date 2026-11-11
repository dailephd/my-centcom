/**
 * SW-062 BENIGN REFERENCE "CLI" for the DEV_SMOKE profile `reference-script-stdin` and the setup self-test. NOT an agent, NOT a model, no network, no file
 * writes. It speaks the JSONL frame shapes of `codex exec --json` (the codex-exec-jsonl-v1 parser): it reads ALL of stdin and reports it back as the final
 * agent message followed by one trailing LF. It runs only when a trusted local setup provisioned it, pinned by digest, under the restricted Job supervisor.
 *
 *   exec --json --mode stdin-echo     echo stdin as the final message
 *   exec --json --mode stdin-stall    never reads stdin, exits after 25 s (cancel / timeout / crash-recovery exercises)
 */
const argv = process.argv.slice(2);
const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const usage = () => { process.stderr.write('REFERENCE_USAGE\n'); process.exit(64); };

if (argv[0] !== 'exec' || argv[1] !== '--json' || argv[2] !== '--mode' || argv.length !== 4) usage();
emit({ type: 'thread.started', thread_id: 'reference-thread' });
emit({ type: 'turn.started' });
if (argv[3] === 'stdin-echo') {
  const chunks = [];
  process.stdin.on('data', (c) => chunks.push(c));
  process.stdin.on('end', () => {
    emit({ type: 'item.completed', item: { id: 'item_1', type: 'agent_message', text: Buffer.concat(chunks).toString('utf8') + '\n' } });
    emit({ type: 'turn.completed', usage: { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 } });
  });
} else if (argv[3] === 'stdin-stall') {
  setTimeout(() => process.exit(0), 25000);
} else {
  usage();
}
