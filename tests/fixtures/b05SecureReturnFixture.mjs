import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * SW-058 benign deterministic "agent CLI" fixture for the B05 return vertical. NOT an agent and NOT a model. It speaks the same JSONL frame shapes
 * as tests/fixtures/b03AgentCliFixture.mjs (the shapes recorded from a real `codex exec --json` run) but its final message is EXACT and chosen by the
 * test, so the immutable return snapshot can be compared byte for byte. Registered by tests/fixtures/b04SecureStartupFixture.mjs (cfg.fixture), pinned by
 * digest, and run only under the RESTRICTED_LOW_INTEGRITY Job supervisor.
 *
 * stdin transport: exec --json --mode stdin-echo
 *     reads ALL of stdin until EOF and reports it back as the final agent message, followed by ONE deliberate trailing LF (so the returned text ends with
 *     a newline, which is the case a rendered-selection capture cannot carry). It never writes a file or leaves a process behind.
 * stdin transport: exec --json --mode stdin-stall [--tag <t>]
 *     emits the preamble, never reads stdin and sleeps up to 25 s (a run that stays RUNNING until cancelled or until the daemon is killed).
 * argv transport:  exec --json --mode answer -- <prompt>
 *     final message is a fixed marker, independent of the prompt.
 */

const argv = process.argv.slice(2);
const usage = () => { process.stderr.write('FIXTURE_USAGE\n'); process.exit(64); };
const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const preamble = () => { emit({ type: 'thread.started', thread_id: 'b05-fixture-thread' }); emit({ type: 'turn.started' }); };
const finish = (text) => {
  emit({ type: 'item.completed', item: { id: 'item_1', type: 'agent_message', text } });
  emit({ type: 'turn.completed', usage: { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 } });
};
const readAll = () => new Promise((resolve, reject) => {
  const chunks = [];
  process.stdin.on('data', (c) => chunks.push(c));
  process.stdin.on('end', () => resolve(Buffer.concat(chunks)));
  process.stdin.on('error', reject);
});

if (argv[0] === 'exec' && argv[1] === '--json' && argv[2] === '--mode' && String(argv[3]).startsWith('stdin-')) {
  const mode = argv[3];
  let tag = 'b05';
  for (let i = 4; i < argv.length; i += 2) {
    if (argv[i] === '--tag' && /^[A-Za-z0-9]{1,24}$/.test(argv[i + 1] ?? '')) tag = argv[i + 1];
    else usage();
  }
  preamble();
  if (mode === 'stdin-echo') {
    const bytes = await readAll();
    finish(bytes.toString('utf8') + '\n');
  } else if (mode === 'stdin-stall') {
    // a marker file lets a test see that the process is really alive; it lives in the Low-integrity child TEMP the daemon gave it
    try { writeFileSync(join(process.env.TEMP ?? '.', `${tag}-b05-n0.pid`), String(process.pid)); } catch { /* the marker is optional */ }
    setTimeout(() => process.exit(0), 25000);
  } else {
    usage();
  }
} else if (argv[0] === 'exec' && argv[1] === '--json' && argv[2] === '--mode' && argv[3] === 'answer' && argv[4] === '--' && argv.length === 6) {
  preamble();
  finish('B05_FIXTURE_ANSWER');
} else {
  usage();
}
