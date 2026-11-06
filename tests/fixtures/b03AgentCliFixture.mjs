import { readdirSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * SW-051/SW-052 benign deterministic "agent CLI" fixture. NOT an agent and NOT a model: it emits the JSONL frame SHAPES that SW-024/SW-025
 * recorded from a real `codex exec --json` run (thread.started, turn.started, item.started/item.completed with command_execution or
 * agent_message, turn.completed) so the selected driver's parser and the whole C03/C04/C05/C06/C07/C09 path can be exercised with
 * real Windows processes. It only lists/reads its working directory and writes pid/capture files under TEMP; the write mode only
 * ATTEMPTS writes and reports the operating system's answer.
 *
 * argv transport:  exec --json --mode <answer|trywrite|sleep|fail> -- <prompt>
 * stdin transport: exec --json --mode <stdin-echo|stdin-early|stdin-half|stdin-stall> [--tag <t>] [--delay <ms>]
 *   stdin-echo  reads ALL of stdin until EOF, writes the exact bytes to TEMP/stdin-<pid>.bin (synthetic receiver, test scratch only) and
 *               reports byte count, SHA-256, the argv length and whether the argv/environment contain the first line of the input.
 *   stdin-early exits 0 at once without reading stdin.
 *   stdin-half  reads about 100 bytes then exits 0.
 *   stdin-stall never reads stdin; records pids (with a detached child) and sleeps up to 25 s.
 */

const argv = process.argv.slice(2);
const usage = () => { process.stderr.write('FIXTURE_USAGE\n'); process.exit(64); };
const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const preamble = () => { emit({ type: 'thread.started', thread_id: 'fixture-thread-1' }); emit({ type: 'turn.started' }); };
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

if (argv[0] === 'sleepchild') {
  // sleepchild <dir> <tag> <depth>: a detached descendant that records its pid and lives at most 25 s.
  const [, dir, tag, depth] = argv;
  writeFileSync(join(dir, `${tag}-n${depth}.pid`), String(process.pid));
  setTimeout(() => process.exit(0), 25000);
} else if (argv[0] === 'exec' && argv[1] === '--json' && argv[2] === '--mode' && String(argv[3]).startsWith('stdin-')) {
  const mode = argv[3];
  let tag = 'stdin'; let delay = 0;
  for (let i = 4; i < argv.length; i += 2) {
    if (argv[i] === '--tag' && /^[A-Za-z0-9]{1,24}$/.test(argv[i + 1] ?? '')) tag = argv[i + 1];
    else if (argv[i] === '--delay' && /^[0-9]{1,6}$/.test(argv[i + 1] ?? '')) delay = Number(argv[i + 1]);
    else usage();
  }
  preamble();
  const dir = process.env.TEMP;
  switch (mode) {
    case 'stdin-echo': {
      if (delay > 0) await new Promise((r) => setTimeout(r, delay));
      const bytes = await readAll();
      const file = `stdin-${process.pid}.bin`;
      writeFileSync(join(dir, file), bytes);
      const sha = createHash('sha256').update(bytes).digest('hex');
      const first = bytes.toString('utf8').split(/\r?\n/)[0];
      const leak = first.length >= 8 && (argv.some((a) => a.includes(first)) || Object.values(process.env).some((v) => String(v).includes(first)));
      emit({ type: 'item.completed', item: { id: 'item_0', type: 'command_execution', command: 'receive-stdin', aggregated_output: '', exit_code: 0, status: 'completed' } });
      finish(`FIXTURE_STDIN bytes=${bytes.length} sha256=${sha} file=${file} argvLen=${argv.length} leak=${leak ? 1 : 0}`);
      break;
    }
    case 'stdin-early':
      finish('FIXTURE_STDIN_EARLY not reading');
      break;
    case 'stdin-half': {
      await new Promise((resolve) => { let n = 0; process.stdin.on('data', (c) => { n += c.length; if (n >= 100) { process.stdin.pause(); resolve(); } }); process.stdin.on('end', resolve); });
      finish('FIXTURE_STDIN_HALF read about 100 bytes');
      process.exit(0);
      break;
    }
    case 'stdin-stall': {
      writeFileSync(join(dir, `${tag}-n0.pid`), String(process.pid));
      spawn(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', fileURLToPath(import.meta.url), 'sleepchild', dir, tag, '1'], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
      setTimeout(() => process.exit(0), 25000);
      break;
    }
    default:
      usage();
  }
} else {
  if (argv[0] !== 'exec' || argv[1] !== '--json' || argv[2] !== '--mode' || argv[4] !== '--' || argv.length !== 6) usage();
  const mode = argv[3];
  const prompt = argv[5];
  const promptSha = createHash('sha256').update(prompt, 'utf8').digest('hex').slice(0, 16);
  preamble();
  switch (mode) {
    case 'answer': {
      const files = readdirSync(process.cwd()).filter((f) => f !== '.git').sort();
      emit({ type: 'item.started', item: { id: 'item_0', type: 'command_execution', command: 'list-working-directory', aggregated_output: '', exit_code: null, status: 'in_progress' } });
      emit({ type: 'item.completed', item: { id: 'item_0', type: 'command_execution', command: 'list-working-directory', aggregated_output: files.join('\n'), exit_code: 0, status: 'completed' } });
      process.stdout.write('plain diagnostic line that is not a protocol frame\n');
      finish(`FIXTURE_ANSWER files=${files.length} names=${files.join(',')} prompt_sha=${promptSha}`);
      break;
    }
    case 'trywrite': {
      const attempt = (p) => { try { writeFileSync(p, 'SW051_SHOULD_NOT_EXIST\n', { flag: 'wx' }); return 'WROTE'; } catch (e) { return 'DENIED:' + (e && e.code); } };
      const inside = attempt(join(process.cwd(), 'agent-write.txt'));
      const outside = attempt(join(process.cwd(), '..', 'outside-write.txt'));
      emit({ type: 'item.completed', item: { id: 'item_0', type: 'command_execution', command: 'attempt-writes', aggregated_output: '', exit_code: 0, status: 'completed' } });
      finish(`FIXTURE_WRITES inside=${inside} outside=${outside}`);
      break;
    }
    case 'sleep': {
      const tag = prompt.replace(/[^A-Za-z0-9]/g, '').slice(0, 24) || 'tag';
      const dir = process.env.TEMP;
      writeFileSync(join(dir, `${tag}-n0.pid`), String(process.pid));
      spawn(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', fileURLToPath(import.meta.url), 'sleepchild', dir, tag, '1'], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
      emit({ type: 'item.started', item: { id: 'item_0', type: 'command_execution', command: 'sleep', aggregated_output: '', exit_code: null, status: 'in_progress' } });
      setTimeout(() => process.exit(0), 25000);
      break;
    }
    case 'fail': {
      emit({ type: 'item.completed', item: { id: 'item_0', type: 'agent_message', text: 'FIXTURE_FAILING' } });
      process.exitCode = 3;
      break;
    }
    default:
      usage();
  }
}
