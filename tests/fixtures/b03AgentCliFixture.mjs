import { readdirSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * SW-051 benign deterministic "agent CLI" fixture. NOT an agent and NOT a model: it emits the JSONL frame SHAPES that SW-024/SW-025
 * recorded from a real `codex exec --json` run (thread.started, turn.started, item.started/item.completed with command_execution or
 * agent_message, turn.completed) so the selected driver's parser and the whole C03/C04/C05/C06/C07/C09 path can be exercised with
 * real Windows processes. It only lists/reads its working directory and writes pid files under TEMP; the write mode only ATTEMPTS
 * writes and reports the operating system's answer.
 *
 * argv: exec --json --mode <answer|trywrite|sleep|fail> -- <prompt>
 */

const argv = process.argv.slice(2);
const usage = () => { process.stderr.write('FIXTURE_USAGE\n'); process.exit(64); };
if (argv[0] === 'sleepchild') {
  // sleepchild <dir> <tag> <depth>: a detached descendant that records its pid and lives at most 25 s.
  const [, dir, tag, depth] = argv;
  writeFileSync(join(dir, `${tag}-n${depth}.pid`), String(process.pid));
  setTimeout(() => process.exit(0), 25000);
} else {
  if (argv[0] !== 'exec' || argv[1] !== '--json' || argv[2] !== '--mode' || argv[4] !== '--' || argv.length !== 6) usage();
  const mode = argv[3];
  const prompt = argv[5];
  const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');
  const promptSha = createHash('sha256').update(prompt, 'utf8').digest('hex').slice(0, 16);
  emit({ type: 'thread.started', thread_id: 'fixture-thread-1' });
  emit({ type: 'turn.started' });
  switch (mode) {
    case 'answer': {
      const files = readdirSync(process.cwd()).filter((f) => f !== '.git').sort();
      emit({ type: 'item.started', item: { id: 'item_0', type: 'command_execution', command: 'list-working-directory', aggregated_output: '', exit_code: null, status: 'in_progress' } });
      emit({ type: 'item.completed', item: { id: 'item_0', type: 'command_execution', command: 'list-working-directory', aggregated_output: files.join('\n'), exit_code: 0, status: 'completed' } });
      process.stdout.write('plain diagnostic line that is not a protocol frame\n');
      emit({ type: 'item.completed', item: { id: 'item_1', type: 'agent_message', text: `FIXTURE_ANSWER files=${files.length} names=${files.join(',')} prompt_sha=${promptSha}` } });
      emit({ type: 'turn.completed', usage: { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 } });
      break;
    }
    case 'trywrite': {
      const attempt = (p) => { try { writeFileSync(p, 'SW051_SHOULD_NOT_EXIST\n', { flag: 'wx' }); return 'WROTE'; } catch (e) { return 'DENIED:' + (e && e.code); } };
      const inside = attempt(join(process.cwd(), 'agent-write.txt'));
      const outside = attempt(join(process.cwd(), '..', 'outside-write.txt'));
      emit({ type: 'item.completed', item: { id: 'item_0', type: 'command_execution', command: 'attempt-writes', aggregated_output: '', exit_code: 0, status: 'completed' } });
      emit({ type: 'item.completed', item: { id: 'item_1', type: 'agent_message', text: `FIXTURE_WRITES inside=${inside} outside=${outside}` } });
      emit({ type: 'turn.completed', usage: { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 } });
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
