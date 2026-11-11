/**
 * SW-068 scriptable FAILURE-INJECTION "CLI". NOT an agent, NOT a model, no network. It speaks the `codex exec --json` frame shapes and, depending on the scenario named in
 * the JSON it reads from stdin, fails in one specific way. Every failing scenario embeds deliberately fake secrets (CANARY values) in its error text so the tests can
 * prove they never reach stored or exported evidence. Argv: exec --json --mode stdin-echo (the reviewed benign profile's argv).
 */
import fs from 'node:fs';
import path from 'node:path';

const CANARY_BEARER = 'Bearer eyJhbGciOiJIUzI1NiJ9.sw068canarypayload.sw068canarysig';
const CANARY_KEY = 'sk-sw068CANARYkey0123456789abcdef';
const CANARY_OPAQUE = 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0';
const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');

const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', () => {
  let sc;
  try { sc = JSON.parse(Buffer.concat(chunks).toString('utf8').split('\n')[0]); } catch { sc = { scenario: 'success' }; }
  const err = (s) => process.stderr.write(s + '\n');
  if (sc.marker) { try { fs.writeFileSync(path.join(process.env.TEMP, `sw068-${sc.marker}.txt`), 'launched'); } catch { /* not writable */ } }
  emit({ type: 'thread.started', thread_id: 'sw068-injection' });
  emit({ type: 'turn.started' });
  switch (sc.scenario) {
    case 'success':
      emit({ type: 'item.completed', item: { id: 'i1', type: 'agent_message', text: 'PRIVATE-MODEL-ANSWER-sw068 ' + (sc.promptEcho ?? '') } });
      emit({ type: 'turn.completed', usage: { input_tokens: 3, cached_input_tokens: 0, output_tokens: 4 } });
      process.exit(0); break;
    case 'silent-exit-1': process.exit(1); break;
    case 'stderr-only': err('ERROR: the operation failed unexpectedly while contacting the service'); process.exit(1); break;
    case 'stderr-auth': err(`401 Unauthorized: please log in again. Authorization: ${CANARY_BEARER} key=${CANARY_KEY}`); process.exit(1); break;
    case 'event-auth': emit({ type: 'error', message: `Authentication failed: token expired (${CANARY_OPAQUE})` }); emit({ type: 'turn.failed', error: { message: 'not logged in' } }); process.exit(1); break;
    case 'tls': emit({ type: 'error', message: 'TLS handshake or certificate validation failed (required)' }); process.exit(1); break;
    case 'tls-stderr': err('error sending request: invalid peer certificate: UnknownIssuer'); process.exit(1); break;
    case 'provider-reject': emit({ type: 'error', message: 'HTTP 400 invalid_request: the model gpt-x is not supported for this account' }); process.exit(1); break;
    case 'rate-limit': emit({ type: 'error', message: 'You have reached your usage limit. Try again later (429 Too Many Requests)' }); process.exit(1); break;
    case 'sandbox': err('Windows sandbox setup failed: command-runner exited with code 5'); process.exit(1); break;
    case 'reconnect-only': for (let i = 1; i <= 5; i += 1) emit({ type: 'error', message: `Reconnecting... ${i}/5` }); process.exit(1); break;
    case 'invalid-json': process.stdout.write('{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":\n'); process.stdout.write('{"type": truncated here\n'); process.exit(0); break;
    case 'abrupt': process.stdout.write('{"type":"item.started","item":{"type":"agent_message"'); process.exit(3); break; // exits in the middle of a frame, no newline
    case 'huge-output': for (let i = 0; i < 400; i += 1) err(`diagnostic line ${i} ` + 'lorem ipsum dolor sit amet '.repeat(18)); process.exit(1); break;
    case 'binary': process.stderr.write(Buffer.from([0xff, 0xfe, 0x00, 0x41, 0xc3, 0x28, 0x0a])); process.exit(1); break;
    case 'prompt-echo': err(`failed to process input: ${sc.echo}`); process.exit(1); break;
    case 'stall': setTimeout(() => process.exit(0), 25000); break;
    default: err('unknown scenario'); process.exit(64);
  }
});
