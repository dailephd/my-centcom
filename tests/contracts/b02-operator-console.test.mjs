import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createOperatorConsole, MAX_LINE_BYTES, MAX_QUEUED_LINES } from '../../apps/daemon/dist/bootstrap/operatorConsole.js';

/**
 * SW-038 attended operator console contract. Fake actions only: this suite proves parsing, gating, bounds,
 * redaction and the absence of any authority inside the console. Injected streams are TEST_OPERATOR_INPUT, not
 * a human gesture.
 */

const EXT = 'a'.repeat(32);
const SECRET_PAIR = 'PAIRCODE_SYNTHETIC_1234';
const SECRET_APPROVAL = 'APPROVALCODE_SYNTHETIC_5678';

function fakeActions(over = {}) {
  const calls = [];
  const rec = (name, fn) => (...args) => { calls.push([name, ...args]); return fn(...args); };
  return {
    calls,
    actions: {
      issuePairingCodeForExtension: rec('pair', () => ({ challengeId: 'chal.synthetic', code: SECRET_PAIR, expiresAt: '2026-11-05T12:00:00.000Z' })),
      grantVerifiedOperation: rec('grant', () => ({ expiresAt: '2026-11-05T13:00:00.000Z' })),
      revokeOperationGrant: rec('revoke', () => ({ revoked: 2 })),
      issuePendingRunApproval: rec('approve', () => ({ approvalId: 'appr.synthetic', approvalCode: SECRET_APPROVAL, expiresAt: '2026-11-05T12:01:00.000Z' })),
      ...over,
    },
  };
}

function harness({ tty = false, flag = true, actionsOver } = {}) {
  const input = new PassThrough();
  const output = new PassThrough();
  input.isTTY = tty;
  output.isTTY = tty;
  let transcript = '';
  output.on('data', (d) => { transcript += d.toString('utf8'); });
  const f = fakeActions(actionsOver);
  const con = createOperatorConsole({ input, output, actions: f.actions, allowInjectedTestStreams: flag });
  const tick = () => new Promise((r) => setImmediate(r));
  return {
    input, output, con, calls: f.calls,
    get out() { return transcript; },
    async send(...lines) { for (const l of lines) input.write(l); await tick(); await tick(); },
  };
}

describe('SW-038 operator console: attended-terminal gate', () => {
  it('is inert on non-TTY streams without the explicit test flag: no listener, no output, no authority call', async () => {
    for (const [inTty, outTty] of [[false, false], [true, false], [false, true], [undefined, undefined]]) {
      const input = new PassThrough();
      const output = new PassThrough();
      input.isTTY = inTty; output.isTTY = outTty;
      const f = fakeActions();
      let seen = '';
      output.on('data', (d) => { seen += d; });
      const con = createOperatorConsole({ input, output, actions: f.actions });
      assert.equal(await con.run(), 'DENIED_NOT_ATTENDED');
      input.write('pair ' + EXT + '\n');
      await new Promise((r) => setImmediate(r));
      assert.equal(input.listenerCount('data'), 0, 'no listener was attached');
      assert.equal(seen, '');
      assert.deepEqual(f.calls, []);
    }
  });

  it('only a true flag admits injected streams (never truthy values) and labels them TEST_OPERATOR_INPUT; a real TTY pair needs no flag', async () => {
    for (const flag of [undefined, false, 1, 'true', {}]) {
      const input = new PassThrough(); const output = new PassThrough();
      const con = createOperatorConsole({ input, output, actions: fakeActions().actions, allowInjectedTestStreams: flag });
      assert.equal(await con.run(), 'DENIED_NOT_ATTENDED', String(flag));
    }
    const h = harness({ tty: false, flag: true });
    const done = h.con.run();
    await h.send('quit\n');
    assert.equal(await done, 'QUIT');
    assert.match(h.out, /TEST_OPERATOR_INPUT/);

    const t = harness({ tty: true, flag: false });
    const d2 = t.con.run();
    await t.send('quit\n');
    assert.equal(await d2, 'QUIT');
    assert.match(t.out, /attended terminal/);
    assert.doesNotMatch(t.out, /TEST_OPERATOR_INPUT/);
  });
});

describe('SW-038 operator console: exact command language', () => {
  it('forwards each valid command once with exact arguments and prints a one-time code exactly once', async () => {
    const h = harness();
    const done = h.con.run();
    await h.send(`pair ${EXT}\n`, 'grant prin.abc plugin.p op.read\n', 'revoke prin.abc plugin.p op.read\n', 'approve run.0123456789abcdef\n', 'help\n');
    assert.deepEqual(h.calls, [
      ['pair', EXT],
      ['grant', 'prin.abc', 'plugin.p', 'op.read'],
      ['revoke', 'prin.abc', 'plugin.p', 'op.read'],
      ['approve', 'run.0123456789abcdef'],
    ]);
    assert.equal(h.out.split(SECRET_PAIR).length - 1, 1);
    assert.equal(h.out.split(SECRET_APPROVAL).length - 1, 1);
    assert.match(h.out, /PAIR challenge-id=chal\.synthetic code=PAIRCODE_SYNTHETIC_1234 expires=2026-11-05T12:00:00\.000Z \(shown once\)/);
    assert.match(h.out, /GRANT OK expires=/);
    assert.match(h.out, /REVOKE OK count=2/);
    assert.match(h.out, /APPROVE approval-id=appr\.synthetic code=APPROVALCODE_SYNTHETIC_5678/);
    assert.match(h.out, /COMMANDS help/);
    await h.send('quit\n');
    assert.equal(await done, 'QUIT');
  });

  it('rejects every malformed command with a fixed error and zero authority calls', async () => {
    const h = harness();
    const done = h.con.run();
    const bad = [
      'nope', 'PAIR ' + EXT, 'pair', 'pair a b', `pair ${'A'.repeat(32)}`, `pair ${'a'.repeat(31)}`, `pair ${'a'.repeat(33)}`, `pair ${'q'.repeat(32)}`,
      `pair ${EXT} extra`, 'grant a b', 'grant a b c d', 'revoke a', 'approve', 'approve a b', 'help me', 'quit now',
      'grant prin/abc plugin.p op.read', 'grant ..\\x plugin.p op.read', 'grant prin.abc plugin.p op|read', 'grant prin.abc plugin.p op.read;calc',
      'approve run$(whoami)', 'approve `id`', 'grant -rf plugin.p op.read', 'approve ' + 'r'.repeat(129),
      `pair  ${EXT}`, ` pair ${EXT}`, `pair ${EXT} `, `pair\t${EXT}`, `pair ${EXT}\u0000`, `\u001b[2Jpair ${EXT}`, `pair ${EXT}\u001b[0m`, 'pair \u00e9\u00e9',
      '{"cmd":"pair"}', 'constructor', '__proto__', 'toString',
    ];
    for (const line of bad) await h.send(line + '\n');
    assert.deepEqual(h.calls, [], 'no authority call for any malformed command');
    assert.doesNotMatch(h.out, new RegExp(`${SECRET_PAIR}|${SECRET_APPROVAL}`));
    assert.ok(h.out.split('\n').filter(Boolean).slice(1).every((l) => /^ERR [A-Z_]+$/.test(l)), 'every reply is a fixed ERR code');
    h.con.close();
    assert.equal(await done, 'CLOSED');
  });

  it('bounds line size, queue depth and encoding: oversize, unterminated, overflow and invalid UTF-8 never reach the actions', async () => {
    const h = harness();
    const done = h.con.run();
    await h.send('pair ' + 'a'.repeat(MAX_LINE_BYTES) + '\n');           // 261 bytes > 256
    await h.send('x'.repeat(5000));                                     // no newline: dropped, memory bounded
    await h.send('\n');                                                 // tail of the over-long line is discarded
    await h.send(Buffer.from([0x70, 0x61, 0x69, 0x72, 0x20, 0xff, 0xfe, 0x0a])); // invalid UTF-8
    assert.deepEqual(h.calls, []);
    assert.match(h.out, /ERR LINE_TOO_LONG/);
    assert.match(h.out, /ERR INVALID_INPUT/);
    // more lines than the queue allows in one burst: only the first MAX_QUEUED_LINES are processed
    await h.send(Array.from({ length: MAX_QUEUED_LINES + 20 }, () => `pair ${EXT}\n`).join(''));
    assert.equal(h.calls.length, MAX_QUEUED_LINES);
    assert.match(h.out, /ERR INPUT_OVERFLOW/);
    assert.equal(h.out.split('ERR INPUT_OVERFLOW').length - 1, 1, 'overflow is reported once, not per line');
    // a line exactly at the limit is still parsed (and then rejected as a bad argument, not as too long)
    const before = h.out.length;
    await h.send(`grant ${'p'.repeat(100)} ${'q'.repeat(60)} ${'r'.repeat(60)}\n`); // 227 bytes: within the limit, but an ID over 128 chars is illegal elsewhere
    assert.doesNotMatch(h.out.slice(before), /LINE_TOO_LONG/);
    h.con.close();
    assert.equal(await done, 'CLOSED');
  });

  it('CRLF input works; end of input ends the run; quit stops further processing', async () => {
    const h = harness();
    const done = h.con.run();
    await h.send(`pair ${EXT}\r\n`, 'quit\n', `pair ${EXT}\n`);
    assert.equal(await done, 'QUIT');
    assert.equal(h.calls.length, 1, 'nothing after quit is executed');
    const h2 = harness();
    const d2 = h2.con.run();
    h2.input.end();
    assert.equal(await d2, 'EOF');
    assert.equal(h2.input.listenerCount('data'), 0);
  });
});

describe('SW-038 operator console: sanitized errors, redaction and no authority', () => {
  it('prints only fixed codes for action failures and never raw messages, paths, stacks or odd return values', async () => {
    const h = harness({
      actionsOver: {
        issuePendingRunApproval: () => { throw new Error('APPROVAL_RUN_NOT_PENDING: C:\\Users\\secret\\path token=abc'); },
        grantVerifiedOperation: () => { throw new Error('some lowercase boom with C:\\Users\\x'); },
        issuePairingCodeForExtension: () => ({ challengeId: 'bad id with spaces', code: 'x\ny', expiresAt: 'z' }),
        revokeOperationGrant: () => ({ revoked: -1 }),
      },
    });
    const done = h.con.run();
    await h.send('approve run.1\n', 'grant prin.a plugin.p op.read\n', `pair ${EXT}\n`, 'revoke prin.a plugin.p op.read\n');
    assert.match(h.out, /ERR APPROVAL_RUN_NOT_PENDING\n/);
    assert.match(h.out, /ERR ACTION_FAILED\n/);
    assert.doesNotMatch(h.out, /C:\\|secret|token=|boom|bad id|x\ny/);
    h.con.close();
    await done;
  });

  it('notify prints one sanitized line only while running', async () => {
    const h = harness();
    h.con.notify('NOTICE before run');
    assert.equal(h.out, '');
    const done = h.con.run();
    h.con.notify('NOTICE paired principal-id=prin.abc extension-id=' + EXT);
    h.con.notify('NOTICE\ninjected line');
    h.con.notify('x'.repeat(300));
    await h.send('quit\n');
    await done;
    assert.match(h.out, /NOTICE paired principal-id=prin\.abc/);
    assert.doesNotMatch(h.out, /injected line/);
    assert.doesNotMatch(h.out, /x{250}/);
  });

  it('close() detaches every listener and cannot restart', async () => {
    const h = harness();
    const done = h.con.run();
    h.con.close();
    assert.equal(await done, 'CLOSED');
    assert.equal(h.input.listenerCount('data') + h.input.listenerCount('end') + h.input.listenerCount('error'), 0);
    assert.equal(await h.con.run(), 'CLOSED');
  });

  it('the console module holds no authority: no storage, crypto, network, filesystem or process imports', () => {
    const src = readFileSync(join(resolve('apps', 'daemon', 'src', 'bootstrap'), 'operatorConsole.ts'), 'utf8');
    assert.doesNotMatch(src, /node:(fs|child_process|http|https|net|crypto|worker_threads|sqlite)|sqlite|DatabaseSync|randomBytes|createHash|process\.env|execFile|execSync|spawn/);
    assert.match(src, /from '@my-centcom\/contracts'/);
    const dist = readFileSync(join(resolve('apps', 'daemon', 'dist', 'bootstrap'), 'operatorConsole.js'), 'utf8');
    assert.doesNotMatch(dist, /child_process|node:fs|node:crypto/);
  });
});
