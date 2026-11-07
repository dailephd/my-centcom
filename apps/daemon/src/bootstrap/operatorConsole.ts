import { OperationIdSchema, PluginIdSchema, RunIdSchema } from '@my-centcom/contracts';

/**
 * Attended local operator console (B02-E). Presentation only: it parses a tiny fixed command language and
 * forwards each valid command to ONE narrow private actions interface supplied by the composition root.
 * It decides nothing, writes no SQL, mints no token, and never touches HTTP. It is inert unless both stdin and
 * stdout are a real TTY; automated tests may inject streams only through allowInjectedTestStreams, in which case
 * the banner says TEST_OPERATOR_INPUT (a test, not a human gesture or physical consent).
 *
 * The console deliberately prints a one-time pairing or approval code ONCE to its attached terminal. That output
 * is privileged and is never logged, stored or echoed anywhere else.
 */

export interface OperatorActions {
  issuePairingCodeForExtension(extensionId: string): { challengeId: string; code: string; expiresAt: string };
  grantVerifiedOperation(principalId: string, pluginId: string, operationId: string): { expiresAt: string };
  revokeOperationGrant(principalId: string, pluginId: string, operationId: string): { revoked: number };
  issuePendingRunApproval(runId: string): { approvalId: string; approvalCode: string; expiresAt: string };
  /** SW-060 (optional: absent means the console answers ERR NOT_AVAILABLE). Provisioning is an attended-operator action only. */
  provisionOperation?(a: { pluginId: string; operationId: string; profileId: string; executablePath: string; codeInputPath?: string }): Promise<{ executableSha256: string; manifestFingerprint: string }>;
  listProvisioned?(): ReadonlyArray<{ pluginId: string; operationId: string; profileId: string; enabled: boolean; executableSha256: string; disabledReason: string | null }>;
  disableProvisioned?(pluginId: string, operationId: string): boolean;
  /** SW-062 (optional): a RUN_CLICK grant (verified read operations only): the user's own Run click is then the per-run consent. */
  grantRunClickOperation?(principalId: string, pluginId: string, operationId: string): { expiresAt: string };
  /** SW-062 (optional): redacted recent diagnostic lines, newest last. Optionally filtered to one correlation id. */
  recentDiagnostics?(count: number, correlationId?: string): readonly string[];
}

export type OperatorStream = { isTTY?: boolean };

export interface OperatorConsoleOptions {
  input: NodeJS.ReadableStream & OperatorStream;
  output: NodeJS.WritableStream & OperatorStream;
  actions: OperatorActions;
  /** Test composition only. Never derived from an environment variable, header, message or command-line flag. */
  allowInjectedTestStreams?: boolean;
}

export type OperatorRunResult = 'QUIT' | 'EOF' | 'CLOSED' | 'DENIED_NOT_ATTENDED';

export interface OperatorConsole {
  run(): Promise<OperatorRunResult>;
  close(): void;
  /** Writes one sanitized notice line (for example a pairing receipt) while the console is running. */
  notify(line: string): void;
}

export const MAX_LINE_BYTES = 256;
export const MAX_QUEUED_LINES = 5;

const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const EXTENSION_ID = /^[a-p]{32}$/;
const LINE = /^[\x21-\x7e]+( [\x21-\x7e]+)*$/; // printable ASCII, single spaces, no control or escape characters
const SAFE_FIELD = /^[A-Za-z0-9._:+-]{1,200}$/;
const ARITY: Readonly<Record<string, readonly [number, number]>> = { help: [0, 0], pair: [1, 1], grant: [3, 3], 'grant-run-click': [3, 3], revoke: [3, 3], approve: [1, 1], quit: [0, 0], provision: [4, 5], provisioned: [0, 0], disable: [2, 2], diag: [0, 2] };
/** An absolute Windows path with no spaces or quotes (the console line language is single-spaced printable ASCII). */
const PATH_FIELD = /^[A-Za-z]:\\[A-Za-z0-9._\\+@~#$%&()=,;-]{1,230}$/;
const PROFILE_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;

const idOk = (v: string): boolean => ID.test(v);

export function createOperatorConsole(options: OperatorConsoleOptions): OperatorConsole {
  const { input, output, actions } = options;
  let running = false;
  let closed = false;
  let finish: ((r: OperatorRunResult) => void) | undefined;
  let detach: (() => void) | undefined;

  const write = (text: string): void => {
    try { output.write(`${text}\n`); } catch { /* a closed terminal must not crash the daemon */ }
  };
  const fieldsOk = (...v: string[]): boolean => v.every((x) => typeof x === 'string' && SAFE_FIELD.test(x));

  function codeOf(err: unknown): string {
    const msg = err instanceof Error ? err.message : '';
    const m = /^[A-Z][A-Z0-9_]{2,60}/.exec(msg);
    return m ? m[0] : 'ACTION_FAILED';
  }

  function handle(line: string): 'QUIT' | undefined {
    const tokens = line.split(' ');
    const cmd = tokens[0];
    if (!Object.prototype.hasOwnProperty.call(ARITY, cmd)) { write('ERR UNKNOWN_COMMAND'); return undefined; }
    const [minArgs, maxArgs] = ARITY[cmd];
    if (tokens.length - 1 < minArgs || tokens.length - 1 > maxArgs) { write('ERR BAD_ARITY'); return undefined; }
    const [, a, b, c, d, e] = tokens;
    try {
      switch (cmd) {
        case 'help':
          write('COMMANDS help | pair <extension-id> | grant <principal-id> <plugin-id> <operation-id> | grant-run-click <principal-id> <plugin-id> <operation-id> | revoke <principal-id> <plugin-id> <operation-id> | approve <run-id> | provision <plugin-id> <operation-id> <profile-id> <exe-path> [<code-path>] | provisioned | disable <plugin-id> <operation-id> | diag [count] [correlation-id] | quit');
          return undefined;
        case 'provision': {
          if (!actions.provisionOperation) { write('ERR NOT_AVAILABLE'); return undefined; }
          // a path may contain spaces only as the exact three-character sequence %20 (the line language is single-spaced); any other % is refused
          const decode = (s: string): string | undefined => (/%(?!20)/.test(s) ? undefined : s.split('%20').join(' '));
          const exe = decode(d); const code = e === undefined ? undefined : decode(e);
          if (!idOk(a) || !idOk(b) || !PluginIdSchema.safeParse(a).success || !OperationIdSchema.safeParse(b).success || !PROFILE_ID.test(c) || !PATH_FIELD.test(d) || (e !== undefined && !PATH_FIELD.test(e))
            || exe === undefined || (e !== undefined && code === undefined) || exe.includes('..') || (code ?? '').includes('..')) { write('ERR BAD_ARGUMENT'); return undefined; }
          actions.provisionOperation({ pluginId: a, operationId: b, profileId: c, executablePath: exe, ...(code !== undefined ? { codeInputPath: code } : {}) }).then(
            (r) => write(`PROVISION OK exe-sha256=${r.executableSha256} manifest=${r.manifestFingerprint.slice(0, 16)} (enabled; grants and per-run approval are still required)`),
            (err) => write(`PROVISION ERR ${codeOf(err)}`)
          );
          return undefined;
        }
        case 'provisioned': {
          if (!actions.listProvisioned) { write('ERR NOT_AVAILABLE'); return undefined; }
          const list = actions.listProvisioned();
          for (const r of list) write(`PROVISIONED ${r.pluginId} ${r.operationId} profile=${r.profileId} enabled=${r.enabled ? 1 : 0} exe-sha256=${r.executableSha256.slice(0, 16)}${r.disabledReason ? ` reason=${r.disabledReason}` : ''}`);
          write(`PROVISIONED COUNT=${list.length}`);
          return undefined;
        }
        case 'disable': {
          if (!actions.disableProvisioned) { write('ERR NOT_AVAILABLE'); return undefined; }
          if (!idOk(a) || !idOk(b)) { write('ERR BAD_ARGUMENT'); return undefined; }
          write(actions.disableProvisioned(a, b) ? 'DISABLE OK (one-way: provision again under a new plugin id after restart)' : 'ERR NOT_FOUND');
          return undefined;
        }
        case 'diag': {
          if (!actions.recentDiagnostics) { write('ERR NOT_AVAILABLE'); return undefined; }
          const n = a === undefined ? 20 : /^[0-9]{1,3}$/.test(a) ? Number(a) : -1;
          if (n < 1 || n > 200 || (b !== undefined && !/^corr\.[A-Za-z0-9_-]{8,40}$/.test(b))) { write('ERR BAD_ARGUMENT'); return undefined; }
          const lines = actions.recentDiagnostics(n, b);
          for (const l of lines) write(`DIAG ${l}`);
          write(`DIAG COUNT=${lines.length}`);
          return undefined;
        }
        case 'quit':
          write('BYE');
          return 'QUIT';
        case 'pair': {
          if (!EXTENSION_ID.test(a)) { write('ERR BAD_ARGUMENT'); return undefined; }
          const r = actions.issuePairingCodeForExtension(a);
          if (!fieldsOk(r.challengeId, r.code, r.expiresAt)) { write('ERR ACTION_FAILED'); return undefined; }
          write(`PAIR challenge-id=${r.challengeId} code=${r.code} expires=${r.expiresAt} (shown once)`);
          return undefined;
        }
        case 'grant-run-click': {
          if (!actions.grantRunClickOperation) { write('ERR NOT_AVAILABLE'); return undefined; }
          if (![a, b, c].every(idOk) || !PluginIdSchema.safeParse(b).success || !OperationIdSchema.safeParse(c).success) { write('ERR BAD_ARGUMENT'); return undefined; }
          const r = actions.grantRunClickOperation(a, b, c);
          if (!fieldsOk(r.expiresAt)) { write('ERR ACTION_FAILED'); return undefined; }
          write(`GRANT OK consent=RUN_CLICK expires=${r.expiresAt}`);
          return undefined;
        }
        case 'grant':
        case 'revoke': {
          if (![a, b, c].every(idOk) || !PluginIdSchema.safeParse(b).success || !OperationIdSchema.safeParse(c).success) {
            write('ERR BAD_ARGUMENT');
            return undefined;
          }
          if (cmd === 'grant') {
            const r = actions.grantVerifiedOperation(a, b, c);
            if (!fieldsOk(r.expiresAt)) { write('ERR ACTION_FAILED'); return undefined; }
            write(`GRANT OK expires=${r.expiresAt}`);
          } else {
            const r = actions.revokeOperationGrant(a, b, c);
            if (!Number.isInteger(r.revoked) || r.revoked < 0 || r.revoked > 1000) { write('ERR ACTION_FAILED'); return undefined; }
            write(`REVOKE OK count=${r.revoked}`);
          }
          return undefined;
        }
        case 'approve': {
          if (!idOk(a) || !RunIdSchema.safeParse(a).success) { write('ERR BAD_ARGUMENT'); return undefined; }
          const r = actions.issuePendingRunApproval(a);
          if (!fieldsOk(r.approvalId, r.approvalCode, r.expiresAt)) { write('ERR ACTION_FAILED'); return undefined; }
          write(`APPROVE approval-id=${r.approvalId} code=${r.approvalCode} expires=${r.expiresAt} (shown once)`);
          return undefined;
        }
        default:
          write('ERR UNKNOWN_COMMAND');
          return undefined;
      }
    } catch (err) {
      write(`ERR ${codeOf(err)}`);
      return undefined;
    }
  }

  function run(): Promise<OperatorRunResult> {
    if (closed || running) return Promise.resolve('CLOSED');
    const attended = input?.isTTY === true && output?.isTTY === true;
    if (!attended && options.allowInjectedTestStreams !== true) return Promise.resolve('DENIED_NOT_ATTENDED');
    running = true;
    return new Promise<OperatorRunResult>((resolve) => {
      let buf = Buffer.alloc(0);
      let discarding = false;
      let ended = false;
      const decoder = new TextDecoder('utf-8', { fatal: true });

      const done = (r: OperatorRunResult): void => {
        if (ended) return;
        ended = true;
        detach?.();
        running = false;
        resolve(r);
      };
      finish = done;

      const onData = (chunk: Buffer | string): void => {
        if (ended) return;
        buf = Buffer.concat([buf, typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk]);
        const pending: Buffer[] = [];
        let overflowReported = false;
        for (;;) {
          const nl = buf.indexOf(0x0a);
          if (nl < 0) {
            if (buf.length > MAX_LINE_BYTES) { // an over-long line without a terminator: drop it, keep memory bounded
              buf = Buffer.alloc(0);
              if (!discarding) write('ERR LINE_TOO_LONG');
              discarding = true;
            }
            break;
          }
          const lineBytes = buf.subarray(0, nl);
          buf = buf.subarray(nl + 1);
          if (discarding) { discarding = false; continue; } // tail of an over-long line
          if (lineBytes.length > MAX_LINE_BYTES) { write('ERR LINE_TOO_LONG'); continue; }
          if (pending.length >= MAX_QUEUED_LINES) {
            if (!overflowReported) { write('ERR INPUT_OVERFLOW'); overflowReported = true; }
            continue;
          }
          pending.push(Buffer.from(lineBytes));
        }
        for (const raw of pending) {
          let text: string;
          try { text = decoder.decode(raw); } catch { write('ERR INVALID_INPUT'); continue; }
          if (text.endsWith('\r')) text = text.slice(0, -1);
          if (text.length === 0) continue;
          if (!LINE.test(text)) { write('ERR INVALID_INPUT'); continue; }
          if (handle(text) === 'QUIT') { done('QUIT'); return; }
        }
      };
      const onEnd = (): void => done('EOF');
      const onError = (): void => done('CLOSED');

      input.on('data', onData);
      input.on('end', onEnd);
      input.on('error', onError);
      detach = () => {
        input.removeListener('data', onData);
        input.removeListener('end', onEnd);
        input.removeListener('error', onError);
      };
      write(attended ? 'OPERATOR_CONSOLE ready (attended terminal). Type help.' : 'OPERATOR_CONSOLE TEST_OPERATOR_INPUT (injected streams; not a human gesture).');
    });
  }

  return {
    run,
    close(): void {
      closed = true;
      finish?.('CLOSED');
      detach?.();
    },
    notify(line: string): void {
      if (!running) return;
      const safe = typeof line === 'string' && LINE.test(line) && line.length <= 200 ? line : 'NOTICE';
      write(safe);
    },
  };
}
