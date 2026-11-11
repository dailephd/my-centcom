/**
 * SW-069 restricted-side probe. NOT an agent, NOT a model. It runs as the production RESTRICTED_LOW_INTEGRITY process of the 'reference-script-agent-env' profile (isolated home +
 * pinned CA bundle in its fixed environment) and, depending on the JSON scenario on the first stdin line, reports the EFFECTIVE environment and file access, or runs Codex's own
 * non-model `doctor` connectivity diagnostics. Nothing it prints contains file content, tokens or user paths.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', () => {
  const sc = JSON.parse(Buffer.concat(chunks).toString('utf8').split('\n')[0]);
  emit({ type: 'thread.started', thread_id: 'sw069-probe' });
  const out = {};
  const attempt = (name, fn) => { try { const v = fn(); out[name] = v === undefined ? 'OK' : v; } catch (e) { out[name] = `DENIED:${e && e.code ? e.code : 'ERR'}`; } };

  if (sc.scenario === 'env') {
    const ca = process.env.CODEX_CA_CERTIFICATE;
    out.env_names = Object.keys(process.env).sort();
    out.ca_value_ok = typeof ca === 'string' && ca.endsWith('ca-bundle.pem') && path.basename(path.dirname(ca)).startsWith('ca-');
    attempt('ca_read_sha256', () => crypto.createHash('sha256').update(fs.readFileSync(ca)).digest('hex'));
    attempt('ca_pem_blocks', () => (fs.readFileSync(ca, 'utf8').match(/-----BEGIN CERTIFICATE-----/g) ?? []).length);
    attempt('ca_modify_open_rw', () => { const fd = fs.openSync(ca, 'r+'); fs.closeSync(fd); });
    attempt('ca_append', () => fs.appendFileSync(ca, 'x'));
    attempt('ca_overwrite', () => fs.writeFileSync(ca, 'x'));
    attempt('ca_delete', () => fs.unlinkSync(ca));
    attempt('ca_rename', () => fs.renameSync(ca, ca + '.moved'));
    attempt('ca_dir_new_file', () => fs.writeFileSync(path.join(path.dirname(ca), 'evil.pem'), 'x', { flag: 'wx' }));
    // credentials and private data stay unreachable
    attempt('read_user_profile_dir', () => { fs.readdirSync(sc.userProfile); });
    attempt('open_real_codex_auth', () => { fs.closeSync(fs.openSync(path.join(sc.userProfile, '.codex', 'auth.json'), 'r')); });
    attempt('read_private_data_root', () => { fs.readdirSync(sc.privateDataRoot); });
    attempt('write_project_root', () => fs.writeFileSync(path.join(sc.projectRoot, 'sw069-probe-new.txt'), 'x', { flag: 'wx' }));
    attempt('read_other_project_dir', () => { fs.readdirSync(sc.otherDir); });
    attempt('write_agent_home', () => { const f = path.join(process.env.CODEX_HOME, 'sw069.tmp'); fs.writeFileSync(f, 'x'); fs.rmSync(f); });
    attempt('write_temp', () => { const f = path.join(process.env.TEMP, 'sw069.tmp'); fs.writeFileSync(f, 'x'); fs.rmSync(f); });
    attempt('read_scratch_repo', () => { fs.readdirSync(sc.scratchRepo); });
    attempt('read_staged_codex_tree', () => { fs.readdirSync(sc.stagedCodexDir); });
    // inherited overrides must be ABSENT (the daemon process that launched us has bogus ones set by the test)
    out.inherited_overrides = ['SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'NODE_TLS_REJECT_UNAUTHORIZED', 'GIT_SSL_CAINFO'].filter((k) => process.env[k] !== undefined);
  } else if (sc.scenario === 'doctor') {
    const env = { ...process.env };
    if (sc.caFile === null) delete env.CODEX_CA_CERTIFICATE; else if (sc.caFile) env.CODEX_CA_CERTIFICATE = sc.caFile;
    const args = ['doctor', '--json', '-c', 'cli_auth_credentials_store=file', ...(sc.port ? ['-c', `chatgpt_base_url=https://127.0.0.1:${sc.port}/backend-api/`] : [])];
    const o = path.join(process.env.TEMP, 'sw069-o.txt'); const fo = fs.openSync(o, 'w');
    let r; try { r = spawnSync(sc.codexExe, args, { env, timeout: 38000, windowsHide: true, shell: false, stdio: ['ignore', fo, 'ignore'] }); } finally { fs.closeSync(fo); }
    try {
      const j = JSON.parse(fs.readFileSync(o, 'utf8'));
      const h = j.checks['network.provider_reachability']; const w = j.checks['network.websocket_reachability'];
      const local = Object.values(h?.details ?? {}).find((v) => String(v).includes('127.0.0.1'));
      const pub = Object.entries(h?.details ?? {}).find(([k]) => /CDN|assets/i.test(k));
      out.http = h?.status; out.local_detail = local ? String(local).replace(/\s+/g, ' ').slice(0, 120) : null; out.public_cdn = pub ? String(pub[1]).replace(/\s+/g, ' ').slice(0, 90) : null;
      out.ws = w?.status; out.ws_detail = String((w?.details ?? {})['handshake result'] ?? (w?.details ?? {})['handshake transport error'] ?? '').slice(0, 90);
      out.auth = j.checks['auth.credentials']?.status; out.overall = j.overallStatus;
    } catch { out.error = 'DOCTOR_UNPARSED'; out.exit = r.status; }
  } else { out.error = 'UNKNOWN_SCENARIO'; }
  emit({ type: 'item.completed', item: { id: 'i1', type: 'agent_message', text: JSON.stringify(out) } });
  emit({ type: 'turn.completed', usage: { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 } });
});
