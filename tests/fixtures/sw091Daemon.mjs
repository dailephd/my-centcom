import fs from 'node:fs';
import { startSecureDaemon } from '../../apps/daemon/dist/bootstrap/secureMain.js';
const cfg = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const daemon = await startSecureDaemon({ projectRoot: cfg.root, dataRoot: cfg.dataRoot, port: cfg.port ?? 0, devSmokeProfiles: true, devMockResponsesPort: cfg.mockPort, approvedProject: { projectId: 'project.sw082', root: cfg.repo },
   });
if (!daemon.provisionedActions.listProvisioned().length) await daemon.provisionedActions.provisionOperation({ pluginId: 'plugin.sw082', operationId: 'op.coding', profileId: 'codex-exec-mock-provider-mcp-stdin', executablePath: cfg.codex });
if (cfg.includeStrict && !daemon.provisionedActions.listProvisioned().some(p => p.pluginId === 'plugin.strict')) await daemon.provisionedActions.provisionOperation({ pluginId: 'plugin.strict', operationId: 'op.strict', profileId: 'codex-exec-readonly-stdin', executablePath: cfg.codex });
const installations = new Map();
process.on('message', async (m) => {
  try {
    if (m.type === 'session') {
      let inst = installations.get(m.origin);
      if (!inst) {
        inst = daemon.authority.createInstallation(m.origin); installations.set(m.origin, inst);
        daemon.authority.grantOperation(inst.principalId, 'project.sw082', 'plugin.sw082', 'op.coding', 'read', new Date(Date.now() + 3600000), true, 'RUN_CLICK');
      }
      if (cfg.includeStrict) daemon.authority.grantOperation(inst.principalId, 'project.sw082', 'plugin.strict', 'op.strict', 'read', new Date(Date.now()+3600000), true, 'RUN_CLICK');
      const session = daemon.authority.issueInstallationSession(inst.installationId, inst.secret, m.origin);
      process.send({ type: 'session', ...session, port: daemon.port, installationId: inst.installationId });
    }
    else if (m.type === 'close') { await daemon.close(); process.exit(0); }
  } catch (e) { process.send({ type: 'error', message: String(e) }); }
});
process.send({ type: 'ready', port: daemon.port });
