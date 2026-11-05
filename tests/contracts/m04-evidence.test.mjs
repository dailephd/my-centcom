import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  BoundedFileResponseV1Schema,
  ArtifactRecordV1Schema,
  ShipmentSelectionV1Schema,
  ReturnCargoV1Schema,
  LoopbackHttpResponseV1Schema,
  verifyShipmentProvenance,
  createShipmentId,
  createRunId,
} from '@my-centcom/contracts';
import { startM03Daemon } from '../../apps/daemon/dist/bootstrap/main.js';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';
import { ControlledDriver } from '../fixtures/m04ControlledDriver.mjs';
import {
  createFakeEvidenceSource,
  sha256,
  PROJECT_ID,
  RELATIVE_PATH,
  ARTIFACT_ID,
  UNSELECTED_ARTIFACT_ID,
  RUN_ID,
  CONVERSATION_ID,
  CONTENT,
  EXCLUDED_CONTENT,
  EXCLUDED_PATH,
  CANONICAL_PATH,
} from '../fixtures/m04FakeEvidenceSource.mjs';

const TOKEN = 'm04-evidence-token';

function readBody(overrides = {}, payloadOverrides = {}) {
  return {
    schemaVersion: 1,
    requestId: 'req.e-default',
    authToken: TOKEN,
    action: 'GET_CONTEXT',
    projectId: PROJECT_ID,
    payload: { relativePath: RELATIVE_PATH, maxBytes: 128, maxLines: 8, ...payloadOverrides },
    ...overrides,
  };
}

function post(server, body) {
  return new Promise((resolve, reject) => {
    const url = new URL(server.url);
    const req = http.request(
      { host: url.hostname, port: url.port, path: '/v1/dispatch', method: 'POST', headers: { 'content-type': 'application/json' } },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode, text, json: JSON.parse(text) });
        });
      }
    );
    req.on('error', reject);
    req.end(JSON.stringify(body));
  });
}

async function withDaemon(options, fn) {
  const driver = new ControlledDriver();
  const coordinator = createInMemoryCoordinator(driver);
  const source = options.noSource ? undefined : createFakeEvidenceSource(options.source);
  const server = await startM03Daemon(
    { driver, authorize: authorizeM03Fixture, coordinator, expectedToken: TOKEN, evidenceSource: source },
    0
  );
  try {
    return await fn({ server, driver, source });
  } finally {
    await server.close();
  }
}

function assertNoDriverActivity(driver) {
  assert.equal(driver.invokeCount, 0);
  assert.equal(driver.observeCount, 0);
  assert.equal(driver.collectCount, 0);
  assert.equal(driver.cancelCount, 0);
}

const res_text_includes = (value, needle) => JSON.stringify(value).includes(needle);

describe('M04 Read-only Evidence and Return-shape Suite', () => {
  it('E01/E02/E11: authorized read-only request returns exact fixture content, correct SHA-256 and correlation', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      const res = await post(server, readBody({ requestId: 'req.e01' }));
      assert.equal(res.status, 200);
      const envelope = LoopbackHttpResponseV1Schema.parse(res.json);
      assert.equal(envelope.requestId, 'req.e01', 'E11 response correlates to request');
      assert.equal(envelope.statusCode, 200);
      const file = BoundedFileResponseV1Schema.parse(envelope.data.file);

      assert.equal(file.content, CONTENT);
      assert.equal(file.content, 'M04_EVIDENCE_ALPHA\n');
      assert.equal(file.content.endsWith('\n') && !file.content.endsWith('\n\n'), true, 'exactly one trailing LF');
      assert.equal(file.projectId, PROJECT_ID);
      assert.equal(file.relativePath, RELATIVE_PATH);
      assert.equal(file.truncated, false);
      assert.equal(file.sizeBytes, Buffer.byteLength(CONTENT, 'utf8'));
      assert.equal(file.lineCount, 1);
      // E02: digest independently computed from the UTF-8 bytes
      assert.equal(file.sha256, sha256(CONTENT));
      assert.equal(file.sha256, (await import('node:crypto')).createHash('sha256').update(Buffer.from(CONTENT)).digest('hex'));
      assertNoDriverActivity(driver);
    });
  });

  it('E12: provenance is truthful; no real project file, durable artifact service or composer is claimed', async () => {
    await withDaemon({}, async ({ server }) => {
      const res = await post(server, readBody({ requestId: 'req.e12' }));
      const { data } = res.json;
      assert.equal(data.readOnly, true);
      assert.deepEqual(data.provenance, {
        sourceKind: 'FIXTURE_IN_MEMORY',
        realProjectFile: false,
        durableArtifactService: false,
        composerCapability: false,
        pluginDriverInvoked: false,
        userSelection: 'FIXTURE_DECLARED',
      });
      assert.equal(data.file.canonicalPath, CANONICAL_PATH);
      assert.ok(data.file.canonicalPath.startsWith('fixture://in-memory/'), 'not presented as a real filesystem path');
      assert.equal(data.selection.selectionApprovedByUser, false, 'no user approval is claimed by the daemon');
    });
  });

  it('E03: bad credential, unauthorized project, non-read action and driver-selection fields fail', async () => {
    await withDaemon({}, async ({ server, driver, source }) => {
      const badToken = await post(server, readBody({ requestId: 'req.e03.a', authToken: 'wrong' }));
      assert.equal(badToken.status, 401);
      assert.equal(badToken.json.error.errorCode, 'MISSING_OR_INVALID_AUTHORIZATION');

      const badProject = await post(server, readBody({ requestId: 'req.e03.b', projectId: 'project.other' }));
      assert.equal(badProject.status, 403);
      assert.equal(badProject.json.error.errorCode, 'UNAUTHORIZED_PROJECT_OR_OPERATION');

      const withPlugin = await post(server, readBody({ requestId: 'req.e03.c', pluginId: 'plugin.m03-fake' }));
      assert.equal(withPlugin.status, 400);
      const withKey = await post(server, readBody({ requestId: 'req.e03.d', idempotencyKey: 'idem.x' }));
      assert.equal(withKey.status, 400);

      // Authentication precedes evidence access: nothing was read for any rejected request.
      assert.equal(source.calls.readFile.length, 0);
      assert.equal(source.calls.getReturnCandidates, 0);

      // No evidence source configured -> fail closed even with a valid credential.
      await withDaemon({ noSource: true }, async ({ server: s2 }) => {
        const none = await post(s2, readBody({ requestId: 'req.e03.e' }));
        assert.equal(none.status, 403);
      });

      // A read-only action cannot be used as a mutating dispatch and vice versa.
      const dispatchAsRead = await post(server, {
        ...readBody({ requestId: 'req.e03.f', action: 'DISPATCH_PROMPT', pluginId: 'plugin.m03-fake', operationId: 'run-sentinel', idempotencyKey: 'idem.e03.f' }),
        payload: { prompt: 'x' },
      });
      assert.equal(dispatchAsRead.status, 200, 'mutating dispatch path is unchanged');
      assert.equal(driver.invokeCount, 1);
    });
  });

  it('E04: non-allowlisted, traversal, absolute and undeclared paths fail closed', async () => {
    await withDaemon({}, async ({ server, driver, source }) => {
      const paths = [
        EXCLUDED_PATH, // declared as an artifact path but NOT readable
        '../secrets.txt',
        'reports/../reports/m04-evidence.txt',
        '/reports/m04-evidence.txt',
        'C:\\Windows\\win.ini',
        'reports\\m04-evidence.txt',
        'reports/m04-evidence.txt ',
        'REPORTS/M04-EVIDENCE.TXT',
        'reports/unknown.txt',
      ];
      for (const [i, relativePath] of paths.entries()) {
        const res = await post(server, readBody({ requestId: `req.e04.${i}` }, { relativePath }));
        assert.equal(res.status, 403, `path ${JSON.stringify(relativePath)} must be denied`);
        assert.equal(res.json.error.errorCode, 'CONTENT_BOUNDS_OR_PATH_DENIAL');
        assert.equal(res.json.requestId, `req.e04.${i}`);
      }
      assert.equal(source.calls.readFile.length, 0, 'denied paths never reach the evidence source');
      assertNoDriverActivity(driver);
    });
  });

  it('E05: invalid byte/line bounds and payload shapes are rejected; valid small bounds truncate truthfully', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      const bad = [
        { maxBytes: 0 },
        { maxBytes: -1 },
        { maxBytes: 1.5 },
        { maxBytes: '128' },
        { maxBytes: 64 * 1024 + 1 },
        { maxBytes: 10 * 1024 * 1024 + 1 },
        { maxLines: 0 },
        { maxLines: -2 },
        { maxLines: 1.5 },
        { maxBytes: undefined },
        { relativePath: '' },
        { relativePath: 7 },
        { extra: 'field' },
        { projectId: 'project.other' },
      ];
      for (const [i, o] of bad.entries()) {
        const res = await post(server, readBody({ requestId: `req.e05.${i}` }, o));
        assert.equal(res.status, 400, `bounds ${JSON.stringify(o)} must be rejected`);
        assert.equal(res.json.error.errorCode, 'INVALID_PAYLOAD');
      }

      const small = await post(server, readBody({ requestId: 'req.e05.small' }, { maxBytes: 5 }));
      assert.equal(small.status, 200);
      assert.equal(small.json.data.file.content, 'M04_E');
      assert.equal(small.json.data.file.truncated, true);
      assert.ok(small.json.data.file.sizeBytes <= 5, 'response size constrained by requested bound');
      assert.equal(small.json.data.file.sha256, sha256('M04_E'));
      assert.equal(small.json.data.artifacts, undefined, 'a truncated read never carries artifact snapshots');
      assert.equal(small.json.data.returnShapeOmitted, 'CONTENT_TRUNCATED');
      assertNoDriverActivity(driver);
    });
  });

  it('E06: the read-only operation never invokes the fake CLI driver or creates run state', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      for (let i = 0; i < 3; i++) {
        const res = await post(server, readBody({ requestId: `req.e06.${i}` }));
        assert.equal(res.status, 200);
        assert.equal(res.json.data.runId, undefined);
        assert.equal(res.json.data.lifecycleRecord, undefined);
      }
      assertNoDriverActivity(driver);
      assert.equal(driver.invocations.length, 0);
    });
  });

  it('E07/E08: selected return shape passes runtime schemas and excludes the unselected artifact', async () => {
    await withDaemon({}, async ({ server }) => {
      const res = await post(server, readBody({ requestId: 'req.e07' }));
      const { data } = res.json;
      const artifacts = data.artifacts.map((a) => ArtifactRecordV1Schema.parse(a));
      const selection = ShipmentSelectionV1Schema.parse(data.selection);

      assert.equal(artifacts.length, 1);
      assert.equal(artifacts[0].artifactId, ARTIFACT_ID);
      assert.equal(artifacts[0].runId, RUN_ID);
      assert.equal(artifacts[0].immutableSnapshotSha256, sha256(CONTENT));
      assert.equal(artifacts[0].contentSnapshot, CONTENT);
      assert.equal(selection.runId, RUN_ID);
      assert.deepEqual(selection.selectedItems.map((i) => i.artifactId), [ARTIFACT_ID]);
      assert.equal(selection.selectedItems[0].sha256, sha256(CONTENT));
      assert.equal(verifyShipmentProvenance(selection, new Map(artifacts.map((a) => [a.artifactId, a]))), true);
      assert.equal(data.conversationId, CONVERSATION_ID);

      // A ReturnCargoV1 assembled from this selection validates with the existing contract.
      const cargo = ReturnCargoV1Schema.parse({
        schemaVersion: 1,
        shipmentId: createShipmentId(selection.shipmentId),
        runId: createRunId(selection.runId),
        conversationId: data.conversationId,
        userApproved: true,
        markdownSnippet: selection.markdownPresentation,
        selectedArtifactIds: selection.selectedItems.map((i) => i.artifactId),
        generatedAt: new Date().toISOString(),
      });
      assert.deepEqual(cargo.selectedArtifactIds, [ARTIFACT_ID]);

      // E08: the excluded artifact appears nowhere in the response.
      const wire = res.text;
      assert.ok(!wire.includes(UNSELECTED_ARTIFACT_ID));
      assert.ok(!wire.includes(EXCLUDED_CONTENT.trim()));
      assert.ok(!wire.includes(EXCLUDED_PATH));
      assert.ok(!selection.markdownPresentation.includes('M04_EXCLUDED'));
    });
  });

  it('E09: a tampered digest is rejected by the daemon and by the shipment provenance check', async () => {
    await withDaemon({ source: { tamperArtifactDigest: true } }, async ({ server, driver }) => {
      const res = await post(server, readBody({ requestId: 'req.e09' }));
      assert.equal(res.status, 500);
      assert.equal(res.json.error.errorCode, 'INTERNAL_ERROR');
      assert.equal(res.json.error.details.reason, 'ARTIFACT_DIGEST_MISMATCH');
      assert.equal(res.json.data, undefined, 'tampered content is not returned');
      assertNoDriverActivity(driver);
    });

    // The existing contract helper also rejects a selection whose digest differs from the snapshot.
    const artifact = ArtifactRecordV1Schema.parse({
      schemaVersion: 1,
      artifactId: ARTIFACT_ID,
      runId: RUN_ID,
      projectId: PROJECT_ID,
      mutableSourcePath: RELATIVE_PATH,
      immutableSnapshotSha256: sha256(CONTENT),
      contentSnapshot: CONTENT,
      sizeBytes: Buffer.byteLength(CONTENT),
      evidenceSource: 'report_file',
      snapshotObservedAt: '2026-11-05T00:00:00.000Z',
    });
    const selection = ShipmentSelectionV1Schema.parse({
      schemaVersion: 1,
      shipmentId: 'shipment.tamper',
      runId: RUN_ID,
      selectedItems: [{ artifactId: ARTIFACT_ID, sha256: 'a'.repeat(64), sourcePathAtSnapshot: RELATIVE_PATH }],
      markdownPresentation: 'x',
      selectedAt: '2026-11-05T00:00:00.000Z',
      selectionApprovedByUser: true,
    });
    assert.throws(() => verifyShipmentProvenance(selection, new Map([[ARTIFACT_ID, artifact]])), /digest mismatch/);
  });
  describe('invalid artifact selection (fail closed against allowlisted records)', () => {
    const FORGED_ID = 'artifact.m04-forged-unknown';

    const publicArtifact = () =>
      ArtifactRecordV1Schema.parse({
        schemaVersion: 1,
        artifactId: ARTIFACT_ID,
        runId: RUN_ID,
        projectId: PROJECT_ID,
        mutableSourcePath: RELATIVE_PATH,
        immutableSnapshotSha256: sha256(CONTENT),
        contentSnapshot: CONTENT,
        sizeBytes: Buffer.byteLength(CONTENT),
        evidenceSource: 'report_file',
        snapshotObservedAt: '2026-11-05T00:00:00.000Z',
      });

    const selectionOf = (artifactId, digest) =>
      ShipmentSelectionV1Schema.parse({
        schemaVersion: 1,
        shipmentId: 'shipment.s-invalid',
        runId: RUN_ID,
        selectedItems: [{ artifactId, sha256: digest, sourcePathAtSnapshot: RELATIVE_PATH }],
        markdownPresentation: 'x',
        selectedAt: '2026-11-05T00:00:00.000Z',
        selectionApprovedByUser: true,
      });

    it('S01: the known selected artifact still produces valid return cargo (unchanged)', async () => {
      await withDaemon({}, async ({ server }) => {
        const { data } = (await post(server, readBody({ requestId: 'req.s01' }))).json;
        const selection = ShipmentSelectionV1Schema.parse(data.selection);
        assert.deepEqual(selection.selectedItems.map((i) => i.artifactId), [ARTIFACT_ID]);
        const cargo = ReturnCargoV1Schema.parse({
          schemaVersion: 1,
          shipmentId: createShipmentId(selection.shipmentId),
          runId: createRunId(selection.runId),
          conversationId: data.conversationId,
          userApproved: true,
          markdownSnippet: selection.markdownPresentation,
          selectedArtifactIds: selection.selectedItems.map((i) => i.artifactId),
          generatedAt: new Date().toISOString(),
        });
        assert.deepEqual(cargo.selectedArtifactIds, [ARTIFACT_ID]);
        assert.ok(!res_text_includes(data, UNSELECTED_ARTIFACT_ID));
      });
    });

    it('S02: an unknown selected artifact id is not resolved; the daemon fails closed with no content', async () => {
      await withDaemon({ source: { selectedArtifactIds: [FORGED_ID] } }, async ({ server, driver }) => {
        const res = await post(server, readBody({ requestId: 'req.s02' }));
        assert.equal(res.status, 500);
        assert.equal(res.json.error.errorCode, 'INTERNAL_ERROR');
        assert.equal(res.json.error.details.reason, 'SELECTED_ARTIFACT_UNDECLARED');
        assert.equal(res.json.data, undefined);
        assert.ok(!res.text.includes(CONTENT.trim()), 'no evidence or snapshot leaks on a rejected selection');
        assertNoDriverActivity(driver);
      });
      // The shipment provenance check independently refuses an id absent from the artifact map.
      assert.throws(
        () => verifyShipmentProvenance(selectionOf(FORGED_ID, sha256(CONTENT)), new Map([[ARTIFACT_ID, publicArtifact()]])),
        /not found/
      );
    });

    it('S03: the excluded artifact never appears in the response or prepared cargo shape', async () => {
      await withDaemon({}, async ({ server }) => {
        const res = await post(server, readBody({ requestId: 'req.s03' }));
        const { data } = res.json;
        assert.deepEqual(data.artifacts.map((a) => a.artifactId), [ARTIFACT_ID]);
        assert.ok(!res.text.includes(UNSELECTED_ARTIFACT_ID));
        assert.ok(!res.text.includes(EXCLUDED_CONTENT.trim()));
      });
      // A selection naming the excluded artifact cannot be verified against the delivered artifacts.
      assert.throws(
        () => verifyShipmentProvenance(selectionOf(UNSELECTED_ARTIFACT_ID, sha256(EXCLUDED_CONTENT)), new Map([[ARTIFACT_ID, publicArtifact()]])),
        /not found/
      );
    });

    it('S04: a forged artifact id with a valid-looking digest is rejected', () => {
      const validLooking = 'a'.repeat(64);
      assert.throws(
        () => verifyShipmentProvenance(selectionOf(FORGED_ID, validLooking), new Map([[ARTIFACT_ID, publicArtifact()]])),
        /not found/
      );
      // A real id with a forged (but well-formed) digest is rejected as a digest mismatch.
      assert.throws(
        () => verifyShipmentProvenance(selectionOf(ARTIFACT_ID, validLooking), new Map([[ARTIFACT_ID, publicArtifact()]])),
        /digest mismatch/
      );
    });

    it('S05: tampered selected evidence content (stale digest) is rejected and not returned', async () => {
      await withDaemon({ source: { tamperArtifactContent: true } }, async ({ server, driver }) => {
        const res = await post(server, readBody({ requestId: 'req.s05' }));
        assert.equal(res.status, 500);
        assert.equal(res.json.error.details.reason, 'ARTIFACT_DIGEST_MISMATCH');
        assert.equal(res.json.data, undefined);
        assert.ok(!res.text.includes('M04_EVIDENCE_TAMPERED'));
        assertNoDriverActivity(driver);
      });
    });
  });
});
