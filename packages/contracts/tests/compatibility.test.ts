import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as Contracts from '../dist/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

describe('Contracts Compatibility & Isolation Suite', () => {
  it('12. The shared contract package has no runtime dependency on daemon, extension, SQLite or CLI implementation modules', () => {
    // Read package.json relative to test directory
    let pkgPath = join(__dirname, '..', 'package.json');
    if (!existsSync(pkgPath)) {
      pkgPath = join(process.cwd(), 'package.json');
    }
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));

    const forbiddenRuntimes = [
      'fastify',
      'sqlite',
      'sqlite3',
      'better-sqlite3',
      'chrome',
      'playwright',
      'chromium',
      '@openai/codex',
      '@anthropic-ai/claude-code',
      'electron',
    ];

    const declaredDependencies = Object.keys(pkg.dependencies || {});

    for (const forbidden of forbiddenRuntimes) {
      assert.equal(
        declaredDependencies.includes(forbidden),
        false,
        `Contract package must not depend on runtime package: ${forbidden}`
      );
    }

    // Only zod is an authorized runtime dependency for schema validation
    assert.deepEqual(declaredDependencies, ['zod']);
  });

  it('Verifies K01 through K12 contract connection coverage', () => {
    // K01: ChatGPT page -> C01 content script
    assert.ok(Contracts.BrowserRequestV1Schema);
    assert.ok(Contracts.PromptSnapshotV1Schema);

    // K02: Content script -> extension worker
    assert.ok(Contracts.BrowserRequestV1Schema);
    assert.ok(Contracts.BrowserResponseV1Schema);

    // K03: Extension worker -> C02 loopback HTTP
    assert.ok(Contracts.LoopbackHttpRequestV1Schema);
    assert.ok(Contracts.LoopbackHttpResponseV1Schema);

    // K04: Optional ChatGPT tool -> C10 MCP Gateway
    assert.ok(Contracts.McpToolInvocationRequestV1Schema);
    assert.ok(Contracts.McpToolInvocationResponseV1Schema);

    // K05: C02/C10 -> C03 Project Boundary -> C05 Coordinator
    assert.ok(Contracts.OperationRequestV1Schema);
    assert.ok(Contracts.AuthorizedInvocationSchema);
    assert.ok(Contracts.ProjectGrantV1Schema);
    assert.ok(Contracts.SecurityPrincipalV1Schema);

    // K06: C05 Coordinator -> C09 Durable Storage (run reservation)
    assert.ok(Contracts.RunLifecycleRecordV1Schema);
    assert.ok(Contracts.RunLifecycleStateSchema);

    // K07: C05 Coordinator -> C06 Process Runtime / CLI Driver
    assert.ok(Contracts.PluginManifestV1Schema);
    assert.ok(Contracts.ExecutablePolicyV1Schema);
    assert.ok(Contracts.CapabilityReportSchema);
    assert.ok(Contracts.RunReceiptSchema);
    assert.ok(Contracts.CancelReceiptSchema);
    assert.ok(Contracts.NormalizedResultSchema);

    // K08: C06 Driver -> C05/C09 Structured events
    assert.ok(Contracts.NormalizedEventV1Schema);
    assert.ok(Contracts.EventKindSchema);

    // K09: C06/C07/Git -> C08 Context & Artifact discovery
    assert.ok(Contracts.BoundedFileRequestV1Schema);
    assert.ok(Contracts.BoundedFileResponseV1Schema);
    assert.ok(Contracts.GitWorkingTreeStateV1Schema);
    assert.ok(Contracts.assertPathContained);

    // K10: C08 Artifact Store -> C09 Storage
    assert.ok(Contracts.ArtifactRecordV1Schema);
    assert.ok(Contracts.EvidenceSourceSchema);

    // K11: C07/C08 -> C01/C10 Return Cargo presentation
    assert.ok(Contracts.ReturnCargoV1Schema);
    assert.ok(Contracts.ShipmentSelectionV1Schema);
    assert.ok(Contracts.verifyShipmentProvenance);

    // K12: C01 Content Script -> ChatGPT Composer
    assert.ok(Contracts.ComposerInsertionV1Schema);

    // Transport Error Taxonomies
    assert.ok(Contracts.ContractErrorV1Schema);
    assert.ok(Contracts.ContractErrorCodeSchema);
  });

  it('Verifies canonical path containment helper', () => {
    // Synthetic fixture path; not an actual installed project location.
    const fixtureRoot = 'C:\\workspace\\my-centcom';
    const root = fixtureRoot;

    // Direct and child paths pass
    assert.equal(Contracts.assertPathContained(root, root), true);
    assert.equal(
      Contracts.assertPathContained(
        root,
        'C:\\workspace\\my-centcom\\packages\\contracts'
      ),
      true
    );

    // Parent and sibling paths fail
    assert.throws(() =>
      Contracts.assertPathContained(root, 'C:\\workspace')
    );
    assert.throws(() =>
      Contracts.assertPathContained(root, 'C:\\workspace\\switchyard')
    );
    assert.throws(() =>
      Contracts.assertPathContained(root, 'C:\\Windows\\System32')
    );
  });
});
