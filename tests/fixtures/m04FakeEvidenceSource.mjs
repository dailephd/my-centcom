import crypto from 'node:crypto';

/**
 * Deterministic, in-memory fake evidence source for M04 (test-only).
 * It exposes ONLY the explicitly declared records below. It is not a project context service (C07),
 * artifact service (C08) or durable store (C09), and it grants no permissions: authorization is
 * decided by the daemon, never by this source.
 */
export const PROJECT_ID = 'project.m03-fixture';
export const CONVERSATION_ID = 'conversation.m03-fixture';
export const RELATIVE_PATH = 'reports/m04-evidence.txt';
export const ARTIFACT_ID = 'artifact.m04-public';
export const UNSELECTED_ARTIFACT_ID = 'artifact.m04-excluded';
export const RUN_ID = 'run.m04-evidence-fixture';
export const CONTENT = 'M04_EVIDENCE_ALPHA\n';
export const EXCLUDED_PATH = 'reports/m04-excluded.txt';
export const EXCLUDED_CONTENT = 'M04_EXCLUDED_BETA\n';
export const CANONICAL_PATH = `fixture://in-memory/${PROJECT_ID}/${RELATIVE_PATH}`;

export const sha256 = (text) => crypto.createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');

const OBSERVED_AT = '2026-11-05T00:00:00.000Z';

function artifact(artifactId, mutableSourcePath, content) {
  return {
    schemaVersion: 1,
    artifactId,
    runId: RUN_ID,
    projectId: PROJECT_ID,
    mutableSourcePath,
    immutableSnapshotSha256: sha256(content),
    contentSnapshot: content,
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    evidenceSource: 'report_file',
    snapshotObservedAt: OBSERVED_AT,
    mimeType: 'text/plain',
  };
}

/** @param {{ tamperArtifactDigest?: boolean, tamperArtifactContent?: boolean, selectedArtifactIds?: string[] }} [options] */
export function createFakeEvidenceSource(options = {}) {
  const calls = { readFile: [], getReturnCandidates: 0 };
  return {
    kind: 'FIXTURE_IN_MEMORY',
    calls,
    readFile(projectId, relativePath) {
      calls.readFile.push({ projectId, relativePath });
      if (projectId !== PROJECT_ID || relativePath !== RELATIVE_PATH) {
        return undefined; // fail closed: undeclared records do not exist
      }
      return { canonicalPath: CANONICAL_PATH, content: CONTENT };
    },
    getReturnCandidates(projectId) {
      calls.getReturnCandidates++;
      if (projectId !== PROJECT_ID) return undefined;
      const pub = artifact(ARTIFACT_ID, RELATIVE_PATH, CONTENT);
      if (options.tamperArtifactDigest) {
        pub.immutableSnapshotSha256 = 'f'.repeat(64);
      }
      if (options.tamperArtifactContent) {
        pub.contentSnapshot = 'M04_EVIDENCE_TAMPERED\n'; // digest and size now stale
      }
      return {
        runId: RUN_ID,
        conversationId: CONVERSATION_ID,
        artifacts: [pub, artifact(UNSELECTED_ARTIFACT_ID, EXCLUDED_PATH, EXCLUDED_CONTENT)],
        selectedArtifactIds: options.selectedArtifactIds ?? [ARTIFACT_ID],
      };
    },
  };
}
