/** C06's single fixed test-profile authority, shared by the host and trusted MXC broker. */
export interface TestProfile { readonly id: string; readonly description: string; readonly executableName: string; readonly args: readonly string[]; readonly timeoutMs: number }
export const TEST_PROFILES: Readonly<Record<string, TestProfile>> = Object.freeze({
  'node-test-v1': Object.freeze({ id: 'node-test-v1', description: 'Node.js built-in test runner over the workspace, TAP summary', executableName: 'node.exe', args: Object.freeze(['--preserve-symlinks', '--preserve-symlinks-main', '--test', '--test-isolation=none', '--test-reporter=tap']), timeoutMs: 60_000 }),
});
