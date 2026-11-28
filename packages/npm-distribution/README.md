# npm distribution

Run the committed builder with Node from the repository root. Set CENTCOM_NPM_CLI to the absolute path of your installed npm-cli.js. Use Node 24
and the same npm version on repeat builds. Set TEMP, TMP, TMPDIR,
npm_config_cache and npm_config_logs_dir to existing directories in the
project's .switchyard-dev/cache, and set npm_config_registry to
https://registry.npmjs.org/.

```text
node packages/npm-distribution/build.mjs SOURCE_COMMIT PACKAGE_VERSION 1 SOURCE_ALLOWLIST OUTPUT_ROOT
```

Supply the full Git commit and a new output directory beneath the project
cache. Pass exactly one comma-separated source allowlist:

| Version | SOURCE_ALLOWLIST |
| --- | --- |
| 0.1.0 | packages/contracts |
| 0.2.0 | apps,packages/contracts,tests,package.json,package-lock.json |
| 0.3.0 and 0.4.0 | apps/daemon,apps/extension,packages/contracts,package.json,package-lock.json |

The historical archives install only source and provenance. For applications
the builder compiles the pinned daemon and contracts using the original
workspace lockfile, rewrites their internal contracts references to packaged
relative paths, pins the packaged daemon to its own installed module root,
and ships the existing extension build inputs and native
setup assets. The existing setup command creates the installed Chrome
extension with its per-installation public key on explicit request.

The staging directory contains the final npm package. Evidence records the Git
source, packaging commit, inventory, deterministic payload digest (excluding
the provenance file itself), and the SHA-256 of the resulting tarball.
Resolve security, redistribution, registry and release gates before using a
candidate in a publication transaction.
