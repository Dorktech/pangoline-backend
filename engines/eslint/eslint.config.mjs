// Pangoline ESLint engine config: eslint-plugin-security (Apache-2.0),
// every rule enabled, over JS and TS files. TS files use
// @typescript-eslint/parser (MIT) so a TypeScript repo is actually
// linted instead of reporting only its few .js files. This file is
// copied into the engine install directory in the Docker image
// (/opt/pentest/eslint) so imports resolve from that directory's
// node_modules. The scanned repository's own ESLint config is
// never used (--no-config-lookup --no-ignore in src/security-test.js).
import security from 'eslint-plugin-security';
import tsParser from '@typescript-eslint/parser';

const rules = Object.fromEntries(
  Object.keys(security.rules).map((rule) => [`security/${rule}`, 'warn']),
);

export default [
  {
    files: ['**/*.js', '**/*.mjs', '**/*.cjs', '**/*.jsx'],
    plugins: { security },
    rules,
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
  },
  {
    files: ['**/*.ts', '**/*.tsx', '**/*.mts', '**/*.cts'],
    plugins: { security },
    rules,
    languageOptions: {
      parser: tsParser,
      ecmaVersion: 'latest',
      sourceType: 'module',
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
  },
];
