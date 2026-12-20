// W3pals auditor ESLint config. Copied into <toolsDir>/eslint/ by the installer so that
// plugins resolve from the auditor tool directory and never from a scanned repository.
const security = require('eslint-plugin-security');
const noUnsanitized = require('eslint-plugin-no-unsanitized');
module.exports = [
  { ignores: ['**/node_modules/**', '**/dist/**', '**/build/**', '**/.next/**', '**/*.min.js'] },
  security.configs.recommended,
  {
    files: ['**/*.{js,jsx,mjs,cjs}'],
    plugins: { 'no-unsanitized': noUnsanitized },
    languageOptions: { sourceType: 'module', ecmaVersion: 2023, globals: { require: 'readonly', module: 'writable', process: 'readonly', window: 'readonly', document: 'readonly' } },
    rules: { 'no-unsanitized/method': 'warn', 'no-unsanitized/property': 'warn' },
  },
];
