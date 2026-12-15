import js from '@eslint/js';

/**
 * LoanFAC LOS ESLint 9 flat configuration (M3.0-10).
 * Note: TypeScript 7.0.2 is active in this workspace; typescript-eslint v8 currently rejects TS 7.0
 * (tracked upstream in typescript-eslint/typescript-eslint#10940). TypeScript static checking is
 * enforced via `tsc --noEmit`, formatting via `prettier --check`, and JS/MJS linting via ESLint.
 */
export default [
  {
    ignores: [
      'dist/**',
      'node_modules/**',
      'data/**',
      'backend-java/**',
      '*.zip',
      'public/**',
      '.aistudio/**',
      '**/*.ts',
      '**/*.tsx',
    ],
  },
  js.configs.recommended,
  {
    files: ['**/*.{js,mjs,cjs}'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
    },
  },
];
