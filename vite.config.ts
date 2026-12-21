import { configDefaults, defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// base must match the GitHub Pages project subpath:
// https://systemslibrarian.github.io/crypto-lab-wep-crack/
export default defineConfig({
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'wep-crack-python-kit.zip', prefix: 'wep-crack-python-kit' }),
  ],
  base: '/crypto-lab-wep-crack/',
  worker: { format: 'es' },
  // The Python runtime needs a modern browser.
  build: { target: 'es2022' },
  test: {
    // Colocated unit tests only; keep the Playwright specs in e2e/ out of the
    // Vitest run (master template §1).
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
});
