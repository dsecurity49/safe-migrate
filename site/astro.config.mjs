import { defineConfig } from 'astro/config';

export default defineConfig({
  site: 'https://dsecurity49.github.io',
  base: '/safe-migrate',
  trailingSlash: 'always',
  output: 'static',
  build: {
    format: 'directory',
  },
});
