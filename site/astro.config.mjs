import { defineConfig } from 'astro/config';

export default defineConfig({
  site: 'https://dsecurity49.github.io',
  base: '/safe-migrate',
  trailingSlash: 'always',
  output: 'static',
  devToolbar: {
    enabled: false,
  },
  build: {
    format: 'directory',
  },
});
