import { resolve } from 'path'
import { defineConfig, externalizeDepsPlugin } from 'electron-vite'

export default defineConfig({
  main: {
    plugins: [
      // The parser is ESM-only and gets bundled, together with the unzip library it
      // shares with the report import.
      externalizeDepsPlugin({
        exclude: ['@koduhai/dmarc-parser', 'fflate']
      })
    ],
    resolve: {
      alias: {
        '@shared': resolve('src/shared')
      }
    }
  },
  preload: {
    plugins: [externalizeDepsPlugin()]
  },
  renderer: {
    resolve: {
      alias: {
        '@shared': resolve('src/shared')
      }
    }
  }
})
