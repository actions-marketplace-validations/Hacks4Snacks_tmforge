/// <reference types="vite/client" />

declare module 'virtual:tmforge-reader' {
  export const script: string;
  export const style: string;
}

interface ImportMetaEnv {
  /** Set to 'true' by the static demo build (GitHub Pages): skip the /v1 engine probe. */
  readonly VITE_DEMO?: string;
  /** Base public path for the build (Vite `base`); e.g. '/tmforge/' for a project site. */
  readonly VITE_BASE?: string;
  readonly VITE_DOCS_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
