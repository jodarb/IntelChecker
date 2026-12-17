// Logo of the organisation running this deployment: `logo-light.png` (light theme) and
// `logo-dark.png` (dark theme) at the repository root (gitignored). Globs, not imports, because
// both files are optional: a missing one gives an empty map and the build still works. Resolved
// at build time, so adding, replacing or removing a logo needs a rebuild of the frontend.
const light = Object.values(import.meta.glob<string>('../../../logo-light.png', { eager: true, query: '?url', import: 'default' }))[0]
const dark = Object.values(import.meta.glob<string>('../../../logo-dark.png', { eager: true, query: '?url', import: 'default' }))[0]

/** Company logo URL for each theme (a single file serves both), or null when there is none. */
export const companyLogo: { light: string; dark: string } | null =
  light || dark ? { light: light ?? dark, dark: dark ?? light } : null
