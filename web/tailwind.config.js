export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: 'var(--bg-canvas)',
        panel: 'var(--bg-panel)',
        surface: 'var(--bg-surface)',
        elevated: 'var(--bg-elevated)',
        subtle: 'var(--bg-subtle)',
        hairline: 'var(--border-hairline)',
        hairlineHover: 'var(--border-hover)',
        ink: 'var(--text-primary)',
        inkSecondary: 'var(--text-secondary)',
        inkMuted: 'var(--text-muted)',
        inkTertiary: 'var(--text-muted)',
        inset: 'var(--bg-inset)',
        divider: 'var(--divider)',
        accent: 'var(--accent)',
        accentHover: 'var(--accent-hover)',
      },
      transitionTimingFunction: {
        apple: 'cubic-bezier(0.22, 1, 0.36, 1)',
      },
    },
  },
  plugins: [],
};
