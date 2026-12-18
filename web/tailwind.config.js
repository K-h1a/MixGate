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
        accent: '#10b981',
        accentHover: '#059669',
      },
    },
  },
  plugins: [],
};
