const c = (name) => `rgb(var(${name}) / <alpha-value>)`;

export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: c('--bg-canvas'),
        sidebar: c('--bg-sidebar'),
        panel: c('--bg-panel'),
        surface: c('--bg-surface'),
        elevated: c('--bg-elevated'),
        subtle: c('--bg-subtle'),
        hairline: c('--border-hairline'),
        hairlineHover: c('--border-hover'),
        ink: c('--text-primary'),
        inkSecondary: c('--text-secondary'),
        inkMuted: c('--text-muted'),
        inkTertiary: c('--text-muted'),
        inset: c('--bg-inset'),
        divider: c('--divider'),
        accent: c('--accent'),
        accentHover: c('--accent-hover'),
        accentFg: c('--accent-fg'),
        ok: c('--status-ok'),
        warn: c('--status-warn'),
        bad: c('--status-bad'),
      },
      fontFamily: {
        sans: ['"Inter Variable"', 'Inter', 'Vazirmatn', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['"JetBrains Mono Variable"', '"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      transitionTimingFunction: {
        apple: 'cubic-bezier(0.22, 1, 0.36, 1)',
      },
    },
  },
  plugins: [],
};
