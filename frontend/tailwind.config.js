/**
 * RAT Flea Cyber design tokens for RAT Flea CoadBeat.
 * Style reference: ratfleacyber.com and RAT Flea Pentest. Dark "operations
 * floor" chrome, grey HMI panels, blue accent for flow, amber for alarms.
 * Colours that change between light and dark resolve through CSS variables
 * in src/index.css.
 */
/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Instrument Sans"', '"Inter Variable"', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['"IBM Plex Mono"', '"JetBrains Mono Variable"', 'ui-monospace', 'Menlo', 'Consolas', 'monospace'],
        display: ['"Big Shoulders Display"', '"Arial Narrow"', 'Impact', 'sans-serif'],
      },
      colors: {
        ink: {
          950: '#0a0f14',
          900: '#0c1218',
          850: '#11161b',
          800: '#182028',
          700: '#22303d',
          600: '#33485b',
        },
        // RAT Flea flow blue (light 600 / dark 400)
        brand: {
          50: '#eaf4fc',
          100: '#d6e5f3',
          200: '#bfe0fa',
          300: '#8cc9f5',
          400: '#5fb0f0',
          500: '#2f86cc',
          600: '#0b5fa5',
          700: '#0a4f89',
          800: '#083c68',
          900: '#06294a',
        },
        acid: {
          300: '#8cc9f5',
          400: '#5fb0f0',
          500: '#2f86cc',
          600: '#0b5fa5',
        },
        signal: {
          cyan: '#5cc6d0',
          amber: '#f0ad3d',
          red: '#f08c98',
          violet: '#ab9cf0',
          green: '#5cc08a',
        },
      },
      boxShadow: {
        panel: '0 1px 2px rgba(15, 23, 32, 0.05)',
        glow: '0 0 0 1px rgba(95, 176, 240, 0.25), 0 0 30px -8px rgba(95, 176, 240, 0.25)',
      },
      keyframes: {
        pulseSoft: { '0%, 100%': { opacity: '1' }, '50%': { opacity: '0.45' } },
        slideIn: { from: { transform: 'translateX(24px)', opacity: '0' }, to: { transform: 'translateX(0)', opacity: '1' } },
        rise: { from: { transform: 'translateY(8px)', opacity: '0' }, to: { transform: 'translateY(0)', opacity: '1' } },
      },
      animation: {
        pulseSoft: 'pulseSoft 2.2s ease-in-out infinite',
        slideIn: 'slideIn 180ms ease-out',
        rise: 'rise 240ms ease-out',
      },
    },
  },
  plugins: [],
}
