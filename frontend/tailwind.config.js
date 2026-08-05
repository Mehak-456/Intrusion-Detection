/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        dark: {
          bg: '#0B0F17',
          card: '#151C2C',
          border: '#2A354D',
          hover: '#1E293B'
        },
        cyber: {
          blue: '#3B82F6',
          cyan: '#06B6D4',
          green: '#10B981',
          yellow: '#F59E0B',
          red: '#EF4444',
          purple: '#8B5CF6'
        }
      }
    },
  },
  plugins: [],
}
