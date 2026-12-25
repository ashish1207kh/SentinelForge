/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        forge: {
          amber: '#F59E0B',
          slate: '#0F172A',
          panel: '#1E293B',
          emerald: '#10B981',
        },
      },
    },
  },
  plugins: [],
}
