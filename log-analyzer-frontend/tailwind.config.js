/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./src/**/*.{js,jsx,ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          '"Inter"',
          '"SF Pro Display"',
          '"SF Pro Text"',
          '"Helvetica Neue"',
          "sans-serif",
        ],
      },
      colors: {
        google: {
          bg: "#000000",
          surface: "#09090b",
          subtle: "#111114",
          hover: "#18181c",
          chip: "#1c1c21",
          border: "#26262b",
          text: "#f5f5f7",
          muted: "#8e8e93",
          blue: "#3b82f6",
          "blue-dark": "#2563eb",
          red: "#f87171",
          yellow: "#fbbf24",
          green: "#34d399",
        },
      },
      boxShadow: {
        google: "0 18px 55px rgba(0, 0, 0, 0.55)",
      },
    },
  },
  plugins: [],
};
