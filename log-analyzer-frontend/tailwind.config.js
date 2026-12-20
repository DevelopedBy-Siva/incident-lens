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
          bg: "#1b1c1b",
          surface: "#141514",
          subtle: "#191a19",
          hover: "#222321",
          chip: "#242523",
          border: "#2b2c2a",
          text: "#f0f1ee",
          muted: "#8c8e89",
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
