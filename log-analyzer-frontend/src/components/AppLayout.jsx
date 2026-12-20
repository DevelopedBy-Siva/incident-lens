import React from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { Search } from "lucide-react";
import { logout } from "../services/api";

const NAV_ITEMS = [
  { to: "/incidents", label: "Incidents" },
  { to: "/integrations", label: "Integrations" },
  { to: "/settings", label: "Settings" },
];

const useRouterLocation =
  typeof useLocation === "function"
    ? useLocation
    : () => ({ pathname: "/incidents" });

const useRouterNavigate =
  typeof useNavigate === "function" ? useNavigate : () => () => {};

function AppLayout({ children }) {
  const location = useRouterLocation();
  const navigate = useRouterNavigate();
  const pathname = location?.pathname || "/incidents";

  const handleLogout = () => {
    logout();
    navigate("/login", { replace: true });
  };

  const isRouteActive = (to) => {
    if (to === "/incidents") {
      return (
        pathname === "/" ||
        pathname.startsWith("/incidents") ||
        pathname.startsWith("/investigations")
      );
    }
    return pathname.startsWith(to);
  };

  return (
    <div className="min-h-screen bg-google-bg text-google-text flex flex-col">
      {/* Top Header Bar */}
      <header className="sticky top-0 z-40 border-b border-white/10 bg-google-bg/80 shadow-[0_8px_24px_rgba(0,0,0,0.18)] backdrop-blur-xl">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 min-h-16 py-2 flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
          <NavLink to="/incidents" className="flex items-center gap-2.5">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-google-border bg-google-surface shadow-sm">
              <Search size={20} className="text-google-green" strokeWidth={1.7} />
            </span>
            <span className="text-lg font-medium tracking-[-0.045em] text-white">
              Incident<span className="text-google-muted">Lens</span>
            </span>
          </NavLink>
          <nav
            aria-label="Primary navigation"
            className="ml-auto flex min-w-0 max-w-full items-center justify-end gap-3 overflow-x-auto sm:gap-5"
          >
            {NAV_ITEMS.map(({ to, label }) => {
              const active = isRouteActive(to);
              return (
                <NavLink
                  key={to}
                  to={to}
                  className={`text-sm font-medium transition-colors ${
                    active
                      ? "text-white"
                      : "text-google-muted hover:text-white"
                  }`}
                >
                  {label}
                </NavLink>
              );
            })}
            <button
              type="button"
              onClick={handleLogout}
              className="shrink-0 border-l border-white/10 pl-5 text-sm font-medium text-google-muted transition-colors hover:text-white"
            >
              Log out
            </button>
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <div className="flex-1 min-w-0 bg-google-bg">{children}</div>
    </div>
  );
}

export default AppLayout;
