import React, { useState } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { Search } from "lucide-react";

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
  const [loggedOut, setLoggedOut] = useState(false);
  const pathname = location?.pathname || "/incidents";

  const handleLogout = () => {
    try {
      localStorage.removeItem("token");
      localStorage.removeItem("project");
    } catch {
      // Ignore storage errors in restricted environments
    }
    setLoggedOut(true);
    navigate("/incidents");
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
    <div className="min-h-screen bg-black text-google-text flex flex-col">
      {/* Top Header Bar */}
      <header className="sticky top-0 z-40 border-b border-google-border bg-black/95 backdrop-blur-md">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between">
          <NavLink to="/incidents" className="flex items-center gap-2.5">
            <Search size={18} className="text-white" strokeWidth={2} />
            <span className="text-base font-semibold tracking-tight text-white">
              IncidentLens
            </span>
          </NavLink>

          <button
            type="button"
            onClick={handleLogout}
            className="text-xs font-medium text-google-muted hover:text-white transition-colors"
          >
            {loggedOut ? "Logged out" : "Log out"}
          </button>
        </div>

        {/* Clean 3-option Navigation Bar */}
        <div className="border-t border-google-border">
          <nav
            aria-label="Primary navigation"
            className="max-w-5xl mx-auto px-4 sm:px-6 h-11 flex items-center gap-6"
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
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <div className="flex-1 min-w-0 bg-black">{children}</div>
    </div>
  );
}

export default AppLayout;
