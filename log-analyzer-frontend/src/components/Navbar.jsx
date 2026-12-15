import React from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { isAuthenticated, logout } from "../services/api";
import {
  BarChart3,
  Cpu,
  FlaskConical,
  Home,
  LogIn,
  LogOut,
  Plug,
  Search,
  Settings,
  ArrowUpRight,
} from "lucide-react";

function navLinkClass({ isActive }) {
  return `relative px-2 sm:px-1 py-2 text-xs sm:text-sm font-medium transition-colors flex items-center ${
    isActive
      ? "text-google-text after:absolute after:inset-x-1 after:-bottom-[19px] after:h-0.5 after:bg-google-text"
      : "text-google-muted hover:text-google-text"
  }`;
}

function Navbar() {
  const navigate = useNavigate();
  const authed = isAuthenticated();

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <nav className="sticky top-0 z-50 border-b border-black/5 bg-white/80 backdrop-blur-xl">
      <div className="max-w-[96rem] mx-auto px-4 sm:px-6 lg:px-8">
        <div className="grid grid-cols-[auto_1fr_auto] items-center h-20 gap-4">
          <div className="flex items-center gap-2.5">
            <NavLink to="/scenarios" className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-full bg-google-text text-white">
                <Search size={18} strokeWidth={2.4} />
              </div>
              <span className="hidden md:inline text-sm font-semibold tracking-tight text-google-text">
                IncidentLens
              </span>
            </NavLink>
          </div>

          <div className="justify-self-center flex items-center gap-2 sm:gap-6">
            <NavLink to="/scenarios" className={navLinkClass}>
              <FlaskConical size={15} className="sm:mr-1.5" />
              <span>Incidents</span>
            </NavLink>
            <NavLink to="/investigations" className={navLinkClass}>
              <Cpu size={15} className="sm:mr-1.5" />
              <span>Investigations</span>
            </NavLink>
            <NavLink to="/evaluations" className={navLinkClass}>
              <BarChart3 size={15} className="sm:mr-1.5" />
              <span>Benchmarks</span>
            </NavLink>
            {authed && (
              <>
                <NavLink to="/dashboard" className={navLinkClass}>
                  <Home size={15} className="sm:mr-1.5" />
                  <span className="hidden sm:inline">Dashboard</span>
                </NavLink>
                <NavLink to="/integrations" className={navLinkClass}>
                  <Plug size={15} className="sm:mr-1.5" />
                  <span className="hidden sm:inline">Integrations</span>
                </NavLink>
                <NavLink to="/settings" className={navLinkClass}>
                  <Settings size={15} className="sm:mr-1.5" />
                  <span className="hidden sm:inline">Settings</span>
                </NavLink>
              </>
            )}
          </div>

          <div className="justify-self-end">
            {authed ? (
              <button
                onClick={handleLogout}
                className="group px-2 sm:px-3 py-2 text-google-text text-xs sm:text-sm font-semibold transition-colors flex items-center hover:opacity-60"
              >
                <LogOut size={15} className="sm:hidden" />
                <span className="hidden sm:inline">Sign out</span>
                <ArrowUpRight
                  size={14}
                  className="hidden sm:block ml-1 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
                />
              </button>
            ) : (
              <NavLink
                to="/login"
                className="px-3 py-2 text-google-muted hover:text-google-text text-xs sm:text-sm font-medium transition-colors flex items-center gap-1.5"
              >
                <LogIn size={15} />
                <span className="hidden sm:inline">Project Sign In</span>
              </NavLink>
            )}
          </div>
        </div>
      </div>
    </nav>
  );
}

export default Navbar;
