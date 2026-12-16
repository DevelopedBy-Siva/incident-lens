import React from "react";
import {
  BrowserRouter as Router,
  Routes,
  Route,
  Navigate,
} from "react-router-dom";
import { AppDataProvider } from "./data/AppDataContext";
import { isAuthenticated } from "./services/api";
import IncidentsPage from "./components/IncidentsPage";
import IncidentDetailPage from "./components/IncidentDetailPage";
import InvestigationPage from "./components/InvestigationPage";
import IntegrationsPage from "./components/IntegrationsPage";
import Settings from "./components/Settings";
import Login from "./components/Login";
import Register from "./components/Register";

function RequireAuth({ children }) {
  return isAuthenticated() ? children : <Navigate to="/login" replace />;
}

function RequireGuest({ children }) {
  return isAuthenticated() ? <Navigate to="/incidents" replace /> : children;
}

function App() {
  return (
    <AppDataProvider>
      <Router>
        <Routes>
          <Route path="/" element={<Navigate to={isAuthenticated() ? "/dashboard" : "/login"} replace />} />
          <Route path="/login" element={<RequireGuest><Login /></RequireGuest>} />
          <Route path="/register" element={<RequireGuest><Register /></RequireGuest>} />
          <Route path="/dashboard" element={<Navigate to="/incidents" replace />} />
          <Route path="/incidents" element={<RequireAuth><IncidentsPage /></RequireAuth>} />
          <Route path="/incidents/:id" element={<RequireAuth><IncidentDetailPage /></RequireAuth>} />
          <Route path="/investigations" element={<RequireAuth><InvestigationPage /></RequireAuth>} />
          <Route path="/investigations/:id" element={<RequireAuth><InvestigationPage /></RequireAuth>} />
          <Route path="/integrations" element={<RequireAuth><IntegrationsPage /></RequireAuth>} />
          <Route path="/settings" element={<RequireAuth><Settings /></RequireAuth>} />

          <Route path="*" element={<Navigate to="/login" replace />} />
        </Routes>
      </Router>
    </AppDataProvider>
  );
}

export default App;
