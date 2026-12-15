import React from "react";
import {
  BrowserRouter as Router,
  Routes,
  Route,
  Navigate,
} from "react-router-dom";
import { MockStoreProvider } from "./data/MockStoreContext";
import IncidentsPage from "./components/IncidentsPage";
import IncidentDetailPage from "./components/IncidentDetailPage";
import InvestigationPage from "./components/InvestigationPage";
import IntegrationsPage from "./components/IntegrationsPage";
import Settings from "./components/Settings";

function App() {
  return (
    <MockStoreProvider>
      <Router>
        <Routes>
          <Route path="/" element={<Navigate to="/incidents" replace />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/incidents/:id" element={<IncidentDetailPage />} />
          <Route path="/investigations" element={<InvestigationPage />} />
          <Route path="/investigations/:id" element={<InvestigationPage />} />
          <Route path="/integrations" element={<IntegrationsPage />} />
          <Route path="/settings" element={<Settings />} />

          <Route path="*" element={<Navigate to="/incidents" replace />} />
        </Routes>
      </Router>
    </MockStoreProvider>
  );
}

export default App;
