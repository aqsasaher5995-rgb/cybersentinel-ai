import { HashRouter, Route, Routes } from "react-router-dom";
import "./App.css";
import { AuthProvider, RequireAuth } from "./auth";
import Layout from "./components/Layout";
import Landing from "./pages/Landing";
import Login from "./pages/Login";
import Users from "./pages/Users";
import Audit from "./pages/Audit";
import Dashboard from "./pages/Dashboard";
import Events from "./pages/Events";
import EventDetail from "./pages/EventDetail";
import Incidents from "./pages/Incidents";
import Detections from "./pages/Detections";
import Reports from "./pages/Reports";

export default function App() {
  return (
    <AuthProvider>
      <HashRouter>
        <Routes>
          <Route path="/" element={<Landing />} />
          <Route path="/login" element={<Login />} />
          <Route element={<RequireAuth><Layout /></RequireAuth>}>
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/events" element={<Events />} />
            <Route path="/events/:id" element={<EventDetail />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/detections" element={<Detections />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/users" element={<RequireAuth admin><Users /></RequireAuth>} />
            <Route path="/audit" element={<RequireAuth admin><Audit /></RequireAuth>} />
          </Route>
        </Routes>
      </HashRouter>
    </AuthProvider>
  );
}
