import { Navigate, Route, Routes } from 'react-router';
import ProtectedRoute from './components/ProtectedRoute.jsx';
import AccountPage from './pages/AccountPage.jsx';
import AnalysisHistoryPage from './pages/AnalysisHistoryPage.jsx';
import AnalysisResultsPage from './pages/AnalysisResultsPage.jsx';
import LoginPage from './pages/LoginPage.jsx';
import AdminAuditPage from './pages/AdminAuditPage.jsx';
import AdminModelEvaluationPage from './pages/AdminModelEvaluationPage.jsx';
import AdminUsersPage from './pages/AdminUsersPage.jsx';
import CapturesPage from './pages/CapturesPage.jsx';
import ProfilePage from './pages/ProfilePage.jsx';
import AdminServicesPage from './pages/AdminServicesPage.jsx';
import AdminModelInfoPage from './pages/AdminModelInfoPage.jsx';
import './App.css';

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/login" replace />} />

      <Route path="/login" element={<LoginPage />} />

      <Route
        path="/admin"
        element={<ProtectedRoute key="admin" allowedRole="ADMIN" />}
      >
        <Route index element={<AccountPage />} />
        <Route path="audit" element={<AdminAuditPage />} />
        <Route path="users" element={<AdminUsersPage />} />
        <Route path="profile" element={<ProfilePage />} />
        <Route path="services" element={<AdminServicesPage />} />
        <Route path="evaluations" element={<AdminModelEvaluationPage />} />
        <Route path="models" element={<AdminModelInfoPage />} />
        <Route path="analyses" element={<AnalysisHistoryPage admin />} />
      </Route>

      <Route
        path="/espace"
        element={<ProtectedRoute key="user" allowedRole="USER" />}
      >
        <Route index element={<AccountPage />} />
        <Route path="captures" element={<CapturesPage />} />
        <Route path="profile" element={<ProfilePage />} />
        <Route path="analyses" element={<AnalysisHistoryPage />} />
        <Route path="analyses/:analysisId/results" element={<AnalysisResultsPage />} />
        <Route path="captures/:captureId/latest-results" element={<AnalysisResultsPage />} />
      </Route>

      <Route path="*" element={<Navigate to="/login" replace />} />
    </Routes>
  );
}
