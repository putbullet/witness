import { Navigate, Route, Routes } from 'react-router';
import ProtectedRoute from './components/ProtectedRoute.jsx';
import AccountPage from './pages/AccountPage.jsx';
import LoginPage from './pages/LoginPage.jsx';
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
      </Route>

      <Route
        path="/espace"
        element={<ProtectedRoute key="user" allowedRole="USER" />}
      >
        <Route index element={<AccountPage />} />
      </Route>

      <Route path="*" element={<Navigate to="/login" replace />} />
    </Routes>
  );
}