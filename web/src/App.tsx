import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import { get, post, setCsrf, setUnauthorizedHandler, type SessionUser } from './api';
import { Login } from './pages/Login';
import { Enroll } from './pages/Enroll';
import { ForgotPassword, ResetPassword } from './pages/PasswordRecovery';
import { Dashboard } from './pages/Dashboard';

interface AuthState { user: SessionUser | null; signIn: (u: SessionUser, csrf: string) => void; signOut: () => Promise<void> }
const AuthCtx = createContext<AuthState>(null!);
export const useAuth = () => useContext(AuthCtx);

export function App() {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  const clear = useCallback(() => { setCsrf(null); setUser(null); }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => { clear(); navigate('/login', { replace: true }); });
    get<{ user: SessionUser; csrfToken: string }>('/auth/session')
      .then((s) => { setCsrf(s.csrfToken); setUser(s.user); })
      .catch(() => clear())
      .finally(() => setLoading(false));
  }, [clear, navigate]);

  const signIn = (u: SessionUser, csrf: string) => { setCsrf(csrf); setUser(u); navigate('/', { replace: true }); };
  const signOut = async () => { try { await post('/auth/logout'); } finally { clear(); navigate('/login', { replace: true }); } };

  if (loading) return <div className="center muted">Establishing secure channel…</div>;

  return (
    <AuthCtx.Provider value={{ user, signIn, signOut }}>
      <Routes>
        <Route path="/login" element={user ? <Navigate to="/" replace /> : <Login />} />
        <Route path="/enroll" element={<Enroll />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />
        <Route path="/reset-password" element={<ResetPassword />} />
        <Route path="/*" element={user ? <Dashboard /> : <Navigate to="/login" replace />} />
      </Routes>
    </AuthCtx.Provider>
  );
}

export function Brand() {
  return <div className="brand">BLACK VEIL<small>CLASSIFIED MISSION SYSTEM</small></div>;
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="alert error" role="alert">{error}</div> : null;
}

/** Read a token from the URL fragment (never sent to servers or Referer headers) and strip it. */
export function takeHashToken(): string | null {
  const m = window.location.hash.match(/token=([A-Za-z0-9_-]+)/);
  if (m) history.replaceState(null, '', window.location.pathname);
  return m?.[1] ?? null;
}
