import { useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { errMsg, post } from '../api';
import { Brand, ErrorBox, takeHashToken } from '../App';

export function ForgotPassword() {
  const [email, setEmail] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setError(null);
    try { setMsg((await post<{ message: string }>('/auth/password/forgot', { email })).message); }
    catch (err) { setError(errMsg(err)); }
  };
  return (
    <div className="center"><div className="card auth-card">
      <Brand />
      <h2 style={{ marginTop: 16 }}>Reset password</h2>
      <p className="small muted">Resetting your password does not bypass your authenticator app or passkey.</p>
      <ErrorBox error={error} />
      {msg ? <div className="alert ok">{msg}</div> : (
        <form onSubmit={submit}>
          <label>Work email</label>
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus />
          <button className="primary full">Send reset link</button>
        </form>
      )}
      <p className="small"><Link to="/login">Back to sign in</Link></p>
    </div></div>
  );
}

export function ResetPassword() {
  const token = useRef<string | null | undefined>(undefined);
  if (token.current === undefined) token.current = takeHashToken();
  const [pw, setPw] = useState('');
  const [confirm, setConfirm] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(token.current ? null : 'Missing reset token. Use the link from your email.');
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setError(null);
    if (pw !== confirm) return setError('Passwords do not match.');
    try { setMsg((await post<{ message: string }>('/auth/password/reset', { token: token.current, newPassword: pw })).message); }
    catch (err) { setError(errMsg(err)); }
  };
  return (
    <div className="center"><div className="card auth-card">
      <Brand />
      <h2 style={{ marginTop: 16 }}>Choose a new password</h2>
      <ErrorBox error={error} />
      {msg ? <div className="alert ok">{msg}</div> : token.current && (
        <form onSubmit={submit}>
          <label>New password (min. 12 characters)</label>
          <input type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} minLength={12} required />
          <label>Confirm</label>
          <input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
          <button className="primary full">Update password</button>
        </form>
      )}
      <p className="small"><Link to="/login">Back to sign in</Link></p>
    </div></div>
  );
}
