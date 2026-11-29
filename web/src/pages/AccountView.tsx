import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { ApiError, del, errMsg, fmt, get, post } from '../api';
import { ErrorBox } from '../App';
import { Badge } from './Dashboard';

interface Me { employeeCode: string; email: string; fullName: string; role: string; status: string; passwordChangedAt: string | null; recoveryCodesRemaining: number }
interface Passkey { id: string; nickname: string | null; createdAt: string; lastUsedAt: string | null; synced: boolean }
interface Sess { id: string; ip: string; userAgent: string | null; createdAt: string; lastSeenAt: string; current: boolean }

/** Sensitive actions require a fresh passkey check (step-up); this runs it, then retries the action once. */
async function withReauth<T>(fn: () => Promise<T>): Promise<T> {
  try { return await fn(); } catch (e) {
    if (!(e instanceof ApiError && e.status === 403 && /passkey/i.test(e.message))) throw e;
    const { options } = await post<{ options: any }>('/me/reauth/options');
    const response = await startAuthentication({ optionsJSON: options });
    await post('/me/reauth/verify', { response });
    return fn();
  }
}

export function AccountView() {
  const [me, setMe] = useState<Me | null>(null);
  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [sessions, setSessions] = useState<Sess[]>([]);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pw, setPw] = useState({ currentPassword: '', newPassword: '', confirm: '' });

  const load = useCallback(async () => {
    try {
      setMe(await get<Me>('/me'));
      setPasskeys(await get<Passkey[]>('/me/passkeys'));
      setSessions(await get<Sess[]>('/me/sessions'));
    } catch (e) { setError(errMsg(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setError(null); setMsg(null);
    try { await fn(); setMsg(ok); await load(); }
    catch (e) { setError(e instanceof Error && e.name === 'NotAllowedError' ? 'Passkey prompt cancelled.' : errMsg(e)); }
  };

  const changePassword = (e: FormEvent) => { e.preventDefault();
    if (pw.newPassword !== pw.confirm) return setError('New passwords do not match.');
    act(() => withReauth(() => post('/me/password', { currentPassword: pw.currentPassword, newPassword: pw.newPassword }))
      .then(() => setPw({ currentPassword: '', newPassword: '', confirm: '' })), 'Password changed. Other sessions were signed out.');
  };
  const addPasskey = () => {
    const nickname = window.prompt('Name this passkey (e.g. "Work laptop")');
    if (!nickname) return;
    act(() => withReauth(async () => {
      const { options } = await post<{ options: any }>('/me/passkeys/options');
      const response = await startRegistration({ optionsJSON: options });
      await post('/me/passkeys/verify', { response, nickname });
    }), 'Passkey added.');
  };

  return (
    <div className="stack">
      {msg && <div className="alert ok">{msg}</div>}
      <ErrorBox error={error} />
      {me && <div className="card">
        <h2>{me.fullName}</h2>
        <p className="small"><span className="mono">{me.employeeCode}</span> · {me.email} · <Badge v={me.role} /> <Badge v={me.status} /></p>
        <p className="small muted">Password last changed {fmt(me.passwordChangedAt)} · {me.recoveryCodesRemaining} recovery codes remaining</p>
      </div>}

      <div className="grid2">
        <form className="card" onSubmit={changePassword}>
          <h2>Change password</h2>
          <p className="small muted">You'll be asked to confirm with your passkey.</p>
          <label>Current password</label><input type="password" autoComplete="current-password" value={pw.currentPassword} onChange={(e) => setPw({ ...pw, currentPassword: e.target.value })} required />
          <label>New password</label><input type="password" autoComplete="new-password" minLength={12} value={pw.newPassword} onChange={(e) => setPw({ ...pw, newPassword: e.target.value })} required />
          <label>Confirm new password</label><input type="password" autoComplete="new-password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} required />
          <button className="primary full">Change password</button>
        </form>

        <div className="card">
          <div className="row"><h2 className="grow" style={{ margin: 0 }}>Passkeys</h2><button onClick={addPasskey}>Add passkey</button></div>
          <table><tbody>{passkeys.map((p) => (
            <tr key={p.id}><td>{p.nickname}{p.synced && <span className="small muted"> · synced</span>}<div className="small muted">Added {fmt(p.createdAt)} · last used {fmt(p.lastUsedAt)}</div></td>
              <td>{passkeys.length > 1 && <button className="danger" onClick={() => act(() => withReauth(() => del(`/me/passkeys/${p.id}`)), 'Passkey removed.')}>Remove</button>}</td></tr>))}
          </tbody></table>
          <h3 style={{ marginTop: 20 }}>Recovery codes</h3>
          <button onClick={() => act(() => withReauth(async () => setCodes((await post<{ recoveryCodes: string[] }>('/me/recovery-codes')).recoveryCodes)), 'New recovery codes generated. Old codes no longer work.')}>Generate new codes</button>
          {codes && <div className="codes" style={{ marginTop: 12 }}>{codes.map((c) => <span key={c}>{c}</span>)}</div>}
        </div>
      </div>

      <div className="card">
        <h2>Active sessions</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>Device</th><th>IP</th><th>Signed in</th><th>Last active</th><th /></tr></thead>
          <tbody>{sessions.map((s) => (
            <tr key={s.id}><td className="small">{s.userAgent?.slice(0, 80)}{s.current && <> <Badge v="ACTIVE" /> <span className="small muted">this device</span></>}</td>
              <td className="mono small">{s.ip}</td><td className="small">{fmt(s.createdAt)}</td><td className="small">{fmt(s.lastSeenAt)}</td>
              <td>{!s.current && <button className="danger" onClick={() => act(() => del(`/me/sessions/${s.id}`), 'Session revoked.')}>Revoke</button>}</td></tr>))}
          </tbody>
        </table></div>
      </div>
    </div>
  );
}
