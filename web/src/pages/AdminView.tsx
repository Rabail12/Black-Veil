import { useCallback, useEffect, useState } from 'react';
import { del, errMsg, fmt, get, patch, post } from '../api';
import { ErrorBox } from '../App';
import { Badge, Tabs } from './Dashboard';

interface Alert { id: string; employee_code: string | null; type: string; severity: string; details: Record<string, unknown>; created_at: string; acknowledged_at: string | null }
interface UserRow { id: string; employeeCode: string; email: string; role: string; status: string; failedLoginCount: number; lockedUntil: string | null }
interface AuditRow { id: string; occurred_at: string; actor_id: string | null; actor_role: string | null; action: string; target_type: string | null; target_id: string | null; outcome: string; ip: string | null; metadata: unknown }
interface LoginEvent { id: string; employee_code: string | null; stage: string; outcome: string; ip: string; risk_score: number | null; risk_reasons: string[] | null; created_at: string }

export function AdminView() {
  const [tab, setTab] = useState<'alerts' | 'users' | 'audit' | 'logins'>('alerts');
  return (
    <>
      <Tabs tabs={[['alerts', 'Security alerts'], ['users', 'Accounts'], ['audit', 'Audit log'], ['logins', 'Login events']]} value={tab} onChange={setTab} />
      {tab === 'alerts' && <Alerts />}
      {tab === 'users' && <Users />}
      {tab === 'audit' && <Audit />}
      {tab === 'logins' && <Logins />}
    </>
  );
}

function Alerts() {
  const [rows, setRows] = useState<Alert[]>([]);
  const [openOnly, setOpenOnly] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => get<Alert[]>(`/admin/alerts?open=${openOnly}`).then(setRows).catch((e) => setError(errMsg(e))), [openOnly]);
  useEffect(() => { load(); }, [load]);
  const ack = async (id: string) => { try { await post(`/admin/alerts/${id}/ack`); load(); } catch (e) { setError(errMsg(e)); } };
  return (
    <div className="card">
      <div className="row"><h2 className="grow" style={{ margin: 0 }}>Alerts</h2>
        <label className="row small" style={{ margin: 0 }}><input type="checkbox" style={{ width: 'auto' }} checked={openOnly} onChange={(e) => setOpenOnly(e.target.checked)} /> Unacknowledged only</label>
        <button onClick={load}>Refresh</button></div>
      <ErrorBox error={error} />
      <div className="table-wrap"><table>
        <thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Account</th><th>Details</th><th /></tr></thead>
        <tbody>{rows.map((a) => (
          <tr key={a.id}>
            <td className="small">{fmt(a.created_at)}</td><td><Badge v={a.severity} /></td><td className="mono small">{a.type}</td>
            <td className="mono small">{a.employee_code ?? '—'}</td><td className="mono small">{JSON.stringify(a.details)}</td>
            <td>{!a.acknowledged_at && <button onClick={() => ack(a.id)}>Acknowledge</button>}</td>
          </tr>))}
        </tbody>
      </table></div>
      {rows.length === 0 && <div className="empty">No alerts.</div>}
    </div>
  );
}

function Users() {
  const [rows, setRows] = useState<UserRow[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => get<UserRow[]>('/admin/users').then(setRows).catch((e) => setError(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setError(null); setMsg(null);
    try { await fn(); setMsg(ok); load(); } catch (e) { setError(errMsg(e)); }
  };
  const reason = (label: string, min = 3) => {
    const r = window.prompt(`${label}: reason (recorded in the audit log)`);
    return r && r.trim().length >= min ? r.trim() : null;
  };

  return (
    <div className="card">
      <h2>Accounts</h2>
      <p className="small muted">Security can lock accounts, end sessions and reset MFA. Activating or suspending employees is an HR responsibility.</p>
      {msg && <div className="alert ok">{msg}</div>}
      <ErrorBox error={error} />
      <div className="table-wrap"><table>
        <thead><tr><th>Code</th><th>Email</th><th>Role</th><th>Status</th><th>Failures</th><th>Actions</th></tr></thead>
        <tbody>{rows.map((u) => (
          <tr key={u.id}>
            <td className="mono">{u.employeeCode}</td><td className="small">{u.email}</td><td className="mono small">{u.role}</td>
            <td><Badge v={u.status} />{u.lockedUntil && new Date(u.lockedUntil) > new Date() && <> <Badge v="LOCKED" /></>}</td>
            <td>{u.failedLoginCount}</td>
            <td>{u.role === 'OWNER' ? <span className="small muted">System owner (protected)</span> : <div className="row">
              <button onClick={() => { const r = reason('Force logout'); if (r) act(() => del(`/admin/users/${u.id}/sessions`, { reason: r }), 'Sessions revoked.'); }}>Force logout</button>
              {u.lockedUntil && new Date(u.lockedUntil) > new Date()
                ? <button onClick={() => act(() => post(`/admin/users/${u.id}/unlock`), 'Unlocked.')}>Unlock</button>
                : <button className="danger" onClick={() => { const r = reason('Lock for 60 minutes'); if (r) act(() => post(`/admin/users/${u.id}/lock`, { reason: r, minutes: 60 }), 'Locked for 60 minutes.'); }}>Lock</button>}
              <button className="danger" onClick={() => { const r = reason('MFA reset (identity verified out-of-band?)', 10); if (r) act(() => post(`/admin/users/${u.id}/mfa-reset`, { reason: r }), 'MFA reset. Re-enrollment link emailed.'); }}>Reset MFA</button>
              <select style={{ width: 'auto' }} value={u.role} onChange={(e) => { const r = reason(`Change role to ${e.target.value}`); if (r) act(() => patch(`/admin/users/${u.id}/role`, { role: e.target.value, reason: r }), 'Role changed.'); }}>
                <option>EMPLOYEE</option><option>HR</option><option>SECURITY_ADMIN</option>
              </select>
            </div>}</td>
          </tr>))}
        </tbody>
      </table></div>
    </div>
  );
}

function Audit() {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [action, setAction] = useState('');
  const [verify, setVerify] = useState<{ intact: boolean; entriesChecked: number; firstBrokenId: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => get<AuditRow[]>(`/admin/audit-log${action ? `?action=${encodeURIComponent(action)}` : ''}`)
    .then(setRows).catch((e) => setError(errMsg(e))), [action]);
  useEffect(() => { load(); }, [load]);
  return (
    <div className="card">
      <div className="row">
        <h2 className="grow" style={{ margin: 0 }}>Audit log</h2>
        <input style={{ width: 220 }} placeholder="Filter action e.g. LOGIN_SUCCESS" value={action} onChange={(e) => setAction(e.target.value.toUpperCase().replace(/[^A-Z_]/g, ''))} />
        <button onClick={() => get<typeof verify>('/admin/audit-log/verify').then(setVerify).catch((e) => setError(errMsg(e)))}>Verify integrity</button>
      </div>
      {verify && <div className={`alert ${verify.intact ? 'ok' : 'error'}`}>
        {verify.intact ? `Hash chain intact: ${verify.entriesChecked} entries verified.` : `TAMPERING DETECTED at entry #${verify.firstBrokenId}.`}
      </div>}
      <ErrorBox error={error} />
      <div className="table-wrap"><table>
        <thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Target</th><th>IP</th><th>Metadata</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.id}>
            <td className="mono small">{r.id}</td><td className="small">{fmt(r.occurred_at)}</td>
            <td className="mono small">{r.actor_role ?? 'SYSTEM'}<br /><span className="muted">{r.actor_id?.slice(0, 8)}</span></td>
            <td className="mono small">{r.action}</td><td><Badge v={r.outcome} /></td>
            <td className="mono small">{r.target_type ?? ''}<br /><span className="muted">{r.target_id?.slice(0, 8)}</span></td>
            <td className="mono small">{r.ip}</td><td className="mono small">{r.metadata ? JSON.stringify(r.metadata) : ''}</td>
          </tr>))}
        </tbody>
      </table></div>
    </div>
  );
}

function Logins() {
  const [rows, setRows] = useState<LoginEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { get<LoginEvent[]>('/admin/login-events').then(setRows).catch((e) => setError(errMsg(e))); }, []);
  return (
    <div className="card">
      <h2>Login events</h2>
      <ErrorBox error={error} />
      <div className="table-wrap"><table>
        <thead><tr><th>Time</th><th>Account</th><th>Stage</th><th>Outcome</th><th>IP</th><th>Risk</th></tr></thead>
        <tbody>{rows.map((e) => (
          <tr key={e.id}>
            <td className="small">{fmt(e.created_at)}</td><td className="mono small">{e.employee_code ?? '(unknown)'}</td>
            <td className="mono small">{e.stage}</td><td><Badge v={e.outcome.startsWith('SUCCESS') ? 'SUCCESS' : e.outcome} /></td>
            <td className="mono small">{e.ip}</td>
            <td className="small">{e.risk_score ?? ''} {e.risk_reasons?.join(', ')}</td>
          </tr>))}
        </tbody>
      </table></div>
    </div>
  );
}
