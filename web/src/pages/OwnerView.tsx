import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { errMsg, fmt, get, post } from '../api';
import { ErrorBox, useAuth } from '../App';
import { Badge, Tabs } from './Dashboard';
import { HrView } from './HrView';
import { AdminView } from './AdminView';

interface Staff { id: string; employeeCode: string; email: string; fullName: string; role: string; status: string; createdAt: string; statusReason: string | null }
interface Person { id: string; employeeCode: string; email: string; role: string; status: string }

/** The owner holds every power: staff management + the full HR console + the full Security console. */
export function OwnerHome() {
  const [tab, setTab] = useState<'staff' | 'hr' | 'security'>('staff');
  return (
    <>
      <Tabs tabs={[['staff', 'Staff & ownership'], ['hr', 'Employees & missions'], ['security', 'Security']]} value={tab} onChange={setTab} />
      {tab === 'staff' && <StaffPanel />}
      {tab === 'hr' && <HrView />}
      {tab === 'security' && <AdminView />}
    </>
  );
}

function StaffPanel() {
  const { signOut, user } = useAuth();
  const [staff, setStaff] = useState<Staff[]>([]);
  const [people, setPeople] = useState<Person[]>([]);
  const [f, setF] = useState({ fullName: '', email: '', role: 'HR' });
  const [transfer, setTransfer] = useState({ targetUserId: '', myNewRole: 'HR', reason: '' });
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setStaff(await get<Staff[]>('/owner/staff'));
      setPeople(await get<Person[]>('/admin/users?status=ACTIVE'));
    } catch (e) { setError(errMsg(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setError(null); setMsg(null);
    try { await fn(); setMsg(ok); await load(); } catch (e) { setError(errMsg(e)); }
  };
  const invite = (e: FormEvent) => { e.preventDefault();
    act(async () => { await post('/owner/staff', f); setF({ ...f, fullName: '', email: '' }); }, `Invitation emailed to ${f.email}.`);
  };
  const suspend = (s: Staff) => {
    const reason = window.prompt(`Suspend ${s.employeeCode}: reason (recorded in the audit log)`);
    if (reason && reason.trim().length >= 3) act(() => post(`/owner/staff/${s.id}/suspend`, { reason: reason.trim() }), `${s.employeeCode} suspended.`);
  };
  const doTransfer = async (e: FormEvent) => {
    e.preventDefault();
    const target = people.find((p) => p.id === transfer.targetUserId);
    if (!target || !window.confirm(`Make ${target.employeeCode} (${target.email}) the owner? You will become ${transfer.myNewRole} and be signed out.`)) return;
    setError(null);
    try { await post('/owner/transfer', transfer); await signOut(); } catch (err) { setError(errMsg(err)); }
  };

  return (
    <div className="stack">
      {msg && <div className="alert ok">{msg}</div>}
      <ErrorBox error={error} />

      <div className="card">
        <h2>Invite staff</h2>
        <form className="row" onSubmit={invite}>
          <input className="grow" style={{ width: 'auto' }} placeholder="Full name" value={f.fullName} onChange={(e) => setF({ ...f, fullName: e.target.value })} required minLength={2} />
          <input className="grow" style={{ width: 'auto' }} type="email" placeholder="Email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required />
          <select style={{ width: 'auto' }} value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
            <option value="HR">HR Personnel</option>
            <option value="SECURITY_ADMIN">Security Administrator</option>
          </select>
          <button className="primary">Send invitation</button>
        </form>
        <p className="small muted">They receive an email with a setup link. After they enroll, approve them here. To invite employees, use the Employees &amp; missions tab.</p>
      </div>

      <div className="card">
        <h2>Staff</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>Code</th><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>{staff.map((s) => (
            <tr key={s.id}>
              <td className="mono">{s.employeeCode}</td><td>{s.fullName}{s.id === user?.id && <span className="small muted"> (you)</span>}</td>
              <td className="small">{s.email}</td><td><Badge v={s.role} /></td>
              <td><Badge v={s.status} /><div className="small muted">since {fmt(s.createdAt)}</div></td>
              <td>{s.role !== 'OWNER' && <div className="row">
                {s.status === 'PENDING_APPROVAL' && <button className="primary" onClick={() => act(() => post(`/owner/staff/${s.id}/approve`), `${s.employeeCode} approved.`)}>Approve</button>}
                {s.status === 'INVITED' && <button onClick={() => act(() => post(`/owner/staff/${s.id}/reinvite`), 'New invitation emailed.')}>Resend invite</button>}
                {(s.status === 'ACTIVE' || s.status === 'PENDING_APPROVAL') && <button className="danger" onClick={() => suspend(s)}>Suspend</button>}
                {s.status === 'SUSPENDED' && <button onClick={() => act(() => post(`/owner/staff/${s.id}/reactivate`), `${s.employeeCode} reactivated.`)}>Reactivate</button>}
              </div>}</td>
            </tr>))}
          </tbody>
        </table></div>
      </div>

      <form className="card" onSubmit={doTransfer}>
        <h2>Transfer ownership</h2>
        <p className="small muted">Hands every owner power to another active user. There is only ever one owner. Both of you will be signed out.</p>
        <label>New owner</label>
        <select value={transfer.targetUserId} onChange={(e) => setTransfer({ ...transfer, targetUserId: e.target.value })} required>
          <option value="">Select an active user…</option>
          {people.filter((p) => p.id !== user?.id).map((p) => <option key={p.id} value={p.id}>{p.employeeCode} · {p.email} ({p.role})</option>)}
        </select>
        <label>Your role afterwards</label>
        <select value={transfer.myNewRole} onChange={(e) => setTransfer({ ...transfer, myNewRole: e.target.value })}>
          <option value="HR">HR Personnel</option><option value="SECURITY_ADMIN">Security Administrator</option><option value="EMPLOYEE">Employee</option>
        </select>
        <label>Reason</label>
        <input value={transfer.reason} onChange={(e) => setTransfer({ ...transfer, reason: e.target.value })} minLength={3} required />
        <button className="danger full">Transfer ownership</button>
      </form>
    </div>
  );
}
