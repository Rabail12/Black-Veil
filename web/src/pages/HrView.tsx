import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { del, errMsg, fmt, get, post } from '../api';
import { ErrorBox } from '../App';
import { Badge, Tabs } from './Dashboard';

interface Employee { id: string; employeeCode: string; email: string; fullName: string; status: string; createdAt: string; statusReason: string | null }
interface MissionRow { id: string; codename: string; classification: string; status: string; dueAt: string | null; assigneeCode: string }
interface Entry { id: string; startsAt: string; endsAt: string; title: string; location: string | null; missionId: string | null }

const toIso = (local: string) => (local ? new Date(local).toISOString() : undefined);

export function HrView() {
  const [tab, setTab] = useState<'employees' | 'missions' | 'schedule'>('employees');
  const [employees, setEmployees] = useState<Employee[]>([]);
  const loadEmployees = useCallback(() => get<Employee[]>('/hr/employees').then(setEmployees), []);
  useEffect(() => { loadEmployees(); }, [loadEmployees]);
  return (
    <>
      <Tabs tabs={[['employees', 'Employees'], ['missions', 'Missions'], ['schedule', 'Schedules']]} value={tab} onChange={setTab} />
      {tab === 'employees' && <Employees list={employees} reload={loadEmployees} />}
      {tab === 'missions' && <Missions employees={employees} />}
      {tab === 'schedule' && <Schedules employees={employees} />}
    </>
  );
}

function Employees({ list, reload }: { list: Employee[]; reload: () => Promise<unknown> }) {
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setError(null); setMsg(null);
    try { await fn(); setMsg(ok); await reload(); } catch (e) { setError(errMsg(e)); }
  };
  const create = (e: FormEvent) => { e.preventDefault(); act(async () => {
    const r = await post<{ employeeCode: string }>('/hr/employees', { email, fullName });
    setEmail(''); setFullName('');
    setMsg(`Invitation sent. Employee code ${r.employeeCode}.`);
  }, 'Invitation sent.'); };
  const withReason = (label: string, fn: (reason: string) => Promise<unknown>, ok: string) => {
    const reason = window.prompt(`${label}: enter a reason (recorded in the audit log)`);
    if (reason && reason.trim().length >= 3) act(() => fn(reason.trim()), ok);
  };

  return (
    <div className="stack">
      <div className="card">
        <h2>Invite employee</h2>
        <form className="row" onSubmit={create}>
          <input className="grow" style={{ width: 'auto' }} placeholder="Full name" value={fullName} onChange={(e) => setFullName(e.target.value)} required minLength={2} />
          <input className="grow" style={{ width: 'auto' }} type="email" placeholder="Work email" value={email} onChange={(e) => setEmail(e.target.value)} required />
          <button className="primary">Send invitation</button>
        </form>
        <p className="small muted">The employee enrolls their own password, authenticator and passkey. You approve them afterwards. You never handle their credentials.</p>
      </div>
      <div className="card">
        <h2>Employees</h2>
        {msg && <div className="alert ok">{msg}</div>}
        <ErrorBox error={error} />
        <div className="table-wrap"><table>
          <thead><tr><th>Code</th><th>Name</th><th>Email</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>{list.map((u) => (
            <tr key={u.id}>
              <td className="mono">{u.employeeCode}</td><td>{u.fullName}</td><td className="small">{u.email}</td>
              <td><Badge v={u.status} />{u.statusReason && <div className="small muted">{u.statusReason}</div>}</td>
              <td><div className="row">
                {u.status === 'PENDING_APPROVAL' && <button className="primary" onClick={() => act(() => post(`/hr/employees/${u.id}/approve`), `${u.employeeCode} activated.`)}>Approve</button>}
                {u.status === 'INVITED' && <button onClick={() => act(() => post(`/hr/employees/${u.id}/reinvite`), 'New invitation sent.')}>Re-invite</button>}
                {(u.status === 'ACTIVE' || u.status === 'PENDING_APPROVAL') && <button className="danger" onClick={() => withReason('Suspend', (reason) => post(`/hr/employees/${u.id}/suspend`, { reason }), `${u.employeeCode} suspended. Sessions revoked.`)}>Suspend</button>}
                {u.status === 'SUSPENDED' && <button onClick={() => act(() => post(`/hr/employees/${u.id}/reactivate`), `${u.employeeCode} reactivated.`)}>Reactivate</button>}
                {u.status !== 'DEACTIVATED' && <button className="danger" onClick={() => withReason('Deactivate permanently', (reason) => post(`/hr/employees/${u.id}/deactivate`, { reason }), `${u.employeeCode} deactivated.`)}>Deactivate</button>}
              </div></td>
            </tr>))}
          </tbody>
        </table></div>
        {list.length === 0 && <div className="empty">No employees yet.</div>}
      </div>
    </div>
  );
}

function Missions({ employees }: { employees: Employee[] }) {
  const [rows, setRows] = useState<MissionRow[]>([]);
  const [f, setF] = useState({ assigneeId: '', codename: '', briefing: '', classification: 'CONFIDENTIAL', startsAt: '', dueAt: '' });
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const load = useCallback(() => get<MissionRow[]>('/hr/missions').then(setRows).catch((e) => setError(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);
  const assignable = employees.filter((e) => e.status !== 'DEACTIVATED' && e.status !== 'INVITED');

  const create = async (e: FormEvent) => {
    e.preventDefault(); setError(null); setMsg(null);
    try {
      await post('/hr/missions', { ...f, startsAt: toIso(f.startsAt), dueAt: toIso(f.dueAt) });
      setF({ ...f, codename: '', briefing: '', startsAt: '', dueAt: '' }); setMsg('Mission assigned.'); load();
    } catch (err) { setError(errMsg(err)); }
  };
  const cancel = async (id: string) => {
    if (!window.confirm('Cancel this mission?')) return;
    try { await del(`/hr/missions/${id}`); load(); } catch (err) { setError(errMsg(err)); }
  };

  return (
    <div className="grid2">
      <form className="card" onSubmit={create}>
        <h2>New mission</h2>
        <label>Assign to</label>
        <select value={f.assigneeId} onChange={(e) => setF({ ...f, assigneeId: e.target.value })} required>
          <option value="">Select employee…</option>
          {assignable.map((u) => <option key={u.id} value={u.id}>{u.employeeCode} · {u.fullName}</option>)}
        </select>
        <label>Codename</label>
        <input value={f.codename} onChange={(e) => setF({ ...f, codename: e.target.value.toUpperCase() })} maxLength={80} required />
        <label>Classification</label>
        <select value={f.classification} onChange={(e) => setF({ ...f, classification: e.target.value })}>
          <option>CONFIDENTIAL</option><option>SECRET</option><option>TOP_SECRET</option>
        </select>
        <label>Briefing (stored encrypted)</label>
        <textarea value={f.briefing} onChange={(e) => setF({ ...f, briefing: e.target.value })} maxLength={20000} required />
        <div className="row">
          <div className="grow"><label>Starts</label><input type="datetime-local" value={f.startsAt} onChange={(e) => setF({ ...f, startsAt: e.target.value })} /></div>
          <div className="grow"><label>Due</label><input type="datetime-local" value={f.dueAt} onChange={(e) => setF({ ...f, dueAt: e.target.value })} /></div>
        </div>
        {msg && <div className="alert ok">{msg}</div>}
        <ErrorBox error={error} />
        <button className="primary full">Assign mission</button>
      </form>
      <div className="card">
        <h2>All missions</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>Codename</th><th>Agent</th><th>Level</th><th>Status</th><th>Due</th><th /></tr></thead>
          <tbody>{rows.map((m) => (
            <tr key={m.id}>
              <td className="mono">{m.codename}</td><td className="mono small">{m.assigneeCode}</td>
              <td><Badge v={m.classification} /></td><td><Badge v={m.status} /></td><td className="small">{fmt(m.dueAt)}</td>
              <td>{m.status !== 'CANCELLED' && m.status !== 'COMPLETED' && <button className="danger" onClick={() => cancel(m.id)}>Cancel</button>}</td>
            </tr>))}
          </tbody>
        </table></div>
        {rows.length === 0 && <div className="empty">No missions.</div>}
      </div>
    </div>
  );
}

function Schedules({ employees }: { employees: Employee[] }) {
  const [employeeId, setEmployeeId] = useState('');
  const [entries, setEntries] = useState<Entry[]>([]);
  const [missions, setMissions] = useState<MissionRow[]>([]);
  const [f, setF] = useState({ title: '', location: '', notes: '', startsAt: '', endsAt: '', missionId: '' });
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!employeeId) return setEntries([]);
    try {
      setEntries(await get<Entry[]>(`/hr/schedule?employeeId=${employeeId}`));
      setMissions(await get<MissionRow[]>(`/hr/missions?assigneeId=${employeeId}`));
    } catch (e) { setError(errMsg(e)); }
  }, [employeeId]);
  useEffect(() => { load(); }, [load]);

  const create = async (e: FormEvent) => {
    e.preventDefault(); setError(null);
    try {
      await post('/hr/schedule', {
        employeeId, title: f.title, location: f.location || undefined, notes: f.notes || undefined,
        startsAt: toIso(f.startsAt), endsAt: toIso(f.endsAt), missionId: f.missionId || null,
      });
      setF({ title: '', location: '', notes: '', startsAt: '', endsAt: '', missionId: '' }); load();
    } catch (err) { setError(errMsg(err)); }
  };
  const remove = async (id: string) => { try { await del(`/hr/schedule/${id}`); load(); } catch (e) { setError(errMsg(e)); } };

  return (
    <div className="stack">
      <div className="card">
        <label>Employee</label>
        <select value={employeeId} onChange={(e) => setEmployeeId(e.target.value)}>
          <option value="">Select employee…</option>
          {employees.filter((u) => u.status !== 'DEACTIVATED').map((u) => <option key={u.id} value={u.id}>{u.employeeCode} · {u.fullName}</option>)}
        </select>
      </div>
      {employeeId && <div className="grid2">
        <form className="card" onSubmit={create}>
          <h2>Add schedule entry</h2>
          <label>Title</label><input value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} required maxLength={200} />
          <label>Location</label><input value={f.location} onChange={(e) => setF({ ...f, location: e.target.value })} maxLength={200} />
          <div className="row">
            <div className="grow"><label>Starts</label><input type="datetime-local" value={f.startsAt} onChange={(e) => setF({ ...f, startsAt: e.target.value })} required /></div>
            <div className="grow"><label>Ends</label><input type="datetime-local" value={f.endsAt} onChange={(e) => setF({ ...f, endsAt: e.target.value })} required /></div>
          </div>
          <label>Linked mission (optional)</label>
          <select value={f.missionId} onChange={(e) => setF({ ...f, missionId: e.target.value })}>
            <option value="">None</option>
            {missions.filter((m) => m.status !== 'CANCELLED').map((m) => <option key={m.id} value={m.id}>{m.codename}</option>)}
          </select>
          <label>Notes</label><textarea value={f.notes} onChange={(e) => setF({ ...f, notes: e.target.value })} maxLength={2000} />
          <ErrorBox error={error} />
          <button className="primary full">Add entry</button>
        </form>
        <div className="card">
          <h2>Upcoming</h2>
          <div className="table-wrap"><table>
            <thead><tr><th>When</th><th>Title</th><th>Where</th><th /></tr></thead>
            <tbody>{entries.map((s) => (
              <tr key={s.id}><td className="small">{fmt(s.startsAt)}</td><td>{s.title}</td><td>{s.location ?? '—'}</td>
                <td><button className="danger" onClick={() => remove(s.id)}>Delete</button></td></tr>))}
            </tbody>
          </table></div>
          {entries.length === 0 && <div className="empty">No entries.</div>}
        </div>
      </div>}
    </div>
  );
}
