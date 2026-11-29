import { useCallback, useEffect, useState } from 'react';
import { errMsg, fmt, get, patch } from '../api';
import { ErrorBox } from '../App';
import { Badge, Tabs } from './Dashboard';

interface MissionSummary { id: string; codename: string; classification: string; status: string; startsAt: string | null; dueAt: string | null }
interface Mission extends MissionSummary { briefing: string }
interface Entry { id: string; startsAt: string; endsAt: string; title: string; location: string | null; notes: string | null; missionCodename: string | null }

const NEXT: Record<string, [string, string]> = {
  ASSIGNED: ['ACKNOWLEDGED', 'Acknowledge'],
  ACKNOWLEDGED: ['IN_PROGRESS', 'Start mission'],
  IN_PROGRESS: ['COMPLETED', 'Mark complete'],
};

export function EmployeeView() {
  const [tab, setTab] = useState<'missions' | 'schedule'>('missions');
  return (
    <>
      <Tabs tabs={[['missions', 'My missions'], ['schedule', 'My schedule']]} value={tab} onChange={setTab} />
      {tab === 'missions' ? <Missions /> : <Schedule />}
    </>
  );
}

function Missions() {
  const [list, setList] = useState<MissionSummary[]>([]);
  const [sel, setSel] = useState<Mission | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => get<MissionSummary[]>('/me/missions').then(setList).catch((e) => setError(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);

  const open = (id: string) => get<Mission>(`/me/missions/${id}`).then(setSel).catch((e) => setError(errMsg(e)));
  const advance = async (m: Mission) => {
    const next = NEXT[m.status];
    if (!next) return;
    try { await patch(`/me/missions/${m.id}/status`, { status: next[0] }); await load(); await open(m.id); }
    catch (e) { setError(errMsg(e)); }
  };

  return (
    <div className="grid2">
      <div className="card">
        <h2>Assigned missions</h2>
        <ErrorBox error={error} />
        {list.length === 0 ? <div className="empty">No missions assigned.</div> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Codename</th><th>Level</th><th>Status</th><th>Due</th></tr></thead>
            <tbody>{list.map((m) => (
              <tr key={m.id} className={`clickable ${sel?.id === m.id ? 'selected' : ''}`} onClick={() => open(m.id)}>
                <td className="mono">{m.codename}</td><td><Badge v={m.classification} /></td><td><Badge v={m.status} /></td><td className="small">{fmt(m.dueAt)}</td>
              </tr>))}
            </tbody>
          </table></div>
        )}
      </div>
      <div className="card">
        {!sel ? <div className="empty">Select a mission to view its briefing.</div> : (
          <div className="stack">
            <div className="row"><h2 className="grow mono" style={{ margin: 0 }}>{sel.codename}</h2><Badge v={sel.classification} /><Badge v={sel.status} /></div>
            <p className="small muted">Starts {fmt(sel.startsAt)} · Due {fmt(sel.dueAt)}</p>
            <div className="briefing">{sel.briefing}</div>
            {NEXT[sel.status] && <button className="primary" onClick={() => advance(sel)}>{NEXT[sel.status]![1]}</button>}
          </div>
        )}
      </div>
    </div>
  );
}

function Schedule() {
  const [entries, setEntries] = useState<Entry[]>([]);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { get<Entry[]>('/me/schedule').then(setEntries).catch((e) => setError(errMsg(e))); }, []);
  return (
    <div className="card">
      <h2>Next 7 days</h2>
      <ErrorBox error={error} />
      {entries.length === 0 ? <div className="empty">Nothing scheduled.</div> : (
        <div className="table-wrap"><table>
          <thead><tr><th>When</th><th>What</th><th>Where</th><th>Mission</th></tr></thead>
          <tbody>{entries.map((e) => (
            <tr key={e.id}>
              <td className="small">{fmt(e.startsAt)}<br /><span className="muted">→ {fmt(e.endsAt)}</span></td>
              <td>{e.title}{e.notes && <div className="small muted">{e.notes}</div>}</td>
              <td>{e.location ?? '—'}</td>
              <td className="mono small">{e.missionCodename ?? '—'}</td>
            </tr>))}
          </tbody>
        </table></div>
      )}
    </div>
  );
}
