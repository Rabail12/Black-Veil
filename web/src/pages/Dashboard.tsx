import { useState } from 'react';
import { useAuth } from '../App';
import { EmployeeView } from './EmployeeView';
import { HrView } from './HrView';
import { AdminView } from './AdminView';
import { AccountView } from './AccountView';
import { OwnerHome } from './OwnerView';

const ROLE_LABEL = { EMPLOYEE: 'Field Operative', HR: 'HR Personnel', SECURITY_ADMIN: 'Security Administrator', OWNER: 'System Owner' } as const;

export function Dashboard() {
  const { user, signOut } = useAuth();
  const [view, setView] = useState<'main' | 'account'>('main');
  if (!user) return null;
  return (
    <div className="layout">
      <header className="topbar">
        <div className="brand">BLACK VEIL<small>{ROLE_LABEL[user.role]}</small></div>
        <div className="row">
          <span className="mono small muted">{user.employeeCode}</span>
          <button onClick={() => setView(view === 'main' ? 'account' : 'main')}>{view === 'main' ? 'Account & security' : 'Back'}</button>
          <button onClick={signOut}>Sign out</button>
        </div>
      </header>
      <main className="main">
        {view === 'account' ? <AccountView /> :
          user.role === 'EMPLOYEE' ? <EmployeeView /> :
          user.role === 'HR' ? <HrView /> :
          user.role === 'OWNER' ? <OwnerHome /> : <AdminView />}
      </main>
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: [T, string][]; value: T; onChange: (t: T) => void }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(([k, label]) => (
        <button key={k} role="tab" aria-selected={value === k} className={value === k ? 'active' : ''} onClick={() => onChange(k)}>{label}</button>
      ))}
    </div>
  );
}

export const Badge = ({ v }: { v: string | null | undefined }) => (v ? <span className={`badge ${v}`}>{v.replaceAll('_', ' ')}</span> : null);
