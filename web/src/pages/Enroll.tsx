import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { startRegistration } from '@simplewebauthn/browser';
import { errMsg, post } from '../api';
import { Brand, ErrorBox, takeHashToken } from '../App';

type Step = 'STARTING' | 'PASSWORD' | 'TOTP' | 'PASSKEY' | 'FINISH' | 'CODES' | 'FAILED';

export function Enroll() {
  const [step, setStep] = useState<Step>('STARTING');
  const [who, setWho] = useState<{ employeeCode: string; email: string; purpose: string } | null>(null);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [totp, setTotp] = useState<{ qrDataUrl: string; manualKey: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[]>([]);
  const [doneMsg, setDoneMsg] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const started = useRef(false);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setError(null);
    try { await fn(); } catch (e) {
      setError(e instanceof Error && e.name === 'NotAllowedError' ? 'Passkey prompt was cancelled or timed out.' : errMsg(e));
    } finally { setBusy(false); }
  };

  useEffect(() => {
    if (started.current) return; // the link is single-use: never call /start twice
    started.current = true;
    const token = takeHashToken();
    if (!token) { setStep('FAILED'); setError('Missing enrollment token. Use the link from your invitation email.'); return; }
    post<{ purpose: string; needsPassword: boolean; employeeCode: string; email: string }>('/enrollment/start', { token })
      .then((r) => { setWho(r); setStep(r.needsPassword ? 'PASSWORD' : 'TOTP'); })
      .catch((e) => { setError(errMsg(e)); setStep('FAILED'); });
  }, []);

  const totpRequested = useRef(false);
  useEffect(() => {
    if (step !== 'TOTP' || totpRequested.current) return; // one secret per enrollment screen
    totpRequested.current = true;
    run(async () => setTotp(await post('/enrollment/totp/setup')));
  }, [step]);

  const submitPassword = (e: FormEvent) => { e.preventDefault();
    if (password !== confirm) return setError('Passwords do not match.');
    run(async () => { await post('/enrollment/password', { password }); setPassword(''); setConfirm(''); setStep('TOTP'); });
  };
  const submitTotp = (e: FormEvent) => { e.preventDefault();
    run(async () => { await post('/enrollment/totp/confirm', { code }); setCode(''); setStep('PASSKEY'); });
  };
  const registerPasskey = () => run(async () => {
    const { options } = await post<{ options: any }>('/enrollment/webauthn/options');
    const response = await startRegistration({ optionsJSON: options });
    await post('/enrollment/webauthn/verify', { response, nickname: 'Primary passkey' });
    setStep('FINISH');
  });
  const finish = () => run(async () => {
    const r = await post<{ recoveryCodes: string[]; message: string }>('/enrollment/complete');
    setCodes(r.recoveryCodes); setDoneMsg(r.message); setStep('CODES');
  });

  const order: Step[] = ['PASSWORD', 'TOTP', 'PASSKEY', 'FINISH'];
  const idx = order.indexOf(step);
  return (
    <div className="center">
      <div className="card auth-card">
        <Brand />
        <h2 style={{ marginTop: 16 }}>{who?.purpose === 'MFA_RESET' ? 'Re-register security factors' : 'Enrollment'}</h2>
        {who && <p className="small muted">Employee <span className="mono">{who.employeeCode}</span> · {who.email}</p>}
        <div className="steps">{order.map((s, i) => <span key={s} className={idx >= i || step === 'CODES' ? 'done' : ''} />)}</div>
        <ErrorBox error={error} />

        {step === 'STARTING' && <p className="muted">Validating invitation…</p>}
        {step === 'FAILED' && <p><Link to="/login">Back to sign in</Link></p>}

        {step === 'PASSWORD' && (
          <form onSubmit={submitPassword}>
            <h3>1 · Choose a password</h3>
            <p className="small muted">At least 12 characters. A long passphrase is best. Don't reuse a password from another site.</p>
            <label>Password</label>
            <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} maxLength={128} required />
            <label>Confirm password</label>
            <input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
            <button className="primary full" disabled={busy}>Set password</button>
          </form>
        )}

        {step === 'TOTP' && (
          <form onSubmit={submitTotp}>
            <h3>2 · Link your authenticator app</h3>
            <p className="small muted">Scan with Google Authenticator, Microsoft Authenticator, 1Password, Authy or similar.</p>
            {totp ? <>
              <img className="qr" src={totp.qrDataUrl} alt="Authenticator QR code" />
              <p className="small muted">Can't scan? Enter this key manually:</p>
              <p className="mono small" style={{ wordBreak: 'break-all' }}>{totp.manualKey}</p>
            </> : <p className="muted">Generating secret…</p>}
            <label>6-digit code from the app</label>
            <input inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} required />
            <button className="primary full" disabled={busy || !totp}>Confirm code</button>
          </form>
        )}

        {step === 'PASSKEY' && (
          <div>
            <h3>3 · Register a passkey</h3>
            <p className="small muted">Your device will ask for a fingerprint, face scan, PIN or security key. The passkey never leaves your device.</p>
            <button className="primary full" onClick={registerPasskey} disabled={busy}>Create passkey</button>
          </div>
        )}

        {step === 'FINISH' && (
          <div>
            <h3>All three factors registered</h3>
            <button className="primary full" onClick={finish} disabled={busy}>Complete enrollment</button>
          </div>
        )}

        {step === 'CODES' && (
          <div>
            <div className="alert ok">{doneMsg}</div>
            <h3>Save your recovery codes</h3>
            <p className="small muted">Each code works once, in place of your authenticator <em>or</em> your passkey. Store them offline. They will not be shown again.</p>
            <div className="codes">{codes.map((c) => <span key={c}>{c}</span>)}</div>
            <p style={{ marginTop: 16 }}><Link to="/login">I've saved them. Go to sign in</Link></p>
          </div>
        )}
      </div>
    </div>
  );
}
