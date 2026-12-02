import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { startAuthentication } from '@simplewebauthn/browser';
import { ApiError, errMsg, get, post, type SessionUser } from '../api';
import { Brand, ErrorBox, useAuth } from '../App';

type Stage = 'PASSWORD' | 'TOTP' | 'WEBAUTHN';
type LoginResult = { user: SessionUser; csrfToken: string };

export function Login() {
  const { signIn } = useAuth();
  const [stage, setStage] = useState<Stage>('PASSWORD');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [recoveryAllowed, setRecoveryAllowed] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [setup, setSetup] = useState<{ initialized: boolean; ownerEmailConfigured: boolean; ownerHint: string | null } | null>(null);
  useEffect(() => { get<typeof setup>('/setup/status').then(setSetup).catch(() => setSetup(null)); }, []);

  const handle = async (fn: () => Promise<void>) => {
    setBusy(true); setError(null);
    try { await fn(); } catch (e) {
      if (e instanceof ApiError && e.code === 'LOGIN_RESTART') { reset(); setError(e.message); }
      else if (e instanceof ApiError && e.code === 'ACCOUNT_NOT_ACTIVE') { reset(); setInfo(e.message); }
      else if (e instanceof Error && e.name === 'NotAllowedError') setError('Passkey prompt was cancelled or timed out.');
      else setError(errMsg(e));
    } finally { setBusy(false); }
  };
  const reset = () => { setStage('PASSWORD'); setPassword(''); setCode(''); setUseRecovery(false); };

  const submitPassword = (e: FormEvent) => { e.preventDefault(); setInfo(null); handle(async () => {
    await post('/auth/login', { identifier, password });
    setPassword(''); setStage('TOTP');
  }); };

  const submitTotp = (e: FormEvent) => { e.preventDefault(); handle(async () => {
    await post('/auth/login/totp', useRecovery ? { recoveryCode: code } : { code });
    if (useRecovery) setRecoveryAllowed(false);
    setCode(''); setUseRecovery(false); setStage('WEBAUTHN');
  }); };

  const passkey = () => handle(async () => {
    const { options, recoveryAllowed: allowed } = await post<{ options: any; recoveryAllowed: boolean }>('/auth/login/webauthn/options');
    setRecoveryAllowed(allowed);
    const response = await startAuthentication({ optionsJSON: options });
    const r = await post<LoginResult>('/auth/login/webauthn/verify', { response });
    signIn(r.user, r.csrfToken);
  });

  const recoveryInsteadOfPasskey = (e: FormEvent) => { e.preventDefault(); handle(async () => {
    const r = await post<LoginResult>('/auth/login/recovery', { recoveryCode: code });
    signIn(r.user, r.csrfToken);
  }); };

  const step = stage === 'PASSWORD' ? 1 : stage === 'TOTP' ? 2 : 3;
  return (
    <div className="center">
      <div className="card auth-card">
        <Brand />
        <div className="steps" aria-label={`Step ${step} of 3`}>
          {[1, 2, 3].map((i) => <span key={i} className={i <= step ? 'done' : ''} />)}
        </div>
        {setup && !setup.initialized && stage === 'PASSWORD' && (
          <div className="alert info">
            <strong>First-time setup.</strong> This system has no owner yet.{' '}
            {setup.ownerEmailConfigured
              ? <>A setup link can be sent to the configured owner address ({setup.ownerHint}).
                  <button type="button" className="full" disabled={busy} onClick={() => handle(async () => {
                    setInfo((await post<{ message: string }>('/setup/start')).message + ' Open it to create the owner account.');
                  })}>Send owner setup link</button></>
              : <>Set <code>OWNER_EMAIL</code> in the server configuration, then reload.</>}
          </div>
        )}
        {info && <div className="alert info">{info}</div>}
        <ErrorBox error={error} />

        {stage === 'PASSWORD' && (
          <form onSubmit={submitPassword}>
            <h2>Identify</h2>
            <label htmlFor="id">Employee ID or email</label>
            <input id="id" autoComplete="username" value={identifier} onChange={(e) => setIdentifier(e.target.value)} required autoFocus />
            <label htmlFor="pw">Password</label>
            <input id="pw" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <button className="primary full" disabled={busy}>Continue</button>
            <p className="small muted"><Link to="/forgot-password">Forgot password?</Link></p>
          </form>
        )}

        {stage === 'TOTP' && (
          <form onSubmit={submitTotp}>
            <h2>{useRecovery ? 'Recovery code' : 'Authenticator code'}</h2>
            <p className="small muted">{useRecovery ? 'Enter one of your one-time recovery codes.' : 'Enter the 6-digit code from your authenticator app.'}</p>
            <input inputMode={useRecovery ? 'text' : 'numeric'} autoComplete="one-time-code" value={code} autoFocus
              onChange={(e) => setCode(useRecovery ? e.target.value : e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder={useRecovery ? 'XXXXX-XXXXX' : '000000'} required />
            <button className="primary full" disabled={busy}>Verify</button>
            <p className="small"><button type="button" className="link" onClick={() => { setUseRecovery(!useRecovery); setCode(''); }}>
              {useRecovery ? 'Use authenticator code instead' : 'Lost your device? Use a recovery code'}</button></p>
          </form>
        )}

        {stage === 'WEBAUTHN' && !useRecovery && (
          <div>
            <h2>Passkey</h2>
            <p className="small muted">Confirm with your passkey (fingerprint, face, device PIN or security key).</p>
            <button className="primary full" onClick={passkey} disabled={busy}>Verify with passkey</button>
            {recoveryAllowed && <p className="small"><button className="link" onClick={() => { setUseRecovery(true); setCode(''); }}>Passkey unavailable? Use a recovery code</button></p>}
          </div>
        )}

        {stage === 'WEBAUTHN' && useRecovery && (
          <form onSubmit={recoveryInsteadOfPasskey}>
            <h2>Recovery code</h2>
            <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="XXXXX-XXXXX" autoFocus required />
            <button className="primary full" disabled={busy}>Verify</button>
            <p className="small"><button type="button" className="link" onClick={() => setUseRecovery(false)}>Use passkey instead</button></p>
          </form>
        )}

        {stage !== 'PASSWORD' && <p className="small"><button className="link" onClick={reset}>Start over</button></p>}
      </div>
    </div>
  );
}
