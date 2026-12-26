import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { api, getToken, setToken } from './api';

export type SessionUser = { id: number; name: string; email: string; role: string; role_label?: string };
export type Tenant = { id: number; name: string; slug: string; plan: string; is_demo: boolean };
export type DemoUser = { id: number; name: string; email: string; role: string; role_label: string };

type Session = {
  user: SessionUser | null;
  tenant: Tenant | null;
  permissions: string[];
  demoMode: boolean;
  loading: boolean;
  demoUsers: DemoUser[];
  loginDemo: (role: string) => Promise<void>;
  login: (email: string, password: string, mfaCode?: string) => Promise<any>;
  verifyMfa: (mfaToken: string, code: string) => Promise<void>;
  requestPasswordReset: (email: string) => Promise<any>;
  confirmPasswordReset: (token: string, newPassword: string) => Promise<void>;
  startOidc: () => Promise<void>;
  logout: () => void;
  can: (perm: string) => boolean;
  refresh: () => Promise<void>;
};

const AuthContext = createContext<Session | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [tenant, setTenant] = useState<Tenant | null>(null);
  const [permissions, setPermissions] = useState<string[]>([]);
  const [demoMode, setDemoMode] = useState(false);
  const [demoUsers, setDemoUsers] = useState<DemoUser[]>([]);
  const [loading, setLoading] = useState(true);

  const applySession = (data: any) => {
    setUser(data.user);
    setTenant(data.tenant);
    setPermissions(data.permissions || []);
    setDemoMode(Boolean(data.demo_mode));
  };

  const refresh = useCallback(async () => {
    if (!getToken()) {
      setLoading(false);
      return;
    }
    try {
      const me = await api('/api/v1/auth/me');
      applySession(me);
    } catch {
      setToken(null);
      setUser(null);
      setTenant(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    api('/api/v1/auth/config')
      .then((cfg) => {
        setDemoMode(Boolean(cfg.demo_mode));
        setDemoUsers(cfg.demo_users || []);
      })
      .catch(() => undefined);
  }, [refresh]);

  useEffect(() => {
    const onUnauthorized = () => {
      setUser(null);
      setTenant(null);
      setPermissions([]);
    };
    window.addEventListener('coadbeat:unauthorized', onUnauthorized);
    return () => window.removeEventListener('coadbeat:unauthorized', onUnauthorized);
  }, []);

  const loginDemo = useCallback(async (role: string) => {
    const data = await api('/api/v1/auth/demo', { method: 'POST', body: { role } });
    setToken(data.access_token);
    applySession(data);
  }, []);

  const login = useCallback(async (email: string, password: string, mfaCode?: string) => {
    const data = await api('/api/v1/auth/login', { method: 'POST', body: { email, password, mfa_code: mfaCode || null } });
    if (data.mfa_required) return data;
    setToken(data.access_token);
    applySession(data);
    return data;
  }, []);

  const verifyMfa = useCallback(async (mfaToken: string, code: string) => {
    const data = await api('/api/v1/auth/mfa/verify', { method: 'POST', body: { mfa_token: mfaToken, code } });
    setToken(data.access_token);
    applySession(data);
  }, []);

  const requestPasswordReset = useCallback(async (email: string) => {
    return api('/api/v1/auth/password-reset/request', { method: 'POST', body: { email } });
  }, []);

  const confirmPasswordReset = useCallback(async (token: string, newPassword: string) => {
    await api('/api/v1/auth/password-reset/confirm', { method: 'POST', body: { token, new_password: newPassword } });
  }, []);

  const startOidc = useCallback(async () => {
    const data = await api('/api/v1/auth/oidc/start');
    window.location.href = data.authorization_url;
  }, []);

  const logout = useCallback(() => {
    setToken(null);
    setUser(null);
    setTenant(null);
    setPermissions([]);
  }, []);

  const can = useCallback((perm: string) => permissions.includes('*') || permissions.includes(perm), [permissions]);

  const value = useMemo(
    () => ({ user, tenant, permissions, demoMode, loading, demoUsers, loginDemo, login, verifyMfa, requestPasswordReset, confirmPasswordReset, startOidc, logout, can, refresh }),
    [user, tenant, permissions, demoMode, loading, demoUsers, loginDemo, login, verifyMfa, requestPasswordReset, confirmPasswordReset, startOidc, logout, can, refresh],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): Session {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
