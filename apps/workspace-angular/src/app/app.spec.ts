import { TestBed } from '@angular/core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './app';

type Reply = { status?: number; body?: unknown };

function apiReply({ status = 200, body = {} }: Reply = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function stubApi(routes: Record<string, Reply>) {
  const requests: string[] = [];
  const fetchMock = vi.fn(async (url: string, options?: RequestInit) => {
    const key = (options?.method ?? 'GET') + ' ' + url;
    requests.push(key);
    return apiReply(routes[key] ?? { status: 404, body: { detail: 'Unmocked request' } });
  });
  vi.stubGlobal('fetch', fetchMock);
  return { requests, fetchMock };
}

async function mountWorkspace() {
  await TestBed.configureTestingModule({ imports: [App] }).compileComponents();
  const fixture = TestBed.createComponent(App);
  fixture.detectChanges();
  await fixture.whenStable();
  await vi.waitFor(() => expect(fixture.componentInstance.loading()).toBe(false));
  fixture.detectChanges();
  return fixture;
}

const loggedInApi = {
  'GET /api/session': { body: { subject: 'test-account', auth_kind: 'oauth2-panel', scopes: ['commandcore:read', 'commandcore:standard'] } },
  'GET /api/devices': { body: { devices: [] } },
  'GET /api/managed-devices': { body: { devices: [] } },
  'GET /api/enrollment/pending': { body: { enrollments: [] } },
};

describe('Workspace component: authenticated session lifecycle', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('renders the sign-in view when the initial session is unauthorized', async () => {
    const { requests } = stubApi({
      'GET /api/session': { status: 401, body: { detail: 'Unauthorized' } },
    });
    const fixture = await mountWorkspace();

    expect(fixture.componentInstance.loggedIn()).toBe(false);
    expect(fixture.nativeElement.querySelector('.login-surface a[href="/auth/login"]')).not.toBeNull();
    expect(fixture.nativeElement.querySelector('.account-logout')).toBeNull();
    expect(requests).toEqual(['GET /api/session']);
    fixture.destroy();
  });

  it('does not treat first-party OAuth scopes as device permission tiers', async () => {
    stubApi({
      ...loggedInApi,
      'GET /api/session': { body: {
        subject: 'device-manager', auth_kind: 'oauth2-panel', scopes: ['commandcore:read'],
      } },
    });
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    expect(component.oauthProfile()).toBe('NOT_APPLICABLE');
    expect(component.oauthFullReady()).toBe(true);
    component.devices.set([{
      id: 'synthetic-device',
      display_name: 'Synthetic local device',
      managed_by_me: true,
      permission_profile: 'FULL_CONTROL',
      connected: true,
      access_max_permission_profile: 'FULL_CONTROL',
      capabilities: { local_max_permission_profile: 'FULL_CONTROL', privileged_helper: true },
    }]);
    component.selected.set(0);
    expect(component.permissionLayers().map(layer => layer.name)).toEqual([
      'Server policy', 'Account grant', 'Local ceiling',
    ]);
    expect(component.effectivePermission()).toBe('FULL_CONTROL');
    fixture.destroy();
  });

  it('offers a separate signed Public Agent without overwriting an existing Private Linux identity', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.overlay.set('add');
    component.installPlatform.set('linux');
    component.installChecked.set(true);
    component.helperAvailable.set(true);
    component.standardAvailable.set(true);
    fixture.detectChanges();

    const normalCommand = component.cmd('full');
    const migrateCommand = component.cmd('migrate');
    expect(normalCommand).toContain('/install/linux-ready');
    expect(migrateCommand).toContain('/install/linux-standard-ready');
    expect(migrateCommand).not.toContain('/install/linux-ready');
    expect(migrateCommand).toContain('COMMANDCORE_AGENT_SERVICE_NAME=commandcore-agent-public.service');
    expect(migrateCommand).toContain('XDG_CONFIG_HOME="$HOME/.config/commandcore-public"');
    expect(migrateCommand).toContain('XDG_DATA_HOME="$HOME/.local/share/commandcore-public"');
    expect(migrateCommand).toContain('COMMANDCORE_SYSTEMD_CONFIG_HOME="$HOME/.config"');
    expect(migrateCommand).toContain('COMMANDCORE_AGENT_BIN_DIR="$HOME/.local/share/commandcore-public/bin"');
    expect(migrateCommand).not.toContain('--upgrade');
    expect(migrateCommand).not.toContain('sudo');
    expect(migrateCommand).not.toContain('rm -');

    const choice: HTMLInputElement = fixture.nativeElement.querySelector('.sheet[aria-label="Add device"] .check-label input[type="checkbox"]');
    expect(choice).not.toBeNull();
    choice.click();
    fixture.detectChanges();
    expect(component.migratePrivate()).toBe(true);
    expect(fixture.nativeElement.querySelector('.sheet[aria-label="Add device"] .command-copy code')?.textContent).toContain('commandcore-agent-public.service');
    expect(fixture.nativeElement.querySelector('.sheet[aria-label="Add device"] .installer-note')?.textContent).toContain('separate reviewed');
    component.standardAvailable.set(false);
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('.sheet[aria-label="Add device"] .command-copy')).toBeNull();
    fixture.destroy();
  });

  it('offers all three initial device permissions and submits Read Only without changing the local ceiling', async () => {
    const enrollment = { id: 'fixture-enrollment', metadata: { display_name: 'Fixture', local_ceiling: 'STANDARD' } };
    const { fetchMock } = stubApi({
      ...loggedInApi,
      'GET /api/enrollment/pending': { body: { enrollments: [enrollment] } },
      'POST /api/enrollment/pending/fixture-enrollment/decision': { body: { status: 'approved' } },
    });
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.openPending();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    const select: HTMLSelectElement = fixture.nativeElement.querySelector('.pending-item select');
    expect(select).not.toBeNull();
    expect(Array.from(select.options).map(option => option.value)).toEqual(['READ_ONLY', 'STANDARD', 'FULL_CONTROL']);
    expect(select.value).toBe('FULL_CONTROL');
    select.value = 'READ_ONLY';
    select.dispatchEvent(new Event('change'));
    fixture.detectChanges();
    component.typedCode = 'ABCD-EFGH';
    await component.decide(enrollment, true);
    const call = fetchMock.mock.calls.find(([url]) => url === '/api/enrollment/pending/fixture-enrollment/decision');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({
      code: 'ABCD-EFGH', approve: true, grant_to_me: true, initial_permission: 'READ_ONLY',
    });
    expect(enrollment.metadata.local_ceiling).toBe('STANDARD');
    fixture.destroy();
  });

  it('changes managed device permissions across Read Only, Standard and Full Control in one panel flow', async () => {
    const routes: Record<string, Reply> = { ...loggedInApi };
    let profile = 'STANDARD';
    const managed = () => ({
      id: 'fixture-managed-device',
      display_name: 'Fixture managed device',
      platform: 'Linux',
      status: 'online',
      connected: true,
      managed_by_me: true,
      permission_profile: profile,
      access_max_permission_profile: profile,
      capabilities: { local_max_permission_profile: 'FULL_CONTROL', privileged_helper: true },
      grants: [{ subject: 'test-account', max_permission_profile: profile }],
    });
    const refreshRoutes = () => {
      routes['GET /api/devices'] = { body: { devices: [managed()] } };
      routes['GET /api/managed-devices'] = { body: { devices: [managed()] } };
    };
    refreshRoutes();
    routes['PUT /api/managed-devices/fixture-managed-device/my-permission'] = { body: { ok: true } };
    const { fetchMock } = stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    expect(component.selectedDevice()?.managed_by_me).toBe(true);
    expect(component.oauthProfile()).toBe('NOT_APPLICABLE');

    for (const next of ['READ_ONLY', 'STANDARD', 'FULL_CONTROL']) {
      component.permissionChoice = next;
      await component.grantPermission();
      expect(component.overlay()).toBe('permission-confirm');
      profile = next;
      refreshRoutes();
      await component.applyPermission();
      expect(component.overlay()).toBe('none');
      expect(component.ownGrant()).toBe(next);
      expect(component.effectivePermission()).toBe(next);
    }

    const writes = fetchMock.mock.calls
      .filter(([url, options]) => url === '/api/managed-devices/fixture-managed-device/my-permission' && options?.method === 'PUT')
      .map(([, options]) => JSON.parse(String(options?.body)));
    expect(writes).toEqual([
      { profile: 'READ_ONLY', expected_profile: 'STANDARD', expected_grant: 'STANDARD' },
      { profile: 'STANDARD', expected_profile: 'READ_ONLY', expected_grant: 'READ_ONLY' },
      { profile: 'FULL_CONTROL', expected_profile: 'STANDARD', expected_grant: 'STANDARD' },
    ]);
    fixture.destroy();
  });

  it('shows the authorized workspace and opens the account menu', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    expect(fixture.componentInstance.loggedIn()).toBe(true);
    expect(fixture.nativeElement.querySelector('.login-surface')).toBeNull();
    const menuButton: HTMLButtonElement = fixture.nativeElement.querySelector('.account-trigger');
    expect(menuButton.getAttribute('aria-expanded')).toBe('false');

    menuButton.click();
    fixture.detectChanges();
    expect(menuButton.getAttribute('aria-expanded')).toBe('true');
    expect(fixture.nativeElement.querySelector('.account-logout')?.textContent).toContain('Sign out');
    fixture.destroy();
  });

  it('clears device and Browser information after a subsequent HTTP 401', async () => {
    const routes: Record<string, Reply> = { ...loggedInApi };
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.devices.set([{ id: 'fake-device', display_name: 'Synthetic' }]);
    component.activity.set([{ id: 'synthetic-operation' }]);

    routes['GET /api/devices'] = { status: 401, body: { detail: 'Expired session' } };
    await component.refreshDeviceStates();
    fixture.detectChanges();

    expect(component.loggedIn()).toBe(false);
    expect(component.devices()).toEqual([]);
    expect(component.activity()).toEqual([]);
    expect(fixture.nativeElement.querySelector('.login-surface')).not.toBeNull();
    fixture.destroy();
  });

  it('preserves the workspace on a temporary device-state error', async () => {
    const routes: Record<string, Reply> = { ...loggedInApi };
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.devices.set([{ id: 'synthetic-device', display_name: 'Synthetic' }]);

    routes['GET /api/devices'] = { status: 503, body: { detail: 'Temporarily unavailable' } };
    await component.refreshDeviceStates();
    fixture.detectChanges();

    expect(component.loggedIn()).toBe(true);
    expect(component.devices().map(device => device.id)).toEqual(['synthetic-device']);
    expect(component.syncHealthy()).toBe(false);
    expect(fixture.nativeElement.querySelector('.login-surface')).toBeNull();
    fixture.destroy();
  });

  it('does not replace a fresh operational presence with management presence', async () => {
    const routes: Record<string, Reply> = { ...loggedInApi };
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    routes['GET /api/devices'] = { body: { devices: [
      { id: 'node', display_name: 'Node', connected: true, status: 'online', last_seen: 200 },
    ] } };
    routes['GET /api/managed-devices'] = { body: { devices: [
      { id: 'node', display_name: 'Node', connected: false, status: 'offline', last_seen: 100, grants: [] },
    ] } };
    await component.refresh(true);
    expect(component.deviceOnline(component.devices()[0])).toBe(true);
    expect(component.devices()[0].last_seen).toBe(200);
    expect(component.devices()[0].managed_by_me).toBe(true);
    fixture.destroy();
  });

  it('ignores a delayed full refresh after a newer fast presence refresh', async () => {
    const routes: Record<string, Reply> = { ...loggedInApi };
    const { fetchMock } = stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    let finishManagement!: (response: Response) => void;
    const delayed = new Promise<Response>(resolve => { finishManagement = resolve; });
    let deviceCalls = 0;
    fetchMock.mockImplementation(async (url: string, options?: RequestInit) => {
      if (url === '/api/managed-devices') return delayed;
      if (url === '/api/devices') {
        const online = ++deviceCalls > 1;
        return apiReply({ body: { devices: [{ id: 'node', display_name: 'Node', connected: online, status: online ? 'online' : 'offline' }] } });
      }
      return apiReply(routes[(options?.method ?? 'GET') + ' ' + url] ?? { body: {} });
    });
    const slow = component.refresh(true);
    await component.refreshDeviceStates();
    expect(component.deviceOnline(component.devices()[0])).toBe(true);
    finishManagement(apiReply({ body: { devices: [{ id: 'node', display_name: 'Node', connected: false }] } }));
    await slow;
    expect(component.deviceOnline(component.devices()[0])).toBe(true);
    fixture.destroy();
  });

  it('ignores a delayed fast refresh after a newer full refresh', async () => {
    const routes: Record<string, Reply> = { ...loggedInApi };
    const { fetchMock } = stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    let finishFast!: (response: Response) => void;
    const delayed = new Promise<Response>(resolve => { finishFast = resolve; });
    let deviceCalls = 0;
    fetchMock.mockImplementation(async (url: string, options?: RequestInit) => {
      if (url === '/api/devices') {
        if (++deviceCalls === 1) return delayed;
        return apiReply({ body: { devices: [{ id: 'node', display_name: 'Node', connected: false, status: 'offline' }] } });
      }
      return apiReply(routes[(options?.method ?? 'GET') + ' ' + url] ?? { body: {} });
    });
    const fast = component.refreshDeviceStates();
    await component.refresh(true);
    finishFast(apiReply({ body: { devices: [{ id: 'node', display_name: 'Node', connected: true, status: 'online' }] } }));
    await fast;
    expect(component.deviceOnline(component.devices()[0])).toBe(false);
    fixture.destroy();
  });

  it('keeps the session intact when the sign-out request fails', async () => {
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'DELETE /api/session': { status: 503, body: { detail: 'Unavailable' } },
    };
    const { requests } = stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.toggleAccount();
    fixture.detectChanges();
    (fixture.nativeElement.querySelector('.account-logout') as HTMLButtonElement).click();
    await vi.waitFor(() => expect(requests).toContain('DELETE /api/session'));
    await vi.waitFor(() => expect(component.logoutBusy()).toBe(false));
    expect(component.loggedIn()).toBe(true);
    fixture.destroy();
  });

  it('clears all account state and redirects after a successful sign-out', async () => {
    const { requests } = stubApi({
      ...loggedInApi,
      'DELETE /api/session': { body: { ok: true } },
    });
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.devices.set([{ id: 'synthetic-device', display_name: 'Fixture' }]);
    component.activity.set([{ tool: 'synthetic-operation' }]);
    const redirect = vi.fn();
    vi.stubGlobal('location', { replace: redirect });

    await component.signOut();
    fixture.detectChanges();

    expect(requests).toContain('DELETE /api/session');
    expect(component.loggedIn()).toBe(false);
    expect(component.session()).toBeNull();
    expect(component.devices()).toEqual([]);
    expect(component.activity()).toEqual([]);
    expect(redirect).toHaveBeenCalledWith('/');
    fixture.destroy();
  });

  it('revokes the Better Auth session before deleting the panel cookie', async () => {
    const {requests} = stubApi({
      ...loggedInApi,
      'GET /api/session': {body: {
        subject:'betterauth-owner', auth_kind:'oauth2-panel',
        scopes:['commandcore:read'], identity_signout_required:true
      }},
      'POST /identity/api/sign-out': {body:{success:true}},
      'DELETE /api/session': {body:{ok:true}}
    });
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    const redirect = vi.fn();
    vi.stubGlobal('location', {replace:redirect});
    await component.signOut();
    expect(requests.indexOf('POST /identity/api/sign-out')).toBeGreaterThan(-1);
    expect(requests.indexOf('DELETE /api/session')).toBeGreaterThan(requests.indexOf('POST /identity/api/sign-out'));
    expect(component.loggedIn()).toBe(false);
    expect(redirect).toHaveBeenCalledWith('/');
    fixture.destroy();
  });

  it('does not claim logout while the Better Auth session remains active', async () => {
    const {requests} = stubApi({
      ...loggedInApi,
      'GET /api/session': {body: {
        subject:'betterauth-owner', auth_kind:'oauth2-panel',
        scopes:['commandcore:read'], identity_signout_required:true
      }},
      'POST /identity/api/sign-out': {status:503,body:{error:'Unavailable'}},
      'DELETE /api/session': {body:{ok:true}}
    });
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    await component.signOut();
    expect(requests).toContain('POST /identity/api/sign-out');
    expect(requests).not.toContain('DELETE /api/session');
    expect(component.loggedIn()).toBe(true);
    expect(component.logoutBusy()).toBe(false);
    fixture.destroy();
  });

  it('discards a delayed previous-account device response after session replacement', async () => {
    const routes: Record<string, Reply> = { ...loggedInApi };
    const { fetchMock } = stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    let resolveOld: ((response: Response) => void) | undefined;
    const oldResponse = new Promise<Response>(resolve => { resolveOld = resolve; });
    let deviceCall = 0;
    fetchMock.mockImplementation(async (url: string, options?: RequestInit) => {
      const key = (options?.method ?? 'GET') + ' ' + url;
      if (key === 'GET /api/devices') {
        deviceCall++;
        if (deviceCall === 1) return oldResponse;
        if (deviceCall === 2) return apiReply({ status: 401, body: { detail: 'Expired' } });
        return apiReply({ body: { devices: [{ id: 'new-device', display_name: 'New account' }] } });
      }
      if (key === 'GET /api/session') {
        return apiReply({ body: {
          subject: 'second-account', auth_kind: 'oauth2-panel',
          scopes: ['commandcore:read', 'commandcore:standard'],
        } });
      }
      return apiReply(routes[key] ?? { body: {} });
    });

    const pendingOld = component.refreshDeviceStates();
    await component.refresh();
    expect(component.loggedIn()).toBe(false);
    await component.init();
    expect(component.loggedIn()).toBe(true);
    expect(component.session()?.subject).toBe('second-account');
    expect(component.devices().map(d => d.id)).toEqual(['new-device']);

    resolveOld!(apiReply({ body: { devices: [{ id: 'old-device', display_name: 'Previous account' }] } }));
    await pendingOld;
    fixture.detectChanges();
    expect(component.devices().map(d => d.id)).toEqual(['new-device']);
    fixture.destroy();
  });

  it('uses a native, keyboard-activatable button for workspace navigation', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    const brand: HTMLButtonElement = fixture.nativeElement.querySelector('button.brand');
    expect(brand).not.toBeNull();
    expect(brand.getAttribute('aria-label')).toBe('Go to workspace');

    component.view.set('activity');
    brand.click();
    expect(component.view()).toBe('workspace');
    fixture.destroy();
  });

  it('offers exactly one Add Device action when the workspace is empty', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const host: HTMLElement = fixture.nativeElement;

    expect(host.querySelectorAll('.machine-empty')).toHaveLength(1);
    expect(host.querySelectorAll('.add-tile')).toHaveLength(0);
    expect(host.querySelectorAll('.add-link')).toHaveLength(0);
    expect(host.querySelectorAll('.machine-empty, .add-tile, .add-link')).toHaveLength(1);
    expect(host.querySelectorAll('.round-nav')).toHaveLength(0);
    (host.querySelector('.machine-empty') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(host.querySelector('.sheet[aria-label="Add device"]')).not.toBeNull();
    expect(host.querySelector('.sheet .x-close')?.getAttribute('aria-label')).toBe('Close dialog');
    fixture.destroy();
  });

  it('shows each connected device and the single toolbar Add Device action', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.devices.set([{ id: 'fixture-device', display_name: 'Fixture Linux', platform: 'Linux', permission_profile: 'STANDARD', status: 'online' }]);
    fixture.detectChanges();
    const host: HTMLElement = fixture.nativeElement;
    expect(host.querySelectorAll('.machine-empty')).toHaveLength(0);
    expect(host.querySelectorAll('.device-tile:not(.add-tile)')).toHaveLength(1);
    expect(host.querySelectorAll('.add-tile')).toHaveLength(0);
    expect(host.querySelectorAll('.fleet-operations .add-link')).toHaveLength(1);
    expect(host.querySelectorAll('.round-nav')).toHaveLength(0);

    component.devices.set([...component.devices(), { id: 'fixture-2', display_name: 'Fixture Windows' }]);
    fixture.detectChanges();
    expect(host.querySelectorAll('.round-nav')).toHaveLength(2);
    fixture.destroy();
  });

  it('keeps Windows Preview instructions separate from Linux install commands', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;

    component.openAdd('windows');
    await vi.waitFor(() => expect(component.windowsInstallChecked()).toBe(true));
    fixture.detectChanges();
    expect(component.installPlatform()).toBe('windows');
    expect(fixture.nativeElement.querySelector('.platform-preview')?.textContent).toContain('Preview');
    expect(fixture.nativeElement.querySelectorAll('.command-copy')).toHaveLength(0);

    const linux: HTMLButtonElement = fixture.nativeElement.querySelector('.platform-picker button:first-child');
    linux.click();
    fixture.detectChanges();
    expect(component.installPlatform()).toBe('linux');
    expect(fixture.nativeElement.querySelectorAll('.command-copy')).toHaveLength(0);
    expect(linux.getAttribute('aria-pressed')).toBe('true');
    fixture.destroy();
  });

  it('shows Android Preview enrollment steps in the Add device modal', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;

    component.openAdd('android');
    fixture.detectChanges();
    expect(component.installPlatform()).toBe('android');
    const host: HTMLElement = fixture.nativeElement;
    expect(host.textContent).toContain('Download & install the Android app');
    expect(host.textContent).toContain('Download Android App (.apk)');
    expect(host.textContent).toContain('Enroll & Connect');
    expect(host.querySelector('.command-copy code')?.textContent).toBe(component.serverOrigin());

    component.openAdd('ios');
    fixture.detectChanges();
    expect(component.installPlatform()).toBe('ios');
    expect(host.textContent).toContain('Build or sideload the Swift companion');

    component.openAdd('docker');
    fixture.detectChanges();
    expect(component.installPlatform()).toBe('docker');
    expect(host.querySelector('.command-copy code')?.textContent).toContain('ghcr.io/bazobehram/commandcore-agent:latest');

    component.openAdd('macos');
    fixture.detectChanges();
    expect(component.installPlatform()).toBe('macos');
    expect(host.querySelector('.command-copy code')?.textContent).toContain('macos-preview/macos.sh');
    fixture.destroy();
  });

  it('offers the Windows command and download only after the reviewed Standard readiness gate passes', async () => {
    const routes: Record<string, Reply> = {...loggedInApi, 'HEAD /install/windows-standard-ready': {status: 200}};
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.openAdd('windows');
    await vi.waitFor(() => expect(component.windowsInstallChecked()).toBe(true));
    fixture.detectChanges();
    const host: HTMLElement = fixture.nativeElement;
    expect(host.querySelectorAll('.command-copy')).toHaveLength(1);
    expect(host.querySelector('.command-copy code')?.textContent).toContain('/install/windows-standard-ready');
    expect(host.querySelector('a[download="commandcore-install.ps1"]')?.getAttribute('href')).toBe('/install/windows-standard-ready');
    expect(host.querySelector('.platform-intro')?.textContent).toContain('Standard permission');
    routes['HEAD /install/windows-standard-ready'] = {status: 503};
    await component.checkWindowsInstall();
    fixture.detectChanges();
    expect(host.querySelectorAll('.command-copy')).toHaveLength(0);
    expect(host.querySelector('a[download]')).toBeNull();
    expect(host.querySelector('.platform-preview')?.textContent).toContain('Preview');
    fixture.destroy();
  });

  it('shows one verified Linux command, prefers Full Control, and never offers an unavailable installer', async () => {
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'HEAD /install/linux-ready': { status: 503 },
      'HEAD /install/linux-standard-ready': { status: 200 },
    };
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.openAdd('linux');
    await vi.waitFor(() => expect(component.installChecked()).toBe(true));
    fixture.detectChanges();
    const host: HTMLElement = fixture.nativeElement;
    const command = () => host.querySelector('.command-copy code')?.textContent;
    expect(host.querySelectorAll('.command-copy')).toHaveLength(1);
    expect(command()).toContain('/install/linux-standard-ready');
    expect(host.querySelector('.installer-note')?.textContent).toContain('Standard permissions only');
    routes['HEAD /install/linux-ready'] = { status: 200 };
    await component.checkInstall();
    fixture.detectChanges();
    expect(host.querySelectorAll('.command-copy')).toHaveLength(1);
    expect(command()).toContain('/install/linux-ready');
    expect(command()).not.toContain('standard-ready');
    expect(command()).not.toContain('apt-get');
    expect(command()).toContain('curl -fsSL');
    expect(command()).toContain('wget -qO-');
    expect(command()).toContain('pipefail');
    component.linuxStandardOnly.set(true);
    fixture.detectChanges();
    expect(command()).toContain('/install/linux-standard-ready');
    component.linuxStandardOnly.set(false);
    fixture.detectChanges();
    expect(command()).toContain('/install/linux-ready');
    routes['HEAD /install/linux-standard-ready'] = { status: 503 };
    await component.checkInstall();
    fixture.detectChanges();
    expect(host.querySelectorAll('.command-copy')).toHaveLength(1);
    expect(command()).toContain('/install/linux-ready');
    routes['HEAD /install/linux-ready'] = { status: 503 };
    await component.checkInstall();
    fixture.detectChanges();
    expect(host.querySelectorAll('.command-copy')).toHaveLength(0);
    expect(host.querySelector('.platform-picker small')?.textContent).toContain('Not published');
    fixture.destroy();
  });

  it('moves focus into Add Device and returns to the opener after Escape', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const opener: HTMLButtonElement = fixture.nativeElement.querySelector('.machine-empty');
    opener.focus();
    opener.click();
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(document.activeElement).toBe(fixture.nativeElement.querySelector('.sheet .x-close'));
    });
    const dialog = fixture.nativeElement.querySelector('.sheet[role="dialog"]');
    expect(dialog.getAttribute('aria-modal')).toBe('true');

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.nativeElement.querySelector('.sheet')).toBeNull();
      expect(document.activeElement).toBe(opener);
    });
    fixture.destroy();
  });

  it('keeps device arrow navigation inside the device rail', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.devices.set([
      { id: 'first-device', display_name: 'First device', status: 'offline' },
      { id: 'second-device', display_name: 'Second device', status: 'offline' },
    ]);
    fixture.detectChanges();
    const account: HTMLButtonElement = fixture.nativeElement.querySelector('.account-trigger');
    account.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }));
    expect(component.selected()).toBe(0);

    const tile: HTMLButtonElement = fixture.nativeElement.querySelector('.device-tile:not(.add-tile)');
    const arrow = new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true });
    tile.dispatchEvent(arrow);
    expect(arrow.defaultPrevented).toBe(true);
    expect(component.selected()).toBe(1);
    fixture.destroy();
  });

  it('focuses the command palette and does not replace a permission dialog with Ctrl+K', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    const trigger: HTMLButtonElement = fixture.nativeElement.querySelector('.search-trigger');
    trigger.focus();
    const keyboard = new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true });
    trigger.dispatchEvent(keyboard);
    expect(keyboard.defaultPrevented).toBe(true);
    fixture.detectChanges();
    await vi.waitFor(() => expect(document.activeElement).toBe(fixture.nativeElement.querySelector('.palette-search input')));

    component.overlay.set('permission-confirm');
    fixture.detectChanges();
    const another = new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true });
    window.dispatchEvent(another);
    expect(component.overlay()).toBe('permission-confirm');
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    fixture.detectChanges();
    await vi.waitFor(() => expect(document.activeElement).toBe(trigger));
    fixture.destroy();
  });

  it('closes the account menu with Escape without signing out', async () => {
    const { requests } = stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    const accountButton: HTMLButtonElement = fixture.nativeElement.querySelector('.account-trigger');
    accountButton.click();
    fixture.detectChanges();
    expect(component.accountMenu()).toBe(true);

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    fixture.detectChanges();
    expect(component.accountMenu()).toBe(false);
    expect(accountButton.getAttribute('aria-expanded')).toBe('false');
    expect(requests).not.toContain('DELETE /api/session');
    fixture.destroy();
  });

  it('toggles Windows Standard-only flag in the single-command installer', async () => {
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'HEAD /install/windows-standard-ready': {status: 200},
    };
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    component.openAdd('windows');
    await vi.waitFor(() => expect(component.windowsInstallChecked()).toBe(true));
    fixture.detectChanges();
    const host: HTMLElement = fixture.nativeElement;
    expect(host.querySelector('.command-copy code')?.textContent).not.toContain('-NoFullControlPreparation');
    const toggle = host.querySelector('.sheet[aria-label="Add device"] .check-label input[type="checkbox"]') as HTMLInputElement;
    expect(toggle).not.toBeNull();
    toggle.click();
    fixture.detectChanges();
    expect(host.querySelector('.command-copy code')?.textContent).toContain('-NoFullControlPreparation');
    fixture.destroy();
  });

  it('starts and advances a manual signed Agent update from the Hardware view', async () => {
    const calls: string[] = [];
    let advanceCount = 0;
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'GET /api/devices': {
        body: {
          devices: [{
            id: 'dev-upd-1',
            display_name: 'Linux Host',
            platform: 'Linux',
            status: 'online',
            connected: true,
            agent_version: '0.9.0-rc8',
            recommended_agent_version: '0.9.0-rc9',
            agent_update_available: true,
            agent_update: {
              state: 'available',
              installed_version: '0.9.0-rc8',
              recommended_version: '0.9.0-rc9',
              available: true,
              can_start: true,
              blockers: [],
            },
            permission_profile: 'FULL_CONTROL',
          }],
        },
      },
      'POST /api/devices/dev-upd-1/inspect': {body: {system_info: {}, system_metrics: {}}},
      'POST /api/devices/dev-upd-1/agent-update': {
        body: {rollout: {id: 'rollout-123'}},
      },
      'POST /api/devices/dev-upd-1/agent-update/rollout-123/advance': {
        body: {action: 'staged'},
      },
    };
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method || 'GET').toUpperCase();
      calls.push(`${method} ${url}`);
      if (url === '/api/devices/dev-upd-1/agent-update/rollout-123/advance' && method === 'POST') {
        advanceCount += 1;
        const action = advanceCount === 1 ? 'staged' : 'activating';
        return new Response(JSON.stringify({action}), {status: 200, headers: {'content-type': 'application/json'}});
      }
      const reply = routes[`${method} ${url}`] ?? {status: 200, body: {}};
      return new Response(JSON.stringify(reply.body ?? {}), {status: reply.status ?? 200, headers: {'content-type': 'application/json'}});
    }));
    const fixture = TestBed.createComponent(App);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => expect(component.loggedIn()).toBe(true));
    await component.show('hardware');
    fixture.detectChanges();
    const btn = fixture.nativeElement.querySelector('.update-note button') as HTMLButtonElement;
    expect(btn).not.toBeNull();
    expect(btn.textContent).toContain('Update Agent');
    btn.click();
    await vi.waitFor(() => expect(component.updateBusy()).toBe(false));
    fixture.detectChanges();
    expect(calls).toContain('POST /api/devices/dev-upd-1/agent-update');
    expect(advanceCount).toBe(2);
    expect(component.updateStatus()).toContain('Update activated');
    fixture.destroy();
  });


  it('surfaces pending approvals pill in the dashboard header and opens the approval dialog', async () => {
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'GET /api/enrollment/pending': {
        body: {enrollments: [{id: 'enr-1', metadata: {display_name: 'New Laptop', platform: 'Windows'}}]},
      },
    };
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    fixture.detectChanges();
    const pill = fixture.nativeElement.querySelector('.pending-link') as HTMLButtonElement;
    expect(pill).not.toBeNull();
    expect(pill.textContent).toContain('1 pending approval');
    pill.click();
    fixture.detectChanges();
    expect(component.overlay()).toBe('pending');
    fixture.destroy();
  });

  it('shows Update pill in workspace header and platform-aware Windows Full Control guidance', async () => {
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'GET /api/devices': {
        body: {
          devices: [{
            id: 'win-dev-1',
            display_name: 'Office PC',
            platform: 'Windows',
            status: 'online',
            connected: true,
            managed_by_me: true,
            agent_version: '0.9.0-rc9',
            recommended_agent_version: '0.9.0-rc10',
            agent_update_available: true,
            permission_profile: 'STANDARD',
            access_max_permission_profile: 'STANDARD',
            capabilities: {local_max_permission_profile: 'STANDARD', privileged_helper: false},
          }],
        },
      },
      'GET /api/managed-devices': {
        body: {
          devices: [{
            id: 'win-dev-1',
            display_name: 'Office PC',
            platform: 'Windows',
            managed_by_me: true,
            permission_profile: 'STANDARD',
            access_max_permission_profile: 'STANDARD',
            capabilities: {local_max_permission_profile: 'STANDARD', privileged_helper: false},
            grants: [{subject: 'test-account', max_permission_profile: 'STANDARD'}],
          }],
        },
      },
      'GET /api/devices/win-dev-1': {
        body: {
          device: {
            id: 'win-dev-1',
            display_name: 'Office PC',
            platform: 'Windows',
            managed_by_me: true,
            permission_profile: 'STANDARD',
            access_max_permission_profile: 'STANDARD',
            capabilities: {local_max_permission_profile: 'STANDARD', privileged_helper: false},
            grants: [{subject: 'test-account', max_permission_profile: 'STANDARD'}],
          },
        },
      },
      'POST /api/devices/win-dev-1/inspect': {body: {system_info: {}, system_metrics: {}}},
    };
    stubApi(routes);
    const fixture = await mountWorkspace();
    const component = fixture.componentInstance;
    fixture.detectChanges();
    const updPill = fixture.nativeElement.querySelector('.update-pill') as HTMLButtonElement;
    expect(updPill).not.toBeNull();
    expect(updPill.textContent).toContain('0.9.0-rc10');
    updPill.click();
    fixture.detectChanges();
    expect(component.view()).toBe('hardware');

    await component.show('access');
    fixture.detectChanges();
    const guidance = fixture.nativeElement.querySelector('.permission-editor-box details')?.textContent || '';
    expect(guidance).toContain('CommandCorePrivilegedHelper');
    expect(guidance).toContain('Windows setup guidance');
    fixture.destroy();
  });


  it('displays running operations in Activity and sends POST /api/jobs/:id/cancel on Stop', async () => {
    const calls: string[] = [];
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'GET /api/devices': {
        body: {
          devices: [{id: 'dev-run-1', display_name: 'Build Box', platform: 'Linux', status: 'online', connected: true}],
        },
      },
      'GET /api/devices/dev-run-1': {
        body: {
          device: {
            id: 'dev-run-1',
            display_name: 'Build Box',
            platform: 'Linux',
            status: 'online',
            connected: true,
            active_jobs: [{id: 'exec-99', tool: 'shell.exec', status: 'running'}],
          },
        },
      },
      'GET /api/devices/dev-run-1/activity': {body: {events: []}},
      'POST /api/devices/dev-run-1/inspect': {body: {system_info: {}, system_metrics: {}}},
      'POST /api/jobs/exec-99/cancel': {body: {ok: true, execution_id: 'exec-99', status: 'cancelled'}},
    };
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method || 'GET').toUpperCase();
      calls.push(`${method} ${url}`);
      const reply = routes[`${method} ${url}`] ?? {status: 200, body: {}};
      return new Response(JSON.stringify(reply.body ?? {}), {status: reply.status ?? 200, headers: {'content-type': 'application/json'}});
    }));
    const fixture = TestBed.createComponent(App);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => expect(component.loggedIn()).toBe(true));
    await component.show('activity');
    fixture.detectChanges();
    const stopBtn = fixture.nativeElement.querySelector('.stop-job-btn') as HTMLButtonElement;
    expect(stopBtn).not.toBeNull();
    stopBtn.click();
    await vi.waitFor(() => expect(component.cancellingJobId()).toBe(''));
    expect(calls).toContain('POST /api/jobs/exec-99/cancel');
    fixture.destroy();
  });


  it('renders integrated Windows elevation/repair flow when policy_error or helper is missing and unlocks Full Control once repaired', async () => {
    const brokenWin = {
      id: 'win-1',
      display_name: 'My-Windows-PC',
      platform: 'Windows',
      status: 'online',
      connected: true,
      is_owner: true,
      managed_by_me: true,
      permission_profile: 'STANDARD',
      access_max_permission_profile: 'FULL_CONTROL',
      capabilities: {
        local_max_permission_profile: 'READ_ONLY',
        privileged_helper: false,
        policy_error: 'invalid_or_unreadable_or_untrusted',
        agent_update_trust_configured: false,
      },
      grants: [{subject: 'user@example.com', max_permission_profile: 'FULL_CONTROL'}],
    };
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'GET /api/devices': {status: 200, body: {devices: [brokenWin]}},
      'GET /api/devices/win-1': {status: 200, body: {device: brokenWin}},
    };
    vi.stubGlobal('fetch', vi.fn(async (input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      const method = (init?.method || 'GET').toUpperCase();
      const reply = routes[`${method} ${url}`] ?? {status: 200, body: {}};
      return new Response(JSON.stringify(reply.body ?? {}), {status: reply.status ?? 200, headers: {'content-type': 'application/json'}});
    }));
    const fixture = TestBed.createComponent(App);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => expect(component.selectedDevice()?.id).toBe('win-1'));
    await component.show('access');
    fixture.detectChanges();
    expect(component.canFull()).toBe(false);
    expect(component.needsLocalRepair()).toBe(true);
    const repairBox = fixture.nativeElement.querySelector('[data-testid="local-repair-flow"]') as HTMLElement;
    expect(repairBox).not.toBeNull();
    expect(repairBox.textContent).toContain('-EnableFullControl');
    component.windowsRepairMode.set('reset_standard');
    fixture.detectChanges();
    expect(repairBox.textContent).toContain('-ResetLocalPolicyToStandard');

    // Simulate device reconnecting after UAC repair
    const repairedWin = {
      ...brokenWin,
      capabilities: {
        local_max_permission_profile: 'FULL_CONTROL',
        privileged_helper: true,
        policy_error: null,
        agent_update_trust_configured: true,
      },
    };
    routes['GET /api/devices'] = {status: 200, body: {devices: [repairedWin]}};
    routes['GET /api/devices/win-1'] = {status: 200, body: {device: repairedWin}};
    await component.refresh(true);
    fixture.detectChanges();
    expect(component.canFull()).toBe(true);
    expect(component.needsLocalRepair()).toBe(false);
    fixture.destroy();
  });

  it('shows Windows complete uninstall and re-enroll commands in Access and after revoking a device', async () => {
    const winDevice = {
      id: 'win-rev-1',
      display_name: 'Office-PC',
      platform: 'Windows',
      status: 'online',
      connected: true,
      is_owner: true,
      managed_by_me: true,
      permission_profile: 'FULL_CONTROL',
      access_max_permission_profile: 'FULL_CONTROL',
      capabilities: {
        local_max_permission_profile: 'FULL_CONTROL',
        privileged_helper: true,
        policy_error: null,
        agent_update_trust_configured: true,
      },
      grants: [{subject: 'user@example.com', max_permission_profile: 'FULL_CONTROL'}],
    };
    const routes: Record<string, Reply> = {
      ...loggedInApi,
      'GET /api/devices': {status: 200, body: {devices: [winDevice]}},
      'GET /api/devices/win-rev-1': {status: 200, body: {device: winDevice}},
      'POST /api/managed-devices/win-rev-1/revoke': {status: 200, body: {ok: true}},
    };
    vi.stubGlobal('fetch', vi.fn(async (input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      const method = (init?.method || 'GET').toUpperCase();
      const reply = routes[`${method} ${url}`] ?? {status: 200, body: {}};
      return new Response(JSON.stringify(reply.body ?? {}), {status: reply.status ?? 200, headers: {'content-type': 'application/json'}});
    }));
    const fixture = TestBed.createComponent(App);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => expect(component.selectedDevice()?.id).toBe('win-rev-1'));
    await component.show('access');
    fixture.detectChanges();
    const lifecycle = fixture.nativeElement.querySelector('[data-testid="device-lifecycle-actions"]') as HTMLElement;
    expect(lifecycle).not.toBeNull();
    expect(lifecycle.textContent).toContain('/install/uninstall-windows');
    expect(lifecycle.textContent).toContain('-Complete');
    expect(lifecycle.textContent).toContain('-Reenroll');

    routes['GET /api/devices'] = {status: 200, body: {devices: []}};
    await component.revokeDevice();
    fixture.detectChanges();
    const banner = fixture.nativeElement.querySelector('[data-testid="revoked-lifecycle-guide"]') as HTMLElement;
    expect(banner).not.toBeNull();
    expect(banner.textContent).toContain('Office-PC');
    expect(banner.textContent).toContain('-Complete');
    expect(banner.textContent).toContain('-Reenroll');
    fixture.destroy();
  });

  it('toggles light and dark theme and persists cc-theme in localStorage', () => {
    localStorage.removeItem('cc-theme');
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    app.initTheme();
    expect(app.theme()).toBe('light');
    expect(document.documentElement.dataset['theme']).toBe('light');
    app.toggleTheme();
    expect(app.theme()).toBe('dark');
    expect(document.documentElement.dataset['theme']).toBe('dark');
    expect(localStorage.getItem('cc-theme')).toBe('dark');
    app.toggleTheme();
    expect(app.theme()).toBe('light');
    expect(localStorage.getItem('cc-theme')).toBe('light');
  });

  it('shows identity user name, email, initials, and Workspace session in the account menu', async () => {
    stubApi({
      ...loggedInApi,
      'GET /api/session': {
        body: {
          subject: 'opaque-subject-id-12345',
          auth_kind: 'oauth2-panel',
          scopes: ['commandcore:read', 'commandcore:standard', 'commandcore:full'],
          identity_signout_required: true,
        },
      },
      'GET /identity/api/get-session': {
        body: {
          user: { id: 'opaque-subject-id-12345', name: 'Ada Lovelace', email: 'ada@example.com' },
          session: { id: 'sess-1' },
        },
      },
    });
    const fixture = await mountWorkspace();
    await vi.waitFor(() => expect(fixture.componentInstance.identityUser()?.name).toBe('Ada Lovelace'));
    fixture.detectChanges();

    const trigger: HTMLButtonElement = fixture.nativeElement.querySelector('.account-trigger');
    expect(trigger.querySelector('.account-avatar')?.textContent?.trim()).toBe('AL');
    expect(trigger.querySelector('.account-trigger-name')?.textContent?.trim()).toBe('Ada');

    trigger.click();
    fixture.detectChanges();
    const popover = fixture.nativeElement.querySelector('.account-popover') as HTMLElement;
    expect(popover.textContent).toContain('Ada Lovelace');
    expect(popover.textContent).toContain('ada@example.com');
    expect(popover.textContent).toContain('Workspace session');
    expect(popover.textContent).not.toContain('Not applicable session');
    expect(popover.querySelector('a[href="/admin"]')).toBeNull();
    fixture.destroy();
  });

  it('falls back to a friendly account label instead of showing an opaque subject ID', async () => {
    stubApi({
      ...loggedInApi,
      'GET /api/session': {
        body: {
          subject: 'opaque-subject-id-98765',
          auth_kind: 'oauth2-panel',
          scopes: ['commandcore:read'],
        },
      },
    });
    const fixture = await mountWorkspace();
    const trigger: HTMLButtonElement = fixture.nativeElement.querySelector('.account-trigger');
    trigger.click();
    fixture.detectChanges();
    const meta = fixture.nativeElement.querySelector('.account-meta') as HTMLElement;
    expect(meta.querySelector('strong')?.textContent?.trim()).toBe('CommandCore account');
    expect(meta.textContent).toContain('Workspace session');
    expect(meta.textContent).not.toContain('Not applicable session');
    fixture.destroy();
  });

  it('shows fleet-wide update indicator, tile badges, and jumps to the outdated device hardware tab', async () => {
    const devA = {
      id: 'dev-current',
      display_name: 'Current Box',
      hostname: 'current.local',
      platform: 'linux',
      architecture: 'x86_64',
      status: 'online',
      connected: true,
      permission_profile: 'STANDARD',
      agent_version: '0.9.6',
      recommended_agent_version: '0.9.6',
      agent_update_available: false,
      capabilities: { agent_implementation: 'rust' },
    };
    const devB = {
      id: 'dev-old-mac',
      display_name: 'Studio Mac',
      hostname: 'studio-mac.local',
      platform: 'darwin',
      architecture: 'arm64',
      status: 'online',
      connected: true,
      permission_profile: 'STANDARD',
      agent_version: '0.9.5',
      recommended_agent_version: '0.9.6',
      agent_update_available: true,
      agent_update: {
        state: 'update_available',
        installed_version: '0.9.5',
        recommended_version: '0.9.6',
        available: true,
        can_start: false,
        blockers: ['agent_update_not_supported'],
      },
      capabilities: { agent_implementation: 'rust' },
    };
    stubApi({
      ...loggedInApi,
      'GET /api/devices': { body: { devices: [devA, devB] } },
      'GET /api/devices/dev-current': { body: { device: devA } },
      'GET /api/devices/dev-old-mac': { body: { device: devB } },
    });
    const fixture = await mountWorkspace();
    const host = fixture.nativeElement as HTMLElement;
    const fleetBtn = host.querySelector('.fleet-update-link') as HTMLButtonElement | null;
    expect(fleetBtn?.textContent).toContain('1 update');
    const badges = host.querySelectorAll('.tile-update-badge');
    expect(badges).toHaveLength(1);
    expect(badges[0].textContent).toContain('0.9.6');

    fleetBtn!.click();
    fixture.detectChanges(); await Promise.resolve(); fixture.detectChanges();
    const manualBox = host.querySelector('.manual-update-box') as HTMLElement | null;
    expect(manualBox?.textContent).toContain('macOS preview update');
    expect(manualBox?.querySelector('.manual-update-cmd')?.textContent).toContain('macos-preview/macos.sh');
    fixture.destroy();
  });

  it('returns platform-appropriate manual update guides across Windows, Linux, and Android', async () => {
    stubApi(loggedInApi);
    const fixture = await mountWorkspace();
    const cmp = fixture.componentInstance;
    expect(cmp.manualUpdateGuide({ id: 'w', display_name: 'Win', platform: 'windows' }).command).toContain('/install/windows-standard-ready');
    expect(cmp.manualUpdateGuide({ id: 'l', display_name: 'Lin', platform: 'linux' }).command).toContain('/install/linux-standard-ready');
    const androidGuide = cmp.manualUpdateGuide({ id: 'a', display_name: 'Phone', platform: 'android' });
    expect(androidGuide.label).toContain('Android');
    expect(androidGuide.command).toBeUndefined();
    fixture.destroy();
  });
});
