// Replacement for original/desktop/preload.cjs: exposes the same
// window.polygateDesktop / window.polygateUpdates surface the React app
// already calls, backed by Tauri commands + events instead of Electron IPC.
// Outside Tauri (plain browser / Vite dev without the shell) it installs
// nothing, so the dashboard keeps its browser behaviour exactly as before.
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

type View = { compact: boolean; pinned: boolean };

const on = <T,>(event: string, callback: (value: T) => void) => {
  let stop: (() => void) | undefined;
  let cancelled = false;
  void listen<T>(event, e => callback(e.payload)).then(un => { if (cancelled) un(); else stop = un; });
  return () => { cancelled = true; stop?.(); };
};

export function installTauriBridge() {
  const w = window as unknown as Record<string, unknown>;
  if (!('__TAURI_INTERNALS__' in w) || w.polygateDesktop) return;
  w.polygateUpdates = {
    getState: () => invoke('updates_state'),
    check: () => invoke('updates_check'),
    install: () => invoke('updates_install'),
    cancel: () => invoke('updates_cancel'),
    onState: (callback: (state: unknown) => void) => on('polygate:updates:changed', callback),
  };
  w.polygateDesktop = {
    getPrefs: () => invoke('desktop_prefs'),
    setCloseToTray: (value: unknown) => invoke('desktop_set_close_to_tray', { value: value === true }),
    // 0.8.0-beta.3 desktop.tsx: "Start with Windows" toggle, shown only
    // when desktop_prefs returns startup.available (src-tauri startup.rs:
    // Windows Run key / Linux autostart .desktop; hidden in dev builds).
    setStartup: (enabled: unknown, minimized: unknown) =>
      invoke('desktop_set_startup', { enabled: enabled === true, minimized: minimized === true }),
    setAppearance: (value: { mode?: unknown; background?: unknown } | null | undefined) =>
      invoke('desktop_set_appearance', { value: { mode: String(value?.mode || ''), background: String(value?.background || '') } }),
    getView: () => invoke('desktop_view'),
    setCompact: (value: unknown) => invoke('desktop_set_compact', { value: value === true }),
    setPinned: (value: unknown) => invoke('desktop_set_pinned', { value: value === true }),
    pickFolder: () => invoke('desktop_pick_folder'),
    onView: (callback: (view: View) => void) => on('polygate:desktop:view', callback),
  };
  // Electron: Ctrl+Shift+M in the window toggles compact/full (main.cjs
  // before-input-event). Same key handling here, in the page.
  window.addEventListener('keydown', e => {
    if (e.ctrlKey && e.shiftKey && !e.altKey && !e.metaKey && e.key.toLowerCase() === 'm') {
      e.preventDefault();
      void invoke<View>('desktop_view').then(v => invoke('desktop_set_compact', { value: !v.compact })).catch(() => {});
    }
  });
}
