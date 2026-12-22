import {useEffect,useRef,useState} from 'react';
import {AlertCircle,Info,Loader2,Power,Route as RouteIcon,Waypoints} from 'lucide-react';
import {api,isCancelled} from './api';
import {Badge,Button,Toggle,usePoll} from './ui';
import type {Notice} from './panels';

// Tor exit prototype (opt-in, both modes): plain Tor, or Tor carried
// inside WARP. Mirrors the Psiphon panel shape; backend /admin/tor/*.
type TorInfo={installed:boolean;problem:string;platform:string;busy:string;lastError:string;running:boolean;live:number;ready:boolean;
  state:'stopped'|'starting'|'ready'|'failed';mode:'tor-only'|'warp-tor';port:number;exitIp:string;location:string;bootstrap:string;since:number;
  config:{enabled:boolean;autoStart:boolean;mode:'tor-only'|'warp-tor';bridges:'auto'|'always'|'off'|'custom';bridgeLines:string[]};
  route:{exists:boolean;enabled:boolean;inUse:boolean}};

export function TorPanel({notice,onChanged}:{notice:Notice;onChanged:()=>void}){
  const {data:s,reload,error}=usePoll<TorInfo>('/admin/tor/status',3000);
  const [busy,setBusy]=useState('');const [lines,setLines]=useState('');const [linesDirty,setLinesDirty]=useState(false);
  useEffect(()=>{if(s&&!linesDirty)setLines(s.config.bridgeLines.join('\n'));},[s,linesDirty]);
  const acting=useRef(false);
  async function run(name:string,path:string,body:unknown={},done=''){if(acting.current||s?.busy)return false;acting.current=true;setBusy(name);try{await api(path,body);if(done)notice(done);await reload();onChanged();return true;}catch(e){if(isCancelled(e))notice('Cancelled');else notice(String((e as Error)?.message||e),'error');await reload();return false;}finally{acting.current=false;setBusy('');}}
  const save=(patch:Partial<TorInfo['config']>,done='Tor settings saved')=>run('save','/admin/tor/settings',patch,done);
  if(!s)return <section className="section-block form-section psiphon-panel"><div className="section-top"><div className="section-title"><Waypoints size={19}/><h2>Tor</h2></div></div>
    {error?<div className="error-banner" role="alert"><AlertCircle size={16}/><span>{error}</span><Button onClick={()=>void reload()}>Try again</Button></div>:<div className="loading"><Loader2 className="spin"/> Checking Tor…</div>}</section>;
  const c=s.config;const working=!!busy||!!s.busy;
  const [tone,label]=!s.installed?['neutral','Not available']:!c.enabled?['neutral','Off (opt-in)']:s.ready?['healthy','Connected']:s.running?['cooldown','Bootstrapping']:s.state==='failed'?['error','Failed']:['neutral','Not running'];
  return <section className="section-block form-section psiphon-panel">
    <div className="section-top"><div className="section-title"><Waypoints size={19}/><h2>Tor</h2></div><Badge state={tone}>{label}</Badge></div>
    <p className="muted">Send model traffic through the Tor network, as one route named <b>Tor</b>. This is an opt-in prototype: it is off by default, never joins auto-rotation or the default route selection, and only carries traffic when you select it yourself. Only the gateway's own requests use it, never the rest of this computer.</p>
    <div className="error-banner" role="alert"><Info size={16}/><span>Tor is slow, its exit addresses have poor reputation with many providers (expect refusals and used-up answers), the exit IP rotates on its own, and there is no exit-country choice and no new-address button. Compare it against Psiphon and WARP before relying on it.</span></div>
    {!s.installed?<div className="error-banner" role="alert"><AlertCircle size={16}/><span>{s.problem}</span></div>:<>
      <div className="button-row">
        <Button variant="primary" disabled={working||!c.enabled||s.running} onClick={()=>run('connect','/admin/tor/connect',{},'Tor is bootstrapping (this can take minutes)')}>{busy==='connect'?<Loader2 size={15} className="spin"/>:<Power size={15}/>}Connect</Button>
        <Button disabled={working||!s.running} onClick={()=>run('disconnect','/admin/tor/disconnect',{},'Tor disconnected')}>Disconnect</Button>
        {s.route.exists&&s.route.enabled&&!s.route.inUse&&<Button disabled={working} onClick={()=>run('use','/admin/settings',{routeId:'tor',rotate:false},'Tor is now the route in use')}><RouteIcon size={15}/>Make it the route in use</Button>}
        {s.route.inUse&&<span className="psi-inuse"><RouteIcon size={15}/>Route in use</span>}
      </div>
      {s.lastError&&!working&&<div className="error-banner" role="alert"><AlertCircle size={16}/><span>{s.lastError}</span></div>}
      {(s.running||s.exitIp)&&<div className="psi-rows"><div className="psi-row">
        <div className="psi-name"><strong>{s.mode==='warp-tor'?'WARP → Tor':'Tor only'}</strong><small>{s.port?`SOCKS5 127.0.0.1:${s.port}`:''}</small></div>
        <div className="psi-exit"><span className="mono">{s.exitIp||'-'}</span><small>{s.location?`Exit in ${s.location}`:s.ready?'Finding the exit address…':s.bootstrap||'Bootstrapping…'}</small></div>
        <Badge state={tone}>{label}</Badge>
      </div></div>}

      <fieldset className="plain-fieldset" disabled={working}><div className="psi-mode" role="radiogroup" aria-label="Tor mode">
        <label className={c.mode==='tor-only'?'on':''}><input type="radio" name="tor-mode" checked={c.mode==='tor-only'} onChange={()=>void save({mode:'tor-only'},'Tor mode: Tor only')}/><span><strong>Tor only</strong><small>Plain Tor, no WARP tunnel. Your network sees a Tor connection (bridges below can hide that).</small></span></label>
        <label className={c.mode==='warp-tor'?'on':''}><input type="radio" name="tor-mode" checked={c.mode==='warp-tor'} onChange={()=>void save({mode:'warp-tor'},'Tor mode: WARP then Tor')}/><span><strong>WARP → Tor</strong><small>Tor carried inside a WARP tunnel: your network sees WARP, Tor sees a WARP exit, providers see a Tor exit. Uses its own WARP identity.</small></span></label>
      </div></fieldset>

      <fieldset className="plain-fieldset" disabled={working}><div className="psi-mode" role="radiogroup" aria-label="Tor bridges">
        <label className={c.bridges==='auto'?'on':''}><input type="radio" name="tor-bridges" checked={c.bridges==='auto'} onChange={()=>void save({bridges:'auto'},'Tor bridges: automatic')}/><span><strong>Bridges automatic</strong><small>Try Tor plainly first; fetch bridges itself when the network looks blocked.</small></span></label>
        <label className={c.bridges==='always'?'on':''}><input type="radio" name="tor-bridges" checked={c.bridges==='always'} onChange={()=>void save({bridges:'always'},'Tor bridges: always')}/><span><strong>Always bridges</strong><small>Go to fetched bridges at once, without trying plain Tor first.</small></span></label>
        <label className={c.bridges==='off'?'on':''}><input type="radio" name="tor-bridges" checked={c.bridges==='off'} onChange={()=>void save({bridges:'off'},'Tor bridges: off')}/><span><strong>No bridges</strong><small>Never use bridges, however blocked the network looks.</small></span></label>
        <label className={c.bridges==='custom'?'on':''}><input type="radio" name="tor-bridges" checked={c.bridges==='custom'} onChange={()=>void save({bridges:'custom',bridgeLines:lines.split('\n').map(l=>l.trim()).filter(Boolean)},'Tor bridges: your lines')}/><span><strong>Your bridge lines</strong><small>Use the obfs4 lines below instead of fetched bridges.</small></span></label>
      </div>
      <label className="field"><span>Custom bridge lines (one per line)</span>
        <textarea rows={4} value={lines} disabled={working} placeholder="obfs4 1.2.3.4:443 FINGERPRINT cert=… iat-mode=0" onChange={e=>{setLinesDirty(true);setLines(e.target.value);}}/></label>
      {linesDirty&&<div className="psi-apply"><span>Bridge lines changed.</span><Button variant="primary" disabled={working} onClick={()=>void save({bridges:'custom',bridgeLines:lines.split('\n').map(l=>l.trim()).filter(Boolean)},'Tor bridge lines saved').then(ok=>{if(ok)setLinesDirty(false);})}>Save bridge lines</Button></div>}

      <Toggle checked={c.autoStart} onChange={autoStart=>void save({autoStart},autoStart?'Tor connects when Polygate starts':'Tor waits for Connect')} label="Connect when Polygate starts" detail="Off by default. While Tor is the route in use it reconnects at start regardless, so requests are not left without their route."/>
      <Toggle checked={c.enabled} onChange={enabled=>void save({enabled},enabled?'Tor is on (still manual-only)':'Tor is off')} label="Tor enabled" detail="Opt-in. Turning it off disconnects Tor and takes the Tor route out of use. It never joins auto-rotation."/>
      </fieldset>
      <p className="muted fine-print"><Info size={14}/> Tor runs in the bundled Aether helper (arti) with the lyrebird pluggable transport for bridges ({s.platform}). Bootstrap can take minutes on a filtered network; status above follows its log and a trace through the Tor proxy.</p>
    </>}
  </section>;
}
