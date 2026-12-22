//! Turbo-dom captcha-backend spike (2026-12-19).
//! Modes: probe | sdk <path-to-AliyunCaptcha.js>
//! Isolated spike; implements nothing in shipped code.

use turbo_dom_browser_env::browser_env;

const PROBE_JS: &str = r#"
(() => {
  const t = (name, fn) => { try { return [name, fn()]; } catch (e) { return [name, 'THREW: ' + e]; } };
  const rows = [
    t('location.href', () => location.href),
    t('navigator.userAgent', () => navigator.userAgent),
    t('navigator.platform', () => navigator.platform),
    t('navigator.webdriver', () => navigator.webdriver),
    t('navigator.languages', () => JSON.stringify(navigator.languages)),
    t('navigator.vendor', () => navigator.vendor),
    t('navigator.hardwareConcurrency', () => navigator.hardwareConcurrency),
    t('navigator.deviceMemory', () => navigator.deviceMemory),
    t('navigator.plugins.length', () => navigator.plugins && navigator.plugins.length),
    t('navigator.mimeTypes.length', () => navigator.mimeTypes && navigator.mimeTypes.length),
    t('navigator.userAgentData', () => typeof navigator.userAgentData),
    t('navigator.connection', () => typeof navigator.connection),
    t('navigator.permissions', () => typeof navigator.permissions),
    t('navigator.mediaDevices', () => typeof navigator.mediaDevices),
    t('navigator.sendBeacon', () => typeof navigator.sendBeacon),
    t('screen', () => [screen.width, screen.height, screen.availWidth, screen.colorDepth].join('x')),
    t('inner/outer/dpr', () => [innerWidth, innerHeight, outerWidth, outerHeight, devicePixelRatio].join(',')),
    t('window.chrome', () => typeof window.chrome),
    t('fetch', () => typeof fetch),
    t('XMLHttpRequest', () => typeof XMLHttpRequest),
    t('WebSocket', () => typeof WebSocket),
    t('EventSource', () => typeof EventSource),
    t('Worker', () => typeof Worker),
    t('RTCPeerConnection', () => typeof RTCPeerConnection),
    t('AudioContext', () => typeof AudioContext),
    t('OfflineAudioContext', () => typeof OfflineAudioContext),
    t('indexedDB', () => typeof indexedDB),
    t('speechSynthesis', () => typeof speechSynthesis),
    t('OffscreenCanvas', () => typeof OffscreenCanvas),
    t('IntersectionObserver', () => typeof IntersectionObserver),
    t('ResizeObserver', () => typeof ResizeObserver),
    t('MutationObserver', () => typeof MutationObserver),
    t('matchMedia', () => typeof matchMedia),
    t('visualViewport', () => typeof visualViewport),
    t('requestAnimationFrame', () => typeof requestAnimationFrame),
    t('requestIdleCallback', () => typeof requestIdleCallback),
    t('MessageChannel', () => typeof MessageChannel),
    t('Notification', () => typeof Notification),
    t('document.fonts', () => typeof document.fonts),
    t('document.hidden/visibility', () => document.hidden + '/' + document.visibilityState),
    t('canvas 2d', () => { const c = document.createElement('canvas'); const x = c.getContext('2d'); return typeof x + ' toDataURL=' + (x ? c.toDataURL().slice(0, 30) : 'n/a'); }),
    t('canvas webgl', () => { const c = document.createElement('canvas'); const g = c.getContext('webgl') || c.getContext('experimental-webgl'); return g ? g.getParameter(g.VERSION) + ' vendor=' + g.getParameter(g.VENDOR) : 'null'; }),
    t('iframe contentWindow', () => { const f = document.createElement('iframe'); document.body.appendChild(f); return typeof f.contentWindow + '/' + typeof f.contentDocument; }),
    t('getBoundingClientRect #cap', () => { const r = document.getElementById('cap').getBoundingClientRect(); return [r.x, r.y, r.width, r.height].join(','); }),
    t('Event.isTrusted default', () => new MouseEvent('click').isTrusted),
    t('toString document.createElement', () => Function.prototype.toString.call(document.createElement)),
    t('toString navigator.sendBeacon', () => navigator.sendBeacon ? Function.prototype.toString.call(navigator.sendBeacon) : 'absent'),
    t('toString fetch', () => typeof fetch === 'function' ? Function.prototype.toString.call(fetch) : 'absent'),
    t('toString setTimeout', () => Function.prototype.toString.call(setTimeout)),
    t('toString HTMLCanvasElement.getContext', () => Function.prototype.toString.call(HTMLCanvasElement.prototype.getContext)),
    t('eval/new Function', () => eval('1+2') + '/' + new Function('return 3')()),
    t('crypto.getRandomValues', () => typeof crypto.getRandomValues),
    t('performance.now', () => typeof performance.now),
    t('localStorage', () => typeof localStorage),
    t('document.cookie', () => { document.cookie = 'spike=1'; return document.cookie; }),
  ];
  return rows.map(r => r[0] + ' = ' + r[1]).join('\n');
})()
"#;

fn eval(scope: &mut v8::PinScope, source: &str) -> Result<String, String> {
    v8::tc_scope!(let scope, scope);
    let src = v8::String::new(scope, source).ok_or("string alloc")?;
    let script = v8::Script::compile(scope, src, None).ok_or_else(|| {
        let e = scope.exception();
        format!(
            "compile: {}",
            e.map(|v| v.to_rust_string_lossy(scope))
                .unwrap_or_default()
        )
    })?;
    match script.run(scope) {
        Some(v) => Ok(v.to_rust_string_lossy(scope)),
        None => {
            let e = scope.exception();
            Err(format!(
                "run: {}",
                e.map(|v| v.to_rust_string_lossy(scope))
                    .unwrap_or_default()
            ))
        }
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "probe".into());
    let platform = v8::new_default_platform(0, false).make_shared();
    v8::V8::initialize_platform(platform);
    v8::V8::initialize();
    println!("V8 {}", v8::V8::get_version());
    let isolate = &mut v8::Isolate::new(Default::default());
    v8::scope!(let scope, isolate);
    let context = v8::Context::new(scope, Default::default());
    let scope = &mut v8::ContextScope::new(scope, context);
    let html = captcha_happy_rs::SOLVER_HTML;
    let t0 = std::time::Instant::now();
    browser_env::install_with_html(scope, html);
    println!("install_with_html: {:?}", t0.elapsed());

    match mode.as_str() {
        "probe" => match eval(scope, PROBE_JS) {
            Ok(out) => println!("{out}"),
            Err(e) => println!("PROBE FAILED: {e}"),
        },
        "sdk" => {
            let path = std::env::args().nth(2).expect("sdk <path>");
            let js = std::fs::read_to_string(&path).expect("read sdk");
            println!("sdk bytes: {}", js.len());
            // Host seam stubs: record network attempts instead of doing them.
            let stubs = r#"
              window.__spikeNet = [];
              window.__spikeErrors = [];
              addEventListener('error', e => window.__spikeErrors.push(String(e.message || e.error || e)));
              // Host polyfills the bare env does not supply (spike-grade).
              window.__timers = []; let __tid = 1;
              window.setTimeout = (fn, ms, ...a) => { const id = __tid++; window.__timers.push({id, fn, ms: ms||0, a, repeat:false}); return id; };
              window.setInterval = (fn, ms, ...a) => { const id = __tid++; window.__timers.push({id, fn, ms: ms||0, a, repeat:true}); return id; };
              window.clearTimeout = window.clearInterval = id => { window.__timers = window.__timers.filter(t => t.id !== id); };
              window.__flushTimers = (max) => { let n = 0; while (window.__timers.length && n < (max||200)) { const t = window.__timers.shift(); if (t.repeat) window.__timers.push(t); try { typeof t.fn === 'function' ? t.fn(...t.a) : eval(t.fn); } catch(e) { window.__spikeErrors.push('timer: ' + e); } n++; } return n; };
              window.crypto = { getRandomValues: arr => { for (let i=0;i<arr.length;i++) arr[i] = Math.floor(Math.random()*256); return arr; },
                randomUUID: () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random()*16|0; return (c=='x'?r:(r&0x3|0x8)).toString(16); }),
                subtle: { digest: () => Promise.reject(new Error('spike subtle')) } };
              window.innerWidth = 1264; window.innerHeight = 600; window.outerWidth = 1280; window.outerHeight = 680; window.devicePixelRatio = 1;
              try { Object.defineProperty(window, 'screen', {value: {width:1280,height:720,availWidth:1280,availHeight:680,availLeft:0,availTop:0,colorDepth:24,pixelDepth:24,orientation:{angle:0,type:'landscape-primary'}}, configurable:true}); } catch(e) {}
              const navPatch = { userAgent:'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36',
                platform:'Linux x86_64', vendor:'Google Inc.', webdriver:false, hardwareConcurrency:12, deviceMemory:8,
                languages:['en-US','en'], language:'en-US', maxTouchPoints:0, cookieEnabled:true,
                connection:{effectiveType:'4g',rtt:50,downlink:10,saveData:false},
                plugins:{length:3}, mimeTypes:{length:0},
                userAgentData:{brands:[{brand:'Chromium',version:'127'}],mobile:false,platform:'Linux',getHighEntropyValues:() => Promise.resolve({})},
                permissions:{query:() => Promise.resolve({state:'prompt'})},
                mediaDevices:{enumerateDevices:() => Promise.resolve([])},
                sendBeacon:() => true, clipboard:{}, geolocation:{}, credentials:{}, storage:{estimate:() => Promise.resolve({})}, usb:{}, bluetooth:{} };
              for (const [k,v] of Object.entries(navPatch)) { try { Object.defineProperty(navigator, k, {value:v, configurable:true}); } catch(e) { window.__spikeErrors.push('nav '+k+': '+e); } }
              window.chrome = { runtime:{}, loadTimes:() => ({}), csi:() => ({}) };
              window.requestIdleCallback = fn => window.setTimeout(() => fn({didTimeout:false,timeRemaining:() => 50}), 0);
              window.cancelIdleCallback = id => window.clearTimeout(id);
              window.RTCPeerConnection = class { constructor(){ } createDataChannel(){ return {}; } createOffer(){ return Promise.resolve({sdp:''}); } setLocalDescription(){ return Promise.resolve(); } close(){} };
              window.AudioContext = window.OfflineAudioContext = class { constructor(){ this.sampleRate=44100; this.destination={}; } createOscillator(){ return {connect(){},start(){},stop(){},frequency:{value:0}}; } createAnalyser(){ return {connect(){},getFloatFrequencyData(a){}}; } createGain(){ return {connect(){},gain:{value:1}}; } };
              window.indexedDB = { open: () => { const r={}; window.setTimeout(()=>r.onerror&&r.onerror({}),0); return r; } };
              window.speechSynthesis = { getVoices: () => [], speak(){}, cancel(){} };
              window.Notification = { permission:'default', requestPermission:() => Promise.resolve('denied') };
              window.EventSource = class { constructor(u){ window.__spikeNet.push('EventSource '+u); } close(){} };
              window.WebSocket = class { constructor(u){ window.__spikeNet.push('WebSocket '+u); } close(){} send(){} };
              window.fetch = (...a) => { window.__spikeNet.push('fetch ' + (a[0] && a[0].url || a[0])); return Promise.reject(new TypeError('spike: no network')); };
              const __xhrOpen = XMLHttpRequest.prototype.open, __xhrSend = XMLHttpRequest.prototype.send;
              XMLHttpRequest.prototype.open = function(m,u,...rest){ this.__spikeUrl = u; this.__spikeMethod = m; return __xhrOpen.call(this,m,u,...rest); };
              XMLHttpRequest.prototype.send = function(body){ window.__spikeNet.push('XHR ' + this.__spikeMethod + ' ' + this.__spikeUrl); return __xhrSend.call(this, body); };
            "#;
            println!("stubs: {:?}", eval(scope, stubs));
            let t0 = std::time::Instant::now();
            match eval(scope, &js) {
                Ok(v) => println!("sdk eval ok ({:?}): {}", t0.elapsed(), &v[..v.len().min(200)]),
                Err(e) => println!("sdk eval FAILED ({:?}): {}", t0.elapsed(), &e[..e.len().min(500)]),
            }
            println!(
                "typeof initAliyunCaptcha: {:?}",
                eval(scope, "typeof window.initAliyunCaptcha")
            );
            // Try init with dummy config; capture sync errors + callbacks.
            let init = r#"
              (() => {
                window.__spikeCb = [];
                try {
                  window.initAliyunCaptcha({
                    SceneId: 'spike-dummy', prefix: 'spike', mode: 'popup',
                    element: '#cap', button: '#btn',
                    success: v => window.__spikeCb.push('success'),
                    fail: v => window.__spikeCb.push('fail:' + JSON.stringify(v)),
                    onError: v => window.__spikeCb.push('onError:' + JSON.stringify(v)),
                    getInstance: v => window.__spikeCb.push('instance'),
                  });
                  return 'init returned';
                } catch (e) { return 'init THREW: ' + e + ' | ' + (e && e.stack || '').split('\n').slice(0,3).join(' <- '); }
              })()
            "#;
            println!("init: {:?}", eval(scope, init));
            for round in 0..5 {
                println!(
                    "flush[{round}]: {:?}",
                    eval(scope, "window.__flushTimers(200)")
                );
                println!(
                    "state[{round}]: {:?}",
                    eval(
                        scope,
                        "JSON.stringify({cb: window.__spikeCb, net: window.__spikeNet, errors: window.__spikeErrors, timers: window.__timers.length, capHTML: document.getElementById('cap').innerHTML.slice(0,300)})"
                    )
                );
            }
            println!("--- probe after sdk ---");
            match eval(scope, PROBE_JS) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("PROBE FAILED: {e}"),
            }
        }
        other => eprintln!("unknown mode {other}; use probe|sdk <path>"),
    }
}
