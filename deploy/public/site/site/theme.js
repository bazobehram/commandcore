(()=>{
  const KEY='cc-theme';
  const root=document.documentElement;
  function read(){
    try{const v=localStorage.getItem(KEY);if(v==='dark'||v==='light')return v;}catch{}
    return 'light';
  }
  function apply(theme){
    root.dataset.theme=theme;
    const meta=document.querySelector('meta[name="theme-color"]');
    if(meta)meta.setAttribute('content',theme==='dark'?'#0f1522':'#f6f8fd');
    const btn=document.getElementById('theme-toggle');
    if(btn){
      btn.setAttribute('aria-pressed',theme==='dark'?'true':'false');
      btn.setAttribute('aria-label',theme==='dark'?'Switch to light theme':'Switch to dark theme');
      btn.title=theme==='dark'?'Switch to light theme':'Switch to dark theme';
      btn.textContent=theme==='dark'?'☀':'☾';
    }
  }
  apply(read());
  document.addEventListener('DOMContentLoaded',()=>{
    apply(read());
    const btn=document.getElementById('theme-toggle');
    if(btn){
      btn.addEventListener('click',()=>{
        const next=root.dataset.theme==='dark'?'light':'dark';
        try{localStorage.setItem(KEY,next);}catch{}
        apply(next);
      });
    }
  });
})();
