/* ATOMIC-GUARD: client-side defense in depth. Server authorization and CSP remain authoritative. */
(() => {
  "use strict";
  const forms=new Set(["regForm","logForm","recovery-email-form"]);
  const guards=new WeakMap();
  function permitted(raw){
    if(!raw)return false;
    try{
      const u=new URL(raw,window.location.href);
      return u.origin===window.location.origin||
        (u.protocol==="https:"&&!u.username&&!u.password&&!u.port&&(
          u.hostname==="challenges.cloudflare.com"||u.hostname==="hcaptcha.com"||u.hostname.endsWith(".hcaptcha.com")));
    }catch{return false;}
  }
  // Act as a fallback only. A mutation observer cannot prevent prior script execution.
  function inspect(node){
    if(node.nodeType!==1)return;
    const list=[node,...node.querySelectorAll("script,iframe,object,form")];
    for(const el of list){
      if(el.tagName==="FORM"&&forms.has(el.id))attach(el);
      if(el.tagName==="OBJECT"||(["SCRIPT","IFRAME"].includes(el.tagName)&&!permitted(el.getAttribute("src")))){
        el.remove();console.warn("atomic_unexpected_dom_resource");
      }
    }
  }
  function attach(form){
    if(!form||guards.has(form))return;
    const trap=document.createElement("input");
    trap.type="text";trap.name="website_url_verify";trap.autocomplete="off";trap.tabIndex=-1;
    trap.hidden=true;trap.setAttribute("aria-hidden","true");
    form.appendChild(trap);
    guards.set(form,{trap,created:performance.now(),interacted:false});
  }
  // Do not reject normal fast password-manager/autofill use: timing alone is advisory
  // for genuine user interaction. The honeypot never participates in submitted data.
  document.addEventListener("input",event=>{
    const guard=guards.get(event.target?.form);
    if(guard&&event.isTrusted&&event.target!==guard.trap)guard.interacted=true;
  },true);
  document.addEventListener("submit",event=>{
    const form=event.target;if(!forms.has(form.id))return;attach(form);
    const g=guards.get(form);
    const tooFast=performance.now()-g.created<2000&&!g.interacted&&!event.isTrusted;
    if(g.trap.value||tooFast){
      event.preventDefault();event.stopImmediatePropagation();g.trap.value="";
      console.warn("atomic_form_guard_rejected");
    }
  },true);
  for(const id of forms)attach(document.getElementById(id));
  new MutationObserver(records=>{for(const record of records)for(const node of record.addedNodes)inspect(node);})
    .observe(document.documentElement,{childList:true,subtree:true});
  // No global prototype freezing or forced cross-origin top navigation: both can break legitimate SDKs.
  if(window.self!==window.top)document.documentElement.hidden=true;
})();
