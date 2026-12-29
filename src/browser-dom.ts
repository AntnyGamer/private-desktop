export type SnapshotFilters={query?:string;role?:string;tag?:string;editable?:boolean;optionQuery?:string;includeText?:boolean;diagnosticsOnly?:boolean};

type ElementOption={value:string;label:string;selected?:boolean;disabled?:boolean};
export type Descriptor={
  tag:string;type:string;role:string;label:string;disabled:boolean;blocked:boolean;
  destination:string;fingerprint:string;idAttr:string;nameAttr:string;
  editable:boolean;readOnly?:boolean;required?:boolean;invalid?:boolean;
  value?:string;hasValue?:boolean;valueTruncated?:boolean;valueLength?:number;protectedValue?:boolean;
  selectedOption?:{value:string;label:string};selectedOptions?:{value:string;label:string}[];
  options?:ElementOption[];totalOptions?:number;optionsTruncated?:boolean;
  checked?:boolean|"mixed";indeterminate?:boolean;selected?:boolean;expanded?:boolean;pressed?:boolean|"mixed";valueNow?:number;
  ambiguous?:boolean;context?:string;matchIndex?:number;matchCount?:number;
};

type Control=HTMLElement|SVGElement;
type Scan=SnapshotFilters & {
  origin:string;unrestricted:boolean;includeText:boolean;textOffset:number;textLimit:number;
  elementOffset:number;elementLimit:number;
};
type Choice={value:string;label:string};
export type Expectation={fill?:string;option?:string;choice?:Choice};

// Playwright serializes this function into the document. Keep the inspector on
// a private JSHandle, never on window or the DOM. Snapshot, resolution and
// read-back must agree on labels, identity, visibility and protected fields.
export function inspectDocument({origin,unrestricted,includeText,textOffset,textLimit,elementOffset,elementLimit,query,role,tag,editable,optionQuery}:Scan){
  const checkOrigin=()=>{if(!unrestricted&&location.origin!==origin)throw new Error("Page origin changed");};
  checkOrigin();
  const norm=(s:string)=>s.replace(/\s+/g," ").trim();
  const candidates="a[href],button,input:not([type=hidden]),textarea,select,summary,[role=button],[role=link],[role=checkbox],[role=radio],[role=tab],[role=menuitem],[role=menuitemcheckbox],[role=menuitemradio],[role=option],[role=combobox],[role=switch],[role=textbox],[role=searchbox],[role=spinbutton],[role=slider],[contenteditable]:not([contenteditable=false])";
  const containerSelector='tr,[role="row"],fieldset,form,dialog,[role="dialog"],[role="alertdialog"],[role="listbox"],[role="menu"],section,article,[role="region"],[role="tabpanel"],[role="listitem"],li';
  const credentialRe=/(?:password|passwd|passphrase|secret|api.?key|access.?token|otp|one.?time.?code|credit.?card|cc-number|cvv|cvc|pin.?code)/i;
  const buttonTypes=new Set(["button","submit","reset"]);
  const buttonOrImageTypes=new Set(["button","submit","reset","image"]);
  const textboxTypes=new Set(["","text","email","url","tel"]);
  const blockedInputTypes=new Set(["password","file","hidden"]);
  const nonEditableInputTypes=new Set(["hidden","checkbox","radio","button","submit","reset","image","file"]);
  const editableInputTypes=new Set(["","text","search","email","url","tel","number"]);
  const isVisible=(el:HTMLElement|SVGElement)=>{
    const style=getComputedStyle(el);
    if(style.display==="none"||style.visibility==="hidden"||style.visibility==="collapse")return false;
    if(typeof (el as HTMLElement).checkVisibility==="function"&&!(el as HTMLElement).checkVisibility({checkVisibilityCSS:true})&&style.display!=="contents")return false;
    if(el.getClientRects().length===0){
      if(style.display!=="contents")return false;
      const range=document.createRange();
      range.selectNodeContents(el);
      if(range.getClientRects().length===0)return false;
    }
    return true;
  };
  function selectOptionsPreview(el:HTMLSelectElement,query:string|undefined):{options:ElementOption[];truncated:boolean}{
    const allOpts=el.options;
    const optQuery=norm(query??"").toLowerCase();
    const picked=new Set<number>();
    if(optQuery){
      for(let i=0;i<allOpts.length&&picked.size<20;i++){
        const o=allOpts[i]!;
        const lbl=norm(o.label||o.textContent||"").toLowerCase();
        if(o.value.toLowerCase().includes(optQuery)||lbl.includes(optQuery))picked.add(i);
      }
    }else{
      for(const option of el.selectedOptions){if(picked.size===20)break;picked.add(option.index);}
      for(let i=0;i<allOpts.length&&picked.size<20;i++)picked.add(i);
    }
    const ordered=[...picked].sort((a,b)=>a-b);
    const options=ordered.map(i=>{
      const o=allOpts[i]!;
      const opt:ElementOption={value:o.value.slice(0,120),label:norm(o.label||o.textContent||"").slice(0,120)};
      if(o.selected)opt.selected=true;
      if(o.matches(":disabled"))opt.disabled=true;
      return opt;
    });
    return {options,truncated:allOpts.length>ordered.length};
  }
  function describe(el:Control,containerCache?:Map<Element,string>):Descriptor{
    const tag=el.tagName.toLowerCase(),type=(el.getAttribute("type")??"").toLowerCase();
    const explicitRole=(el.getAttribute("role")??"").trim().toLowerCase();
    const name=el.getAttribute("name")??"";
    const autocomplete=el.getAttribute("autocomplete")??"";
    const idAttr=el.getAttribute("id")??"";
    const root=el.getRootNode() as Document|ShadowRoot;
    const resolveIds=(ids:string|null)=>{
      if(!ids)return "";
      const parts:string[]=[];
      for(const token of ids.trim().split(/\s+/)){
        if(!token)continue;
        const node=(typeof root.getElementById==="function"?root.getElementById(token):null)??document.getElementById(token);
        if(node){const t=norm((node as HTMLElement).innerText||node.textContent||"");if(t)parts.push(t);}
      }
      return parts.join(" ");
    };
    const labels=el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?
      Array.from(el.labels??[]).map(x=>x.innerText||x.textContent||"").join(" "):"";
    const ariaLabel=el.getAttribute("aria-label")??"";
    const ariaLabelledBy=resolveIds(el.getAttribute("aria-labelledby"));
    const placeholder=el.getAttribute("placeholder")??"";
    const isFormControl=tag==="input"||tag==="textarea"||tag==="select";
    const ownText=isFormControl?"":((el as HTMLElement).innerText||el.textContent||"");
    const title=el.getAttribute("title")??"";
    const buttonText=el instanceof HTMLInputElement&&buttonTypes.has(type)?el.value:"";
    const label=norm(ariaLabel||ariaLabelledBy||labels||placeholder||buttonText||ownText||title||name||tag).slice(0,160)||tag;
    const implicitRole=tag==="a"?"link":tag==="button"||tag==="summary"?"button":tag==="textarea"?"textbox":
      tag==="select"?((el as HTMLSelectElement).multiple||(el as HTMLSelectElement).size>1?"listbox":"combobox"):
      tag==="input"?(type==="checkbox"?"checkbox":type==="radio"?"radio":buttonOrImageTypes.has(type)?"button":
        type==="number"?"spinbutton":type==="range"?"slider":type==="search"?"searchbox":
        textboxTypes.has(type)?"textbox":""):
      el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable?"textbox":"";
    const role=explicitRole||implicitRole;
    const disabled=el.matches(":disabled")||!!el.closest('[inert],[aria-disabled="true" i]');
    const form=el instanceof HTMLButtonElement||el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?el.form:null;
    let destination="";
    try{
      destination=el instanceof HTMLAnchorElement?el.href:
        form?(el.getAttribute("formaction")?new URL(el.getAttribute("formaction")!,document.baseURI).href:form.action):"";
    }catch{destination="";}
    const readOnly=el.hasAttribute("readonly")||el.getAttribute("aria-readonly")==="true";
    const required=el.hasAttribute("required")||el.getAttribute("aria-required")==="true";
    const invalid=el.getAttribute("aria-invalid")==="true"||(el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?Boolean(el.validity&&!el.validity.valid&&el.willValidate&&el.value!==""):false);
    const ariaChecked=el.getAttribute("aria-checked");
    const checked:boolean|"mixed"|undefined=el instanceof HTMLInputElement&&(type==="checkbox"||type==="radio")?el.checked:
      ariaChecked==="true"?true:ariaChecked==="false"?false:ariaChecked==="mixed"?"mixed":undefined;
    const indeterminate=el instanceof HTMLInputElement&&type==="checkbox"&&el.indeterminate?true:undefined;
    const selected=el.getAttribute("aria-selected")==="true"?true:el.getAttribute("aria-selected")==="false"?false:undefined;
    const expanded=el.getAttribute("aria-expanded")==="true"?true:el.getAttribute("aria-expanded")==="false"?false:undefined;
    const ariaPressed=el.getAttribute("aria-pressed");
    const pressed:boolean|"mixed"|undefined=ariaPressed==="true"?true:ariaPressed==="false"?false:ariaPressed==="mixed"?"mixed":undefined;
    const rawValueNow=el.getAttribute("aria-valuenow");
    const valueNow=rawValueNow!==null&&rawValueNow.trim()!==""&&Number.isFinite(Number(rawValueNow))?Number(rawValueNow):undefined;
    const isCredentialTarget=isFormControl||(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false");
    const credential=isCredentialTarget&&credentialRe.test([type,name,autocomplete,label].join(" "));
    const isPassword=tag==="input"&&type==="password";
    const blocked=unrestricted?type==="hidden":credential||blockedInputTypes.has(type);
    const editable=!blocked&&!disabled&&!readOnly&&((tag==="input"&&(unrestricted?!nonEditableInputTypes.has(type):editableInputTypes.has(type)))||tag==="textarea"||(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable));
    // Keep target identity private so a same-label link/form cannot silently change destination.
    // Exclude live checked/selected/expanded state from fingerprint so earlier batch steps do not
    // falsely invalidate unrelated controls while still binding navigation targets strictly.
    const fingerprint=JSON.stringify([idAttr,name,autocomplete,destination,el.getAttribute("target"),
      el.getAttribute("formmethod"),form?.method,form?.target,form?.id,el.getAttribute("formtarget"),el.getAttribute("onclick"),
      el.getAttribute("oninput"),el.getAttribute("onchange"),el.getAttribute("onkeydown"),el.getAttribute("onkeyup"),el.getAttribute("aria-controls"),readOnly]);

    let value:string|undefined,hasValue:boolean|undefined,valueTruncated:boolean|undefined,valueLength:number|undefined,protectedValue:boolean|undefined;
    let selectedOption:{value:string;label:string}|undefined,selectedOptions:{value:string;label:string}[]|undefined;
    let totalOptions:number|undefined;
    if(isPassword){
      hasValue=(el as HTMLInputElement).value.length>0;
      protectedValue=true;
    }else if(!blocked){
      if(el instanceof HTMLTextAreaElement||(el instanceof HTMLInputElement&&!nonEditableInputTypes.has(type))){
        const raw=el.value;
        hasValue=raw.length>0;
        value=raw.slice(0,300);
        if(raw.length>300){valueTruncated=true;valueLength=raw.length;}
      }else if(el instanceof HTMLSelectElement){
        const allOpts=el.options;
        const chosen=Array.from(el.selectedOptions).map(o=>({value:o.value.slice(0,120),label:norm(o.label||o.textContent||"").slice(0,120)}));
        totalOptions=allOpts.length;
        if(el.multiple){
          selectedOptions=chosen.slice(0,20);
          hasValue=chosen.length>0;
          value=chosen.map(o=>o.value||o.label).join(", ").slice(0,300);
        }else{
          selectedOption=chosen[0];
          const raw=el.value;
          hasValue=Boolean(selectedOption&&(selectedOption.value!==""||selectedOption.label!==""));
          value=raw.slice(0,300);
        }
      }else if(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable){
        const raw=((el as HTMLElement).innerText??el.textContent??"").replace(/\r\n/g,"\n").trimEnd();
        hasValue=raw.length>0;
        value=raw.slice(0,300);
        if(raw.length>300){valueTruncated=true;valueLength=raw.length;}
      }
    }

    let context="";
    let cur:Element|null=el.parentElement??(root instanceof ShadowRoot?root.host:null);
    for(let depth=0;cur&&depth<12;depth++){
      if(cur.matches(containerSelector)){
        let candidate=containerCache?.get(cur);
        if(candidate===undefined){
          const cTag=cur.tagName.toLowerCase();
          const cRole=(cur.getAttribute("role")??"").toLowerCase();
          const cLabel=cur.getAttribute("aria-label");
          const cLabelled=resolveIds(cur.getAttribute("aria-labelledby"));
          if(cLabel)candidate=cLabel;
          else if(cLabelled)candidate=cLabelled;
          else if(cTag==="fieldset"){const leg=cur.querySelector(":scope > legend");candidate=leg?.textContent??"";}
          else if(cTag==="tr"||cRole==="row"||cRole==="listitem"||cTag==="li"){
            candidate=((cur as HTMLElement).innerText??cur.textContent??"").slice(0,220);
          }else{
            const heading=cur.querySelector("h1,h2,h3,h4,h5,h6,[role='heading']");
            candidate=heading?.textContent??"";
          }
          candidate=norm(candidate).slice(0,120);
          containerCache?.set(cur,candidate);
        }
        if(candidate&&candidate.toLowerCase()!==label.toLowerCase()){context=candidate;break;}
      }
      const curRoot=cur.getRootNode();
      cur=cur.parentElement??(curRoot instanceof ShadowRoot?curRoot.host:null);
    }

    const out:Descriptor={tag,type,role,label,disabled,blocked,destination,fingerprint,idAttr,nameAttr:name,editable};
    if(readOnly)out.readOnly=true;
    if(required)out.required=true;
    if(invalid)out.invalid=true;
    if(value!==undefined)out.value=value;
    if(hasValue!==undefined)out.hasValue=hasValue;
    if(valueTruncated){out.valueTruncated=true;out.valueLength=valueLength;}
    if(protectedValue)out.protectedValue=true;
    if(selectedOption)out.selectedOption=selectedOption;
    if(selectedOptions)out.selectedOptions=selectedOptions;
    if(totalOptions!==undefined)out.totalOptions=totalOptions;
    if(checked!==undefined)out.checked=checked;
    if(indeterminate)out.indeterminate=true;
    if(selected!==undefined)out.selected=selected;
    if(expanded!==undefined)out.expanded=expanded;
    if(pressed!==undefined)out.pressed=pressed;
    if(valueNow!==undefined)out.valueNow=valueNow;
    if(context)out.context=context;
    return out;
  }
  const panelSelector='dialog[open],[role="dialog"],[role="alertdialog"],[role="listbox"],[role="menu"]';
  function visiblePanels(el:Control){
    const panels=Array.from(document.querySelectorAll<Control>(panelSelector));
    let root=el.getRootNode();
    while(root instanceof ShadowRoot){
      panels.push(...root.querySelectorAll<Control>(panelSelector));
      root=root.host.getRootNode();
    }
    return panels.filter(p=>{try{return isVisible(p);}catch{return false;}});
  }
  const identity=(d:Descriptor)=>JSON.stringify([d.tag,d.type,d.role,d.label,d.context,d.fingerprint]);

  // Count identities before filtering or pagination. An ordinal is not proof
  // of identity after rows have been reordered or removed.
  function* controls(onIframe?:()=>void){
    if(!document.documentElement)return;
    const stack:Element[]=[document.documentElement];
    while(stack.length){
      const el=stack.pop()! as Control;
      if(onIframe&&el.tagName?.toLowerCase()==="iframe")onIframe();
      try{if(el.matches(candidates))yield el;}catch{}
      try{for(let child=el.shadowRoot?.lastElementChild;child;child=child.previousElementSibling)stack.push(child);}catch{}
      try{for(let child=el.lastElementChild;child;child=child.previousElementSibling)stack.push(child);}catch{}
    }
  }
  const maxScan=10000,maxVisited=50000;
  function scan(){
    if(elementLimit<=0){
      const body=includeText?document.body?.innerText??"":"";
      return {
        nodes:[] as Control[],
        state:{
          title:document.title.slice(0,250),text:body.slice(textOffset,textOffset+textLimit),totalText:body.length,
          descriptors:[] as Descriptor[],totalCandidates:0,totalMatched:0,iframeCount:0,truncated:false,skippedElements:0,
          nextElementOffset:null
        }
      };
    }
    const q=norm(query??"").toLowerCase(),r=norm(role??"").toLowerCase(),t=norm(tag??"").toLowerCase();
    const unique=new Map<string,Descriptor>();
    const counts=new Map<string,number>();
    const containerCache=new Map<Element,string>();
    const matches:{el:Control;desc:Descriptor;panel:boolean}[]=[];
    let totalCandidates=0,truncated=false,iframeCount=0,visited=0,skippedElements=0;
    for(const el of controls(()=>{iframeCount++;})){
      if(++visited>maxVisited){truncated=true;break;}
      let d:Descriptor;
      try{
        if(!isVisible(el))continue;
        if(totalCandidates===maxScan){truncated=true;break;}
        totalCandidates++;
        if(t&&el.tagName.toLowerCase()!==t)continue;
        d=describe(el,containerCache);
      }catch{skippedElements++;continue;}
      if(d.blocked||r&&d.role!==r)continue;
      const key=identity(d),prior=unique.get(key);
      if(prior){prior.ambiguous=true;d.ambiguous=true;}
      else unique.set(key,d);
      if(editable!==undefined&&editable!==d.editable)continue;
      if(q&&![d.label,d.role,d.tag,d.type,el.getAttribute("placeholder"),d.nameAttr,d.value,d.context,
        d.selectedOption?.label,d.selectedOptions?.map(o=>o.label).join(" ")].join(" ").toLowerCase().includes(q))continue;
      const label=d.label.toLowerCase();
      counts.set(label,(counts.get(label)??0)+1);
      matches.push({el,desc:d,panel:!!el.closest(panelSelector)});
    }
    // Keep active dialog and menu controls on the first page of a dense UI.
    matches.sort((a,b)=>Number(b.panel)-Number(a.panel));
    const seen=new Map<string,number>();
    for(const {desc} of matches){
      if(truncated)desc.ambiguous=true;
      const label=desc.label.toLowerCase(),total=counts.get(label)!;
      if(total>1){
        desc.matchCount=total;
        desc.matchIndex=seen.get(label)??0;
        seen.set(label,desc.matchIndex+1);
      }
    }
    const slice=matches.slice(elementOffset,elementOffset+elementLimit);
    for(const {el,desc} of slice){
      if(el instanceof HTMLSelectElement&&!desc.blocked){
        const preview=selectOptionsPreview(el,optionQuery);
        desc.options=preview.options;
        if(preview.truncated)desc.optionsTruncated=true;
      }
    }
    const body=includeText?document.body?.innerText??"":"";
    return {
      nodes:slice.map(item=>item.el),
      state:{
        title:document.title.slice(0,250),text:body.slice(textOffset,textOffset+textLimit),totalText:body.length,
        descriptors:slice.map(item=>item.desc),totalCandidates,totalMatched:matches.length,iframeCount,truncated,skippedElements,
        nextElementOffset:elementOffset+slice.length<matches.length?elementOffset+slice.length:null
      }
    };
  }
  const {nodes,state}=scan();
  function replacement(index:number){
    const original=state.descriptors[index]!;
    if(original.ambiguous)return null;
    const key=identity(original);
    let match:Control|null=null,count=0;
    for(const el of controls()){
      if(++count>maxScan)return null;
      try{
        if(el.tagName.toLowerCase()!==original.tag||el.id!==original.idAttr||!isVisible(el))continue;
        const d=describe(el);
        if(d.blocked||identity(d)!==key)continue;
        if(match)return null;
        match=el;
      }catch{continue;}
    }
    return match;
  }
  function resolve(index:number){
    checkOrigin();
    const el=nodes[index]!;
    return el.isConnected?el:replacement(index);
  }
  function selectChoice(el:HTMLSelectElement,option:string):{choice?:Choice;error?:string}{
    const options=Array.from(el.options);
    const exact=options.filter(o=>o.value===option);
    const label=norm(option).toLowerCase();
    const matches=exact.length?exact:options.filter(o=>norm(o.label).toLowerCase()===label);
    if(!matches.length)return {error:"No dropdown option matches that value or label."};
    if(matches.length!==1)return {error:"Ambiguous dropdown option. Specify a unique value or label."};
    const chosen=matches[0]!;
    if(chosen.matches(":disabled"))return {error:"The selected dropdown option is disabled."};
    return {choice:{value:chosen.value,label:chosen.label}};
  }
  function read(el:Control,expected:Expectation){
    const current=describe(el);
    let matched:boolean|undefined,choice=expected.choice,error:string|undefined;
    if(!current.blocked&&!current.protectedValue){
      if(el instanceof HTMLSelectElement){
        if(expected.option!==undefined)({choice,error}=selectChoice(el,expected.option));
        if(choice){
          const selected=el.selectedOptions;
          matched=selected.length===1&&selected[0]!.value===choice.value&&selected[0]!.label===choice.label;
        }
      }else if(expected.fill!==undefined){
        const raw=el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement?el.value:(el as HTMLElement).innerText;
        matched=raw?.replace(/\r\n?/g,"\n")===expected.fill.replace(/\r\n?/g,"\n");
      }
    }
    return {current,matched,choice,error};
  }

  let panels:Control[]=[];
  let focused=false;
  async function before(el:Control,index:number,expected:Expectation){
    checkOrigin();
    // Dependent dropdowns often start with just a placeholder. Observe the
    // options themselves before deciding the requested choice is missing.
    if(el instanceof HTMLSelectElement&&expected.option!==undefined&&el.options.length<=1&&!selectChoice(el,expected.option).choice){
      await new Promise<void>(resolve=>{
        const finish=()=>{observer.disconnect();clearTimeout(timer);resolve();};
        const observer=new MutationObserver(()=>{
          if(!el.isConnected||selectChoice(el,expected.option!).choice)finish();
        });
        const timer=setTimeout(finish,500);
        observer.observe(el,{childList:true,subtree:true,attributes:true,characterData:true});
      });
      checkOrigin();
    }
    try{
      if(!el.isConnected||!isVisible(el))return;
      const data=read(el,expected);
      focused=el.matches(":focus");
      panels=visiblePanels(el);
      // ElementHandle.press can send to the currently focused control if the
      // target is inert behind a modal. Never send input across that boundary.
      const modal=panels.findLast(p=>p.matches(':modal,[aria-modal="true"]'));
      if(modal){
        let host:Element=el;
        while(!modal.contains(host)){
          const root=host.getRootNode();
          if(!(root instanceof ShadowRoot))return;
          host=root.host;
        }
      }
      const refreshed=nodes[index]!==el;
      nodes[index]=el;
      // Choose one activation path up front. Space works for styled native
      // inputs covered by their labels and keyboard-operated ARIA controls.
      const keyboard=el instanceof HTMLInputElement&&["checkbox","radio"].includes(el.type)||
        el.tabIndex>=0&&(el.hasAttribute("onkeydown")||el.hasAttribute("onkeyup")||getComputedStyle(el).pointerEvents==="none");
      return {...data,refreshed,keyboard};
    }catch{return;}
  }
  function after(index:number,expected:Expectation){
    checkOrigin();
    const visible=visiblePanels(nodes[index]!);
    const panel=visible.some(p=>!panels.includes(p))?"opened":panels.some(p=>!visible.includes(p))?"closed":undefined;
    let el:Control|null;
    try{el=resolve(index);if(!el||!isVisible(el))return {panel};}catch{return {panel};}
    const data=read(el,expected);
    const original=state.descriptors[index]!;
    const current=data.current;
    if(current.blocked||current.fingerprint!==original.fingerprint||current.tag!==original.tag||
      current.type!==original.type||current.role!==original.role)return {panel};
    return {panel,current,matched:data.matched,hovered:el.matches(":hover"),focusChanged:!focused&&el.matches(":focus")};
  }
  // Read-only checks can observe a used ref without rearming it or taking a snapshot.
  function observe(index:number){
    const el=resolve(index);
    if(!el||!isVisible(el))return;
    const current=describe(el);
    if(current.blocked||identity(current)!==identity(state.descriptors[index]!))return;
    const {disabled,checked,indeterminate,expanded,selected}=current;
    return {disabled,checked,indeterminate,expanded,selected};
  }
  return {state,resolve,before,after,observe};
}
