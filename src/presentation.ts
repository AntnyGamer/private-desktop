// Human-readable MCP presentation; tool identifiers and result schemas stay stable.
import {readFileSync} from "node:fs";
const icon=readFileSync(new URL("../windows/assets/private-desktop.png",import.meta.url)).toString("base64");
export const serverIcon={src:"data:image/png;base64,"+icon,mimeType:"image/png",sizes:["128x128"]};
const presentation:Record<string,[string,string]>={
  file_info:["File information","Inspecting file information"],
  read_files:["Read files","Reading files"],
  list_directory:["List directory","Listing directory"],
  write_file:["Write file","Writing file"],
  edit_files:["Edit files","Processing file edits"],
  replace_in_files:["Replace in files","Processing batch replacements"],
  diff_files:["Diff files","Comparing files"],
  archive_files:["Archive files","Processing archive"],
  read_sqlite:["Read SQLite","Inspecting SQLite database"],
  create_directory:["Create directory","Creating directory"],
  remove_directory:["Remove directory","Removing directory"],
  move_file:["Move file","Moving file"],
  start_process:["Start process","Starting process"],
  read_process_output:["Read terminal output","Reading terminal output"],
  send_input:["Send terminal input","Sending terminal input"],
  resize_terminal:["Resize terminal","Resizing terminal"],
  list_sessions:["List terminal sessions","Listing terminal sessions"],
  list_processes:["List processes","Listing processes"],
  stop_process:["Stop process","Stopping process"],
  read_file:["Read file","Reading file"],
  read_file_lines:["Read file lines","Reading file lines"],
  copy_file:["Copy file","Copying file"],
  delete_file:["Delete file","Processing deletion request"],
  read_binary:["Read binary file","Reading binary file"],
  write_binary:["Write binary file","Processing binary write"],
  read_docx_xml:["Read DOCX XML","Reading document XML"],
  edit_docx:["Edit DOCX","Editing document"],
  write_pdf:["Create PDF","Creating PDF"],
  edit_spreadsheet:["Edit spreadsheet","Editing spreadsheet"],
  start_search:["Start search","Starting search"],
  get_more_search_results:["Read search results","Retrieving search results"],
  list_searches:["List searches","Listing searches"],
  stop_search:["Stop search","Stopping search"],
  list_devices:["List devices","Listing devices"],
  device_status:["Device status","Checking device status"],
  device_call:["Call peer device","Calling peer device"],
  system_info:["System information","Reading system information"],
  get_config:["Configuration","Reading configuration"],
  get_usage_stats:["Usage statistics","Reading usage statistics"],
  list_remote_tool_calls:["Tool call history","Listing tool calls"],
  get_tool_result:["Recover tool result","Retrieving tool result"],
  read_url:["Read public URL","Fetching public URL"],
  browser_open:["Open browser","Opening isolated browser"],
  browser_attach:["Attach existing tab","Connecting to existing browser"],
  browser_resume:["Resume browser","Requesting signed-in page access"],
  browser_list:["List browser sessions","Listing browser sessions"],
  browser_navigate:["Navigate browser","Navigating browser"],
  browser_snapshot:["Inspect webpage","Reading webpage"],
  browser_click:["Click browser element","Processing browser click"],
  browser_fill:["Fill browser field","Processing browser field edit"],
  browser_scroll:["Scroll browser","Scrolling browser"],
  browser_screenshot:["Browser screenshot","Capturing browser screenshot"],
  browser_close:["Close browser","Closing isolated browser"],
  get_local_help:["Help","Reading help"],
  list_local_drives:["List drives","Checking drive capacity"],
  get_capabilities:["Capabilities","Checking capabilities"],
  process_info:["Process information","Inspecting process"],
  kill_process:["Terminate process","Processing process termination"],
  set_config_value:["Update configuration","Processing configuration change"],
  shutdown:["Disconnect","Processing disconnect request"]
};
// Highlight only the start of actions that merit extra attention. Keep the
// tool list and completed-call history readable even in long conversations.
const invocationMarker:Record<string,string>={
  delete_file:"⚠️ ", remove_directory:"⚠️ ", kill_process:"⚠️ ", browser_resume:"🔐 ", shutdown:"🔌 "
};
export function toolPresentation(name:string){
  const item=presentation[name];
  if(!item)throw new Error("Missing presentation for "+name);
  const [label,verb]=item;
  return {title:label,_meta:{"openai/toolInvocation/invoking":(invocationMarker[name]??"")+verb+"…","openai/toolInvocation/invoked":label}};
}

// Activity summaries are intentionally metadata-only. Never include raw paths,
// commands, queries, input, URLs, identifiers supplied by the user, or contents.
const amount=(value:unknown)=>typeof value==="number"&&Number.isSafeInteger(value)&&value>=0?value:undefined;
const countOf=(value:unknown)=>Array.isArray(value)?value.length:0;
const quantity=(n:number,unit:string)=>n+" "+(unit==="entry"&&n!==1?"entries":unit+(n===1?"":"s"));
const shellLabel=(value:unknown)=>value==="powershell"?"PowerShell":value==="cmd"?"CMD":value==="ssh"?"SSH":"terminal";
const safeWait=(value:unknown)=>value==="exit"?"exit":value==="prompt"?"prompt":value==="idle"?"idle":"output";
function commandFamily(value:unknown){
  if(typeof value!=="string")return "";
  // Return only fixed labels for recognizable command prefixes, even in a chain.
  const git=/^\s*git(?:\.exe)?\s+(status|diff|log|show|fetch|pull|push|commit|add|switch|branch|merge|rev-parse|ls-files|grep)\b/i.exec(value);
  if(git)return "starts with git "+git[1]!.toLowerCase();
  const gh=/^\s*gh(?:\.exe)?\s+(pr|issue|repo|release)\s+(view|list|create|edit|merge|checks|diff|close)\b/i.exec(value);
  if(gh)return "starts with gh "+gh[1]!.toLowerCase()+" "+gh[2]!.toLowerCase();
  const known=/^\s*(npm|node|python|pwsh|dotnet|tsc|Get-Content|Get-ChildItem|Get-Item|Get-FileHash|Select-String)\b/i.exec(value);
  return known?"starts with "+known[1]!.toLowerCase():"";
}
function fileKind(value:unknown){
  if(typeof value!=="string")return "";
  const ext=/\.(ts|tsx|js|jsx|ps1|cs|py|json|md|txt|csv|pdf|docx|xlsx|xls|xlsm|html|css|cmd|bat|zip|tar|gz|tgz|yml|yaml|toml|xml|sql|go|rs|java|c|cpp|h|sh|png|jpg|jpeg|webp)$/i.exec(value)?.[1]?.toLowerCase();
  return ext?ext.toUpperCase():"";
}
function fileKinds(values:unknown[]){
  const kinds=[...new Set(values.map(fileKind).filter(Boolean))];
  return kinds.length?"; "+kinds.slice(0,3).join(", ")+(kinds.length>3?", other types":""):"";
}
// Local console only, never appended to audit events or returned over MCP.
// Hide commands that may carry credentials even in Unrestricted mode.
export function localCommandPreview(command:string):string {
  if(/(?:password|passwd|passphrase|secret|token|api[_ -]?key|authorization|cookie|credential|private[_ -]?key|client[_ -]?secret|connection[_ -]?string|access[_ -]?key|securestring|encodedcommand|sshpass|net\s+use|(?:curl|wget)\s+[^\r\n]*?(?:-u\s|--user\b)|\b(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA|AIza|xox[baprs]-)[A-Za-z0-9_-]{8,}|https?:\/\/[^/\s]+:[^@\s]+@)/i.test(command))
    return "[command hidden: possible sensitive value]";
  // Escape terminal controls, bidi controls, newlines and tabs so a command
  // cannot impersonate another log line or send an escape sequence.
  const clipped=command.slice(0,3000);
  const safe=clipped.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g,c=>
    c==="\n"?"\\n":c==="\r"?"\\r":c==="\t"?"\\t":"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
  return safe+(command.length>clipped.length?" … [command truncated]":"");
}
export function activityRequest(name:string,a:Record<string,unknown>):string {
  switch(name){
    case "start_process":{
      const command=typeof a.command==="string"&&a.command.length>0;
      const wait=a.wait_for??(a.terminal==="native"||a.shell==="ssh"?"prompt":command?"exit":"output");
      return [shellLabel(a.shell)+(command?" command":" session"),a.terminal==="native"?"native terminal":"pipe",commandFamily(a.command),"wait for "+safeWait(wait)].filter(Boolean).join("; ");
    }
    case "read_process_output":return "existing terminal; wait for "+safeWait(a.wait_for);
    case "send_input":return "send input to existing terminal (input text hidden); wait for "+safeWait(a.wait_for);
    case "stop_process":return "stop an owned terminal session";
    case "resize_terminal":return "resize an owned terminal session";
    case "file_info":return quantity(countOf(a.paths),"path")+fileKinds(Array.isArray(a.paths)?a.paths:[])+(a.include_sha256===true?"; include hashes":"");
    case "read_files":return quantity(countOf(a.paths),"file")+fileKinds(Array.isArray(a.paths)?a.paths:[]);
    case "read_file":return "read file"+fileKinds([a.path]);
    case "read_file_lines":return quantity(Array.isArray(a.sections)?a.sections.length:1,"line range")+fileKinds(Array.isArray(a.sections)?a.sections.map(v=>v?.path):[a.path]);
    case "edit_files":return (a.apply===true?"apply edits to ":"preview edits for ")+quantity(countOf(a.files),"file")+fileKinds(Array.isArray(a.files)?a.files.map(v=>v?.path):[])+"; "+quantity(Array.isArray(a.files)?a.files.reduce((n,v)=>n+countOf(v?.edits),0):0,"replacement");
    case "replace_in_files":return (a.apply===true?"apply batch replace to ":"preview batch replace in ")+quantity(Array.isArray(a.expected_files)?a.expected_files.length:1,"path")+(a.regex===true?"; regex":"; literal");
    case "read_sqlite":return "SQLite "+(a.action==="query"?"query":a.action==="schema"?"schema":"tables")+fileKinds([a.path]);
    case "remove_directory":return (a.recursive===true?"recursive ":"empty ")+"directory ("+(a.mode==="permanent"?"permanent":"recycle")+")";
    case "write_file":return (a.mode==="append"?"append to file":a.mode==="replace"?"replace file":"create file")+fileKinds([a.path]);
    case "list_directory":return (a.format==="tree"?"directory tree":"directory listing")+(a.recursive===true?"; recursive":"");
    case "diff_files":return "compare file"+fileKinds([a.path,a.other_path]);
    case "archive_files":return (a.action==="create"?"create archive":a.action==="extract"?"extract archive":"list archive")+fileKinds([a.path]);
    case "delete_file":return quantity(1+countOf(a.additional),"file")+(a.mode==="recycle"?" (recycle)":" (permanent)");
    case "copy_file":case "move_file":return quantity(1+countOf(a.additional),"item");
    case "start_search":return (a.in_content===true?"file content":"file name")+"; "+(a.regex===true?"regex":"literal")+" search"+(countOf(a.exclude_directories)?"; "+quantity(countOf(a.exclude_directories),"directory exclusion"):"");
    case "get_more_search_results":return "next page of existing search";
    case "stop_search":return "cancel an owned search";
    case "device_status":return (a.all===true?"all registered devices":quantity(Array.isArray(a.devices)?a.devices.length:1,"device"))+(a.include_tools===false?"; compact status":"");
    case "device_call":return "registered remote PC";
    case "browser_attach":return a.list_tabs===true?"list existing browser tabs":"attach to existing browser tab";
    case "browser_open":return a.manual_sign_in===true?"isolated browser; manual sign-in":"isolated browser";
    case "read_url":return "public web request";
    default:return "";
  }
}
export function activityResult(name:string,text:string):string {
  // Parse only already-returnable JSON. Pick fixed labels and numeric counts,
  // never an arbitrary message or string from a result.
  if(!["start_process","send_input","read_process_output","start_search","get_more_search_results","edit_files","replace_in_files","read_files","read_file_lines","file_info","list_directory","copy_file","move_file","delete_file","read_sqlite","device_status"].includes(name))return "";
  try{
    const d=JSON.parse(text);
    if(!d||typeof d!=="object")return "";
    if(name==="start_process"||name==="send_input"||name==="read_process_output"){
      const exit=typeof d.exit==="number"&&Number.isSafeInteger(d.exit)?d.exit:undefined;
      const state=d.done===true?(exit===undefined?"process ended":"process exited "+exit):d.possiblePrompt===true?"prompt detected; process still running":"process still running";
      return state+"; "+quantity(typeof d.output==="string"?d.output.length:0,"character")+(d.more===true?"; more output available":"");
    }
    if(name==="start_search"||name==="get_more_search_results"){
      const available=amount(d.available)??countOf(d.results);
      return quantity(available,"match")+(d.error?"; search ended with an error":d.done===true?"; search finished":"; search continuing")+(d.truncated===true?"; results truncated":"")+(amount(d.scanned)!==undefined?"; "+quantity(amount(d.scanned)!,"entry")+" scanned":"");
    }
    if(name==="edit_files"){
      if(Array.isArray(d.committed))return quantity(d.committed.length,"file")+" saved"+(d.status==="partial_or_failed"?"; incomplete batch":"");
      return "edit preview returned";
    }
    if(name==="replace_in_files"){
      if(d.status==="preview")return quantity(amount(d.totalFiles)??0,"file")+"; "+quantity(amount(d.totalReplacements)??0,"replacement")+" previewed";
      if(Array.isArray(d.committed))return quantity(d.committed.length,"file")+" updated"+(d.status==="partial_or_failed"?"; incomplete batch":"");
      return "batch replace completed";
    }
    if(name==="read_sqlite"){
      if(d.action==="tables")return quantity(amount(d.count)??0,"table");
      if(d.action==="query")return quantity(amount(d.rowCount)??0,"row")+(d.truncated===true?"; truncated":"");
      return "schema returned";
    }
    if(name==="read_file_lines"){
      const rows=Array.isArray(d)?d:[d];
      const total=rows.reduce((n:number,v:any)=>n+(amount(v?.lineCount)??0),0);
      return quantity(total,"line")+" returned"+(rows.some((v:any)=>v&&v.error!==undefined)?"; some reads failed":"");
    }
    if(name==="read_files"||name==="file_info"){
      const rows=Array.isArray(d)?d:[d];
      return quantity(rows.length,"result")+(rows.some((v:any)=>v&&v.error!==undefined)?"; some requests failed":"");
    }
    if(name==="list_directory")return quantity(amount(d.entries)??countOf(d.results),"entry")+(d.complete===false||d.truncated===true?"; more may be available":"");
    if(name==="device_status"){
      const rows=Array.isArray(d.devices)?d.devices:[d];
      return rows.filter((v:any)=>v?.online===true).length+" of "+rows.length+" online";
    }
    if(Array.isArray(d.completed))return quantity(d.completed.length,"item")+" completed"+(d.status==="partial_or_failed"?"; incomplete batch":"");
  }catch{}
  return "";
}

// The audit file retains every stage. Keep the console focused on decisions,
// outcomes and tunnel health, even when a client initializes on every call.
export function consoleMessage(event:string, description?:string, detailed=false):string|undefined {
  if(event==="initialize" || event==="server/discover" || event==="tools/list" || event.startsWith("resources/") || event.startsWith("client.")) return;
  const tool=/^tool\.([a-z0-9_]+)\.([a-z_.]+) \|/.exec(event);
  if(event.startsWith("approval.controls_mounted "))return "Private Desktop review controls loaded in ChatGPT.";
  if(!tool) {
    const message=description ?? event;
    if(event==="tunnel.ready") return "✅ "+message;
    if(event.startsWith("tunnel.local_bridge_status | ")){
      const status=/\bstatus=([45][0-9]{2})\b/.exec(event)?.[1]??"error";
      const area=/\barea=([a-z_]+)\b/.exec(event)?.[1];
      const method=/\bmethod=([a-z0-9_/]+)\b/.exec(event)?.[1];
      const kind=/\berror_kind=([a-z0-9_]+)\b/.exec(event)?.[1];
      if(status==="400"&&method==="server/discover") return "Local bridge rejected server/discover (HTTP 400); client falls back to initialize automatically.";
      if(status==="405"&&area==="session_termination") return "Local bridge returned HTTP 405 for session termination (expected on stateless bridge); no action needed.";
      const detail=[area,method,kind].filter(Boolean).join(", ");
      return "⚠️ Local bridge returned HTTP "+status+(detail?" ("+detail+")":"")+"; the request did not complete.";
    }
    if(event.startsWith("tunnel.upstream_status | ")){
      const status=/\bstatus=([45][0-9]{2})\b/.exec(event)?.[1];
      const area=/\barea=(poll|response|mcp|health|connect|session_termination|oauth_discovery)\b/.exec(event)?.[1];
      const code=/\berror_code=([a-z0-9_]+)\b/.exec(event)?.[1];
      const suffix=area?" ("+area+(code?", "+code:"")+")":code?" ("+code+")":"";
      if(status==="429") return "⚠️ Upstream control plane returned HTTP 429"+suffix+" (rate limited); tunnel client retries automatically.";
      if(status==="401"||status==="403") return "⚠️ Upstream control plane returned HTTP "+status+suffix+" (authentication rejected); not retried — check runtime key and tunnel association.";
      if(status==="404") return "Upstream control plane returned HTTP 404"+suffix+" (request already fulfilled or expired); no retry needed.";
      if(status==="413") return "⚠️ Upstream control plane returned HTTP 413"+suffix+" (payload exceeded tunnel limit); not retried — request a smaller page.";
      if(status==="400") return "⚠️ Upstream control plane rejected "+ (area??"request") +" (HTTP 400"+(code?", "+code:"")+"); not retried automatically — check protocol or payload compatibility.";
      if(status&&status.startsWith("5")) return "⚠️ Upstream control plane returned HTTP "+status+suffix+" (service error); tunnel client retries automatically.";
      return "⚠️ Upstream control plane returned HTTP "+(status??"error")+suffix+"; check service status.";
    }
    if(event.startsWith("tunnel.poll_error | ")) return "⚠️ Tunnel polling error reported by tunnel client; retrying.";
    if(event.startsWith("tunnel.mcp_error | ")) return "⚠️ Tunnel MCP error reported by tunnel client.";
    if(event.startsWith("tunnel.connect_error | ")) return "⚠️ Tunnel connection error reported by tunnel client; retrying.";
    if(/^(?:tunnel\.(?:restart_limit|integrity_failed|stop_timeout)|doctor\.failed|request\.failed)(?:\s|$)/.test(event))
      return "⚠️ "+message;
    return message;
  }
  const [,name,stage]=tool;
  const label=presentation[name!]?.[0] ?? name;
  const activity=detailed?/\bactivity=([^|\r\n]{1,320})/.exec(event)?.[1]?.trim():undefined;
  if(detailed&&stage==="execution.started")return (presentation[name!]?.[1]??label)+(activity?" — "+activity:"")+"…";
  if(stage==="approval.waiting")
    return "🔐 "+label+(activity?" — "+activity:"")+(event.includes("phase=output")?" — review the output in ChatGPT (queued).":" — approval queued for ChatGPT.");
  if(stage==="failed") {
    if(!detailed)return "⚠️ "+event;
    const reason=/\breason=([a-zA-Z0-9_]+)\b/.exec(event)?.[1];
    const descriptions:Record<string,string>={
      local_refusal:"refused by local validation or policy",approval_declined:"declined in ChatGPT",
      approval_cancelled:"approval cancelled",approval_expired:"approval expired",request_cancelled:"request cancelled",
      request_cancelled_or_timed_out:"cancelled or timed out",execution_timeout:"operation timed out",
      ENOENT:"file or directory not found",EACCES:"access denied",EPERM:"Windows refused the operation",
      EEXIST:"destination already exists",ENOSPC:"insufficient disk space",EBUSY:"resource busy"
    };
    return "⚠️ "+label+(activity?" — "+activity:"")+" — "+(reason&&descriptions[reason]||"operation failed")+
      (event.includes("operation_may_have_run=true")?"; check the current state before retrying.":".");
  }
  if(stage==="returned"){
    const time=/\belapsed=(\d+ms)\b/.exec(event)?.[1];
    return label+(activity?" — "+activity:["start_process","read_process_output","send_input","start_search","get_more_search_results"].includes(name!)?" returned":" completed")+(time?" ("+time+")":"")+(detailed?".":"");
  }
}
