// Human-readable MCP presentation; tool identifiers and result schemas stay stable.
import {readFileSync} from "node:fs";
const icon=readFileSync(new URL("../assets/private-desktop.png",import.meta.url)).toString("base64");
export const serverIcon={src:"data:image/png;base64,"+icon,mimeType:"image/png",sizes:["128x128"]};
const presentation:Record<string,[string,string]>={
  file_info:["File information","Inspecting file information"],
  read_files:["Read files","Reading files"],
  list_directory:["List directory","Listing directory"],
  search_files:["Search files","Searching files"],
  write_file:["Write file","Writing file"],
  edit_block:["Edit text block","Editing text block"],
  edit_blocks:["Edit text blocks","Editing text blocks"],
  edit_files:["Edit multiple files","Processing file edits"],
  create_directory:["Create directory","Creating directory"],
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
  read_file_sections:["Read file sections","Reading file sections"],
  read_multiple_files:["Read multiple files","Reading multiple files"],
  get_file_info:["File details","Inspecting file details"],
  hash_file:["Hash file","Calculating file hash"],
  copy_file:["Copy file","Copying file"],
  delete_file:["Delete file","Processing deletion request"],
  read_binary:["Read binary file","Reading binary file"],
  write_binary:["Write binary file","Processing binary write"],
  read_document:["Read document","Reading document"],
  read_docx_xml:["Read DOCX XML","Reading document XML"],
  write_docx:["Create DOCX","Creating document"],
  edit_docx:["Edit DOCX","Editing document"],
  write_pdf:["Create PDF","Creating PDF"],
  read_spreadsheet:["Read spreadsheet","Reading spreadsheet"],
  write_spreadsheet:["Create spreadsheet","Creating spreadsheet"],
  edit_spreadsheet:["Edit spreadsheet","Editing spreadsheet"],
  edit_legacy_spreadsheet:["Edit legacy spreadsheet","Processing legacy spreadsheet edit"],
  edit_macro_spreadsheet:["Edit macro-enabled workbook","Processing workbook edit"],
  render_pdf_page:["Render PDF page","Rendering PDF page"],
  read_image:["Read image","Reading image preview"],
  start_search:["Start search","Starting search"],
  get_more_search_results:["Read search results","Retrieving search results"],
  list_searches:["List searches","Listing searches"],
  stop_search:["Stop search","Stopping search"],
  interact_with_process:["Interact with process","Sending terminal input"],
  force_terminate:["Terminate owned process","Terminating owned process"],
  list_devices:["List devices","Listing devices"],
  device_status:["Device status","Checking device status"],
  device_call:["Call peer device","Calling peer device"],
  system_info:["System information","Reading system information"],
  who_am_i:["Session identity","Checking session identity"],
  get_config:["Configuration","Reading configuration"],
  get_usage_stats:["Usage statistics","Reading usage statistics"],
  get_recent_tool_calls:["Recent tool calls","Reading recent tool calls"],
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
  delete_file:"⚠️ ", kill_process:"⚠️ ", browser_resume:"🔐 ", shutdown:"🔌 "
};
export function toolPresentation(name:string){
  const item=presentation[name];
  if(!item)throw new Error("Missing presentation for "+name);
  const [label,verb]=item;
  return {title:label,_meta:{"openai/toolInvocation/invoking":(invocationMarker[name]??"")+verb+"…","openai/toolInvocation/invoked":label}};
}

// The audit file retains every stage. Keep the console focused on decisions,
// outcomes and tunnel health, even when a client initializes on every call.
export function consoleMessage(event:string, description?:string):string|undefined {
  if(event==="initialize" || event==="tools/list" || event.startsWith("resources/") || event.startsWith("client.")) return;
  const tool=/^tool\.([a-z0-9_]+)\.([a-z_.]+) \|/.exec(event);
  if(event.startsWith("approval.controls_mounted "))return "Private Desktop review controls loaded in ChatGPT.";
  if(!tool) {
    const message=description ?? event;
    if(event==="tunnel.ready") return "✅ "+message;
    if(event.startsWith("tunnel.upstream_status | ")){
      const status=/\bstatus=([45][0-9]{2})\b/.exec(event)?.[1];
      const area=/\barea=(poll|response|mcp|health|connect)\b/.exec(event)?.[1];
      const suffix=area?" ("+area+")":"";
      if(status==="429") return "⚠️ Upstream tunnel returned HTTP 429"+suffix+" (rate limited); tunnel client will retry.";
      if(status==="401"||status==="403") return "⚠️ Upstream tunnel returned HTTP "+status+suffix+" (authentication rejected); check runtime key and tunnel association.";
      return "⚠️ Upstream tunnel returned HTTP "+(status??"error")+suffix+"; check service status.";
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
  if(stage==="approval.waiting")
    return "🔐 "+label+(event.includes("phase=output")?" — review the output in ChatGPT (queued).":" — approval queued for ChatGPT.");
  if(stage==="failed") return "⚠️ "+event;
  if(stage==="returned"){
    const time=/\belapsed=(\d+ms)\b/.exec(event)?.[1];
    return label+" completed"+(time?" ("+time+")":"")+".";
  }
}
