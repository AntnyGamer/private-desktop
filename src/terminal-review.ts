import {randomBytes,timingSafeEqual} from "node:crypto";
import {readFileSync} from "node:fs";
import type {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
import {z} from "zod";
import {reject} from "./local.ts";

// These are complete commands, never a prefix rule or an expression parser.
// No switches, expansion, redirection, separators, Unicode lookalikes or input.
export function routineDiagnostic(args:{
  shell:string;command?:string;terminal:string;host?:string;share_text_output?:boolean
}){
  const s=args.command;
  if(!s||s.length>512||args.terminal!=="pipe"||args.host!==undefined||
      args.share_text_output===false||/[^\x20-\x7e]/.test(s))return false;
  if(args.shell==="cmd")
    return /^(?:ver|cd|chdir|echo [a-z0-9][a-z0-9 _.,:-]*)$/i.test(s);
  return args.shell==="powershell"&&
    /^(?:Get-Location|pwd|Get-Date|\$PWD\.Path|\$PSVersionTable\.PSVersion(?:\.ToString\(\))?)$/i.test(s);
}

// Only a locally entered exact string can match. A changed argument,
// different interpreter or explicit working directory needs fresh consent.
export function savedWorkspaceCommand(args:{
  shell:string;command?:string;cwd?:string;host?:string;terminal:string;share_text_output?:boolean
},commands:readonly string[]){
  return (args.shell==="cmd"||args.shell==="powershell")&&args.terminal==="pipe"&&
    args.cwd===undefined&&args.host===undefined&&args.share_text_output!==false&&
    !!args.command&&commands.includes(args.shell+" "+args.command);
}

const uri="ui://private-desktop/review-v2.html";
const html=readFileSync(new URL("./terminal-review.html",import.meta.url),"utf8");
type CardData={id:string;proof:string;exact:string;phase:"request"|"output";tool:string};
type Decision=(signal:AbortSignal,choice:"allow"|"deny"|"expired")=>Promise<{isError:boolean;next?:CardData}>;
type Pending={card:CardData;proof:Buffer;decide:Decision;timer:NodeJS.Timeout};

// Only enable this transport for an explicitly trusted, UI-capable host.
// Request IDs are public. The single-use capability travels only in UI metadata.
export class ApprovalCards {
  pending=new Map<string,Pending>();
  metadata(){
    return {ui:{resourceUri:uri},"openai/outputTemplate":uri};
  }
  issue(id:string,tool:string,phase:CardData["phase"],preview:object,decide:Decision){
    if(this.pending.size>=8)reject("Finish a pending Private Desktop review before requesting another.");
    const proof=randomBytes(32);
    const timer=setTimeout(()=>{
      if(this.pending.delete(id))void decide(new AbortController().signal,"expired").catch(()=>{});
    },5*60_000);
    timer.unref();
    const exact=JSON.stringify(preview,null,2).replace(/[\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g,
      c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
    const card={id,proof:proof.toString("base64url"),exact,phase,tool};
    this.pending.set(id,{card,proof,decide,timer});
    return this.response(card);
  }
  response(card:CardData){
    const {id,tool,phase}=card;
    const message={status:"awaiting_user",tool,phase,callId:id,operationMayHaveRun:phase==="output",
      resultAvailable:false,
      note:"Wait for the user to choose Allow or Deny on the Private Desktop card. After the decision, call get_tool_result with this callId. Never repeat the original action. An output decision only controls sharing. If no card appears, refresh the ChatGPT app tools or select Windows review locally."};
    return {content:[{type:"text" as const,text:JSON.stringify(message)}],structuredContent:message,
      _meta:{call_id:id,terminalCard:card}};
  }
  register(server:McpServer){
    server.registerResource("terminal-review",uri,{mimeType:"text/html;profile=mcp-app"},async()=>({
      contents:[{uri,mimeType:"text/html;profile=mcp-app",text:html,
        _meta:{ui:{prefersBorder:true,csp:{connectDomains:[],resourceDomains:[]}}}}]
    }));
    server.registerTool("terminal_review_decision",{
      title:"Review Private Desktop request",description:"Only the trusted Private Desktop card may submit the user's decision.",
      inputSchema:z.strictObject({id:z.uuid(),proof:z.string().regex(/^[\w-]{43}$/),choice:z.enum(["allow","deny"])}),
      annotations:{readOnlyHint:false,destructiveHint:true,openWorldHint:true,idempotentHint:false},
      _meta:{ui:{visibility:["app"]},"openai/visibility":"private","openai/widgetAccessible":true,
        "openai/toolInvocation/invoking":"Applying your decision…","openai/toolInvocation/invoked":"Decision processed"}
    },async({id,proof,choice},extra)=>{
      const item=this.pending.get(id);
      if(!item||!timingSafeEqual(item.proof,Buffer.from(proof,"base64url")))
        return {isError:true,content:[{type:"text" as const,text:"This review is no longer available."}]};
      // Consume before awaiting anything. The UI has no command or argument field.
      this.pending.delete(id);
      clearTimeout(item.timer);
      const result=await item.decide(extra.signal,choice);
      if(result.next)return this.response(result.next);
      const status=choice==="deny"?"denied":result.isError?"failed":"completed";
      return {structuredContent:{status,callId:id},content:[{type:"text" as const,text:status}]};
    });
  }
  close(){
    for(const item of this.pending.values())clearTimeout(item.timer);
    this.pending.clear();
  }
}
