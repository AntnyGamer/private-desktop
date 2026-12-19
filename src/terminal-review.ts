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
    return /^(?:ver|cd|chdir|vol|chcp|tzutil \/g|dir(?: \/[ba])?|hostname|whoami|time \/t|date \/t|(?:node|npm|tsc) (?:-v|--version)|(?:python|py|pip) (?:-V|--version)|dotnet (?:--version|--list-sdks|--list-runtimes)|(?:gh|rg|winget) --version|echo [a-z0-9][a-z0-9 _.,:-]*)$/i.test(s);
  return args.shell==="powershell"&&
    /^(?:Get-Location|pwd|Get-Date|Get-Uptime|Get-TimeZone|Get-Culture|Get-UICulture|Get-PSDrive|Get-ChildItem(?: -Name)?|Get-Process|Get-Service|Get-Disk|Get-Volume|Get-ExecutionPolicy|hostname|whoami|(?:node|npm|tsc) (?:-v|--version)|(?:python|py|pip) (?:-V|--version)|dotnet (?:--version|--list-sdks|--list-runtimes)|(?:pwsh|gh|rg|winget) --version|\[Environment\]::(?:OSVersion|ProcessorCount|Is64BitOperatingSystem)|Write-Output (?:'[a-z0-9][a-z0-9 _.,:-]*'|"[a-z0-9][a-z0-9 _.,:-]*")|\$PWD\.Path|\$PSVersionTable\.PSVersion(?:\.ToString\(\))?)$/i.test(s);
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

const uri="ui://private-desktop/device-review-v4.html";
export const reviewUI={ui:{resourceUri:uri},"openai/outputTemplate":uri};
const mimeType="text/html;profile=mcp-app";
const html=readFileSync(new URL("./terminal-review.html",import.meta.url),"utf8");
export const reviewMs=300_000;
export type Decision="allow"|"deny"|"expired"|"cancelled";
type Review={id:string;proof:string;exact:string;phase:"request"|"output";tool:string;expiresAt:number};
type Pending={review:Review;displayed?:boolean;finish:(choice:Decision)=>Promise<void>;timer:NodeJS.Timeout};
type Receipt={status:string;failureCode?:string;operationMayHaveRun:boolean};

const uuidPattern=/^(?:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/i;
export const uuid=z.string().refine(v=>uuidPattern.test(v),"Invalid UUID").meta({format:"uuid"});
const statusSchema=z.strictObject({
  status:z.enum(["awaiting_user","running","completed","denied","cancelled","expired","failed","unavailable"]),
  callId:uuid,tool:z.string().optional(),phase:z.enum(["request","output"]).optional(),
  operationMayHaveRun:z.boolean().optional(),resultAvailable:z.boolean().optional(),expiresAt:z.string().optional(),note:z.string()
});
const proofSchema=z.string().regex(/^[\w-]{43}$/);
function message(data:Record<string,unknown>){
  return {content:[{type:"text" as const,text:JSON.stringify(data)}],structuredContent:data};
}

// One queue per desktop session, shared across independent HTTP POSTs.
// A decision capability belongs only in private component metadata.
export class Reviews {
  private pending=new Map<string,Pending>();

  issue(id:string,tool:string,phase:Review["phase"],preview:object,finish:Pending["finish"],deadline=Infinity){
    if(this.pending.size>=8||this.pending.has(id))reject("Finish a pending Private Desktop review first.");
    const exact=JSON.stringify(preview,null,2).replace(/[\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g,
      c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
    const expiresAt=Math.min(deadline,Date.now()+reviewMs);
    const review={id,tool,phase,exact,expiresAt,proof:randomBytes(32).toString("base64url")};
    const timer=setTimeout(()=>{void this.settle(id,"expired");},Math.max(0,expiresAt-Date.now()));
    timer.unref();
    this.pending.set(id,{review,finish,timer});
    return message(this.summary(review));
  }

  private summary({id,tool,phase,expiresAt}:Review){
    return {status:"review_required",tool,phase,callId:id,expiresAt:new Date(expiresAt).toISOString(),
      operationMayHaveRun:phase==="output",resultAvailable:false,
      note:"Show review_device_call with id="+id+" now. If that tool is unavailable, call get_tool_result once with this same id to show the controls. If neither shows controls, refresh the existing Private Desktop plugin in ChatGPT and reopen this ID. Never repeat the operation."};
  }

  private async settle(id:string,choice:Decision){
    const item=this.pending.get(id);
    if(!item)return;
    // Consume synchronously, before validating the target again or starting work.
    this.pending.delete(id);
    clearTimeout(item.timer);
    await item.finish(Date.now()>=item.review.expiresAt?"expired":choice);
  }

  current(id:string){
    const item=this.pending.get(id);
    if(!item)return;
    if(Date.now()<item.review.expiresAt)return item.review;
    void this.settle(id,"expired");
  }

  register(server:McpServer,lookup:(id:string)=>Receipt|undefined,audit:(event:string)=>void){
    const resourceMeta={ui:{prefersBorder:true,csp:{connectDomains:[],resourceDomains:[]}}};
    server.registerResource("device-review",uri,{mimeType,_meta:resourceMeta},async()=>({
      contents:[{uri,mimeType,text:html,_meta:resourceMeta}]
    }));
    function receipt(id:string){
      const entry=lookup(id);
      const status=entry?.status==="returned"?"completed":entry?.status==="requested"?"running":
        entry?.failureCode==="approval_declined"?"denied":entry?.failureCode==="approval_expired"?"expired":
        entry?.failureCode==="approval_cancelled"?"cancelled":entry?"failed":"unavailable";
      return message({status,callId:id,operationMayHaveRun:entry?.operationMayHaveRun,
        note:"Use get_tool_result with this id for the original call. Never replay the operation."});
    }
    const render=(id:string)=>{
      const review=this.current(id);
      if(!review)return receipt(id);
      return {...message({...this.summary(review),status:"awaiting_user",
        note:"Wait for the user's choice before starting another review. If controls are missing, refresh the existing plugin and reopen review_device_call with the same id. After the decision use get_tool_result. Never repeat the operation."}),
        _meta:{review}};
    };
    const idSchema=z.strictObject({id:uuid.describe("The original callId from review_required.")});
    server.registerTool("review_device_call",{
      title:"Review device call",
      description:"Call immediately for a Private Desktop review_required response. Shows the exact pending request or output-sharing decision inside ChatGPT. Takes only the original callId as id. Cannot execute, approve or change an operation. Never use to retry a blocked or declined call.",
      inputSchema:idSchema,outputSchema:statusSchema,
      annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
      _meta:{...reviewUI,
        "openai/toolInvocation/invoking":"Preparing review…","openai/toolInvocation/invoked":"Private Desktop review"}
    },async({id})=>{
      if(this.current(id))audit("approval.review_requested | call="+id);
      return render(id);
    });
    server.registerTool("cancel_review",{
      title:"Cancel pending review",description:"Cancel an unanswered Private Desktop review by original callId. Cannot undo an operation or cancel an already accepted decision.",
      inputSchema:idSchema,outputSchema:statusSchema,annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false},
      _meta:{"openai/toolInvocation/invoking":"Cancelling pending review…","openai/toolInvocation/invoked":"Review status"}
    },async({id})=>{await this.settle(id,"cancelled");return receipt(id);});

    // Revalidate restored widgets without replaying an operation or counting a
    // tools/list, resources/read or model lookup as evidence of a mounted view.
    server.registerTool("review_status",{
      title:"Check review status",description:"Verify the displayed decision is still pending. Cannot approve, cancel or execute.",
      inputSchema:z.strictObject({id:uuid,proof:proofSchema}),outputSchema:statusSchema,
      annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
      _meta:{ui:{visibility:["app"]},"openai/visibility":"private","openai/widgetAccessible":true,
        "openai/toolInvocation/invoking":"Checking review…","openai/toolInvocation/invoked":"Review checked"}
    },async({id,proof})=>{
      const review=this.current(id);
      if(!review)return receipt(id);
      if(!timingSafeEqual(Buffer.from(proof),Buffer.from(review.proof)))return {...receipt(id),isError:true};
      const item=this.pending.get(id)!;
      if(!item.displayed){item.displayed=true;audit("approval.controls_mounted | call="+id+" | phase="+review.phase);}
      return message({callId:id,status:"awaiting_user",note:"Waiting for the user."});
    });

    // Preserve the existing private tool identity. No command or arguments can be supplied here.
    server.registerTool("terminal_review_decision",{
      title:"Review Private Desktop request",description:"Only the Private Desktop component can submit a user's choice.",
      inputSchema:z.strictObject({id:uuid,proof:proofSchema,choice:z.enum(["allow","deny"])}),outputSchema:statusSchema,
      annotations:{readOnlyHint:false,destructiveHint:true,openWorldHint:true,idempotentHint:false},
      _meta:{ui:{visibility:["app"]},"openai/visibility":"private","openai/widgetAccessible":true,
        "openai/toolInvocation/invoking":"Applying your decision…","openai/toolInvocation/invoked":"Decision processed"}
    },async({id,proof,choice},extra)=>{
      const review=this.current(id);
      if(!review||!timingSafeEqual(Buffer.from(review.proof),Buffer.from(proof)))
        return {...receipt(id),isError:true};
      extra.signal.throwIfAborted();
      // Once consumed, an interrupted response cannot roll back consent or replay the job.
      await this.settle(id,choice);
      return render(id);
    });
  }
  async close(){
    await Promise.all([...this.pending.keys()].map(id=>this.settle(id,"cancelled")));
  }
}
