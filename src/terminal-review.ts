import {randomBytes,timingSafeEqual} from "node:crypto";
import {readFileSync} from "node:fs";
import type {McpServer} from "@modelcontextprotocol/server";
import {z} from "zod";
import {reject} from "./local.ts";

type ShellToken={value:string;quoted:boolean};

function tokenizeSafeCommand(shell:string,raw:string):ShellToken[]|null{
  const tokens:ShellToken[]=[];
  let i=0;
  const n=raw.length;
  while(i<n){
    while(i<n&&raw[i]===" ")i++;
    if(i>=n)break;
    const ch=raw[i]!;
    if(ch==="'"&&shell==="powershell"){
      i++;
      let value="";
      let closed=false;
      while(i<n){
        if(raw[i]==="'"){
          if(raw[i+1]==="'"){value+="'";i+=2;}
          else{closed=true;i++;break;}
        }else{value+=raw[i++];}
      }
      if(!closed||(i<n&&raw[i]!==" "))return null;
      tokens.push({value,quoted:true});
    }else if(ch==='"'){
      i++;
      let value="";
      let closed=false;
      while(i<n){
        const c=raw[i]!;
        if(c==='"'){closed=true;i++;break;}
        // Reject PowerShell interpolation/escapes and CMD metacharacters inside quotes.
        if(shell==="powershell"?(c==="$"||c==="`"):(/[%!^&|<>`]/.test(c)))return null;
        value+=c;i++;
      }
      if(!closed||(i<n&&raw[i]!==" "))return null;
      tokens.push({value,quoted:true});
    }else{
      let value="";
      while(i<n&&raw[i]!==" "){
        const c=raw[i]!;
        if(shell==="powershell"){
          if(/[;&|<>(){}[\]$`#@'"]/.test(c))return null;
        }else{
          if(/[&|<>()%!^`;'"]/.test(c))return null;
        }
        value+=c;i++;
      }
      if(!value)return null;
      tokens.push({value,quoted:false});
    }
  }
  return tokens.length?tokens:null;
}

const ghRepoPattern=/^(?:github\.com\/)?[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}$/i;
const ghOwnerPattern=/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const ghJsonPattern=/^[A-Za-z][A-Za-z0-9_]*(?:,[A-Za-z][A-Za-z0-9_]*)*$/;
const ghIntPattern=/^[1-9][0-9]{0,5}$/;
const ghRefPattern=/^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/;
const ghPrUrlPattern=/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/(?:pull|issues)\/[1-9][0-9]{0,8}$/i;
const ghRunIdPattern=/^[1-9][0-9]{0,19}$/;
const ghShaPattern=/^[0-9a-f]{7,40}$/i;
const ghDatePattern=/^[><=]{0,2}[0-9]{4}-[0-9]{2}-[0-9]{2}(?:\.\.[0-9]{4}-[0-9]{2}-[0-9]{2})?$/;
const psIdentPattern=/^[A-Za-z_][A-Za-z0-9_.*-]{0,63}$/;

type GhFlagKind="bool"|"repo"|"json"|"int"|"run_id"|"host"|"text"|"color"|"state_pr"|"state_issue"|"state_run"|"order"|"visibility"|"sort_label"|"sort_cache"|"commit"|"date";
type GhRule={
  flags:Record<string,GhFlagKind>;
  maxPositional:number;
  positional:"none"|"pr_or_issue"|"repo"|"owner"|"run_id"|"int"|"workflow"|"tag"|"query";
};

const ghJsonFlags:Record<string,GhFlagKind>={"--json":"json","-q":"text","--jq":"text","-t":"text","--template":"text"};
const ghRepoFlag:Record<string,GhFlagKind>={"-R":"repo","--repo":"repo"};
const ghPrListFlags:Record<string,GhFlagKind>={
  ...ghRepoFlag,...ghJsonFlags,"--app":"text","-a":"text","--assignee":"text","-A":"text","--author":"text",
  "-B":"text","--base":"text","-d":"bool","--draft":"bool","-H":"text","--head":"text",
  "-l":"text","--label":"text","-L":"int","--limit":"int","-S":"text","--search":"text","-s":"state_pr","--state":"state_pr"
};
const ghIssueListFlags:Record<string,GhFlagKind>={
  ...ghRepoFlag,...ghJsonFlags,"--app":"text","-a":"text","--assignee":"text","-A":"text","--author":"text",
  "-l":"text","--label":"text","-L":"int","--limit":"int","--mention":"text","-m":"text","--milestone":"text",
  "-S":"text","--search":"text","-s":"state_issue","--state":"state_issue","--type":"text"
};
const ghSearchCommon:Record<string,GhFlagKind>={
  ...ghJsonFlags,"-L":"int","--limit":"int","--order":"order","--sort":"text","--owner":"text",
  "--language":"text","--match":"text","--visibility":"visibility","--archived":"bool","--include-forks":"text",
  "--state":"state_pr","--author":"text","--assignee":"text","--label":"text","--created":"date","--updated":"date",
  "-R":"repo","--repo":"repo","--filename":"text","--extension":"text","--committer":"text","--hash":"commit"
};

const ghSubcommands:Record<string,GhRule>={
  "auth status":{
    // Never allow -t / --show-token on auth status (-t means --show-token here, not --template).
    flags:{"-a":"bool","--active":"bool","-h":"host","--hostname":"host","--json":"json","-q":"text","--jq":"text","--template":"text"},
    maxPositional:0,positional:"none"
  },
  "status":{
    flags:{"-o":"text","--org":"text","-e":"repo","--exclude":"repo"},
    maxPositional:0,positional:"none"
  },
  "repo view":{
    flags:{...ghJsonFlags,"-b":"text","--branch":"text"},
    maxPositional:1,positional:"repo"
  },
  "repo list":{
    flags:{...ghJsonFlags,"--archived":"bool","--no-archived":"bool","--fork":"bool","--source":"bool",
      "-l":"text","--language":"text","-L":"int","--limit":"int","--topic":"text","--visibility":"visibility"},
    maxPositional:1,positional:"owner"
  },
  "pr view":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-c":"bool","--comments":"bool"},
    maxPositional:1,positional:"pr_or_issue"
  },
  "pr diff":{
    flags:{...ghRepoFlag,"--color":"color","-e":"text","--exclude":"text","--name-only":"bool","--patch":"bool"},
    maxPositional:1,positional:"pr_or_issue"
  },
  "pr checks":{
    flags:{...ghRepoFlag,...ghJsonFlags,"--required":"bool"},
    maxPositional:1,positional:"pr_or_issue"
  },
  "pr list":{flags:ghPrListFlags,maxPositional:0,positional:"none"},
  "pr status":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-c":"bool","--conflict-status":"bool"},
    maxPositional:0,positional:"none"
  },
  "issue view":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-c":"bool","--comments":"bool"},
    maxPositional:1,positional:"pr_or_issue"
  },
  "issue list":{flags:ghIssueListFlags,maxPositional:0,positional:"none"},
  "issue status":{flags:{...ghRepoFlag,...ghJsonFlags},maxPositional:0,positional:"none"},
  "run view":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-a":"int","--attempt":"int","--exit-status":"bool","-j":"run_id","--job":"run_id",
      "--log":"bool","--log-failed":"bool","-v":"bool","--verbose":"bool"},
    maxPositional:1,positional:"run_id"
  },
  "run list":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-a":"bool","--all":"bool","-b":"text","--branch":"text","-c":"commit","--commit":"commit",
      "--created":"date","-e":"text","--event":"text","-L":"int","--limit":"int","-s":"state_run","--status":"state_run",
      "-u":"text","--user":"text","-w":"text","--workflow":"text"},
    maxPositional:0,positional:"none"
  },
  "workflow list":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-a":"bool","--all":"bool","-L":"int","--limit":"int"},
    maxPositional:0,positional:"none"
  },
  "workflow view":{
    flags:{...ghRepoFlag,"-r":"text","--ref":"text","-y":"bool","--yaml":"bool"},
    maxPositional:1,positional:"workflow"
  },
  "release list":{
    flags:{...ghRepoFlag,...ghJsonFlags,"--exclude-drafts":"bool","--exclude-pre-releases":"bool","-L":"int","--limit":"int","-O":"order","--order":"order"},
    maxPositional:0,positional:"none"
  },
  "release view":{
    flags:{...ghRepoFlag,...ghJsonFlags},
    maxPositional:1,positional:"tag"
  },
  "label list":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-L":"int","--limit":"int","--order":"order","-S":"text","--search":"text","--sort":"sort_label"},
    maxPositional:0,positional:"none"
  },
  "cache list":{
    flags:{...ghRepoFlag,...ghJsonFlags,"-L":"int","--limit":"int","--order":"order","--ref":"text","--sort":"sort_cache"},
    maxPositional:0,positional:"none"
  },
  "org list":{
    flags:{"-L":"int","--limit":"int"},
    maxPositional:0,positional:"none"
  },
  "ruleset list":{
    flags:{...ghRepoFlag,"-L":"int","--limit":"int","-o":"text","--org":"text","-p":"bool","--parents":"bool"},
    maxPositional:0,positional:"none"
  },
  "ruleset view":{
    flags:{...ghRepoFlag,"-o":"text","--org":"text","-p":"bool","--parents":"bool"},
    maxPositional:1,positional:"run_id"
  },
  "ruleset check":{
    flags:{...ghRepoFlag,"--default":"bool"},
    maxPositional:1,positional:"pr_or_issue"
  },
  "project list":{
    flags:{"--closed":"bool","--format":"text","-q":"text","--jq":"text","-L":"int","--limit":"int","--owner":"text","-t":"text","--template":"text"},
    maxPositional:0,positional:"none"
  },
  "project view":{
    flags:{"--format":"text","-q":"text","--jq":"text","--owner":"text","-t":"text","--template":"text"},
    maxPositional:1,positional:"int"
  },
  "project field-list":{
    flags:{"--format":"text","-q":"text","--jq":"text","-L":"int","--limit":"int","--owner":"text","-t":"text","--template":"text"},
    maxPositional:1,positional:"int"
  },
  "project item-list":{
    flags:{"--format":"text","-q":"text","--jq":"text","-L":"int","--limit":"int","--owner":"text","--query":"text","-t":"text","--template":"text"},
    maxPositional:1,positional:"int"
  },
  "search repos":{flags:ghSearchCommon,maxPositional:8,positional:"query"},
  "search issues":{flags:ghSearchCommon,maxPositional:8,positional:"query"},
  "search prs":{flags:ghSearchCommon,maxPositional:8,positional:"query"},
  "search code":{flags:ghSearchCommon,maxPositional:8,positional:"query"},
  "search commits":{flags:ghSearchCommon,maxPositional:8,positional:"query"}
};

function validNoTraversal(value:string):boolean{
  return !value.split(/[\\/]/).includes("..");
}

function validGhFlagValue(kind:GhFlagKind,value:string):boolean{
  if(!value||value.length>256)return false;
  switch(kind){
    case "repo": return ghRepoPattern.test(value)&&validNoTraversal(value);
    case "json": return ghJsonPattern.test(value);
    case "int": return ghIntPattern.test(value);
    case "run_id": return ghRunIdPattern.test(value);
    case "host": return value.toLowerCase()==="github.com";
    case "color": return ["auto","always","never"].includes(value);
    case "state_pr": return ["open","closed","merged","all"].includes(value);
    case "state_issue": return ["open","closed","all"].includes(value);
    case "state_run": return ["queued","completed","in_progress","requested","waiting","pending","action_required","cancelled","failure","neutral","skipped","stale","startup_failure","success","timed_out"].includes(value);
    case "order": return ["asc","desc"].includes(value);
    case "visibility": return ["public","private","internal"].includes(value);
    case "sort_label": return ["created","name"].includes(value);
    case "sort_cache": return ["created_at","last_accessed_at","size_in_bytes"].includes(value);
    case "commit": return ghShaPattern.test(value);
    case "date": return ghDatePattern.test(value);
    case "text": return !/[\x00-\x1f\x7f]/.test(value);
    case "bool": return false;
  }
}

function validGhPositional(kind:GhRule["positional"],value:string):boolean{
  if(!value||value.length>256||value.startsWith("-"))return false;
  switch(kind){
    case "none": return false;
    case "pr_or_issue": return ghIntPattern.test(value)||ghPrUrlPattern.test(value)||(ghRefPattern.test(value)&&validNoTraversal(value));
    case "repo": return ghRepoPattern.test(value)&&validNoTraversal(value);
    case "owner": return ghOwnerPattern.test(value);
    case "run_id": return ghRunIdPattern.test(value);
    case "int": return ghIntPattern.test(value);
    case "workflow": return /^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$/.test(value)&&validNoTraversal(value);
    case "tag": return /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/.test(value)&&!value.includes("..");
    case "query": return !/[\x00-\x1f\x7f]/.test(value);
  }
}

const ghGroups=new Set(["pr","repo","auth","issue","run","workflow","release","label","cache","search","org","ruleset","project","api"]);

const blockedApiSegments=new Set([
  "graphql","secrets","variables","keys","gpg_keys","ssh_signing_keys","deploy_keys",
  "tokens","personal-access-tokens","credentials","authorizations","grants","oauth",
  "hooks","webhooks","audit-log","billing","invitations","registration-token",
  "remove-token","runners"
]);

function isSafeGhApiEndpoint(endpoint:string):boolean{
  if(!endpoint||endpoint.length>256||/[\s\x00-\x1f\x7f\\#]/.test(endpoint)||endpoint.includes("://"))return false;
  const trimmed=endpoint.startsWith("/")?endpoint.slice(1):endpoint;
  const q=trimmed.indexOf("?");
  const pathPart=q>=0?trimmed.slice(0,q):trimmed;
  const queryPart=q>=0?trimmed.slice(q+1):"";
  if(!pathPart)return false;
  if(queryPart&&!/^[A-Za-z0-9_.=&,+:%*-]{0,200}$/.test(queryPart))return false;
  const segments=pathPart.split("/");
  for(const seg of segments){
    if(!seg||seg==="."||seg==="..")return false;
    if(!/^(?:[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}|\{owner\}|\{repo\}|\{branch\})$/.test(seg))return false;
    if(blockedApiSegments.has(seg.toLowerCase()))return false;
  }
  return true;
}

// Structural read-only validator for `gh api`: allows strictly HTTP GET requests
// against non-sensitive GitHub REST endpoints on github.com. Rejects mutations,
// -f/-F/--input (which implicitly POST or read local files), custom headers,
// verbose header dumps, graphql, and secret/key/token/webhook/billing endpoints.
function isSafeGhApiTokens(tokens:ShellToken[]):boolean{
  if(tokens.length===3&&!tokens[2]!.quoted&&tokens[2]!.value==="--help")return true;
  let endpoint:string|undefined;
  for(let i=2;i<tokens.length;i++){
    const tok=tokens[i]!;
    if(!tok.quoted&&tok.value.startsWith("-")){
      const eq=tok.value.indexOf("=");
      const flag=eq>0?tok.value.slice(0,eq):tok.value;
      if(flag==="--paginate"||flag==="--slurp"){
        if(eq>0)return false;
        continue;
      }
      if(!["-X","--method","-q","--jq","-t","--template","--cache","-p","--preview","--hostname"].includes(flag))return false;
      let val:string;
      if(eq>0)val=tok.value.slice(eq+1);
      else{
        const next=tokens[++i];
        if(!next)return false;
        val=next.value;
      }
      if(flag==="-X"||flag==="--method"){
        if(val.toUpperCase()!=="GET")return false;
      }else if(flag==="--hostname"){
        if(val.toLowerCase()!=="github.com")return false;
      }else if(flag==="--cache"){
        if(!/^[1-9][0-9]{0,4}[smh]$/.test(val))return false;
      }else if(flag==="-p"||flag==="--preview"){
        if(!/^[a-z0-9][a-z0-9_,-]{0,63}$/i.test(val))return false;
      }else{
        if(!validGhFlagValue("text",val))return false;
      }
    }else{
      if(endpoint!==undefined||!isSafeGhApiEndpoint(tok.value))return false;
      endpoint=tok.value;
    }
  }
  return endpoint!==undefined;
}

function isSafeGhTokens(tokens:ShellToken[]):boolean{
  const first=tokens[0]!;
  const exe=first.value.toLowerCase();
  if(first.quoted||(exe!=="gh"&&exe!=="gh.exe"))return false;
  if(tokens.length===2&&!tokens[1]!.quoted&&["--version","--help","-h","version"].includes(tokens[1]!.value))return true;
  if(tokens.length===3&&!tokens[1]!.quoted&&!tokens[2]!.quoted&&ghGroups.has(tokens[1]!.value)&&tokens[2]!.value==="--help")return true;
  if(tokens.length>=3&&!tokens[1]!.quoted&&tokens[1]!.value==="api")return isSafeGhApiTokens(tokens);
  if(tokens.length<3||tokens[1]!.quoted||tokens[2]!.quoted)return false;
  const key=tokens[1]!.value+" "+tokens[2]!.value;
  const rule=ghSubcommands[key];
  if(!rule)return false;
  if(tokens.length===4&&!tokens[3]!.quoted&&tokens[3]!.value==="--help")return true;
  let positional=0;
  for(let i=3;i<tokens.length;i++){
    const tok=tokens[i]!;
    if(!tok.quoted&&tok.value.startsWith("-")){
      const eq=tok.value.indexOf("=");
      const flag=eq>0?tok.value.slice(0,eq):tok.value;
      const kind=rule.flags[flag];
      if(!kind)return false;
      if(kind==="bool"){
        if(eq>0)return false;
      }else{
        let val:string;
        if(eq>0)val=tok.value.slice(eq+1);
        else{
          const next=tokens[++i];
          if(!next)return false;
          val=next.value;
        }
        if(!validGhFlagValue(kind,val))return false;
      }
    }else{
      if(positional>=rule.maxPositional||!validGhPositional(rule.positional,tok.value))return false;
      positional++;
    }
  }
  return true;
}

const gitBoolFlags:Record<string,Set<string>>={
  status:new Set(["-s","--short","-b","--branch","--porcelain","--long","-v","--verbose","--no-ahead-behind","--show-stash","-u","--untracked-files","--ignored"]),
  "rev-parse":new Set(["--show-toplevel","--show-cdup","--show-prefix","--git-dir","--git-common-dir","--abbrev-ref","--short","--verify","--is-inside-work-tree","--is-bare-repository","--symbolic-full-name","--symbolic"]),
  branch:new Set(["--show-current","--list","-l","-a","--all","-r","--remotes","-v","-vv","--verbose","--merged","--no-merged","--contains","--no-contains","--no-color"]),
  tag:new Set(["-l","--list","--no-color"]),
  remote:new Set(["-v","--verbose"]),
  "ls-files":new Set(["-c","--cached","-d","--deleted","-m","--modified","-o","--others","-i","--ignored","-s","--stage","-t","--exclude-standard","--full-name"]),
  "ls-tree":new Set(["-d","-r","-t","-l","--long","--name-only","--name-status","--full-tree","--full-name"]),
  describe:new Set(["--tags","--always","--long","--exact-match","--all","--dirty"]),
  shortlog:new Set(["-s","--summary","-n","--numbered","-e","--email","--no-merges","--all"]),
  "merge-base":new Set(["--is-ancestor","--independent","--fork-point","--all","--octopus"]),
  "rev-list":new Set(["--count","--all","--branches","--tags","--remotes","--first-parent","--merges","--no-merges","--reverse","--left-right","--cherry-pick","--cherry-mark","--oneline"]),
  "name-rev":new Set(["--name-only","--always","--tags","--all","--stdin"]),
  "count-objects":new Set(["-v","--verbose","-H","--human-readable"]),
  "check-ignore":new Set(["-q","--quiet","-v","--verbose","-n","--non-matching"]),
  "symbolic-ref":new Set(["-q","--quiet","--short"]),
  log:new Set(["--oneline","--graph","--decorate","--no-decorate","--all","--stat","--shortstat","--numstat","--name-only","--name-status","--abbrev-commit","--no-abbrev-commit","--no-merges","--merges","--first-parent","--reverse","--no-color","--no-ext-diff","--no-textconv","-p","--patch","-u","--source","--no-walk","--branches","--tags","--remotes","--follow","--full-history","--topo-order","--date-order"]),
  diff:new Set(["--stat","--shortstat","--numstat","--name-only","--name-status","--cached","--staged","--check","--no-color","--color","--no-ext-diff","--no-textconv","--ignore-all-space","-w","--ignore-space-change","-b","--summary"]),
  show:new Set(["--stat","--shortstat","--numstat","--name-only","--name-status","--no-patch","-s","--no-color","--no-ext-diff","--no-textconv","--abbrev-commit"]),
  "show-ref":new Set(["--head","--heads","--tags","-d","--dereference","-s","--hash","--verify","-q","--quiet"]),
  "for-each-ref":new Set(["-i","--ignore-case","--color","--no-color"]),
  "check-attr":new Set(["-a","--all","-z","--cached"]),
  "diff-tree":new Set(["-r","-t","--stat","--shortstat","--numstat","--name-only","--name-status","--summary","--no-commit-id","--no-color","--color","--no-ext-diff","--no-textconv","-p","--patch","--cached","--quiet"]),
  "diff-files":new Set(["--stat","--shortstat","--numstat","--name-only","--name-status","--summary","--no-color","--color","--no-ext-diff","--no-textconv","-p","--patch","--quiet"]),
  "diff-index":new Set(["--stat","--shortstat","--numstat","--name-only","--name-status","--summary","--no-color","--color","--no-ext-diff","--no-textconv","-p","--patch","--cached","--quiet"]),
  blame:new Set(["--no-textconv","-l","-t","-s","-e","--show-email","-n","--show-number","-w","-p","--porcelain","--line-porcelain","--incremental","--minimal","--root"])
};

const gitValueFlags:Record<string,Set<string>>={
  status:new Set(["--porcelain","-u","--untracked-files","--ignored"]),
  branch:new Set(["--merged","--no-merged","--contains","--no-contains","--format","--sort"]),
  tag:new Set(["--sort","--format"]),
  "ls-tree":new Set(["--abbrev"]),
  describe:new Set(["--abbrev","--match","--exclude"]),
  "rev-list":new Set(["-n","--max-count","--skip","--since","--until","--after","--before","--author","--grep"]),
  "name-rev":new Set(["--refs","--exclude"]),
  log:new Set(["-n","--max-count","--skip","--format","--pretty","--since","--until","--after","--before","--author","--grep","--abbrev","-S","-G"]),
  diff:new Set(["--unified","-U","--diff-filter","--abbrev","--color"]),
  show:new Set(["--format","--pretty","--abbrev","--unified","-U"]),
  "show-ref":new Set(["--abbrev"]),
  "for-each-ref":new Set(["--count","--sort","--format","--merged","--no-merged","--contains","--no-contains","--points-at"]),
  "diff-tree":new Set(["--diff-filter","--abbrev","--unified","-U","--format","--pretty"]),
  "diff-files":new Set(["--diff-filter","--abbrev","--unified","-U"]),
  "diff-index":new Set(["--diff-filter","--abbrev","--unified","-U"]),
  blame:new Set(["-L","--since","--after","--date","--abbrev"])
};

function validGitArg(value:string):boolean{
  return value.length>0&&value.length<=256&&!/[\x00-\x1f\x7f]/.test(value)&&!/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(value);
}

function gitBlobRef(value:string):boolean{
  return /^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}:[A-Za-z0-9_. -][A-Za-z0-9_. /-]{0,255}$/.test(value)&&
    validGitArg(value)&&validNoTraversal(value.slice(value.indexOf(":")+1));
}

const gitGrepFlags=new Set(["-n","--line-number","-i","--ignore-case","-E","--extended-regexp","-F","--fixed-strings","-G","--basic-regexp","-w","--word-regexp","-v","--invert-match","-l","--name-only","-c","--count","-I","--cached","--full-name","--no-color","--no-textconv"]);
const githubRepoFields=new Set(["name","description","homepage","private","visibility","has_issues","has_projects","has_wiki","has_discussions","default_branch","allow_squash_merge","allow_merge_commit","allow_rebase_merge","allow_auto_merge","delete_branch_on_merge","archived","is_template","auto_init","gitignore_template","license_template"]);
function isSafeGitGrep(args:ShellToken[]):boolean{
  let pattern=false,paths=false;
  for(let i=0;i<args.length;i++){
    const t=args[i]!;
    if(!paths&&t.value==="--"&&!t.quoted){if(!pattern)return false;paths=true;continue;}
    if(!paths&&t.value.startsWith("-")){
      if(t.quoted||pattern)return false;
      if(t.value==="-e"){const p=args[++i];if(!p||!validGitArg(p.value)||/["']/.test(p.value)||p.value.endsWith("\\"))return false;pattern=true;}
      else if(!gitGrepFlags.has(t.value))return false;
    }else{
      if(!validGitArg(t.value)||/["']/.test(t.value)||t.value.endsWith("\\"))return false;
      pattern=true;
    }
  }
  return pattern;
}

function isSafeGitTokens(tokens:ShellToken[]):boolean{
  const first=tokens[0]!;
  const exe=first.value.toLowerCase();
  if(first.quoted||(exe!=="git"&&exe!=="git.exe"))return false;
  let i=1;
  if(i<tokens.length&&!tokens[i]!.quoted&&tokens[i]!.value==="--no-pager")i++;
  if(i>=tokens.length||tokens[i]!.quoted)return false;
  const sub=tokens[i++]!.value;
  if((sub==="--version"||sub==="version")&&i===tokens.length)return true;
  if(sub==="grep")return isSafeGitGrep(tokens.slice(i));
  if(sub==="show"&&i===tokens.length-1&&gitBlobRef(tokens[i]!.value))return true;
  if(sub==="cat-file")return i===tokens.length-2&&!tokens[i]!.quoted&&["-p","-t","-s"].includes(tokens[i]!.value)&&
    (gitBlobRef(tokens[i+1]!.value)||/^[a-f0-9]{7,64}$/i.test(tokens[i+1]!.value));
  if(sub==="worktree"){
    if(i>=tokens.length||tokens[i]!.quoted||tokens[i++]!.value!=="list")return false;
    return i===tokens.length||(i===tokens.length-1&&!tokens[i]!.quoted&&tokens[i]!.value==="--porcelain");
  }
  if(sub==="submodule"){
    if(i>=tokens.length||tokens[i]!.quoted||tokens[i++]!.value!=="status")return false;
    return i===tokens.length||(i===tokens.length-1&&!tokens[i]!.quoted&&tokens[i]!.value==="--recursive");
  }
  if(sub==="stash"){
    if(i>=tokens.length||tokens[i]!.quoted)return false;
    const action=tokens[i++]!.value;
    if(action==="list"){
      for(;i<tokens.length;i++){
        const tok=tokens[i]!;
        if(tok.quoted)return false;
        if(tok.value==="--oneline"||/^-[1-9][0-9]{0,5}$/.test(tok.value)||/^-n[1-9][0-9]{0,5}$/.test(tok.value))continue;
        if((tok.value==="-n"||tok.value==="--max-count")&&i+1<tokens.length&&/^[1-9][0-9]{0,5}$/.test(tokens[++i]!.value))continue;
        return false;
      }
      return true;
    }
    if(action==="show"){
      let hasSummary=false,hasRef=false;
      for(;i<tokens.length;i++){
        const tok=tokens[i]!;
        if(!hasRef&&/^stash@\{[0-9]{1,4}\}$/.test(tok.value)){hasRef=true;continue;}
        if(tok.quoted)return false;
        if(["--stat","--shortstat","--numstat","--name-only","--name-status","--summary"].includes(tok.value)){hasSummary=true;continue;}
        return false;
      }
      return hasSummary;
    }
    return false;
  }
  if(sub==="reflog"){
    if(i<tokens.length&&!tokens[i]!.quoted&&tokens[i]!.value==="show")i++;
    for(;i<tokens.length;i++){
      const tok=tokens[i]!;
      if(tok.quoted)return false;
      if(["--oneline","--decorate","--no-decorate","--no-color"].includes(tok.value)||/^-[1-9][0-9]{0,5}$/.test(tok.value)||/^-n[1-9][0-9]{0,5}$/.test(tok.value))continue;
      if((tok.value==="-n"||tok.value==="--max-count")&&i+1<tokens.length&&/^[1-9][0-9]{0,5}$/.test(tokens[++i]!.value))continue;
      return false;
    }
    return true;
  }
  const bools=gitBoolFlags[sub];
  const values=gitValueFlags[sub];
  if(!bools)return false;
  let sawDoubleDash=false;
  let hasPatch=false;
  let hasSummaryOnly=false;
  let hasNoExtDiff=false;
  let hasNoTextconv=false;
  let listMode=false;
  let positional=0;
  for(;i<tokens.length;i++){
    const tok=tokens[i]!;
    if(!sawDoubleDash&&!tok.quoted&&tok.value==="--"){sawDoubleDash=true;continue;}
    if(!sawDoubleDash&&tok.value.startsWith("-")){
      if(tok.quoted)return false;
      if((sub==="log"||sub==="rev-list")&&(/^-[1-9][0-9]{0,5}$/.test(tok.value)||/^-n[1-9][0-9]{0,5}$/.test(tok.value)))continue;
      if(sub==="status"&&/^-u(?:no|normal|all)$/.test(tok.value))continue;
      const eq=tok.value.indexOf("=");
      const flag=eq>0?tok.value.slice(0,eq):tok.value;
      if(flag==="--no-ext-diff")hasNoExtDiff=true;
      if(flag==="--no-textconv")hasNoTextconv=true;
      if(["-p","--patch","-u","-U","--unified","-S","-G","--check"].includes(flag))hasPatch=true;
      if(["--name-only","--name-status","--stat","--shortstat","--numstat","--summary"].includes(flag)||(sub==="show"&&(flag==="-s"||flag==="--no-patch")))hasSummaryOnly=true;
      if((sub==="branch"&&["--list","-l","--merged","--no-merged","--contains","--no-contains"].includes(flag))||(sub==="tag"&&["--list","-l"].includes(flag)))listMode=true;
      if(eq>0){
        if(!values?.has(flag)&&!bools.has(tok.value))return false;
        if(values?.has(flag)&&!validGitArg(tok.value.slice(eq+1)))return false;
      }else if(values?.has(flag)&&i+1<tokens.length&&!(bools.has(flag)&&tokens[i+1]!.value.startsWith("-"))){
        const next=tokens[++i]!;
        if(!validGitArg(next.value))return false;
      }else if(bools.has(flag)){
        continue;
      }else return false;
    }else{
      if(!validGitArg(tok.value))return false;
      if(sub==="remote"||sub==="status")return false;
      if((sub==="tag"||sub==="branch")&&!listMode)return false;
      positional++;
    }
  }
  // Never permit repo-configured diff.external or textconv execution in auto-approved reads.
  // Summary-only diff/show flags without patch flags do not invoke external diff/textconv.
  if((sub==="diff"||sub==="show"||sub==="diff-tree"||sub==="diff-files"||sub==="diff-index")&&!(hasNoExtDiff&&hasNoTextconv)&&(!hasSummaryOnly||hasPatch))return false;
  if(sub==="log"&&hasPatch&&!(hasNoExtDiff&&hasNoTextconv))return false;
  if(sub==="blame"&&!hasNoTextconv)return false;
  // symbolic-ref with 2+ positional args writes/updates a symbolic ref.
  if(sub==="symbolic-ref"&&positional>1)return false;
  return true;
}

const exactPsDiagnostics=new Set([
  "get-location","pwd","get-date","get-uptime","get-timezone","get-culture","get-uiculture",
  "get-psdrive","get-process","get-service","get-disk","get-volume","get-executionpolicy",
  "get-netadapter","get-netipaddress","get-netipconfiguration","get-netroute","get-nettcpconnection","get-dnsclientserveraddress",
  "get-netfirewallprofile","get-hotfix","get-computerinfo","get-alias","get-module -listavailable","get-psrepository","get-printer",
  "ipconfig","ipconfig /all","systeminfo","tasklist","route print","netstat -ano","fsutil fsinfo drives",
  "hostname","whoami",
  "[environment]::osversion","[environment]::processorcount","[environment]::is64bitoperatingsystem",
  "$pwd.path","$psversiontable.psversion","$psversiontable.psversion.tostring()","$lastexitcode",
  "$env:path","$env:pathext","$env:systemroot","$env:programfiles","$env:userprofile","$env:localappdata","$env:appdata"
]);

function isSafeSingleCommand(shell:string,s:string):boolean{
  if(!s||s.length>512||/[^\x20-\x7e]/.test(s))return false;
  if(shell==="cmd"){
    if(/^(?:ver|cd|chdir|vol|chcp|tzutil \/g|dir(?: \/[ba])?|hostname|whoami|time \/t|date \/t|ipconfig(?: \/all)?|systeminfo|tasklist|route print|netstat -ano|fsutil fsinfo drives|(?:node|npm|pnpm|yarn|bun|tsc|npx|tsx|pwsh|gh|rg|winget|code|cargo|rustc|uv|docker|oxipng|git)(?:\.exe)? (?:-v|--version)|winget(?:\.exe)? --info|docker(?:\.exe)? (?:version|info|ps|images)|scoop (?:list|status)|choco list|npm (?:ls|list) --depth=0|(?:python|python3|py|pip|pip3)(?:\.exe)? (?:-V|--version)|pip3?(?:\.exe)? (?:list|freeze)|py(?:\.exe)? (?:-0|-0p|--list|--list-paths)|go(?:\.exe)? version|java(?:\.exe)? (?:-version|--version)|ffmpeg(?:\.exe)? -version|dotnet(?:\.exe)? (?:--version|--list-sdks|--list-runtimes|--info)|git(?:\.exe)? version|where(?:\.exe)? [a-z0-9][a-z0-9._-]{0,63}|echo [a-z0-9][a-z0-9 _.,:-]*)$/i.test(s))return true;
    const tokens=tokenizeSafeCommand("cmd",s);
    if(!tokens)return false;
    return isSafeGhTokens(tokens)||isSafeGitTokens(tokens);
  }
  if(shell!=="powershell")return false;
  if(exactPsDiagnostics.has(s.toLowerCase()))return true;
  if(/^(?:Get-Date -Format (?:'[A-Za-z0-9 :.,/_-]+'|"[A-Za-z0-9 :.,/_-]+")|Get-ChildItem(?: (?:-(?:Name|File|Directory)))*|Get-Command (?:[a-z0-9][a-z0-9._-]{0,63}|-Name [a-z0-9][a-z0-9._-]{0,63})(?: -CommandType Application)?(?: -All)?(?: -ErrorAction SilentlyContinue)?|(?:node|npm|pnpm|yarn|bun|tsc|npx|tsx|pwsh|gh|rg|winget|code|cargo|rustc|uv|docker|oxipng|git)(?:\.exe)? (?:-v|--version)|winget(?:\.exe)? --info|docker(?:\.exe)? (?:version|info|ps|images)|scoop (?:list|status)|choco list|npm (?:ls|list) --depth=0|(?:python|python3|py|pip|pip3)(?:\.exe)? (?:-V|--version)|pip3?(?:\.exe)? (?:list|freeze)|py(?:\.exe)? (?:-0|-0p|--list|--list-paths)|go(?:\.exe)? version|java(?:\.exe)? (?:-version|--version)|ffmpeg(?:\.exe)? -version|dotnet(?:\.exe)? (?:--version|--list-sdks|--list-runtimes|--info)|git(?:\.exe)? version|where\.exe [a-z0-9][a-z0-9._-]{0,63}|(?:Write-Output|echo) (?:'[a-z0-9][a-z0-9 _.,:-]*'|"[a-z0-9][a-z0-9 _.,:-]*"))$/i.test(s))return true;
  const tokens=tokenizeSafeCommand("powershell",s);
  if(!tokens)return false;
  return isSafeGhTokens(tokens)||isSafeGitTokens(tokens);
}

function isSafePowerShellFilter(raw:string):boolean{
  const tokens=tokenizeSafeCommand("powershell",raw);
  if(!tokens||tokens[0]!.quoted)return false;
  const cmd=tokens[0]!.value.toLowerCase();
  if(cmd==="convertfrom-json")return tokens.length===1;
  if(cmd==="convertto-json"){
    for(let i=1;i<tokens.length;i++){
      const t=tokens[i]!;
      if(t.quoted)return false;
      const lower=t.value.toLowerCase();
      if(lower==="-compress")continue;
      if(lower==="-depth"){
        const n=tokens[++i]?.value;
        if(!n||!/^(?:[1-9]|1[0-9]|20)$/.test(n))return false;
      }else return false;
    }
    return true;
  }
  if(cmd==="out-string"){
    for(let i=1;i<tokens.length;i++){
      const lower=tokens[i]!.value.toLowerCase();
      if(tokens[i]!.quoted)return false;
      if(lower==="-stream")continue;
      if(lower==="-width"){
        const n=tokens[++i]?.value;
        if(!n||!/^[1-9][0-9]{1,3}$/.test(n)||Number(n)>500)return false;
      }else return false;
    }
    return true;
  }
  if(cmd==="measure-object"){
    for(let i=1;i<tokens.length;i++){
      const lower=tokens[i]!.value.toLowerCase();
      if(tokens[i]!.quoted)return false;
      if(["-line","-word","-character","-sum","-average","-maximum","-minimum","-ignorewhitespace"].includes(lower))continue;
      if(lower==="-property"){
        const p=tokens[++i]?.value;
        if(!p||!psIdentPattern.test(p))return false;
      }else return false;
    }
    return true;
  }
  if(cmd==="select-object"||cmd==="sort-object"||cmd==="format-list"||cmd==="format-table"){
    for(let i=1;i<tokens.length;i++){
      const t=tokens[i]!;
      const lower=t.value.toLowerCase();
      if(!t.quoted&&lower.startsWith("-")){
        if(cmd==="select-object"&&["-first","-last","-skip"].includes(lower)){
          const n=tokens[++i]?.value;
          if(!n||!/^[0-9]{1,5}$/.test(n))return false;
        }else if(cmd==="select-object"&&lower==="-expandproperty"){
          const p=tokens[++i]?.value;
          if(!p||!psIdentPattern.test(p))return false;
        }else if(lower==="-property"){
          const p=tokens[++i]?.value;
          if(!p||!p.split(",").every(x=>psIdentPattern.test(x.trim())))return false;
        }else if((cmd==="select-object"&&lower==="-unique")||(cmd==="sort-object"&&["-descending","-unique"].includes(lower))||(cmd==="format-table"&&["-autosize","-wrap","-hidetableheaders"].includes(lower))){
          continue;
        }else return false;
      }else if(!t.value.split(",").every(x=>psIdentPattern.test(x.trim())))return false;
    }
    return true;
  }
  if(cmd==="select-string"){
    for(let i=1;i<tokens.length;i++){
      const t=tokens[i]!;
      const lower=t.value.toLowerCase();
      if(!t.quoted&&lower.startsWith("-")){
        if(["-simplematch","-casesensitive","-notmatch","-quiet","-allmatches"].includes(lower))continue;
        if(lower==="-pattern"){
          const val=tokens[++i]?.value;
          if(!val||val.length>128)return false;
        }else if(lower==="-context"){
          const n=tokens[++i]?.value;
          if(!n||!/^[0-5](?:,[0-5])?$/.test(n))return false;
        }else return false;
      }else if(t.value.length>128)return false;
    }
    return true;
  }
  if(cmd==="group-object"){
    for(let i=1;i<tokens.length;i++){
      const t=tokens[i]!;
      const lower=t.value.toLowerCase();
      if(!t.quoted&&lower.startsWith("-")){
        if(lower==="-noelement"||lower==="-casesensitive")continue;
        if(lower==="-property"){
          const p=tokens[++i]?.value;
          if(!p||!p.split(",").every(x=>psIdentPattern.test(x.trim())))return false;
        }else return false;
      }else if(!t.value.split(",").every(x=>psIdentPattern.test(x.trim())))return false;
    }
    return true;
  }
  if(cmd==="where-object"){
    // Allow simple comparison syntax only (Property -op Value), never scriptblocks.
    if(tokens.length===4&&!tokens[2]!.quoted&&psIdentPattern.test(tokens[1]!.value)&&tokens[3]!.value.length<=128){
      return ["-eq","-ne","-gt","-ge","-lt","-le","-like","-notlike","-match","-notmatch","-contains","-notcontains","-in","-notin"].includes(tokens[2]!.value.toLowerCase());
    }
    return false;
  }
  return false;
}

type Segment={text:string;piped:boolean};

function splitCompoundCommand(shell:"cmd"|"powershell",input:string):Segment[]|null{
  const segments:Segment[]=[];
  let current="";
  let quote:"'"|'"'|null=null;
  let piped=false;
  const push=()=>{
    const text=current.trim();
    if(!text)return false;
    segments.push({text,piped});
    current="";
    return segments.length<=8;
  };
  for(let i=0;i<input.length;i++){
    const c=input[i]!;
    if(quote!==null){
      current+=c;
      if(quote==="'"&&c==="'"){
        if(input[i+1]==="'"){current+=input[++i]!;}
        else quote=null;
      }else if(quote==='"'&&c==='"'){
        quote=null;
      }
      continue;
    }
    if(c==="'"&&shell==="powershell"){quote="'";current+=c;continue;}
    if(c==='"'){quote='"';current+=c;continue;}
    if(shell==="powershell"){
      if(c===";" ){
        if(!push())return null;
        piped=false;
      }else if(c==="&"&&input[i+1]==="&"){
        if(!push())return null;
        piped=false;i++;
      }else if(c==="|"&&input[i+1]==="|"){
        if(!push())return null;
        piped=false;i++;
      }else if(c==="|"){
        if(!push())return null;
        piped=true;
      }else if(c==="&"){
        if(input.slice(i-2,i+2)==="2>&1"&&(i-2===0||input[i-3]===" ")&&(i+2===input.length||/[ ;|&]/.test(input[i+2]!))){
          current+=c;
        }else{
          return null; // PowerShell call operator is never allowed.
        }
      }else{
        current+=c;
      }
    }else{
      if(c==="&"&&input[i+1]==="&"){
        if(!push())return null;
        piped=false;i++;
      }else if(c==="|"&&input[i+1]==="|"){
        if(!push())return null;
        piped=false;i++;
      }else if(c==="&"){
        // Preserve standalone stderr-to-stdout redirection (2>&1) inside its segment.
        if(input.slice(i-2,i+2)==="2>&1"&&(i-2===0||input[i-3]===" ")&&(i+2===input.length||/[ &|]/.test(input[i+2]!))){
          current+=c;
        }else{
          if(!push())return null;
          piped=false;
        }
      }else if(c==="|"){
        return null;
      }else{
        current+=c;
      }
    }
  }
  if(quote!==null||!push())return null;
  return segments;
}

function stripTrailingStderrMerge(segment:string):string{
  return segment.endsWith(" 2>&1")?segment.slice(0,-5).trim():segment;
}

// Single-command check: strict read-only diagnostics, gh queries, and safe git reads.
// No separators, expansion, redirection, Unicode lookalikes or interactive input.
export function routineDiagnostic(args:{
  shell:string;command?:string;terminal:string;host?:string;share_text_output?:boolean
}){
  const s=args.command;
  if(!s||s.length>512||args.terminal!=="pipe"||args.host!==undefined||
      args.share_text_output===false||/[^\x20-\x7e]/.test(s))return false;
  return isSafeSingleCommand(args.shell,s);
}

// Compound-aware evaluator used for Routine start_process decisions: splits on
// safe top-level separators and validates every segment (plus optional safe
// PowerShell formatting pipes and trailing 2>&1) individually.
export function routineCommand(args:{
  shell:string;command?:string;terminal:string;host?:string;share_text_output?:boolean
}){
  const raw=args.command;
  if(!raw||raw.length>2048||args.terminal!=="pipe"||args.host!==undefined||
      args.share_text_output===false||/[^\x20-\x7e]/.test(raw))return false;
  if(args.shell!=="cmd"&&args.shell!=="powershell")return false;
  const s=raw.trim();
  if(!s)return false;
  if(isSafeSingleCommand(args.shell,stripTrailingStderrMerge(s)))return true;
  const segments=splitCompoundCommand(args.shell,s);
  if(!segments||!segments.length)return false;
  for(const segment of segments){
    const cleaned=stripTrailingStderrMerge(segment.text);
    if(segment.piped){
      if(args.shell!=="powershell"||!isSafePowerShellFilter(cleaned))return false;
    }else if(!isSafeSingleCommand(args.shell,cleaned)){
      return false;
    }
  }
  return true;
}

// Owner-enabled GitHub mutations are deliberately a separate policy from read-only diagnostics.
const githubWriteRules:Record<string,{bool:readonly string[];value:readonly string[];max:number;required?:readonly string[];repo?:boolean}>={
  "pr create":{bool:["--draft","--no-maintainer-edit"],value:["--title","-t","--body","-b","--base","-B","--head","-H","--assignee","-a","--label","-l","--reviewer","-r","--milestone","-m"],max:0,required:["--title|-t","--body|-b","--head|-H"],repo:true},
  "pr edit":{bool:[],value:["--title","-t","--body","-b","--base","-B","--add-assignee","--remove-assignee","--add-label","--remove-label","--add-reviewer","--remove-reviewer","--milestone"],max:1},
  "pr merge":{bool:["--merge","-m","--squash","-s","--rebase","-r","--auto","--disable-auto"],value:["--subject","-t","--body","-b","--match-head-commit"],max:1,repo:true},
  "pr close":{bool:[],value:["--comment","-c"],max:1},
  "pr reopen":{bool:[],value:["--comment","-c"],max:1},
  "pr ready":{bool:["--undo"],value:[],max:1},
  "pr lock":{bool:[],value:["--reason","-r"],max:1},
  "pr unlock":{bool:[],value:[],max:1},
  "pr comment":{bool:["--edit-last","--delete-last","--yes"],value:["--body","-b"],max:1},
  "pr review":{bool:["--approve","-a","--comment","-c","--request-changes","-r"],value:["--body","-b"],max:1},
  "issue create":{bool:[],value:["--title","-t","--body","-b","--assignee","-a","--label","-l","--milestone","-m"],max:0,required:["--title|-t","--body|-b"]},
  "issue edit":{bool:[],value:["--title","-t","--body","-b","--add-assignee","--remove-assignee","--add-label","--remove-label","--milestone"],max:1},
  "issue close":{bool:[],value:["--comment","-c","--reason","-r"],max:1},
  "issue reopen":{bool:[],value:["--comment","-c"],max:1},
  "issue delete":{bool:["--yes"],value:[],max:1},
  "issue comment":{bool:["--edit-last","--delete-last","--yes"],value:["--body","-b"],max:1},
  "issue lock":{bool:[],value:["--reason","-r"],max:1},
  "issue unlock":{bool:[],value:[],max:1},
  "repo create":{bool:["--public","--private","--internal","--add-readme"],value:["--description","-d","--homepage","-h","--gitignore","-g","--license","-l"],max:1},
  "repo edit":{bool:["--enable-issues","--enable-wiki","--enable-projects","--enable-discussions","--enable-merge-commit","--enable-rebase-merge","--enable-squash-merge","--delete-branch-on-merge","--allow-auto-merge","--accept-visibility-change-consequences"],value:["--description","-d","--homepage","-h","--default-branch","--visibility","--add-topic","--remove-topic"],max:1},
  "repo rename":{bool:["--yes"],value:[],max:1,repo:true},
  "repo archive":{bool:["--yes"],value:[],max:1},
  "repo unarchive":{bool:["--yes"],value:[],max:1},
  "repo delete":{bool:["--yes"],value:[],max:1},
  "label create":{bool:["--force","-f"],value:["--color","-c","--description","-d"],max:1},
  "label edit":{bool:[],value:["--color","-c","--description","-d","--name","-n"],max:1},
  "label delete":{bool:["--yes"],value:[],max:1},
  "release create":{bool:["--draft","-d","--prerelease","-p","--generate-notes","--verify-tag","--notes-from-tag"],value:["--title","-t","--notes","-n","--target","--notes-start-tag"],max:1},
  "release edit":{bool:["--draft","--prerelease"],value:["--title","-t","--notes","-n","--tag","--target"],max:1},
  "release delete":{bool:["--yes","--cleanup-tag"],value:[],max:1},
  "run cancel":{bool:[],value:[],max:1},
  "run rerun":{bool:["--failed","--debug"],value:["--job","-j"],max:1},
  "run delete":{bool:[],value:[],max:1},
  "workflow enable":{bool:[],value:[],max:1},
  "workflow disable":{bool:[],value:[],max:1}
};

function githubWriteLiteral(value:string):boolean{
  // Reject quotes and backslashes rather than relying on Windows native argument re-quoting.
  return value.length<=8192&&!/[\x00-\x1f\x7f"'\\]/.test(value);
}

function githubRepositoryWriteEndpoint(endpoint:string):boolean{
  if(!isSafeGhApiEndpoint(endpoint)||endpoint.includes("?"))return false;
  const parts=endpoint.replace(/^\//,"").split("/");
  if(parts.length===2&&parts[0]==="user"&&parts[1]==="repos")return true;
  if(parts.length===3&&parts[0]==="orgs"&&ghOwnerPattern.test(parts[1]!)&&parts[2]==="repos")return true;
  if(parts[0]!=="repos"||!ghRepoPattern.test(parts.slice(1,3).join("/")))return false;
  // Do not auto-authorize access controls, security configuration, authentication,
  // arbitrary endpoints or APIs that accept local files.
  if(parts.slice(3).some(p=>["protection","rules","rulesets","collaborators","teams","transfer","permissions",
    "security","environments","secrets","variables","hooks","keys","tokens","installations","invitations"].includes(p.toLowerCase())))return false;
  return parts.length===3||["contents","git","pulls","issues","labels","milestones","releases","branches","topics","comments","dispatches"].includes(parts[3]!);
}

function isGitHubApiWrite(tokens:ShellToken[]):boolean{
  let endpoint:string|undefined,method:string|undefined;
  const fields:string[]=[];
  for(let i=2;i<tokens.length;i++){
    const tok=tokens[i]!;
    if(tok.value.startsWith("-")){
      if(tok.quoted)return false;
      const eq=tok.value.indexOf("=");
      const flag=eq===-1?tok.value:tok.value.slice(0,eq);
      const valueArg=eq===-1?tokens[++i]?.value:tok.value.slice(eq+1);
      if(valueArg===undefined||!githubWriteLiteral(valueArg))return false;
      if(flag==="-X"||flag==="--method"){
        if(method||!["POST","PUT","PATCH","DELETE"].includes(valueArg))return false;
        method=valueArg;
      }else if(flag==="-f"||flag==="--raw-field"||flag==="-F"||flag==="--field"){
        // Typed fields accept @file and placeholder expansion: prohibit both.
        if(!/^[A-Za-z0-9_.\[\]-]+=[\s\S]*$/.test(valueArg))return false;
        fields.push(valueArg.slice(0,valueArg.indexOf("=")));
        const value=valueArg.slice(valueArg.indexOf("=")+1);
        if((flag==="-F"||flag==="--field")&&(/^[\s]*@/.test(value)||/[{}]/.test(value)))return false;
      }else if(flag==="--hostname"){
        if(valueArg!=="github.com")return false;
      }else return false;
    }else{
      if(endpoint||!githubRepositoryWriteEndpoint(tok.value))return false;
      endpoint=tok.value;
    }
  }
  if(!endpoint||!method)return false;
  const parts=endpoint.replace(/^\//,"").split("/");
  if((parts[0]==="repos"&&parts.length===3)||parts[0]==="user"||parts[0]==="orgs"){
    if(fields.some(field=>!githubRepoFields.has(field)))return false;
  }
  return true;
}

export function routineGitHubWrite(args:{shell:string;command?:string;terminal:string;host?:string;share_text_output?:boolean}):boolean{
  if((args.shell!=="powershell"&&args.shell!=="cmd")||args.terminal!=="pipe"||args.host!==undefined||
      args.share_text_output===false||!args.command||args.command.length>8192||/[^\x20-\x7e]/.test(args.command))return false;
  // One GH invocation only. The same shell tokenizer rejects operators, expansion and redirection.
  const tokens=tokenizeSafeCommand(args.shell,args.command.trim());
  if(!tokens||tokens.length<3||tokens[0]!.quoted||!["gh","gh.exe"].includes(tokens[0]!.value.toLowerCase())||
      tokens[1]!.quoted||tokens.some(t=>!githubWriteLiteral(t.value)))return false;
  if(tokens[1]!.value==="api")return isGitHubApiWrite(tokens);
  if(tokens[2]!.quoted)return false;
  const key=tokens[1]!.value+" "+tokens[2]!.value;
  const rule=githubWriteRules[key];
  if(!rule)return false;
  const seen=new Set<string>();
  let positional=0;
  for(let i=3;i<tokens.length;i++){
    const tok=tokens[i]!;
    if(tok.value.startsWith("-")){
      if(tok.quoted)return false;
      const eq=tok.value.indexOf("=");
      const flag=eq===-1?tok.value:tok.value.slice(0,eq);
      if(rule.bool.includes(flag)){
        if(eq!==-1&&!["true","false"].includes(tok.value.slice(eq+1)))return false;
      }else if(rule.value.includes(flag)||flag==="--repo"||flag==="-R"){
        const next=eq===-1?tokens[++i]?.value:tok.value.slice(eq+1);
        if(next===undefined||next.startsWith("-")||!githubWriteLiteral(next))return false;
        if((flag==="--repo"||flag==="-R")&&(!ghRepoPattern.test(next)||!validNoTraversal(next)))return false;
      }else return false;
      seen.add(flag);
    }else{
      if(++positional>rule.max||!tok.value||tok.value.startsWith("@"))return false;
      if(!/^[A-Za-z0-9][A-Za-z0-9_. /+-]{0,199}$/.test(tok.value)&&!ghPrUrlPattern.test(tok.value))return false;
    }
  }
  if(rule.repo&&!seen.has("--repo")&&!seen.has("-R"))return false;
  return !rule.required||rule.required.every(alternatives=>alternatives.split("|").some(flag=>seen.has(flag)));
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

const uri="ui://private-desktop/device-review-v8.html";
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
const resourceMeta={ui:{prefersBorder:true,csp:{connectDomains:[],resourceDomains:[]}}};
const idSchema=z.strictObject({id:uuid.describe("The original callId from review_required.")});
const statusInputSchema=z.strictObject({id:uuid,proof:proofSchema});
const decisionInputSchema=z.strictObject({id:uuid,proof:proofSchema,choice:z.enum(["allow","deny"])});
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
      note:"Call review_device_call with id="+id+" (or get_tool_result with the same id if unavailable). Never repeat the operation."};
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
        note:"Waiting for the user's choice. Do not repeat the operation."}),
        _meta:{review}};
    };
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
      inputSchema:statusInputSchema,outputSchema:statusSchema,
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
      inputSchema:decisionInputSchema,outputSchema:statusSchema,
      annotations:{readOnlyHint:false,destructiveHint:true,openWorldHint:true,idempotentHint:false},
      _meta:{ui:{visibility:["app"]},"openai/visibility":"private","openai/widgetAccessible":true,
        "openai/toolInvocation/invoking":"Applying your decision…","openai/toolInvocation/invoked":"Decision processed"}
    },async({id,proof,choice},ctx)=>{
      const review=this.current(id);
      if(!review||!timingSafeEqual(Buffer.from(review.proof),Buffer.from(proof)))
        return {...receipt(id),isError:true};
      ctx.mcpReq.signal.throwIfAborted();
      // Once consumed, an interrupted response cannot roll back consent or replay the job.
      await this.settle(id,choice);
      return render(id);
    });
  }
  async close(){
    await Promise.all([...this.pending.keys()].map(id=>this.settle(id,"cancelled")));
  }
}
