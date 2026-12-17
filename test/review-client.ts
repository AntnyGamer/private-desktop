import assert from "node:assert/strict";
import type {Client} from "@modelcontextprotocol/sdk/client/index.js";

export async function showReview(client:Client,queued:any){
  assert.equal(queued.structuredContent.status,"review_required");
  const result=await client.callTool({name:"review_device_call",arguments:{id:queued.structuredContent.callId}});
  assert.equal(result.isError,undefined);
  assert.equal((result.structuredContent as {status:string}|undefined)?.status,"awaiting_user");
  assert.ok(result._meta?.review);
  return result._meta.review as {id:string;proof:string;phase:string;tool:string;exact:string};
}

// Drive the same public review, private decision and original-ID retrieval as ChatGPT.
export function reviewedCall(client:Client,choose:(action:string)=>"allow"|"deny"){
  return async (name:string,args:Record<string,unknown>)=>{
    const first=await client.callTool({name,arguments:args});
    if((first.structuredContent as {status:string}|undefined)?.status!=="review_required")return first;
    let item=await showReview(client,first);
    const id=item.id;
    for(;;){
      const choice=choose(JSON.parse(item.exact).action);
      const decision=await client.callTool({name:"terminal_review_decision",arguments:{id,proof:item.proof,choice}});
      assert.ok(!decision.isError);
      if(!decision._meta?.review)break;
      item=decision._meta.review as typeof item;
    }
    const receipt=await client.callTool({name:"get_tool_result",arguments:{id}});
    assert.ok(!receipt.isError);
    const data=JSON.parse((receipt.content as {text:string}[])[0]!.text);
    if(!data.resultAvailable)return receipt;
    return {...receipt,content:[{type:"text",text:JSON.stringify(data.result)},...(receipt.content as unknown[]).slice(1)]};
  };
}
