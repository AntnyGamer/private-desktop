import {z} from "zod";

// Used by the Windows manager before saving and by the SSH client before use.
const peerSchema=z.strictObject({
  id:z.string().regex(/^[A-Za-z0-9_-]{1,40}$/).refine(v=>v.toLowerCase()!=="local"),
  name:z.string().trim().min(1).max(80).regex(/^[^\x00-\x1f]+$/),
  host:z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._@-]{0,120}$/),
  install:z.string().transform(v=>v.trim().replaceAll("\\","/").replace(/\/$/,""))
    .pipe(z.string().regex(/^[A-Za-z]:\/[A-Za-z0-9._ /-]+$/)
      .refine(v=>v.slice(3).split("/").every(part=>part.length>0&&!/[. ]$/.test(part))))
});
export type Peer=z.infer<typeof peerSchema>;
export function parsePeers(value:unknown){
  const list=z.array(peerSchema).max(12).parse(value);
  if(new Set(list.map(x=>x.id.toLowerCase())).size!==list.length)throw new Error("Duplicate device ID.");
  return list;
}
