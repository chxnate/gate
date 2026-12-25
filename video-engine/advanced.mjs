// Private line-framed stdin/stdout from the Rust registry. No HTTP listener.
import fs from 'node:fs';
import path from 'node:path';
import {createInterface} from 'node:readline';
import {Client} from './kdenlive-mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import {InMemoryTransport} from './kdenlive-mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js';
import {WorkspaceService} from './kdenlive-mcp/apps/mcp-server/dist/workspace.js';
import {createMcpServer} from './kdenlive-mcp/apps/mcp-server/dist/server.js';
const root=path.join(process.env.USERPROFILE,'Videos','PC Bridge Projects');
const studio=path.join(root,'Kdenlive');
function inside(base,name){
 if(typeof name!=='string'||!name||name.includes('\0')||name.includes('~'))throw Error('Invalid local path');
 const out=path.resolve(base,name),rel=path.relative(base,out);
 if(!rel||rel.startsWith('..')||path.isAbsolute(rel)||rel.includes(':'))throw Error('Only local library paths are accepted');
 for(let f=out; ;f=path.dirname(f)){
  if(fs.existsSync(f)&&fs.lstatSync(f).isSymbolicLink())throw Error('Linked folders are excluded');
  if(f===base)break;
  if(path.dirname(f)===f)throw Error('Invalid project root');
 }
 return out
}
inside(path.dirname(root),studio);
fs.mkdirSync(studio,{recursive:true});
const workspace=await WorkspaceService.create({allowedRoots:[root],stateRoot:path.join(import.meta.dirname,'editor-state')});
const server=createMcpServer({workspace,clientId:'bridge4-editor'});
const client=new Client({name:'pcbridge4',version:'4.0.0'});
const [a,b]=InMemoryTransport.createLinkedPair();
await Promise.all([client.connect(a),server.connect(b)]);
const {tools}=await client.listTools();
const rules='Project paths are folder names in Kdenlive. Media paths relative to video library, e.g. Inbox/Bridge-Demo.mp4. Use 0-based frame times. Open a project after reconnecting. Mutations need the last expectedRevision. For native export use interchange_export. Editing here does not activate or overwrite an open editor.';
async function request({tool,input}){
 const {operation,parameters}=input;
 const op=tools.find(t=>t.name===operation);
 if(tool==='kdenlive_catalog'){
  if(!operation)return {rules,root,studio,projects:fs.readdirSync(studio,{withFileTypes:true}).filter(e=>e.isDirectory()&&!e.isSymbolicLink()).map(e=>e.name),operations:tools.map(t=>t.name)};
  if(['profiles','instructions','recipes'].includes(operation))return (await client.readResource({uri:'kdenlive://'+operation})).contents.map(c=>c.text);
  if(!op)throw Error('Unknown operation');
  return {rules,...op}
 }
 if(tool!=='kdenlive_project'||!op)throw Error('Select an operation from kdenlive_catalog');
 const args={...parameters};
 if(['project_create','project_open'].includes(operation)){
  if(!/^[a-zA-Z0-9][a-zA-Z0-9 _-]{0,69}$/.test(args.path||'')||args.path.trim()!==args.path)throw Error('Use a plain project folder name');
  args.path=inside(studio,args.path)
 }
 if(operation==='media_import')args.paths=args.paths.map(n=>{
  const f=inside(root,n);
  if(!/\.(mp4|mov|mkv|m4v|webm|avi|wav|flac|mp3|m4a|aac|ogg|png|jpg|jpeg|webp|bmp|gif)$/i.test(f)||fs.statSync(f).nlink!==1)throw Error('Expected unlinked media inside video library');
  return f
 });
 if(operation==='interchange_import_plan'&&args.path)args.path=inside(root,args.path);
 const res=await client.callTool({name:operation,arguments:args});
 const value=res.structuredContent??JSON.parse(res.content[0].text);
 if(!value.ok)throw Error(JSON.stringify(value.error).slice(0,1800));
 return value.data;
}
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
for await(const line of lines){
 if(!line.trim())continue;
 let out;
 try{out=JSON.stringify(await request(JSON.parse(line)))??'null';if(out.length>1500000)throw Error('Response too large. Limit the query or filter results.')}
 catch(e){out=JSON.stringify({error:e.message.slice(0,1800)})}
 process.stdout.write(out+'\n')
}
await client.close();await workspace.close();
