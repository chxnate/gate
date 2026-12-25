'use strict';
const fs=require('node:fs'),p=require('node:path'),cp=require('node:child_process'),crypto=require('node:crypto');
const root=p.join(process.env.USERPROFILE,'Videos','PC Bridge Projects'),engine=__dirname;
const bins=JSON.parse(fs.readFileSync(p.join(engine,'bins.json')));
const join=p.join, exists=fs.existsSync, uid=()=>Date.now()+'-'+crypto.randomBytes(3).toString('hex');
function need(ok,msg='Invalid project data'){if(!ok)throw new Error(msg)}
function check(f){let cur=p.resolve(f);while(true){if(exists(cur))need(!fs.lstatSync(cur).isSymbolicLink(),'Linked folders are excluded');let parent=p.dirname(cur);if(parent===cur)break;cur=parent}return f}
function dir(f){check(f);fs.mkdirSync(f,{recursive:true});return f}
function write(f,v){check(f);const tmp=f+'.'+uid()+'.tmp';fs.writeFileSync(tmp,typeof v==='string'?v:JSON.stringify(v,null,2),{flag:'wx'});fs.renameSync(tmp,f)}
function read(f,d){check(f);if(!exists(f))return d;need(fs.statSync(f).size<8e6);return JSON.parse(fs.readFileSync(f,'utf8'))}
const media=/\.(mp4|mov|webm|mkv|m4v|avi)$/i;
const valid=n=>typeof n==='string'&&/^[a-z0-9][a-z0-9 _-]{0,63}$/i.test(n)&&n===n.trim()&&!/^(inbox|con|nul|prn|aux|com\d|lpt\d)$/i.test(n);
const inbox=dir(join(root,'Inbox')), projects=()=>fs.readdirSync(root,{withFileTypes:true}).filter(e=>e.isDirectory()&&!e.isSymbolicLink()&&valid(e.name)&&exists(join(root,e.name,'timeline.json'))).map(e=>e.name);
function list(d){return fs.readdirSync(check(d),{withFileTypes:true}).filter(e=>e.isFile()&&!e.isSymbolicLink()).map(e=>e.name)}
function status(d){let s=read(join(d,'job.json'),{state:'idle'});if(s.state==='running'){
 try{process.kill(s.pid,0)}catch{return {...s,state:'interrupted',message:'Restart the job from the saved timeline.'}}
 const f=check(join(d,'progress.txt'));if(exists(f)&&s.duration){const times=[...fs.readFileSync(f,'utf8').matchAll(/out_time_us=(\d+)/g)];s.percent=Math.min(99,Math.floor(Number(times.at(-1)?.[1]||0)/10000/s.duration))}
}return s}
function library(){const data=[];for(const n of projects()){try{const d=join(root,n), t=read(join(d,'timeline.json'));validate(t);const cuts=t.clips.map(c=>({start:c.start,end:c.end,file:asset(t,c.asset).file,name:asset(t,c.asset).name}));if(!exists(join(d,'Current.otio')))write(join(d,'Current.otio'),timeline(d,t));data.push({cuts,look:t.color+' · '+t.zoom+'× zoom · '+t.fade+'s fade · '+t.captions.length+' '+t.style+' captions',name:n,format:t.format,updated:t.updated,assets:t.assets.length,clips:t.clips.length,job:status(d),outputs:list(join(d,'Exports')).filter(f=>/^[\w.-]+\.(mp4|mov|srt|edl|otio)$/.test(f)).sort((a,b)=>parseInt(b.split("-")[1])-parseInt(a.split("-")[1]))})}catch{}}
write(join(root,'library.js'),'window.library='+JSON.stringify(data).replaceAll('<','\\u003c')+';')}
function exec(exe,args,cwd,timeout=60000,maxBuffer=8e6){const r=cp.spawnSync(exe,args,{windowsHide:true,cwd,timeout,maxBuffer});if(r.status!==0){if(cwd)write(join(cwd,'last-error.log'),String(r.stderr||r.error||r.stdout).slice(-2500));throw Error('Media operation failed. Check last-error.log in the project folder.')}return r.stdout}
const safe=['-protocol_whitelist','file','-format_whitelist','mov,matroska,webm,avi,mp4,m4a,3gp,3g2,mj2'];
function probe(f,d){const m=JSON.parse(exec(bins.probe,['-v','error',...safe,'-show_streams','-show_format','-of','json',f],d));const v=m.streams.find(x=>x.codec_type==='video'&&!x.disposition?.attached_pic);need(v&&+m.format.duration>0&&+m.format.duration<=86400,'Unsupported video or duration');return {duration:+m.format.duration,width:v.width,height:v.height,fps:v.avg_frame_rate,codec:v.codec_name,pix:v.pix_fmt,audio:m.streams.some(x=>x.codec_type==='audio')}}
function streams(f,d){const m=JSON.parse(exec(bins.probe,['-v','error',...safe,'-show_streams','-show_format','-of','json',f],d));const v=m.streams.find(x=>x.codec_type==='video'&&!x.disposition?.attached_pic),a=m.streams.find(x=>x.codec_type==='audio');need(v&&+m.format.duration>0,'Unsupported video');
 return {duration:+m.format.duration,size:+m.format.size,bitrate:+m.format.bit_rate||null,video:{codec:v.codec_name,profile:v.profile,width:v.width,height:v.height,fps:v.avg_frame_rate,pix:v.pix_fmt,bitrate:+v.bit_rate||null,color:[v.color_primaries,v.color_transfer].filter(Boolean).join('/')||null},audio:a?{codec:a.codec_name,channels:a.channels,rate:+a.sample_rate,bitrate:+a.bit_rate||null}:null}}
const ff=(args,d,time,buf)=>exec(bins.ff,['-nostdin','-hide_banner','-loglevel','error','-y',...args],d,time,buf);
function fraction(s){const [n,q=1]=String(s).split('/').map(Number);return q?n/q:0}
const rates=[['24000/1001',23.976],['24',24],['25',25],['30000/1001',29.97],['30',30],['48',48],['50',50],['60000/1001',59.94],['60',60],['90',90],['100',100],['120000/1001',119.88],['120',120]];
function snap(s){const n=fraction(s);if(!(n>=1&&n<=120))return ['30',30];const r=rates.map(x=>[x,Math.abs(x[1]-n)/x[1]]).filter(x=>x[1]<.004).sort((x,y)=>x[1]-y[1])[0]?.[0];return r?[r[0],fraction(r[0])]:[String(+n.toFixed(3)),+n.toFixed(3)]}
const even=x=>2*Math.round(x/2);
function plan(t,job){
 const first=asset(t,t.clips[0].asset),o=job.opt||{};
 if(job.type==='preview')return {size:540,fps:'30',fpsN:30,codec:'h264',encoder:'cpu',deep:false,stabilize:false};
 const size=o.resolution&&o.resolution!=='source'?parseInt(o.resolution):Math.min(Math.max(Math.min(first.width||1080,first.height||1080),360),2160);
 const [fps,fpsN]=snap(o.fps?String(o.fps):first.fps||'30'),codec=o.codec||'h264';
 const deep=codec==='prores'||(codec!=='h264'&&t.clips.some(c=>/10|12/.test(asset(t,c.asset).pix||'')));
 return {size,fps,fpsN,codec,encoder:codec==='prores'?'cpu':o.encoder||'auto',deep,stabilize:!!o.stabilize}}
function encoder(pl,hw){
 const pix=pl.deep?(hw?'p010le':'yuv420p10le'):'yuv420p',aac=['-c:a','aac','-b:a','320k'];
 if(pl.preview)return ['-c:v','libx264','-threads','4','-preset','veryfast','-crf','25','-pix_fmt','yuv420p','-c:a','aac'];
 if(pl.codec==='prores')return ['-c:v','prores_ks','-profile:v','3','-vendor','apl0','-pix_fmt','yuv422p10le','-c:a','pcm_s16le'];
 const nv=['-preset','p6','-tune','hq','-rc','vbr','-b:v','0','-spatial-aq','1'];
 if(hw)return {h264:['-c:v','h264_nvenc',...nv,'-cq','18','-profile:v','high','-pix_fmt','yuv420p'],hevc:['-c:v','hevc_nvenc',...nv,'-cq','20','-pix_fmt',pix,'-tag:v','hvc1'],av1:['-c:v','av1_nvenc',...nv,'-cq','27','-pix_fmt',pix]}[pl.codec].concat(aac);
 return {h264:['-c:v','libx264','-threads','6','-preset','medium','-crf','17','-pix_fmt','yuv420p'],hevc:['-c:v','libx265','-preset','medium','-crf','19','-pix_fmt',pix,'-tag:v','hvc1','-x265-params','log-level=error:pools=6'],av1:['-c:v','libsvtav1','-preset','6','-crf','28','-pix_fmt',pix]}[pl.codec].concat(aac)}
function latest(d){return list(join(d,'Exports')).filter(n=>/^(render|preview)-\d+-[a-f0-9]+\.(mp4|mov)$/.test(n)).sort((a,b)=>+b.split('-')[1]-a.split('-')[1])[0]}
function frame(src,s,d){return ff(['-ss',String(s),...safe,'-i',src,'-frames:v','1','-vf','scale=640:-2','-f','image2pipe','-vcodec','mjpeg','pipe:1'],d)}
const number=(x,min,max)=>Number.isFinite(x)&&x>=min&&x<=max;
function asset(t,id){const a=t.assets.find(v=>v.id===id);need(a&&/^\d{13}-[a-f0-9]{6}$/.test(id)&&media.test(a.file)&&a.file===p.basename(a.file)&&a.file===id+p.extname(a.file),'Unknown asset');return a}
function source(d,t,id){const f=check(join(d,'Originals',asset(t,id).file));need(fs.statSync(f).nlink===1);return f}
function validate(t){
 need(['landscape','portrait','square'].includes(t.format)&&['classic','pop'].includes(t.style));
 need(['natural','vivid','mono','warm'].includes(t.color)&&number(t.fade,0,2)&&number(t.volume,0,2)&&number(t.zoom,1,2));
 need(t.clips.length>0&&t.clips.length<=96,'Use 1–96 clips');
 for(const c of t.clips){const a=asset(t,c.asset);need(number(c.start,0,a.duration)&&number(c.end,c.start+0.033,a.duration),'Clip must fit within the source video')}
 need(t.captions.length<=3000);for(const c of t.captions)need(number(c.start,0,86400)&&number(c.end,c.start+.01,86400)&&typeof c.text==='string'&&c.text.length<=400&&!/[{}\x00\\]/.test(c.text),'Invalid caption timing or text');
}
function save(d,t){validate(t);const f=join(d,'timeline.json'),old=read(f);if(old)write(join(d,'Autosaves',uid()+'.json'),old);t.updated=new Date().toISOString();write(f,t);write(join(d,'Current.otio'),timeline(d,t))}
function stamp(s){return new Date(Math.round(s*1000)).toISOString().slice(11,23).replace('.',',')}
const rateOf=(t,n)=>n||snap(asset(t,t.clips[0].asset).fps||'30')[1];
function tc(s,r){const b=Math.round(r),f=Math.round(s*r);return [Math.floor(f/(b*3600)),Math.floor(f/(b*60))%60,Math.floor(f/b)%60,f%b].map(x=>String(x).padStart(2,'0')).join(':')}
function edl(t,n){const r=rateOf(t,n);let pos=0;return 'TITLE: Bridge Edit\nFCM: NON-DROP FRAME\n\n'+t.clips.map((c,i)=>{const start=pos;pos+=c.end-c.start;return String(i+1).padStart(3,'0')+'  AX       V     C        '+[c.start,c.end,start,pos].map(x=>tc(x,r)).join(' ')+'\n* FROM CLIP NAME: '+asset(t,c.asset).file+'\n'}).join('\n')}
function render(d,t,job){
 validate(t);const preview=job.type==='preview',trans=job.type==='transcribe',base=job.type+'-'+job.id;
 const pl={...plan(t,job),preview},size=pl.size,ext=pl.codec==='prores'?'.mov':'.mp4';
 const out=join(d,'Exports',base),[w,h]=(t.format==='portrait'?[size,size*16/9]:t.format==='square'?[size,size]:[size*16/9,size]).map(even);
 const args=[],filters=[],pads=[],trf=[];
 if(pl.stabilize&&!trans)t.clips.forEach((c,i)=>{const r=base+'-'+i+'.trf';trf.push(r);ff(['-ss',String(c.start),'-t',String(+(c.end-c.start).toFixed(5)),...safe,'-i',source(d,t,c.asset),'-vf','vidstabdetect=shakiness=6:accuracy=15:result='+r,'-f','null','-'],d,14400000)});
 t.clips.forEach((c,i)=>{
 const a=asset(t,c.asset),len=+(c.end-c.start).toFixed(5),fade=Math.min(t.fade,len/2);
 args.push('-ss',String(c.start),'-t',String(len),...safe,'-i',source(d,t,c.asset));
 if(!trans){
 const fx={natural:'',vivid:',eq=saturation=1.25:contrast=1.06',mono:',hue=s=0',warm:',colorbalance=rs=.08:bs=-.06'}[t.color];
 const z=t.zoom===1?'':',scale='+even(w*t.zoom)+':'+even(h*t.zoom)+':flags=lanczos,crop='+w+':'+h;
 const f=fade?',fade=t=in:st=0:d='+fade+',fade=t=out:st='+(len-fade)+':d='+fade:'';
 const st=trf[i]?'vidstabtransform=input='+trf[i]+':smoothing=15:optzoom=1:interpol=bicubic,unsharp=5:5:0.5:3:3:0.25,':'';
 filters.push('['+i+':v:0]'+st+'setpts=PTS-STARTPTS,fps='+pl.fps+',scale='+w+':'+h+':force_original_aspect_ratio=decrease:force_divisible_by=2:flags=lanczos,pad='+w+':'+h+':(ow-iw)/2:(oh-ih)/2,setsar=1,format='+(pl.deep?'yuv420p10le':'yuv420p')+z+fx+f+'[v'+i+']');pads.push('[v'+i+']')}
 const audio=a.audio?'['+i+':a:0]aresample=48000,aformat=channel_layouts=stereo,apad':'anullsrc=r=48000:cl=stereo';
 filters.push(audio+',atrim=duration='+len+',asetpts=PTS-STARTPTS,volume='+(trans?1:t.volume)+'[a'+i+']');pads.push('[a'+i+']')});
 filters.push(pads.join('')+'concat=n='+t.clips.length+':v='+(trans?0:1)+':a=1'+(trans?'[a]':'[v][a]'));
 if(trans){
 need(t.clips.some(c=>asset(t,c.asset).audio),'No audio track to transcribe');
 const wav=join(d,base+'.wav');
 try{
 ff([...args,'-filter_complex',filters.join(';'),'-map','[a]','-ac','1','-ar','16000',wav],d,3600000);
 exec(join(engine,'whisper','Release','whisper-cli.exe'),['-m',join(engine,'base.bin'),'-l','auto','-t','4','-osrt','-of',out,'-f',wav],d,14400000);
 const parse=s=>s.split(':').reduce((v,k)=>60*v+Number(k.replace(',','.')),0);
 t.captions=fs.readFileSync(out+'.srt','utf8').trim().split(/\r?\n\r?\n/).flatMap(block=>{const m=block.match(/(\d\d:\d\d:\d\d,\d+) --> (\d\d:\d\d:\d\d,\d+)\s+([\s\S]+)/);return m?[{start:parse(m[1]),end:parse(m[2]),text:m[3].trim()}]:[]});
 need(t.captions.length,'No speech detected');save(d,t);return out+'.srt'
 }finally{fs.rmSync(wav,{force:true})}}
 const cutRate=preview?0:pl.fpsN;write(out+'.edl',edl(t,cutRate));write(out+'.otio',timeline(d,t,cutRate));let video='[v]';
 if(t.captions.length){
 const srt=t.captions.map((c,i)=>[i+1,stamp(c.start)+' --> '+stamp(c.end),c.text.trim().replace(/\s+/g,' ')].join('\n')).join('\n\n')+'\n';write(out+'.srt',srt);
 if(t.style==='pop'){
 const props={captions:t.captions,width:w,height:h,fps:pl.fpsN,frames:Math.ceil(job.duration*pl.fpsN)};
 write(join(d,base+'.json'),props);
 const mov=join(d,base+'-captions.mov');
 exec(process.execPath,[join(engine,'node_modules','@remotion','cli','remotion-cli.js'),'render',join(engine,'pop.jsx'),'Captions',mov,'--props='+join(d,base+'.json'),'--codec=prores','--prores-profile=4444','--image-format=png','--pixel-format=yuva444p10le','--browser-executable='+bins.chrome,'--concurrency=2'],engine,14400000);
 args.push('-i',mov);filters.push('[v]['+t.clips.length+':v]overlay=shortest=1[burn]')
 }else filters.push("[v]subtitles=Exports/"+base+".srt:force_style='FontName=Arial,FontSize=17,Bold=1,Outline=2,MarginV=24'[burn]");
 video='[burn]'}
 const tmp=join(d,base+'-encoding'+ext),fr=pl.preview?[]:['-r',pl.fps];
 const enc=hw=>ff([...args,'-filter_complex',filters.join(';'),'-map',video,'-map','[a]',...fr,...encoder(pl,hw),'-ar','48000','-movflags','+faststart','-progress','progress.txt',tmp],d,86400000);
 try{
 let used='cpu';
 if(!pl.preview&&['auto','nvidia'].includes(pl.encoder)){try{enc(true);used='nvidia'}catch(e){fs.rmSync(tmp,{force:true});if(pl.encoder==='nvidia')throw e;enc(false)}}else enc(false);
 fs.renameSync(tmp,out+ext);job.settings={width:w,height:h,fps:pl.fps,codec:pl.codec,encoder:used,bitDepth:pl.deep?10:8,stabilized:pl.stabilize&&!pl.preview};return out+ext}
 finally{for(const f of [base+'-captions.mov',base+'.json',base+'-encoding'+ext,...trf])fs.rmSync(join(d,f),{force:true})}
}

function timeline(d,t,n){
 const rate=rateOf(t,n),time=x=>({OTIO_SCHEMA:'RationalTime.1',value:Math.round(x*rate),rate});
 const range=(s,e)=>({OTIO_SCHEMA:'TimeRange.1',start_time:time(s),duration:time(e-s)});
 const item=(schema,name)=>({OTIO_SCHEMA:schema,metadata:{},name,effects:[],markers:[],enabled:true,source_range:null});
 const children=['Audio','Video'].map(kind=>({...item('Track.1',kind),kind,children:t.clips.map(c=>{
 const a=asset(t,c.asset),r=range(c.start,c.end);
 if(kind==='Audio'&&!a.audio)return {...item('Gap.1','Silence'),source_range:range(0,c.end-c.start)};
 return {...item('Clip.2',a.file),source_range:r,active_media_reference_key:'DEFAULT_MEDIA',media_references:{DEFAULT_MEDIA:{OTIO_SCHEMA:'ExternalReference.1',name:a.file,metadata:{},available_range:range(0,a.duration),target_url:require('node:url').pathToFileURL(source(d,t,c.asset)).href}}}
 })}));
 return {OTIO_SCHEMA:'Timeline.1',metadata:{},global_start_time:time(0),name:p.basename(d),tracks:{...item('Stack.1','tracks'),children}}
}
function review(d,t,a){
 let src,kind,file;
 if(a.asset){src=source(d,t,a.asset);kind='asset';file=asset(t,a.asset).name}else{file=latest(d);need(file,'Render a preview first or pass an asset ID');src=check(join(d,'Exports',file));kind='export'}
 const info=streams(src,d),tall=info.video.height>info.video.width,[tw,th]=tall?[180,320]:[320,180];
 const times=[0,1,2,3,4,5].map(i=>+((i+.5)*info.duration/6).toFixed(3)),args=[];
 for(const s of times)args.push('-ss',String(s),...safe,'-i',src);
 const tiles=times.map((_,i)=>'['+i+':v:0]scale='+tw+':'+th+':force_original_aspect_ratio=decrease,pad='+tw+':'+th+':(ow-iw)/2:(oh-ih)/2,setsar=1[t'+i+']').join(';');
 const layout=times.map((_,i)=>(i%3)*tw+'_'+Math.floor(i/3)*th).join('|');
 const jpeg=ff([...args,'-filter_complex',tiles+';'+times.map((_,i)=>'[t'+i+']').join('')+'xstack=inputs=6:layout='+layout,'-frames:v','1','-q:v','4','-f','image2pipe','-vcodec','mjpeg','pipe:1'],d,120000);
 need(jpeg.length,'Could not sample frames');
 const issues=[],total=t.clips.reduce((s,c)=>s+c.end-c.start,0),caps=[...t.captions].sort((x,y)=>x.start-y.start);
 caps.forEach((c,i)=>{if(i&&c.start<caps[i-1].end-.01)issues.push({type:'caption_overlap',at:+c.start.toFixed(2),text:c.text.slice(0,60)});if(c.end>total+.05)issues.push({type:'caption_after_end',at:+c.start.toFixed(2)});const cps=c.text.length/(c.end-c.start);if(cps>20)issues.push({type:'caption_too_fast',at:+c.start.toFixed(2),charsPerSecond:+cps.toFixed(1)})});
 const want={landscape:16/9,portrait:9/16,square:1}[t.format];let pos=0;const fps=new Set();
 for(const c of t.clips){const s=asset(t,c.asset);fps.add(snap(s.fps||'30')[0]);if(c.end-c.start<.4)issues.push({type:'flash_cut',at:+pos.toFixed(2),seconds:+(c.end-c.start).toFixed(2)});
  if(Math.abs(s.width/s.height-want)/want>.05&&t.zoom<1.3)issues.push({type:t.zoom>1?'partial_bars':'letterbox',at:+pos.toFixed(2),asset:s.id});if(!s.audio)issues.push({type:'silent_clip',at:+pos.toFixed(2),asset:s.id});pos+=c.end-c.start}
 if(fps.size>1)issues.push({type:'mixed_frame_rates',rates:[...fps]});
 if(kind==='export'){const age=fs.statSync(src).mtimeMs;if(t.updated&&Date.parse(t.updated)>age)issues.push({type:'export_outdated',message:'Timeline changed after this export'});if(Math.abs(info.duration-total)>.25)issues.push({type:'duration_mismatch',export:+info.duration.toFixed(2),timeline:+total.toFixed(2)})}
 return {jpeg:jpeg.toString('base64'),review:{kind,file,times,layout:'3x2, left to right',...info,timeline:{clips:t.clips.length,duration:+total.toFixed(2),captions:t.captions.length,format:t.format},issues:issues.slice(0,80)}}
}
function track(d,t,a){
 const s=asset(t,a.asset),src=source(d,t,a.asset),b=a.box;
 need(Array.isArray(b)&&b.length===4&&b.every(x=>number(x,0,1))&&b[2]>=.02&&b[3]>=.02&&b[0]+b[2]<=1.0001&&b[1]+b[3]<=1.0001,'box must be [left,top,width,height] fractions inside the frame');
 need(number(a.start,0,s.duration)&&number(a.end,a.start+.2,Math.min(s.duration,a.start+20)),'Track 0.2 to 20 seconds inside the clip');
 const W=320,H=even(W*s.height/s.width),rate=10,len=a.end-a.start;
 const raw=ff(['-ss',String(a.start),'-t',String(len),...safe,'-i',src,'-vf','fps='+rate+',scale='+W+':'+H+':flags=area,format=gray','-f','rawvideo','pipe:1'],d,300000,64e6);
 const n=Math.floor(raw.length/(W*H));need(n>1,'Not enough frames');
 const bw=Math.max(6,Math.round(b[2]*W)),bh=Math.max(6,Math.round(b[3]*H)),step=Math.max(1,Math.ceil(Math.sqrt(bw*bh/900)));
 const pts=[];for(let y=0;y<bh;y+=step)for(let x=0;x<bw;x+=step)pts.push(y*W+x);
 const grab=(f,x,y)=>{const o=f*W*H+y*W+x,v=new Float64Array(pts.length);let m=0;for(let i=0;i<pts.length;i++){v[i]=raw[o+pts[i]];m+=v[i]}m/=pts.length;let q=0;for(let i=0;i<v.length;i++){v[i]-=m;q+=v[i]*v[i]}return {v,q:Math.sqrt(q)||1}};
 const ncc=(tp,f,x,y)=>{const o=f*W*H+y*W+x;let m=0;for(let i=0;i<pts.length;i++)m+=raw[o+pts[i]];m/=pts.length;let dot=0,q=0;for(let i=0;i<pts.length;i++){const c=raw[o+pts[i]]-m;dot+=c*tp.v[i];q+=c*c}return dot/(tp.q*(Math.sqrt(q)||1))};
 let x=Math.min(W-bw,Math.round(b[0]*W)),y=Math.min(H-bh,Math.round(b[1]*H)),vx=0,vy=0;const ref=grab(0,x,y);let cur=ref;
 const R=Math.max(10,Math.round(W*.12)),keys=[{time:+a.start.toFixed(3),x:+((x+bw/2)/W).toFixed(4),y:+((y+bh/2)/H).toFixed(4),confidence:1}];let lost=null;
 for(let f=1;f<n;f++){
  const px=Math.round(x+vx),py=Math.round(y+vy);let best=-2,bx=x,by=y;
  const score=(cx,cy)=>{if(cx<0||cy<0||cx>W-bw||cy>H-bh)return -2;return Math.max(ncc(ref,f,cx,cy),cur===ref?-2:ncc(cur,f,cx,cy))};
  for(let cy=py-R;cy<=py+R;cy+=2)for(let cx=px-R;cx<=px+R;cx+=2){const sc=score(cx,cy);if(sc>best){best=sc;bx=cx;by=cy}}
  const cx0=bx,cy0=by;for(let cy=cy0-2;cy<=cy0+2;cy++)for(let cx=cx0-2;cx<=cx0+2;cx++){const sc=score(cx,cy);if(sc>best){best=sc;bx=cx;by=cy}}
  if(best<.5){lost={time:+(a.start+f/rate).toFixed(3),confidence:+best.toFixed(3)};break}
  vx=.6*vx+.4*(bx-x);vy=.6*vy+.4*(by-y);x=bx;y=by;if(best>.8)cur=grab(f,x,y);
  keys.push({time:+(a.start+f/rate).toFixed(3),x:+((x+bw/2)/W).toFixed(4),y:+((y+bh/2)/H).toFixed(4),confidence:+best.toFixed(3)})
 }
 return {asset:s.id,box:b,sampleRate:rate,analysis:[W,H],keyframes:keys,lost,note:'x and y are box centers as fractions of the source frame. Times are seconds in the original asset.'}
}
function message(e){return e.code?'Local file operation failed ('+e.code+')':String(e.message).slice(0,220)}
function main(action,a){
 if(action==='kdenlive_status'||action==='kdenlive_live'){
  const proc=cp.spawnSync(p.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe'),['-NoProfile','-NonInteractive','-File',join(engine,'kdenlive.ps1')],{windowsHide:true,timeout:15000,input:JSON.stringify({command:action,session:a.session,action:a.action}),encoding:'utf8'});
  need(proc.stdout,'Kdenlive did not respond. Check status before retrying.');
  return JSON.parse(proc.stdout);
 }
 if(action==='video_analyze'&&!a.project)return {projects:projects(),inbox:list(inbox).filter(media.test.bind(media)),folder:inbox};
 need(valid(a.project),'Invalid project name');
 const d=check(join(root,a.project)),file=join(d,'timeline.json'),j=join(d,'job.json');
 if(action==='video_import'){dir(d);for(const sub of ['Originals','Exports','Autosaves'])dir(join(d,sub))}
 else need(exists(file),'Project not found');
 const t=read(file,{assets:[],clips:[],captions:[],style:'classic',format:'landscape',color:'natural',fade:0,zoom:1,volume:1});
 if(action==='video_render_status')return status(d);
 if(action==='video_analyze')return {assets:t.assets.map(a=>({...a,...probe(source(d,t,a.id),d)}))};
 if(action==='video_resume_project')return {...t,folder:d,outputs:list(join(d,'Exports')),revisions:list(join(d,'Autosaves')).length,job:status(d)};
 if(action==='video_review')return review(d,t,a);
 if(action==='video_track')return track(d,t,a);
 if(action==='video_frame'){
 const out=latest(d);
 need(a.asset||out,'Render a preview first or pass an asset ID');need(number(a.seconds??0,0,86400));
 const jpeg=frame(a.asset?source(d,t,a.asset):check(join(d,'Exports',out)),a.seconds??0,d);
 need(jpeg.length,'Frame is past the end');return {jpeg:jpeg.toString('base64')}}
 if(action==='work'){
 const job=read(j);need(job.id===a.id&&job.pid===process.pid&&/^\d{13}-[a-f0-9]{6}$/.test(job.id)&&['preview','render','transcribe'].includes(job.type));
 try{job.output=render(d,t,job);job.state='complete';job.percent=100}catch(e){job.state='failed';job.message=message(e)}
 write(j,job);library();return job}
 const lock=join(d,'.editing');
 if(exists(lock)){const pid=+fs.readFileSync(check(lock),'utf8');let alive=true;try{process.kill(pid,0)}catch{alive=false}if(!alive)fs.unlinkSync(lock)}
 fs.writeFileSync(lock,String(process.pid),{flag:'wx'});
 try{
 need(status(d).state!=='running','Project busy. Poll video_render_status.');
 if(action==='video_import'){
 let src=a.source;need(typeof src==='string'&&media.test(src),'Expected a video file');
 if(src.startsWith('Inbox/')){const n=src.slice(6);need(n===p.basename(n)&&!n.includes(':'));src=join(inbox,n)}
 const stat=fs.statSync(check(src));need(stat.isFile()&&stat.nlink===1&&stat.size>0);
 const id=uid(),name=id+p.extname(src).toLowerCase(),dest=check(join(d,'Originals',name));
 fs.copyFileSync(src,dest,fs.constants.COPYFILE_EXCL);
 let info;try{info=probe(dest,d)}catch(e){fs.unlinkSync(dest);throw e}
 t.assets.push({id,file:name,name:p.basename(src),...info});t.clips.push({asset:id,start:0,end:info.duration});
 if(!exists(join(d,'cover.jpg')))fs.writeFileSync(join(d,'cover.jpg'),frame(dest,0,d),{flag:'wx'});
 save(d,t);return {asset:t.assets.at(-1),folder:d}}
 if(action==='video_edit_timeline'){t.clips=a.clips;t.format=a.format??t.format}
 else if(action==='video_add_effects'){for(const k of ['zoom','color','volume','fade'])if(a[k]!==undefined)t[k]=a[k]}
 else if(action==='video_add_captions'){t.captions=a.captions;t.style=a.style??t.style}
 else if(action==='video_undo'){
 const prev=list(join(d,'Autosaves')).filter(n=>/^\d+-[a-f0-9]+\.json$/.test(n)).sort().at(-1);need(prev,'No earlier revision');
 const old=read(join(d,'Autosaves',prev));validate(old);write(join(d,'Autosaves','undone-'+uid()+'.json'),t);write(file,old);write(join(d,"Current.otio"),timeline(d,old));fs.unlinkSync(join(d,'Autosaves',prev));return {restored:prev}}
 else if(['video_render','video_preview','video_transcribe'].includes(action)){
 validate(t);const type=action.slice(6),id=uid(),duration=t.clips.reduce((s,c)=>s+c.end-c.start,0);
 if(t.style==='pop'&&type!=='transcribe')need(duration<=180,'Use classic captions for edits over three minutes.');
 let opt;
 if(type==='render'){
 opt={};need(a.resolution===undefined||['source','1080p','1440p','2160p'].includes(a.resolution),'resolution must be source, 1080p, 1440p or 2160p');
 need(a.fps===undefined||number(a.fps,1,120),'fps must be 1 to 120');need(a.codec===undefined||['h264','hevc','av1','prores'].includes(a.codec),'codec must be h264, hevc, av1 or prores');
 need(a.encoder===undefined||['auto','cpu','nvidia'].includes(a.encoder),'encoder must be auto, cpu or nvidia');need(a.stabilize===undefined||typeof a.stabilize==='boolean','stabilize must be true or false');
 for(const k of ['resolution','fps','codec','encoder','stabilize'])if(a[k]!==undefined)opt[k]=a[k];
 }
 write(join(d,'progress.txt'),'');
 const child=cp.spawn(process.execPath,[__filename,'work',a.project,id],{detached:true,windowsHide:true,stdio:'ignore',cwd:engine});
 const job={id,type,pid:child.pid,state:'running',duration,percent:0,...(opt?{opt,planned:(({size,fps,codec,encoder,deep,stabilize})=>({shortSide:size,fps,codec,encoder,bitDepth:deep?10:8,stabilize}))(plan(t,{type,opt}))}:{})};write(j,job);child.unref();return job}
 else throw Error('Unknown operation');
 save(d,t);return {saved:true,clips:t.clips.length,captions:t.captions.length,format:t.format}
 }finally{fs.unlinkSync(lock);library()}
}
try{
 const action=process.argv[2];
 if(action==='work'){
 const project=process.argv[3],id=process.argv[4];need(valid(project));const folder=join(root,project);
 for(let i=0;i<100&&read(join(folder,'job.json'),{}).id!==id;i++)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,25);
 const monitor=cp.spawn(process.execPath,[__filename,'monitor',project,id],{windowsHide:true,stdio:'ignore'});monitor.unref();
 main(action,{project,id});
 }else if(action==='monitor'){
 const name=process.argv[3];need(valid(name));const tick=setInterval(()=>{const s=status(join(root,name));library();if(s.id!==process.argv[4]||s.state!=='running')clearInterval(tick)},3000)
 }else if(action==='refresh')library();
 else process.stdout.write(JSON.stringify(main(action,JSON.parse(fs.readFileSync(0,'utf8').replace(/^\uFEFF/,'')))))
}catch(e){process.stdout.write(JSON.stringify({error:message(e)}));process.exitCode=1}
