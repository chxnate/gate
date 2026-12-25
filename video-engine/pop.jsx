import React from 'react';
import {AbsoluteFill,Composition,registerRoot,useCurrentFrame,useVideoConfig,interpolate} from 'remotion';
function Captions({captions}){
 const frame=useCurrentFrame(),{fps}=useVideoConfig(),c=captions.find(x=>x.start*fps<=frame&&frame<x.end*fps);
 if(!c)return null;
 const k=fps/30,scale=interpolate(frame-c.start*fps,[0,4*k,7*k],[.77,1.06,1],{extrapolateRight:'clamp'});
 return <AbsoluteFill style={{justifyContent:'flex-end',alignItems:'center',paddingBottom:'10%'}}>
 <div style={{transform:'scale('+scale+')',color:'#fff4a4',padding:'1% 3%',background:'#100d20e8',borderRadius:16,font:'900 5vmin Arial',textAlign:'center',maxWidth:'88%'}}>{c.text}</div></AbsoluteFill>
}
const Root=()=> <Composition id="Captions" component={Captions} fps={30} durationInFrames={30} width={1080} height={1920} defaultProps={{captions:[]}} calculateMetadata={({props})=>({width:props.width,height:props.height,fps:props.fps||30,durationInFrames:props.frames})}/>;
registerRoot(Root);
