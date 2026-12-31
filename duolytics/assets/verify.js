(()=>{
  const s=document.currentScript;if(!s)return;
  const root=document.createElement('div');root.style.cssText='max-width:400px;border:1px solid #d3d0c8;padding:16px;background:#fff;color:#121212;font:inherit;display:grid;gap:12px';s.before(root);
  const title=document.createElement('strong');title.textContent='дуо:верификация';root.append(title);
  const status=document.createElement('p');status.style.margin='0';status.setAttribute('role','status');status.textContent='Камера обрабатывается на устройстве. Кадры не отправляются.';root.append(status);
  const video=document.createElement('video');video.muted=true;video.playsInline=true;video.hidden=true;video.style.cssText='width:100%;max-height:230px;object-fit:contain;transform:scaleX(-1)';root.append(video);
  const button=document.createElement('button');button.type='button';button.textContent='Проверить присутствие';root.append(button);
  const field=document.createElement('input');field.type='hidden';field.name='duo_presence_signal';field.value='';root.append(field);
  let stream=null, timer=0, stop=false, detectorPromise=null;
  const base=new URL(s.src,location.href).origin;
  const getModel=async()=>{
    if('FaceDetector' in window){const d=new FaceDetector({fastMode:true,maxDetectedFaces:2});return video=>d.detect(video);}
    if(!detectorPromise)detectorPromise=(async()=>{
      const lib=document.createElement('script');lib.src=base+'/?asset=face-api.min.js';lib.crossOrigin='anonymous';lib.referrerPolicy='no-referrer';
      await new Promise((ok,fail)=>{lib.onload=ok;lib.onerror=fail;document.head.append(lib)});
      const api=window.faceapi;if(!api?.nets?.tinyFaceDetector||!api.tf?.io?.decodeWeights)throw Error('Local model unavailable');
      const opts={credentials:'omit',referrerPolicy:'no-referrer'};
      const [m,w]=await Promise.all([fetch(base+'/?asset=tiny-manifest.json',opts),fetch(base+'/?asset=tiny-shard.bin',opts)]);
      if(!m.ok||!w.ok)throw Error('Local model download failed');
      const manifest=await m.json(),weights=api.tf.io.decodeWeights(await w.arrayBuffer(),manifest.flatMap(g=>g.weights));
      await api.nets.tinyFaceDetector.loadFromWeightMap(weights);
      const detectorOptions=new api.TinyFaceDetectorOptions({inputSize:160,scoreThreshold:0.58});
      const canvas=document.createElement('canvas');canvas.width=canvas.height=160;await api.detectAllFaces(canvas,detectorOptions);
      return async video=>(await api.detectAllFaces(video,detectorOptions)).map(d=>({boundingBox:d.box}));
    })().catch(e=>{detectorPromise=null;throw e});
    return detectorPromise;
  };
  const close=()=>{stop=true;clearTimeout(timer);if(stream)stream.getTracks().forEach(t=>t.stop());stream=null;video.srcObject=null;video.hidden=true;button.disabled=false;};
  addEventListener('pagehide',close,{once:true});
  button.onclick=async()=>{
    field.value='';stop=false;button.disabled=true;
    if(!navigator.mediaDevices?.getUserMedia){status.textContent='Камера недоступна в этом браузере. Используйте дуо:капчу.';close();return;}
    let phase='model';
    try{
      status.textContent='Подготовка локальной модели…';const detect=await getModel();phase='camera';status.textContent='Локальный детектор готов. Разрешите доступ к камере.';stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'user',width:{ideal:480},height:{ideal:360}},audio:false});video.srcObject=stream;video.hidden=false;await video.play();
      const n=crypto.getRandomValues(new Uint8Array(1))[0], sequence=n%2?['center','left','right']:['center','right','left'];let at=0, held=0;const end=Date.now()+25000;
      const step=async()=>{
        if(stop)return;if(Date.now()>end){status.textContent='Время истекло. Попробуйте ещё раз.';close();return;}
        try{const faces=await detect(video);const target=sequence[at];status.textContent=target==='center'?'Расположите лицо по центру':target==='left'?'Переместите лицо влево':'Переместите лицо вправо';let good=false;
          if(faces.length===1){const b=faces[0].boundingBox;const x=1-(b.x+b.width/2)/video.videoWidth;good=b.width/video.videoWidth>.12&&(target==='center'?Math.abs(x-.5)<.14:target==='left'?x<.36:x>.64);}
          held=good?held+1:0;if(held>=3){at++;held=0;}if(at===sequence.length){field.value='local-presence';status.textContent='Присутствие подтверждено на устройстве.';close();root.dispatchEvent(new CustomEvent('duo:presence',{bubbles:true,detail:{verified:true,assurance:'client-only'}}));return;}
          timer=setTimeout(step,180);
        }catch{status.textContent='Локальная обработка недоступна.';close();}
      };step();
    }catch{status.textContent=phase==='camera'?'Локальный детектор готов, но камера недоступна. Попробуйте ещё раз или используйте дуо:капчу.':'Не удалось запустить локальную модель. Попробуйте ещё раз или используйте дуо:капчу.';close();}
  };
})();
