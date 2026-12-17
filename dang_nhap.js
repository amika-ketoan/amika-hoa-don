/* Trang đăng nhập + mở khóa dữ liệu cho bản AMIKA HÓA ĐƠN đặt trên GitHub.
   Dữ liệu trên GitHub đã khóa (AES-256 + HMAC-SHA256), chìa khóa tạo từ tên đăng nhập + mật khẩu (PBKDF2-SHA256).
   Không có mật khẩu nào nằm trong file này hay trên GitHub. */
(function(){
  const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const toB64=u=>btoa(String.fromCharCode(...u));
  const PHIEN='amikahd_phien';

  async function taoKhoa(user, pass){
    const D=window.DU_LIEU_KHOA;
    const raw=new TextEncoder().encode(user.normalize('NFC').trim().toLowerCase()+'\n'+pass.normalize('NFC'));
    const base=await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveBits']);
    const bits=await crypto.subtle.deriveBits({name:'PBKDF2', hash:'SHA-256', salt:b64(D.salt), iterations:D.iter}, base, 512);
    return new Uint8Array(bits);
  }
  async function moKhoa(key){
    const D=window.DU_LIEU_KHOA, iv=b64(D.iv), ct=b64(D.ct), mac=b64(D.mac);
    const mk=await crypto.subtle.importKey('raw', key.slice(32,64), {name:'HMAC', hash:'SHA-256'}, false, ['verify']);
    const msg=new Uint8Array(iv.length+ct.length); msg.set(iv); msg.set(ct, iv.length);
    if(!await crypto.subtle.verify('HMAC', mk, mac, msg)) throw new Error('sai');
    const ek=await crypto.subtle.importKey('raw', key.slice(0,32), {name:'AES-CBC'}, false, ['decrypt']);
    const pt=await crypto.subtle.decrypt({name:'AES-CBC', iv}, ek, ct);
    return JSON.parse(new TextDecoder().decode(pt));
  }
  function phienCu(){
    const D=window.DU_LIEU_KHOA;
    for(const st of [sessionStorage, localStorage]){
      try{const p=JSON.parse(st.getItem(PHIEN)||'null'); if(p&&p.salt===D.salt) return b64(p.key)}catch(e){}
    }
    return null;
  }
  function luuPhien(key, nho){
    const v=JSON.stringify({salt:window.DU_LIEU_KHOA.salt, key:toB64(key)});
    try{sessionStorage.setItem(PHIEN, v); if(nho) localStorage.setItem(PHIEN, v)}catch(e){}
  }
  function dangXuat(){
    try{sessionStorage.removeItem(PHIEN); localStorage.removeItem(PHIEN)}catch(e){}
    location.reload();
  }
  function nutDangXuat(){
    const h=document.querySelector('header'); if(!h) return;
    const b=document.createElement('button');
    b.textContent='Đăng xuất';
    b.style.cssText='background:rgba(255,255,255,.15);color:#fff;border:1px solid rgba(255,255,255,.45);padding:6px 12px;border-radius:6px;font:inherit;cursor:pointer';
    b.onclick=()=>{if(confirm('Đăng xuất khỏi AMIKA HÓA ĐƠN trên máy này?')) dangXuat()};
    h.appendChild(b);
  }

  window.CHO_DANG_NHAP=function(xong){
    const D=window.DU_LIEU_KHOA;
    const xongRoi=data=>{const o=document.getElementById('dn-khung'); if(o) o.remove(); nutDangXuat(); xong(data)};
    const khung=document.createElement('div');
    khung.id='dn-khung';
    khung.style.cssText='position:fixed;inset:0;background:#f4f5f7;z-index:999;display:flex;align-items:center;justify-content:center;font-family:"Segoe UI",Roboto,Arial,sans-serif';
    khung.innerHTML=`<form id="dn-form" style="background:#fff;border:1px solid #dde1e6;border-radius:10px;padding:28px 30px;width:min(380px,92vw);box-shadow:0 4px 18px rgba(0,0,0,.06)">
      <h1 style="margin:0 0 4px;font-size:22px;color:#1f5fbf">AMIKA HÓA ĐƠN</h1>
      <div style="color:#5f6b76;font-size:13px;margin-bottom:18px">Dữ liệu đã được khóa. Đăng nhập để xem.</div>
      <label style="display:block;font-size:13px;margin-bottom:4px">Tên đăng nhập</label>
      <input id="dn-user" autocomplete="username" style="width:100%;font:inherit;padding:9px 10px;border:1px solid #cfd5db;border-radius:6px;margin-bottom:12px">
      <label style="display:block;font-size:13px;margin-bottom:4px">Mật khẩu</label>
      <input id="dn-pass" type="password" autocomplete="current-password" style="width:100%;font:inherit;padding:9px 10px;border:1px solid #cfd5db;border-radius:6px;margin-bottom:12px">
      <label style="display:flex;gap:6px;align-items:center;font-size:13px;color:#5f6b76;margin-bottom:16px"><input type="checkbox" id="dn-nho"> Nhớ đăng nhập trên máy này (chỉ chọn khi là máy riêng của chị)</label>
      <button id="dn-nut" style="width:100%;font:inherit;font-weight:600;padding:10px;border-radius:6px;border:0;background:#1f5fbf;color:#fff;cursor:pointer">Đăng nhập</button>
      <div id="dn-tb" style="min-height:20px;margin-top:12px;font-size:13px"></div>
      <div style="font-size:12px;color:#8a949e;margin-top:8px;line-height:1.5">Quên mật khẩu: trên máy văn phòng, bấm đúp "Đặt mật khẩu.bat" trong thư mục AMIKA hóa đơn để đặt mật khẩu mới.</div>
    </form>`;
    document.body.appendChild(khung);
    const tb=khung.querySelector('#dn-tb'), nut=khung.querySelector('#dn-nut');
    const bao=(t,mau)=>{tb.textContent=t; tb.style.color=mau||'#c62828'};
    if(!D){bao('Chưa có dữ liệu trên trang. Chị báo Sen nhé.'); nut.disabled=true; return}
    if(!window.crypto||!crypto.subtle){bao('Trình duyệt này không mở được dữ liệu đã khóa. Chị dùng Chrome bản mới nhé.'); nut.disabled=true; return}
    const cu=phienCu();
    if(cu) moKhoa(cu).then(xongRoi).catch(()=>{try{sessionStorage.removeItem(PHIEN); localStorage.removeItem(PHIEN)}catch(e){}});
    khung.querySelector('#dn-user').focus();
    khung.querySelector('#dn-form').addEventListener('submit', async ev=>{
      ev.preventDefault();
      const u=khung.querySelector('#dn-user').value, p=khung.querySelector('#dn-pass').value;
      if(!u.trim()||!p){bao('Chị nhập đủ tên đăng nhập và mật khẩu.'); return}
      nut.disabled=true; bao('Đang mở khóa…','#5f6b76');
      try{
        const key=await taoKhoa(u,p), data=await moKhoa(key);
        luuPhien(key, khung.querySelector('#dn-nho').checked);
        xongRoi(data);
      }catch(e){
        bao('Sai tên đăng nhập hoặc mật khẩu.'); nut.disabled=false;
        khung.querySelector('#dn-pass').value=''; khung.querySelector('#dn-pass').focus();
      }
    });
  };
})();
