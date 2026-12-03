#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Authenticated Web administration for the standalone Samba server."""

import base64
import fcntl
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import pwd
import grp
import re
import secrets
import smtplib
import socket
import socketserver
import ssl
import stat
import tempfile
import threading
import time
import datetime
import traceback
import urllib.parse
from pathlib import Path
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr

import samba_admin as core

LISTEN_HOST = os.environ.get("SAMBA_ADMIN_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("SAMBA_ADMIN_LISTEN_PORT", "8889"))
TRUSTED_PROXY = os.environ.get("SAMBA_ADMIN_TRUSTED_PROXY", "127.0.0.1")
PUBLIC_ORIGIN = os.environ.get("SAMBA_ADMIN_ORIGIN", "https://smb-admin.example.com")
APP_VERSION = "1.5.17"
APP_RELEASE_DATE = "2026-12-01"
APP_ROOT = Path(__file__).resolve().parent.parent
AUTH_FILE = APP_ROOT / "config" / "admin_auth.json"
SMTP_FILE = APP_ROOT / "config" / "smtp_config.json"
SMTP_PLACEHOLDER_PASS = "REPLACE_WITH_APP_PASSWORD"
COOKIE_NAME = "samba_admin_session"
SESSION_IDLE = 1800
SESSION_ABSOLUTE = 28800
MAX_BODY = 65536
SESSIONS = {}
LOGIN_ATTEMPTS = {}
RATE_BUCKETS = {}
ADMIN_RESET_CODES = {}
STATE_LOCK = threading.RLock()
MUTATION_LOCK = threading.Lock()

HTML_PAGE = r"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Samba 服务管理中心</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;background:#eef3f8;color:#1e293b}.hidden{display:none!important}
.login-wrap{min-height:100vh;display:grid;place-items:center;padding:24px}.login-card{width:min(420px,100%);background:#fff;border-radius:18px;box-shadow:0 22px 60px #0f172a22;overflow:hidden}.login-head{padding:28px;background:linear-gradient(135deg,#0f172a,#0f4c81);color:#fff}.login-head h1{font-size:22px;margin:0 0 7px}.login-head p{margin:0;color:#cbd5e1;font-size:13px}.login-body{padding:26px}.field{margin:0 0 15px}.field label{display:block;margin-bottom:6px;font-size:13px;font-weight:650;color:#475569}.field input,.field select{width:100%;padding:11px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;outline:none}.field input:focus,.field select:focus{border-color:#0284c7;box-shadow:0 0 0 3px #0284c722}
button{border:0;border-radius:8px;padding:10px 14px;font-weight:650;cursor:pointer;background:#0284c7;color:#fff}button:hover{filter:brightness(.94)}button:disabled{opacity:.55;cursor:not-allowed}.btn{width:100%}.secondary{background:#475569}.danger{background:#dc2626}.warning{background:#d97706}.success{background:#15803d}.ghost{background:#e2e8f0;color:#334155}.small{padding:6px 9px;font-size:12px;margin:2px}
.msg{display:none;margin:0 0 14px;padding:10px 12px;border-radius:8px;font-size:13px;line-height:1.45}.msg.err{display:block;background:#fef2f2;color:#b91c1c;border:1px solid #fecaca}.msg.ok{display:block;background:#f0fdf4;color:#166534;border:1px solid #bbf7d0}
.app{min-height:100vh}.topbar{height:66px;padding:0 24px;display:flex;align-items:center;justify-content:space-between;background:#0f172a;color:#fff;box-shadow:0 2px 10px #0f172a33}.brand b{font-size:18px}.brand span{display:block;font-size:11px;color:#94a3b8;margin-top:3px}.who{display:flex;align-items:center;gap:12px;font-size:13px}
.layout{display:grid;grid-template-columns:220px 1fr;min-height:calc(100vh - 66px)}.nav{background:#fff;border-right:1px solid #dbe4ee;padding:18px 12px;display:flex;flex-direction:column;min-height:100%}.nav-foot{margin-top:auto;padding:18px 8px 2px;color:#94a3b8;font-size:12px;line-height:1.65}.nav-foot .ver{font-weight:600;color:#64748b}.sub-head{margin:16px 0 8px;font-size:15px;font-weight:600;color:#334155}.nav button{display:flex;align-items:center;gap:10px;width:100%;text-align:left;margin:3px 0;padding:8px 10px;background:transparent;color:#475569}.nav-ico{flex:0 0 22px;width:22px;display:inline-flex;justify-content:center;align-items:center;font-size:15px;line-height:1}.nav button.active{background:#e0f2fe;color:#0369a1}.main{padding:24px;min-width:0}.page-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}.page-head h2{margin:0;font-size:22px}.toolbar{display:flex;gap:8px;flex-wrap:wrap}
.card{background:#fff;border:1px solid #dbe4ee;border-radius:12px;box-shadow:0 5px 18px #0f172a0b;overflow:hidden}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:11px 12px;border-bottom:1px solid #edf2f7;text-align:left;white-space:nowrap}th{background:#f8fafc;color:#475569;position:sticky;top:0}tr:hover td{background:#f8fbfe}.badge{display:inline-block;padding:3px 8px;border-radius:99px;font-weight:700;font-size:11px;background:#e2e8f0}.b-ok{background:#dcfce7;color:#166534}.b-off{background:#fee2e2;color:#991b1b}.b-warn{background:#fef3c7;color:#92400e}.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}.stat{background:#fff;border:1px solid #dbe4ee;border-radius:12px;padding:16px}.stat strong{display:block;font-size:26px;color:#0369a1}.stat span{font-size:12px;color:#64748b}.stat-link{width:100%;text-align:left;color:inherit;font:inherit;transition:.16s transform,.16s box-shadow}.stat-link:hover{filter:none;transform:translateY(-2px);box-shadow:0 8px 22px #0f172a18;border-color:#7dd3fc}.stat-link:focus{outline:3px solid #38bdf855;outline-offset:2px}.usage-bar{height:10px;background:#e2e8f0;border-radius:999px;overflow:hidden;margin:8px 0 0}.usage-bar i{display:block;height:100%;background:#0284c7}.usage-bar i.warn{background:#d97706}.usage-bar i.hot{background:#dc2626}button.linkish{background:none;color:#0369a1;padding:0;font-weight:650}
.log-meta{margin:0 0 10px;color:#64748b;font-size:13px;line-height:1.5}.log-meta code{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#f1f5f9;padding:1px 6px;border-radius:4px}.pager{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:10px 14px;color:#64748b;font-size:13px}.pager span{flex:1}.pager button[disabled]{opacity:.45}.pager input[type=number]{width:72px;min-height:32px;padding:4px 6px;border:1px solid #cbd5e1;border-radius:6px;color:#334155}.pager label{white-space:nowrap}.filters{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:12px 14px;margin-bottom:12px;overflow:visible}.filters input,.filters select{min-height:38px;border:1px solid #cbd5e1;border-radius:8px;padding:8px 10px;background:#fff;color:#334155}.filters input{min-width:240px;flex:1}.filters .count{margin-left:auto;color:#64748b;font-size:12px}.empty-row{text-align:center;color:#64748b;padding:28px!important}.audit-detail{white-space:normal;min-width:260px;max-width:520px;line-height:1.45}
pre{margin:0;padding:16px;white-space:pre-wrap;word-break:break-word;font:12px/1.6 Consolas,monospace}.notice{padding:12px 14px;border:1px solid #fde68a;background:#fffbeb;color:#92400e;border-radius:10px;margin-bottom:16px;font-size:13px}
.check-list{max-height:280px;overflow:auto;border:1px solid #e2e8f0;border-radius:8px;padding:6px;margin:0;background:#fff}.check-list label{display:flex;align-items:center;justify-content:flex-start;gap:10px;padding:7px 8px;margin:0;border-radius:8px;font-weight:500;font-size:14px;color:#1e293b;cursor:pointer}.check-list label:hover{background:#f1f5f9}.check-list label input{width:16px;height:16px;padding:0;margin:0;flex:0 0 16px;box-shadow:none}.check-tools{display:flex;gap:8px;margin:0 0 6px}.check-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;align-items:start}.check-grid>.field{margin:0}.host-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px;width:100%;align-items:stretch}.host-card{padding:16px 18px 18px;min-width:0}.host-card h3{margin:0 0 6px;font-size:16px}.host-list{min-height:160px;margin:8px 0 12px}.host-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 10px;border:1px solid #e2e8f0;border-radius:8px;margin-bottom:8px;background:#f8fafc}.host-row code{font:13px/1.4 Consolas,monospace;word-break:break-all}.host-add{display:flex;gap:8px}.host-add input{flex:1;min-width:0}.host-note{display:grid;gap:4px}.file-time{white-space:nowrap;font-variant-numeric:tabular-nums}.file-path{white-space:normal;word-break:break-all;min-width:220px}.access-cell{white-space:normal;min-width:240px;line-height:1.8}.subj-list{display:flex;flex-wrap:wrap;gap:6px}.subj{display:inline-flex;align-items:center;gap:6px;padding:2px 4px 2px 8px;border:1px solid #e2e8f0;border-radius:99px;background:#f8fafc}.subj .badge{margin:0}.ops{white-space:nowrap;vertical-align:middle}.op-line{display:flex;flex-wrap:nowrap;align-items:center;gap:4px}.op-line .small{margin:0}.op-gap{width:1px;align-self:stretch;background:#e2e8f0;margin:3px 4px}.acl-meta{display:flex;flex-wrap:wrap;gap:8px 18px;margin:0 0 8px;color:#475569;font-size:13px}.acl-h{margin:14px 0 8px;font-size:14px}.acl-table{width:100%;border-collapse:collapse}.acl-table th,.acl-table td{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0;white-space:nowrap}.smtp-row{display:grid;grid-template-columns:130px 1fr;gap:12px}.smtp-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px}.smtp-head h3{margin:0;font-size:16px}.smtp-result{margin-top:14px;white-space:pre-wrap;word-break:break-word}@media(max-width:760px){.host-grid{grid-template-columns:1fr}}@media(max-width:520px){.smtp-row{grid-template-columns:1fr}}
.modal-bg{position:fixed;inset:0;background:#0f172a88;display:grid;place-items:center;padding:18px;z-index:30}.modal{width:min(560px,100%);max-height:90vh;overflow:auto;background:#fff;border-radius:14px;box-shadow:0 24px 70px #0005}.modal h3{margin:0;padding:19px 22px;border-bottom:1px solid #e2e8f0}.modal-body{padding:20px 22px}.modal-actions{display:flex;justify-content:flex-end;gap:9px;padding-top:8px}.hint{font-size:12px;color:#64748b;line-height:1.55;margin:-5px 0 14px}
@media(min-width:761px){.nav{position:sticky;top:0;align-self:start;height:calc(100vh - 66px);min-height:0;overflow-y:auto}.nav button,.nav-foot{flex-shrink:0}}
@media(max-width:760px){.layout{grid-template-columns:1fr}.nav{display:flex;overflow:auto;border-right:0;border-bottom:1px solid #dbe4ee;padding:8px}.nav button{width:auto;white-space:nowrap}.main{padding:14px}.topbar{padding:0 14px}.brand span{display:none}}
</style></head><body>
<div id="loginView" class="login-wrap hidden"><div class="login-card"><div class="login-head"><h1>Samba 服务管理中心</h1><p>用户、用户组、共享目录与 ACL 管理</p></div><div class="login-body"><div id="loginMsg" class="msg"></div>
<form id="loginForm"><div class="field"><label>管理员账号</label><input id="loginUser" autocomplete="username" required></div><div class="field"><label>管理员密码</label><input id="loginPass" type="password" autocomplete="current-password" required></div><button class="btn" type="submit">安全登录</button><button id="forgotAdmin" class="ghost" type="button">忘记管理员密码（邮箱找回）</button></form>
<form id="resetForm" class="hidden"><div class="field"><label>管理员账号</label><input id="resetUser" autocomplete="username" required></div><button id="sendAdminCode" class="secondary" type="button">发送邮箱验证码</button><div class="field"><label>6 位邮箱验证码</label><input id="resetCode" inputmode="numeric" maxlength="6" required></div><div class="field"><label>新密码（至少 12 位）</label><input id="resetPass1" type="password" autocomplete="new-password" required></div><div class="field"><label>再次输入新密码</label><input id="resetPass2" type="password" autocomplete="new-password" required></div><button class="btn" type="submit">验证并重置密码</button><button id="backLogin" class="ghost" type="button">返回登录</button></form>
</div></div></div>
<div id="appView" class="app hidden"><header class="topbar"><div class="brand"><b>Samba 服务管理中心</b><span>管理 Samba 用户、共享权限与访问审计</span></div><div class="who"><span id="who"></span><button id="adminEmail" class="secondary small">管理员邮箱</button><button id="logout" class="secondary small">退出</button></div></header>
<div class="layout"><nav class="nav" id="nav"><button data-page="overview" class="active"><span class="nav-ico">📊</span>总览</button><button data-page="users"><span class="nav-ico">👤</span>用户</button><button data-page="groups"><span class="nav-ico">👥</span>用户组</button><button data-page="shares"><span class="nav-ico">📁</span>目录与共享</button><button data-page="hosts"><span class="nav-ico">🌐</span>IP 访问</button><button data-page="audit"><span class="nav-ico">🧾</span>审计日志</button><button data-page="files"><span class="nav-ico">📄</span>文件日志</button><button data-page="access"><span class="nav-ico">🔑</span>访问日志</button><button data-page="recycle"><span class="nav-ico">🗑</span>回收站</button><button data-page="smtp"><span class="nav-ico">📧</span>邮件设置</button><button data-page="system"><span class="nav-ico">🛡</span>系统检查</button><div class="nav-foot"><div class="ver">v__APP_VERSION__</div><div>发布日期 __APP_RELEASE_DATE__</div><div>作者：张仲儒同学</div></div></nav><main class="main"><div id="globalMsg" class="msg"></div><div id="mustChange" class="notice hidden">首次登录必须立即修改管理员密码，修改前所有管理操作均被服务器拒绝。 <button id="changeNow" class="warning small">立即修改</button></div><div id="content"></div></main></div></div>
<div id="modalBg" class="modal-bg hidden"><div class="modal"><h3 id="modalTitle"></h3><div class="modal-body"><div id="modalHint" class="hint"></div><form id="modalForm"><div id="modalFields"></div><div class="modal-actions"><button type="button" id="modalCancel" class="ghost">取消</button><button type="submit" id="modalSubmit">确认提交</button></div></form></div></div></div>
<script>
const S={csrf:"",user:"",must:false,page:"overview",data:{},filters:{userStatus:"正常",userQuery:"",auditQuery:"",auditResult:"全部",auditAction:"全部",auditUser:"",auditPage:1,fileQuery:"",fileOp:"全部动作",filePage:1,fileShowTemp:false,accessQuery:"",accessOp:"全部动作",accessPage:1,recycleQuery:"",recycleUser:"全部用户",recyclePage:1}},$=id=>document.getElementById(id);
function showMsg(id,text,err){let e=$(id);e.textContent=text||"";e.className=text?"msg "+(err?"err":"ok"):"msg"}
async function req(path,opt){opt=opt||{};let h=Object.assign({"Content-Type":"application/json"},opt.headers||{});if(S.csrf)h["X-CSRF-Token"]=S.csrf;let r=await fetch(path,{method:opt.method||"GET",headers:h,body:opt.body?JSON.stringify(opt.body):undefined,credentials:"same-origin"}),t=await r.text(),j;try{j=JSON.parse(t)}catch(e){throw Error("服务器返回异常（HTTP "+r.status+"）")}if(!r.ok||j.success===false)throw Error(j.message||("HTTP "+r.status));return j}
function esc(v){return String(v==null?"":v).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function arg(v){return encodeURIComponent(String(v==null?"":v)).replace(/'/g,"%27")}
function enterApp(x){S.csrf=x.csrf;S.user=x.username;S.must=!!x.must_change;$("loginView").classList.add("hidden");$("appView").classList.remove("hidden");$("who").textContent=x.username;$("mustChange").classList.toggle("hidden",!S.must);if(S.must){$("content").innerHTML='<div class="card"><h2>首次登录安全设置</h2><p style="margin-top:12px;line-height:1.8">登录已经成功。为保护管理后台，请先点击上方“立即修改”设置新的管理员密码；完成前不会加载任何管理数据。</p></div>'}else{loadPage()}}
function badge(v){let c=v==="正常"?"b-ok":(v.indexOf("停用")>=0||v.indexOf("离职")>=0||v.indexOf("已删除")>=0?"b-off":"b-warn");return '<span class="badge '+c+'">'+esc(v)+'</span>'}
function setPage(p){S.page=p;document.querySelectorAll("#nav button").forEach(b=>b.classList.toggle("active",b.dataset.page===p));loadPage()}
function openForm(title,fields,onSubmit,hint){
document.getElementById("modalSubmit").textContent="确认提交";
$("modalForm").dataset.dirty="0";
$("modalCancel").classList.remove("hidden");
$("modalSubmit").classList.remove("hidden");
$("modalSubmit").textContent="确认提交";
$("modalTitle").textContent=title;
$("modalHint").textContent=hint||"";
let box=$("modalFields");
box.innerHTML="";
box.className=fields.some(function(f){return f.type==="checks"})?"check-grid":"";
let modal=$("modalBg").querySelector(".modal");
modal.style.width=fields.some(function(f){return f.type==="checks"})?"min(880px,100%)":"";
fields.forEach(function(f){
let d=document.createElement("div");
d.className="field";
if(f.type==="checks"){
let cap=document.createElement("div");
cap.className="hint";
cap.textContent=f.label;
let tools=document.createElement("div");
tools.className="check-tools";
let all=document.createElement("button");
all.type="button";
all.className="small secondary";
all.textContent="全选";
let none=document.createElement("button");
none.type="button";
none.className="small ghost";
none.textContent="清空";
tools.append(all,none);
let list=document.createElement("div");
list.className="check-list";
let opts=f.options||[];
if(!opts.length){
let empty=document.createElement("div");
empty.textContent=f.empty||"没有可选项";
list.appendChild(empty);
}
opts.forEach(function(o){
let lab=document.createElement("label");
let i=document.createElement("input");
i.type="checkbox";
i.name=f.name;
i.value=o.value;
i.checked=!!o.checked;
let span=document.createElement("span");
span.textContent=o.label;
lab.append(i,span);
list.appendChild(lab);
});
all.onclick=function(){list.querySelectorAll("input").forEach(function(i){i.checked=true})};
none.onclick=function(){list.querySelectorAll("input").forEach(function(i){i.checked=false})};
d.append(cap,tools,list);
box.appendChild(d);
return;
}
let l=document.createElement("label");
l.textContent=f.label;
let i=document.createElement(f.type==="select"?"select":"input");
i.name=f.name;
i.required=!!f.required;
if(f.type&&f.type!=="select")i.type=f.type;
if(f.value!=null)i.value=f.value;
if(f.placeholder)i.placeholder=f.placeholder;
if(f.type==="select")(f.options||[]).forEach(function(o){
let op=document.createElement("option");
op.value=o.value;
op.textContent=o.label;
i.appendChild(op);
});
d.append(l,i);
box.appendChild(d);
});
$("modalBg").classList.remove("hidden");
$("modalForm").onsubmit=async function(e){
e.preventDefault();
let body={};
new FormData(e.target).forEach(function(v,k){
if(Object.prototype.hasOwnProperty.call(body,k)){
if(!Array.isArray(body[k]))body[k]=[body[k]];
body[k].push(v);
}else body[k]=v;
});
$("modalSubmit").disabled=true;
try{let result=await onSubmit(body);closeModal();showMsg("globalMsg",result&&result.message||"操作成功。",false);await loadPage()}
catch(x){showMsg("globalMsg",x.message,true)}
finally{$("modalSubmit").disabled=false}
};
}
function requestModalCancel(){
const form=document.getElementById("modalForm"),submit=document.getElementById("modalSubmit");
if(submit.disabled)return;
if(form.dataset.dirty==="1"&&!window.confirm("已填写的内容尚未提交，确定放弃并关闭吗？"))return;
closeModal();
}
const modalEditForm=document.getElementById("modalForm");
modalEditForm.addEventListener("input",()=>{modalEditForm.dataset.dirty="1"});
modalEditForm.addEventListener("change",()=>{modalEditForm.dataset.dirty="1"});
modalEditForm.addEventListener("keydown",e=>{
if(e.key==="Escape"){e.preventDefault();e.stopPropagation();return;}
if(e.key==="Enter"&&!e.isComposing&&e.target.tagName!=="BUTTON"&&e.target.tagName!=="TEXTAREA")e.preventDefault();
});

function closeModal(){let box=document.querySelector(".modal");if(box)box.style.width="";$("modalBg").classList.add("hidden")}
function openReadonly(title,text){$("modalForm").dataset.dirty="0";$("modalTitle").textContent=title;$("modalHint").textContent=text||"暂无内容";$("modalFields").innerHTML="";$("modalCancel").classList.add("hidden");$("modalSubmit").classList.remove("hidden");$("modalSubmit").textContent="关闭";$("modalSubmit").disabled=false;$("modalBg").classList.remove("hidden");$("modalForm").onsubmit=e=>{e.preventDefault();closeModal()}}
async function mutate(path,body){return req(path,{method:"POST",body:body})}
function exactFields(phrase){return [{name:"confirm",label:"请输入确认短语："+phrase,required:true,placeholder:phrase}]}
function actionForm(title,path,body,phrase,extra,hint){openForm(title,(extra||[]).concat(exactFields(phrase)),v=>mutate(path,Object.assign({},body,v)),hint)}
function usageBar(pct){
pct=Math.max(0,Math.min(100,Number(pct)||0));
let cls=pct>=90?"hot":(pct>=75?"warn":"");
return '<div class="usage-bar"><i class="'+cls+'" style="width:'+pct+'%"></i></div>';
}
function pctText(v,ok){
if(!ok)return "—";
return (Math.round(Number(v||0)*10)/10)+"%";
}
function storageHtml(x){
let st=(x&&x.storage)||{};
let dirs=st.dirs||[];
let shares=dirs.filter(function(d){return d.kind!=="recycle"});
let rec=dirs.filter(function(d){return d.kind==="recycle"});
function rows(list,key){
return list.map(function(d){
let name=d.kind==="recycle"?'<button type="button" class="linkish" onclick="setPage(\x27recycle\x27)">'+esc(d.label)+'</button>':esc(d.label);
return '<tr><td>'+name+'</td><td><code>'+esc(d.path)+'</code></td><td>'+esc(d.used_label)+'</td><td>'+pctText(d[key],d.ok)+'</td><td>'+usageBar(d[key])+'</td></tr>';
}).join("");
}
return '<div class="card" style="padding:16px;margin-bottom:16px"><h3 style="margin:0 0 8px;font-size:16px">共享目录容量</h3><p class="hint">数据盘 '+esc(st.volume_used_label||"—")+' / '+esc(st.volume_total_label||"—")+'（已用 '+esc(st.volume_pct||0)+'%，剩余 '+esc(st.volume_free_label||"—")+'）。共享目录合计 '+esc(st.shares_used_label||"—")+'（不含回收站），占数据盘 '+esc(st.shares_pct_volume||0)+'%。</p>'+usageBar(st.volume_pct)+'<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>目录</th><th>路径</th><th>已用</th><th>占共享合计</th><th>占比</th></tr></thead><tbody>'+(rows(shares,"pct_shares")||'<tr><td colspan="5" class="empty-row">没有可统计的共享目录</td></tr>')+'</tbody></table></div></div><div class="card" style="padding:16px;margin-bottom:16px"><h3 style="margin:0 0 8px;font-size:16px">回收站容量</h3><p class="hint">回收站 '+esc(st.recycle_used_label||"—")+'，占数据盘 '+esc(st.recycle_pct_volume||0)+'%。<button type="button" class="linkish" onclick="setPage(\x27recycle\x27)">打开回收站</button></p>'+usageBar(st.recycle_pct_volume)+'<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>目录</th><th>路径</th><th>已用</th><th>占数据盘</th><th>占比</th></tr></thead><tbody>'+(rows(rec,"pct_volume")||'<tr><td colspan="5" class="empty-row">回收站是空的。</td></tr>')+'</tbody></table></div></div>';
}
const PAGE_HELP={
overview:["刷新：重新读取账户、用户组、共享、Samba 状态及容量。容量扫描可能需要一些时间。","账户、用户组、共享统计卡：点击进入对应管理页面；回收站容量中的‘打开回收站’可查看被删除文件。"],
users:["创建用户：创建 Linux 和 Samba 账号；须选择主组、设置密码。新建账号禁止 Linux 交互登录。","筛选和搜索：默认只显示正常用户；查看已停用或历史账号时选择‘全部’。","日志：查看该用户的操作日志。资料：修改姓名/备注及邮箱，不修改账号权限。","调整主组：把用户迁入另一个主组；Linux 用户必须有主组。调整附加组：勾选需要保留的附加组，取消勾选会移除对应组关系。","重置密码：修改该用户的 Samba 密码。停用/启用：暂停或恢复 Samba 登录，组关系保留；停用不会主动断开现有会话。","删除账号/离职：删除 Samba 和 Linux 账号及组关系，保留文件、原 UID 和历史记录；共享若直接引用用户名，需先取消引用。","删除 Linux 账号：适用于没有 Samba 登录的账号；保留文件和历史 UID。删除后不支持直接启用。刷新：重新加载列表。"],
groups:["创建用户组：创建组；也可选择已存在的可管理组。备注：编辑该组说明，不改变权限。","加主组成员：将所选用户的主组改为此组。迁出主组：必须选择另一个主组，不能让 Linux 账号没有主组。","加附加成员/移除附加成员：批量调整附加组；主组成员请使用主组操作。","清理已删除账号：删除仍在组内且 Samba 登录已删除的 Linux 账号，并移除组关系；文件与原 UID 保留。暂时停用账号不在此列表。","删除空组：检查组成员和 Samba 配置引用后删除；当前不会扫描文件所属 GID 或 ACL，删除前应先检查这些引用。刷新：重新加载列表。"],
shares:["新建目录/共享：在共享根目录创建目录，可按提示同时创建共享并设置组权限。","允许访问/取消访问：修改共享允许连接的用户或组；不能移除最后一个访问主体以免放开共享。","授权/撤权：调整目录 ACL，与共享连接名单是两回事；查看 ACL 显示目录及默认权限。","移除共享：仅对本工具管理的共享可用，移除共享配置但保留目录和数据。删除空目录：仅允许空目录，成功时同时移除共享配置。","隔离未引用目录：将符合条件的目录移至隔离区，不直接删除数据。目录大小是后台统计的磁盘占用，可能有延迟且不跨文件系统。刷新：重新加载。"],
hosts:["添加/移除：只修改页面中的白名单或黑名单草稿。重新读取：重新加载已保存名单，未保存的修改会丢失。","保存并生效：确认后写入 Samba 配置并重新加载；影响整个 Samba 共享访问。白名单为空表示不按来源限制；相同地址同时在两边时，以白名单为准。管理网页使用 HTTPS，不受此名单控制。"],
audit:["刷新：重新读取管理操作日志。清除筛选：清空用户、关键词、结果和动作筛选。","搜索及筛选：按目标用户或管理员、关键词、结果和动作查找；上一页/下一页切换日志，输入页码并点击跳转可直接到指定页。此页记录管理操作和登录，不是共享文件读写日志。"],
files:["刷新：重新读取文件操作日志。输入关键词或选择动作可以筛选，上一页/下一页切换结果，输入页码后可直接跳转。","此页记录共享中的新建、删除、重命名和写入；默认隐藏以 ~$ 开头的 Office 临时锁文件，可勾选显示，原始日志不变。涉及真实文件的重命名仍保留。日志能否完整显示取决于 Samba 审计配置。"],
access:["刷新：重新读取当前在线会话和历史连接。搜索、动作筛选以及上一页/下一页和页码跳转用于查找记录。","当前会话与历史日志来源不同；旧连接可能需要重新连接后才开始生成历史记录。管理后台登录见操作日志。"],
recycle:["刷新、搜索、用户筛选、上一页/下一页和页码跳转：查找回收站记录。恢复：尽量恢复到原路径，遇同名文件会使用‘恢复_’前缀。","彻底删除：永久删除所选文件，不可恢复。","保存策略：保存所选保留天数，不会立即删除；0 表示不自动清空。立即清空超期：按当前策略永久删除超期文件。按日期清空：永久删除所选日期零点之前的文件。大批量操作可能在后台执行。"],
smtp:["保存配置：写入 SMTP 服务器参数（文件权限 600），员工自助门户与管理中心立即生效，无需重启服务。已保存密码时不回显明文，留空表示保持原密码不变。","发送测试邮件：可直接使用左侧当前填写的参数（若密码框留空则自动使用已保存密码）向指定收件箱发送一封测试邮件，实时检验 DNS 解析、端口连通性、SSL/STARTTLS 握手及账号授权码是否可用。若修改了左侧参数且测试通过，请点击‘保存配置’使其正式生效。"],
system:["重新检查：重新运行系统只读检查，查看每项状态和详情；本页不修改系统配置。"]
};
function showPageHelp(page){
const names={overview:"运行总览",users:"用户管理",groups:"用户组管理",shares:"目录与共享",hosts:"IP 访问",audit:"操作日志",files:"文件操作日志",access:"登录访问日志",recycle:"回收站",smtp:"邮件设置",system:"系统检查"};
openReadonly((names[page]||"本页")+" · 帮助说明","");
document.getElementById("modalHint").textContent="";
const box=document.getElementById("modalFields");box.className="";
const pre=document.createElement("div");pre.style.cssText="white-space:pre-wrap;line-height:1.7;color:#334155;font-size:14px";
pre.textContent=(PAGE_HELP[page]||["暂无说明。"]).join("\n\n")+"\n\n通用：右上角‘管理员邮箱’用于绑定找回邮箱；‘退出’结束当前管理会话。";
box.appendChild(pre);
}
function attachPageHelp(container,page){
const head=container.querySelector(".page-head");if(!head||!PAGE_HELP[page])return;
let bar=head.querySelector(".toolbar");if(!bar){bar=document.createElement("div");bar.className="toolbar";while(head.children.length>1)bar.appendChild(head.children[1]);head.appendChild(bar)}
if(bar.querySelector("[data-page-help]"))return;
const button=document.createElement("button");button.type="button";button.className="secondary";button.textContent="帮助说明";button.setAttribute("data-page-help",page);button.setAttribute("aria-label","查看本页帮助说明");button.onclick=()=>showPageHelp(page);bar.appendChild(button);
}
async function loadPage(){if(S.must){$("content").innerHTML='<div class="card"><h2>请先修改管理员密码</h2><p style="margin-top:12px">修改完成并重新登录后即可进入管理系统。</p></div>';return}showMsg("globalMsg","",false);let c=$("content");c.innerHTML='<div class="card"><pre>正在加载…</pre></div>';try{if(S.page==="overview"){let x=await req("/api/overview");c.innerHTML='<div class="page-head"><h2>运行总览</h2><div class="toolbar"><button onclick="loadPage()">刷新</button></div></div><div class="stat-grid"><button class="stat stat-link" onclick="setPage(\'users\')"><strong>'+x.users+'</strong><span>业务账户 · 点击查看</span></button><button class="stat stat-link" onclick="setPage(\'groups\')"><strong>'+x.groups+'</strong><span>相关用户组 · 点击查看</span></button><button class="stat stat-link" onclick="setPage(\'shares\')"><strong>'+x.shares+'</strong><span>Samba 共享 · 点击查看</span></button><div class="stat"><strong>'+esc(x.smb)+'</strong><span>Samba 服务</span></div><div class="stat"><strong>'+esc((x.storage&&x.storage.volume_pct)!=null?x.storage.volume_pct+"%":"—")+'</strong><span>数据盘已用 · '+esc((x.storage&&x.storage.volume_used_label)||"—")+' / '+esc((x.storage&&x.storage.volume_total_label)||"—")+'</span></div></div>'+storageHtml(x)+'<div class="card"><pre>'+esc(x.note)+'</pre></div>'}
else if(S.page==="users")await renderUsers(c);else if(S.page==="groups")await renderGroups(c);else if(S.page==="shares")await renderShares(c);else if(S.page==="hosts")await renderHosts(c);else if(S.page==="audit")await renderAudit(c);else if(S.page==="files")await renderFileLog(c);else if(S.page==="access")await renderAccess(c);else if(S.page==="recycle")await renderRecycle(c);else if(S.page==="smtp")await renderSmtp(c);else{let x=await req("/api/system");c.innerHTML='<div class="page-head"><h2>系统只读检查</h2><button onclick="loadPage()">重新检查</button></div><div class="card"><table><thead><tr><th>检查项</th><th>状态</th><th>详情</th></tr></thead><tbody>'+x.checks.map(i=>'<tr><td>'+esc(i.name)+'</td><td>'+badge(i.ok?"正常":"异常")+'</td><td>'+esc(i.detail)+'</td></tr>').join("")+'</tbody></table></div>'}attachPageHelp(c,S.page)}catch(e){c.innerHTML="";showMsg("globalMsg",e.message,true);if(e.message.indexOf("登录已失效")>=0)location.reload()}}

function userActions(u){let actions='<button class="small secondary" onclick="viewUserLog(\''+arg(u.username)+'\')">日志</button><button class="small" onclick="emailUser(\''+esc(u.username)+'\')">资料</button>';if(u.primary_group)actions+='<button class="small success" onclick="changePrimaryGroup(\''+arg(u.username)+'\')">调整主组</button><button class="small" onclick="changeSupplementaryGroups(\''+arg(u.username)+'\')">调整附加组</button>';if(u.samba){actions+='<button class="small warning" onclick="resetUser(\''+esc(u.username)+'\')">重置密码</button>'+(u.status==="正常"?'<button class="small danger" onclick="stateUser(\''+esc(u.username)+'\',false)">停用</button>':'<button class="small success" onclick="stateUser(\''+esc(u.username)+'\',true)">启用</button>')+'<button class="small danger" onclick="deleteSambaUser(\''+esc(u.username)+'\')">删除账号</button><button class="small danger" onclick="retireUser(\''+esc(u.username)+'\')">离职</button>'}else{if(u.status==="已删除Samba登录"||u.status==="已离职"||u.status==="账号已删除"){actions+='<span class="badge b-off">账号已删除，数据保留</span>'}else{actions+='<span class="badge b-warn">尚未创建 Samba 登录</span>'}if(u.linux){actions+='<button class="small danger" onclick="deleteLinuxUser(\''+arg(u.username)+'\')">删除 Linux 账号</button>'}else{actions+='<span class="badge b-off">Linux 账号已删除</span>'}}return actions}
function byName(a,b){return String(a||"").localeCompare(String(b||""),"zh-CN",{numeric:true,sensitivity:"base"})}
function applyUserFilters(){let status=$("userStatus").value,q=$("userSearch").value.trim().toLowerCase();S.filters.userStatus=status;S.filters.userQuery=q;let all=S.data.users||[],shown=all.filter(u=>(status==="全部"||u.status===status)&&(!q||[u.username,u.status,u.full_name,u.email,u.primary_group,(u.supplementary_groups||[]).join(" ")].join(" ").toLowerCase().indexOf(q)>=0));$("userCount").textContent="显示 "+shown.length+" / "+all.length;let rows=shown.map(u=>'<tr><td>'+esc(u.username)+'</td><td>'+badge(u.status)+'</td><td>'+esc(u.primary_group||"—")+(u.previous_uid!=null?' <span class="badge b-off">原 UID '+esc(u.previous_uid)+'</span>':'')+'</td><td>'+esc((u.supplementary_groups||[]).join("、")||"—")+'</td><td>'+esc(u.full_name||"—")+'</td><td>'+esc(u.email||"—")+'</td><td>'+userActions(u)+'</td></tr>').join("");$("userRows").innerHTML=rows||'<tr><td colspan="7" class="empty-row">没有符合当前条件的用户</td></tr>'}
async function renderUsers(c){let x=await req("/api/users");S.data.users=x.users.sort((a,b)=>byName(a.username,b.username));let statuses=["正常","全部","已停用","已锁定","账号已删除","已删除Samba登录","未创建Samba账号","已离职","异常：缺少Linux账号"];let options=statuses.map(v=>'<option value="'+esc(v)+'">'+esc(v==="正常"?"正常用户（默认）":v)+'</option>').join("");c.innerHTML='<div class="page-head"><h2>用户管理</h2><div class="toolbar"><button onclick="createUser()">创建用户</button><button onclick="loadPage()" class="secondary">刷新</button></div></div><div class="notice">主组：每个 Linux 用户必须且只能有一个，用作默认文件组，可点「调整主组」。附加组：可有多个，用于额外的共享与目录权限，可点「调整附加组」。用户组页可以按组批量调整。Linux 无法没有主组；离职后要让账号不属于任何组，请先删除 Samba 登录并取消共享访问，再点「删除 Linux 账号」。共享文件会保留，属主变成数字 UID。</div><div class="filters card"><select id="userStatus" aria-label="按状态筛选">'+options+'</select><input id="userSearch" type="search" placeholder="搜索用户名、姓名、邮箱、主组或附加组" aria-label="搜索用户"><span id="userCount" class="count"></span></div><div class="card table-wrap"><table><thead><tr><th>用户名</th><th>状态</th><th>主组</th><th>附加组</th><th>姓名/备注</th><th>邮箱</th><th>操作</th></tr></thead><tbody id="userRows"></tbody></table></div>';$("userStatus").value=S.filters.userStatus||"正常";$("userSearch").value=S.filters.userQuery||"";$("userStatus").onchange=applyUserFilters;$("userSearch").oninput=applyUserFilters;applyUserFilters()}
function viewUserLog(u){S.filters.auditUser=decodeURIComponent(u);S.filters.auditQuery="";S.filters.auditResult="全部";S.filters.auditAction="全部";S.filters.auditPage=1;setPage("audit")}

async function createUser(){try{let gx=await req("/api/groups"),opts=gx.groups.map(g=>({value:g.name,label:g.name+"（GID "+g.gid+"）"}));opts.unshift({value:"",label:"请选择主用户组"});openForm("创建 Linux + Samba 用户",[{name:"username",label:"用户名",required:true},{name:"full_name",label:"姓名/备注"},{name:"primary_group",label:"主组（选择现有组或新建，提交时必选）",type:"select",options:opts,required:true},{name:"supplementary_groups",label:"附加组（可留空，多个用逗号分隔）"},{name:"email",label:"邮箱（可留空）",type:"email"},{name:"password",label:"初始 Samba 密码（至少 8 位）",type:"password",required:true},{name:"password2",label:"再次输入密码",type:"password",required:true},{name:"confirm",label:"确认短语：CREATE 用户名",required:true}],v=>mutate("/api/user/create",v),"先选择现有主组，或新建后自动选中；新用户禁止 Linux 交互登录。不创建或修改共享目录。");attachUserGroupCreator()}catch(e){showMsg("globalMsg",e.message,true)}}
async function changePrimaryGroup(raw){let u=decodeURIComponent(raw),user=(S.data.users||[]).find(i=>i.username===u)||{};try{let gx=await req("/api/groups"),opts=gx.groups.filter(g=>g.name!==user.primary_group).map(g=>({value:g.name,label:g.name+"（GID "+g.gid+"）"}));if(!opts.length)throw Error("没有其他可用用户组。");let cleanup=user.primary_group===u?[{value:"true",label:"是：安全检查后删除旧同名私人组"},{value:"false",label:"否：只更换主组"}]:[{value:"false",label:"否：保留旧主组"}];openForm("调整主组："+u,[{name:"new_primary_group",label:"新主组",type:"select",options:opts,required:true},{name:"delete_old_private",label:"删除旧私人组",type:"select",options:cleanup,required:true},{name:"confirm",label:"请输入 PRIMARY-GROUP "+u+" 新主组",required:true}],v=>mutate("/api/user/primary-group",{username:u,new_primary_group:v.new_primary_group,delete_old_private:v.delete_old_private,confirm:v.confirm}),"删除旧私人组前会检查 Samba 配置引用、其他成员及共享数据 GID；不会删除用户、Samba 登录或文件。")}catch(e){showMsg("globalMsg",e.message,true)}}
async function changeSupplementaryGroups(raw){let u=decodeURIComponent(raw),user=(S.data.users||[]).find(i=>i.username===u)||{};try{let gx=await req("/api/groups");let extra={};(user.supplementary_groups||[]).forEach(function(n){extra[n]=1});let opts=(gx.groups||[]).filter(function(g){return g.name!==user.primary_group}).map(function(g){return {value:g.name,label:g.name+(extra[g.name]?"（已加入）":""),checked:!!extra[g.name]}});openForm("调整附加组："+u,[{name:"groups",label:"勾选要加入的附加组（主组 "+(user.primary_group||"—")+" 不在这里）",type:"checks",options:opts,empty:"没有可加入的用户组"}],function(v){return mutate("/api/user/groups",{username:u,groups:asList(v.groups),confirm:"SET-GROUPS "+u})},"主组保持不变。勾上的会加入附加组，去掉勾的会从附加组移出。不会删用户或文件。")}catch(e){showMsg("globalMsg",e.message,true)}}
function resetUser(u){actionForm("重置 "+u+" 的 Samba 密码","/api/user/password",{username:u},"RESET "+u,[{name:"password",label:"新密码（至少 8 位）",type:"password",required:true},{name:"password2",label:"再次输入",type:"password",required:true}],"只修改该 Samba 账号密码。")}
function emailUser(u){let x=(S.data.users||[]).find(i=>i.username===u)||{};actionForm("修改 "+u+" 的姓名与邮箱","/api/user/email",{username:u},"EMAIL "+u,[{name:"full_name",label:"姓名/显示名",value:x.full_name||""},{name:"email",label:"邮箱（留空表示清除）",type:"email",value:x.email||""}])}
function stateUser(u,en){let verb=en?"ENABLE ":"DISABLE ";actionForm((en?"启用 ":"停用 ")+u,"/api/user/state",{username:u,enable:en},verb+u,[],en?"恢复 Samba 登录。":"禁止 Samba 登录，但不删除账号或文件。")}
function retireUser(u){actionForm("办理离职："+u,"/api/user/retire",{username:u},"RETIRE "+u,[],"删除 Samba 和 Linux 账号及组成员关系，保留文件、数字 UID 和历史记录；若共享直接引用此用户，须先取消访问。")}
function deleteSambaUser(u){actionForm("删除账号："+u,"/api/user/samba-delete",{username:u},"DELETE-SAMBA "+u,[],"删除 Samba 和 Linux 账号及组成员关系，保留文件、数字 UID 和历史记录；若共享直接引用此用户，须先取消访问。")}
function deleteLinuxUser(raw){let u=decodeURIComponent(raw);actionForm("删除 Linux 账号："+u,"/api/user/linux-delete",{username:u},"DELETE-LINUX "+u,[],"删除 Linux 账号及组成员关系，文件保留原数字 UID，管理系统保存历史记录。请先办理离职或删除 Samba 登录，并在「目录与共享」取消该用户访问。")}
function auditResult(v){return v==="OK"?'<span class="badge b-ok">成功</span>':'<span class="badge b-off">失败</span>'}
function logMetaHtml(x,id){
let extra=x&&x.truncated?" · 仅检索文件末尾 32 MB":"";
let path=x&&x.path?x.path:"—";
let size=x&&x.size_label?x.size_label:"0 B";
return '<div class="log-meta" id="'+esc(id||"")+'">日志文件 <code>'+esc(path)+'</code> · '+esc(size)+extra+'</div>';
}
function renderPager(id,page,pages,total){
let el=$(id);
if(!el)return;
page=page||1;pages=pages||1;total=total||0;
el.dataset.pages=String(pages);
el.innerHTML='<button type="button" class="small secondary" data-dir="-1"'+(page<=1?" disabled":"")+'>上一页</button><span>第 '+page+' / '+pages+' 页，共 '+total+' 条（每页 100 条）</span><button type="button" class="small secondary" data-dir="1"'+(page>=pages?" disabled":"")+'>下一页</button><label>跳至 <input type="number" required min="1" max="'+pages+'" step="1" value="'+page+'" aria-label="跳转页码"> 页</label><button type="button" class="small secondary" data-jump="1">跳转</button>';
el.onkeydown=function(ev){if(ev.key==="Enter"&&ev.target.matches('input[type="number"]')){ev.preventDefault();el.querySelector('[data-jump]').click()}};
}
function pagerTarget(ev,current){
let btn=ev.target.closest("button");if(!btn||btn.disabled)return null;
if(btn.hasAttribute("data-jump")){
let input=btn.parentElement.querySelector('input[type="number"]');
if(!input||!input.value||!input.checkValidity()){if(input)input.reportValidity();return null}
return Number(input.value);
}
if(!btn.hasAttribute("data-dir"))return null;
return Math.max(1,Math.min(Number(btn.parentElement.dataset.pages)||1,current+Number(btn.getAttribute("data-dir"))));
}

function fillAuditActions(actions){
let sel=$("auditAction");
if(!sel) return;
let cur=S.filters.auditAction||"全部";
let html='<option value="全部">全部操作</option>'+(actions||[]).map(function(a){return '<option value="'+esc(a.value)+'">'+esc(a.label)+'</option>'}).join("");
sel.innerHTML=html;
sel.value=cur;
if(sel.value!==cur) sel.value="全部";
}
async function fetchAudit(){
let params=new URLSearchParams();
params.set("q",S.filters.auditQuery||"");
params.set("user",S.filters.auditUser||"");
params.set("result",S.filters.auditResult||"全部");
params.set("action",S.filters.auditAction||"全部");
params.set("page",String(S.filters.auditPage||1));
let x=await req("/api/audit?"+params.toString());
S.data.audit=x.events||[];
S.data.auditMeta=x;
S.filters.auditPage=x.page||1;
let meta=$("auditMeta");
if(meta) meta.outerHTML=logMetaHtml(x,"auditMeta");
fillAuditActions(x.actions||[]);
let count=$("auditCount");
if(count) count.textContent=(S.filters.auditQuery||S.filters.auditUser||(S.filters.auditResult&&S.filters.auditResult!=="全部")||(S.filters.auditAction&&S.filters.auditAction!=="全部")?"搜索到 ":"共 ")+x.total+" 条";
let rows=(x.events||[]).map(function(e){return '<tr><td class="file-time">'+esc(e.time)+'</td><td>'+esc(e.action_label)+'</td><td>'+auditResult(e.result)+'</td><td>'+esc(e.target||"—")+'</td><td>'+esc(e.actor||"—")+'</td><td>'+esc(e.ip||"—")+'</td><td class="audit-detail">'+esc(e.detail||"—")+'</td></tr>'}).join("");
$("auditRows").innerHTML=rows||'<tr><td colspan="7" class="empty-row">'+(x.total?"没有符合当前条件的日志":"还没有操作记录")+'</td></tr>';
renderPager("auditPager",x.page,x.pages,x.total);
}
function scheduleAuditFetch(){clearTimeout(S._auditTimer);S._auditTimer=setTimeout(function(){S.filters.auditPage=1;fetchAudit().catch(function(e){showMsg("globalMsg",e.message,true)})},300)}
function applyAuditFilters(){if(!$("auditUser"))return;S.filters.auditUser=$("auditUser").value.trim();S.filters.auditQuery=$("auditSearch").value.trim();S.filters.auditResult=$("auditResult").value;S.filters.auditAction=$("auditAction").value;scheduleAuditFetch()}
function clearAuditFilters(){S.filters.auditUser="";S.filters.auditQuery="";S.filters.auditResult="全部";S.filters.auditAction="全部";S.filters.auditPage=1;if($("auditUser"))$("auditUser").value="";if($("auditSearch"))$("auditSearch").value="";if($("auditResult"))$("auditResult").value="全部";if($("auditAction"))$("auditAction").value="全部";fetchAudit().catch(function(e){showMsg("globalMsg",e.message,true)})}
async function renderAudit(c){
try{
c.innerHTML='<div class="page-head"><h2>操作日志</h2><div class="toolbar"><button onclick="loadPage()">刷新</button><button onclick="clearAuditFilters()" class="secondary">清除筛选</button></div></div><div class="log-meta" id="auditMeta">正在读取日志文件…</div><div class="notice">记录管理后台登录/退出，以及经管理脚本、管理后台和员工自助中心执行的账号、密码、邮箱、组、共享与 ACL 操作；这里不是文件读写访问审计。默认每页 100 条最近记录；搜索会查全部日志。</div><div class="filters card"><input id="auditUser" type="search" placeholder="按目标用户或管理员筛选"><input id="auditSearch" type="search" placeholder="搜索操作、IP 或详情"><select id="auditResult"><option value="全部">全部结果</option><option value="OK">成功</option><option value="FAIL">失败</option></select><select id="auditAction"><option value="全部">全部操作</option></select><span id="auditCount" class="count"></span></div><div class="card table-wrap"><table><thead><tr><th>时间</th><th>操作</th><th>结果</th><th>目标</th><th>操作者</th><th>来源 IP</th><th>详情</th></tr></thead><tbody id="auditRows"></tbody></table><div class="pager" id="auditPager"></div></div>';
$("auditUser").value=S.filters.auditUser||"";
$("auditSearch").value=S.filters.auditQuery||"";
$("auditResult").value=S.filters.auditResult||"全部";
$("auditAction").value=S.filters.auditAction||"全部";
["auditUser","auditSearch"].forEach(function(id){$(id).oninput=applyAuditFilters});
["auditResult","auditAction"].forEach(function(id){$(id).onchange=function(){S.filters.auditResult=$("auditResult").value;S.filters.auditAction=$("auditAction").value;S.filters.auditPage=1;fetchAudit().catch(function(e){showMsg("globalMsg",e.message,true)})}});
$("auditPager").onclick=function(ev){let target=pagerTarget(ev,S.filters.auditPage||1);if(target===null)return;S.filters.auditPage=target;fetchAudit().catch(function(e){showMsg("globalMsg",e.message,true)})};
await fetchAudit();
}catch(e){showMsg("globalMsg",e.message,true)}
}
async function renderGroups(c){let x=await req("/api/groups");S.data.groups=x.groups.sort((a,b)=>byName(a.name,b.name));x.groups.forEach(g=>{(g.primary_members||[]).sort(byName);(g.supplementary_members||[]).sort(byName)});let rows=x.groups.map(g=>'<tr><td>'+esc(g.name)+'</td><td>'+g.gid+'</td><td>'+esc(g.note||"—")+'</td><td>'+esc(g.state)+'</td><td>'+esc((g.primary_members||[]).join("、")||"—")+'</td><td>'+esc((g.supplementary_members||[]).join("、")||"—")+'</td><td>'+g.members.length+'</td><td class="ops"><div class="op-line"><button class="small secondary" onclick="editGroupNote(\''+arg(g.name)+'\')">备注</button><button class="small warning" onclick="cleanupDeletedGroupUsers(\''+arg(g.name)+'\')">清理已删除账号</button><button class="small success" onclick="groupPrimary(\''+esc(g.name)+'\',true)">加主组成员</button><button class="small warning" onclick="groupPrimary(\''+esc(g.name)+'\',false)">迁出主组</button><span class="op-gap"></span><button class="small success" onclick="groupMember(\''+esc(g.name)+'\',true)">加附加成员</button><button class="small warning" onclick="groupMember(\''+esc(g.name)+'\',false)">移除附加成员</button><span class="op-gap"></span><button class="small danger" onclick="deleteGroup(\''+esc(g.name)+'\')">删除空组</button></div></td></tr>').join("");c.innerHTML='<div class="page-head"><h2>用户组管理</h2><div class="toolbar"><button onclick="createGroup()">创建用户组</button><button onclick="loadPage()" class="secondary">刷新</button></div></div><div class="notice">主组成员和附加成员都可以在本页勾选调整。设为主组会改掉该用户原来的主组；迁出时必须指定新主组，Linux 用户不能没有主组。附加组只影响额外权限，一次可勾选多人。用户页也可以按人调整主组和附加组。</div><div class="card table-wrap"><table><thead><tr><th>组名</th><th>GID</th><th>备注</th><th>状态</th><th>主组成员</th><th>附加成员</th><th>总人数</th><th>操作</th></tr></thead><tbody>'+rows+'</tbody></table></div>'}

function attachUserGroupCreator(){
const box=document.getElementById("modalFields"),select=box.querySelector('select[name="primary_group"]');
const wrap=document.createElement("div"),label=document.createElement("label"),input=document.createElement("input"),button=document.createElement("button"),status=document.createElement("div"),help=document.createElement("div");
const field=select.parentElement,row=document.createElement("div"),toggle=document.createElement("button");
row.style.cssText="display:flex;align-items:center;gap:8px;flex-wrap:wrap";
select.style.cssText="flex:1;min-width:180px";field.insertBefore(row,select);row.appendChild(select);
toggle.type="button";toggle.className="secondary";toggle.textContent="新建主组";toggle.setAttribute("aria-expanded","false");toggle.setAttribute("aria-controls","quickPrimaryGroupPanel");row.appendChild(toggle);
wrap.id="quickPrimaryGroupPanel";wrap.hidden=true;wrap.style.cssText="margin-top:10px;padding:12px;border:1px solid #cbd5e1;border-radius:8px";
toggle.onclick=function(){wrap.hidden=!wrap.hidden;toggle.setAttribute("aria-expanded",String(!wrap.hidden));toggle.textContent=wrap.hidden?"新建主组":"收起新建";if(!wrap.hidden)input.focus();};
label.textContent="新主组名称";label.htmlFor="quickPrimaryGroupName";
help.className="hint";help.textContent="仅在没有合适的现有组时新建；已有组请直接在下拉框选择。新建后自动选中，其他已填信息不变。组会立即生效，取消用户表单不会删除该组。";
input.id="quickPrimaryGroupName";input.type="text";input.placeholder="请先填写组名，例如 finance";input.autocomplete="off";input.maxLength=32;input.setAttribute("aria-describedby","quickPrimaryGroupStatus");
button.type="button";button.textContent="创建并选中";button.className="secondary";
status.id="quickPrimaryGroupStatus";status.className="hint";status.setAttribute("role","status");status.setAttribute("aria-live","polite");
function feedback(message,error){status.textContent=message;status.style.color=error?"#b91c1c":"#166534";status.style.fontWeight="600";input.setAttribute("aria-invalid",error?"true":"false");}
input.addEventListener("input",function(){input.removeAttribute("aria-invalid");status.textContent="";});
button.onclick=async function(){
const name=input.value.trim();
if(!name){feedback("请填写新主组名称；如需使用现有组，请收起此区域并在下拉框选择。",true);input.focus();return;}
if(!/^[a-z_][a-z0-9._-]{0,31}$/.test(name)){feedback("组名须以小写字母或下划线开头，只能使用小写字母、数字、点、下划线和短横线，最多32字符。",true);input.focus();return;}
if(Array.from(select.options).some(function(o){return o.value===name;})){feedback("该用户组已存在，请直接在上方下拉框选择，无需新建。",true);select.focus();return;}
const phrase=window.prompt("此操作仅创建主组，不创建用户；成功后自动选中。新组立即生效，取消用户表单不会删除该组。请输入确认短语：CREATE-GROUP "+name);
if(phrase===null){feedback("已取消主组操作，尚未提交。",false);return;}
if(phrase.trim()!=="CREATE-GROUP "+name){feedback("确认短语不匹配，请重新点击按钮并输入 CREATE-GROUP "+name,true);return;}
const submit=document.getElementById("modalSubmit");button.disabled=true;submit.disabled=true;input.disabled=true;toggle.disabled=true;select.disabled=true;button.textContent="正在处理主组…";feedback("正在新建主组，请稍候…",false);
try{
const result=await mutate("/api/group/create",{name:name,confirm:phrase});
const data=await req("/api/groups");
select.replaceChildren(new Option("请选择主用户组",""));
data.groups.forEach(g=>select.add(new Option(g.name+"（GID "+g.gid+"）",g.name)));
select.value=name;
if(select.value!==name)throw Error("用户组操作成功，但列表尚未返回该组，请刷新组列表后再选择；无需重复创建。");
document.getElementById("modalForm").dataset.dirty="1";
feedback((result.message||"主组操作成功。")+" 已选中主组："+name+"。用户尚未创建，请核对信息后点击右下角“创建用户”。",false);
}catch(e){feedback(e.message,true);}finally{button.disabled=false;submit.disabled=false;input.disabled=false;toggle.disabled=false;select.disabled=false;button.textContent="创建并选中";}
};
wrap.append(label,help,input,button,status);field.appendChild(wrap);
const guide=document.createElement("div");guide.className="hint";guide.textContent="选择现有组，或点击“新建主组”创建后自动选中；提交创建用户时必须已选定主组。";field.insertBefore(guide,row);
select.addEventListener("change",function(){if(select.value){wrap.hidden=true;toggle.textContent="新建主组";toggle.setAttribute("aria-expanded","false");}});
document.getElementById("modalSubmit").textContent="创建用户";
}

function editGroupNote(raw){let name=decodeURIComponent(raw),g=(S.data.groups||[]).find(x=>x.name===name)||{};openForm("用户组备注："+name,[{name:"note",label:"备注（最多 200 字，可留空）",value:g.note||""}],v=>mutate("/api/group/note",{name:name,note:v.note}),"仅用于说明，不改变用户组权限。")}
async function cleanupDeletedGroupUsers(raw){let groupName=decodeURIComponent(raw);try{let gx=await req("/api/groups"),ux=await req("/api/users");let group=(gx.groups||[]).find(x=>x.name===groupName)||{};let members=new Set([...(group.primary_members||[]),...(group.supplementary_members||[])]);let opts=(ux.users||[]).filter(u=>members.has(u.username)&&u.linux&&!u.samba&&(u.status==="已删除Samba登录"||u.status==="已离职")).map(u=>({value:u.username,label:u.username+" · "+u.status}));openForm("清理已删除账号："+groupName,[{name:"usernames",label:"选择已删除 Samba 登录的账号",type:"checks",options:opts,empty:"没有需要清理的已删除账号"}],async v=>{let names=asList(v.usernames);if(!names.length)throw Error("请选择要清理的账号");let done=[];for(const n of names){try{await mutate("/api/user/linux-delete",{username:n,confirm:"DELETE-LINUX "+n});done.push(n)}catch(e){throw Error((done.length?"已完成 "+done.join("、")+"；":"")+n+" 清理失败："+e.message)}}},"将删除所选 Linux 账号并移除其全部组关系，保留文件、原 UID 和历史记录。暂时停用的账号不会出现在这里；如共享直接引用该用户须先取消访问。") }catch(e){showMsg("globalMsg",e.message,true)}}
function createGroup(){openForm("创建用户组",[{name:"name",label:"组名",required:true},{name:"confirm",label:"请输入 CREATE-GROUP 组名",required:true}],v=>mutate("/api/group/create",v))}
function asList(v){if(v==null||v==="")return [];return Array.isArray(v)?v:[String(v)]}
function usableUser(u){let st=String(u.status||"");return st.indexOf("已离职")<0&&st.indexOf("已删除")<0&&st.indexOf("账号已删除")<0}
function parseAccess(access){if(!access||access==="公开/访客"||access==="未显式限制"||access==="—")return [];return String(access).split(/[,\s]+/).filter(Boolean)}
async function groupMember(g,add){
try{
let ux=await req("/api/users");
let gx=await req("/api/groups");
S.data.users=ux.users;
S.data.groups=gx.groups;
let group=(gx.groups||[]).find(function(i){return i.name===g})||{};
let primary={};(group.primary_members||[]).forEach(function(n){primary[n]=1});
let extra={};(group.supplementary_members||[]).forEach(function(n){extra[n]=1});
let opts;
if(add){
opts=(ux.users||[]).filter(function(u){return usableUser(u)&&!primary[u.username]&&!extra[u.username]}).map(function(u){return {value:u.username,label:u.username+(u.status&&u.status!=="正常"?" · "+u.status:"")}});
}else{
opts=(group.supplementary_members||[]).map(function(n){return {value:n,label:n}});
}
let phrase=(add?"ADD-MEMBERS ":"REMOVE-MEMBERS ")+g;
openForm((add?"添加":"移除")+"附加组成员："+g,[{name:"usernames",label:add?"勾选要加入的用户":"勾选要移出的附加成员",type:"checks",options:opts,empty:add?"没有可加入的用户":"该组没有附加成员"}],function(v){
let names=asList(v.usernames);
if(!names.length)return Promise.reject(new Error("请至少选择一个用户"));
return mutate("/api/group/member",{group:g,usernames:names,add:add,confirm:phrase});
},add?"一次勾选多人，只提交一次。主组成员不会出现在这里。":"一次可移出多名附加成员。主组请到用户页调整。");
}catch(e){showMsg("globalMsg",e.message,true)}
}
async function groupPrimary(g,add){
try{
let ux=await req("/api/users");
let gx=await req("/api/groups");
S.data.users=ux.users;
S.data.groups=gx.groups;
let group=(gx.groups||[]).find(function(i){return i.name===g})||{};
let fields;
let phrase;
if(add){
let primary={};(group.primary_members||[]).forEach(function(n){primary[n]=1});
let opts=(ux.users||[]).filter(function(u){return u.primary_group&&u.primary_group!==g&&usableUser(u)}).map(function(u){return {value:u.username,label:u.username+"（现主组 "+u.primary_group+"）"+(u.status&&u.status!=="正常"?" · "+u.status:"")}});
phrase="ADD-PRIMARY "+g;
fields=[{name:"usernames",label:"勾选要改成该组主组成员的用户",type:"checks",options:opts,empty:"没有可设为主组成员的用户"}];
}else{
let opts=(group.primary_members||[]).map(function(n){let u=(ux.users||[]).find(function(i){return i.username===n})||{};return {value:n,label:n+(u.status&&u.status!=="正常"?" · "+u.status:"")}});
let dest=(gx.groups||[]).filter(function(x){return x.name!==g}).map(function(x){return {value:x.name,label:x.name+"（GID "+x.gid+"）"}});
if(!dest.length)throw Error("没有其他可用用户组，无法迁出。");
phrase="MOVE-PRIMARY "+g;
fields=[{name:"usernames",label:"勾选要迁出的主组成员",type:"checks",options:opts,empty:"该组没有主组成员"},{name:"new_primary_group",label:"迁入的新主组",type:"select",options:dest,required:true}];
}
openForm((add?"加主组成员：":"迁出主组：")+g,fields,function(v){
let names=asList(v.usernames);
if(!names.length)return Promise.reject(new Error("请至少选择一个用户"));
let body={group:g,usernames:names,add:add,confirm:phrase};
if(!add) body.new_primary_group=v.new_primary_group;
return mutate("/api/group/primary",body);
},add?"这些用户的主组会改成当前组。旧主组默认保留，不会删用户或文件。":"Linux 用户必须有一个主组。迁出后他们的主组变成你选的新组。");
}catch(e){showMsg("globalMsg",e.message,true)}
}
function deleteGroup(g){actionForm("删除空用户组："+g,"/api/group/delete",{name:g},"DELETE-GROUP "+g,[],"仅允许删除无成员且未被 Samba 配置引用的组。")}
function subjectCell(s){
let items=s.subjects||[];
if(!items.length) return '<td class="access-cell">'+esc(s.access||"—")+'</td>';
return '<td class="access-cell"><div class="subj-list">'+items.map(function(it){return '<span class="subj">'+esc(it.name)+'<span class="badge '+(it.write?"b-ok":"b-warn")+'">'+(it.write?"可写":"只读")+'</span></span>'}).join("")+'</div></td>';
}
async function renderShares(c){let x=await req("/api/shares");S.data.shares=x.shares.sort((a,b)=>byName(a.name,b.name));let rows=x.shares.map((s,i)=>'<tr><td>'+esc(s.name)+'</td><td>'+badge(s.status)+'</td><td>'+esc(s.mode)+'</td><td>'+esc(s.path||"—")+'</td><td id="shareSize'+i+'">计算中…</td>'+subjectCell(s)+'<td>'+badge(s.managed?"本工具管理":"原有配置")+'</td><td class="ops"><div class="op-line">'+(s.managed?'<button class="small danger" onclick="removeShare(\''+arg(s.name)+'\')">移除共享</button>':'')+'<button class="small success" onclick="shareAccess(\''+arg(s.name)+'\',true)" title="授予用户或组连接和读写">允许访问</button><button class="small warning" onclick="shareAccess(\''+arg(s.name)+'\',false)" title="取消谁可以连上这个共享">取消访问</button>'+(s.path?'<span class="op-gap"></span><button class="small success" onclick="aclDir(\''+arg(s.path)+'\',true)" title="设置这个目录以及以后新建文件的读写权限">授权</button><button class="small warning" onclick="aclDir(\''+arg(s.path)+'\',false)" title="去掉这个目录上的读写权限">撤权</button><button class="small ghost" onclick="inspectDir(\''+arg(s.path)+'\')">查看 ACL</button><button class="small danger" onclick="deleteEmptyShare(\''+arg(s.name)+'\')" title="目录里没有任何文件时，删除目录并去掉共享">删除空目录</button>':'')+'</div></td></tr>').join("");c.innerHTML='<div class="page-head"><h2>目录、共享与 ACL</h2><div class="toolbar"><button onclick="createShare()">新建目录/共享</button><button onclick="quarantineDir()" class="warning">隔离未引用目录</button><button onclick="loadPage()" class="secondary">刷新</button></div></div><div class="notice">允许访问、取消访问：决定谁能连上这个共享。授权、撤权：连上之后，这个目录允不允许读写。两件事互不影响。整个 Samba 按来源 IP 放行或拦截，在左侧「IP 访问」。删除空目录：目录里没有任何文件时才会删除该目录，并去掉对应共享；有文件会拒绝。</div><div class="card table-wrap"><table><thead><tr><th>共享名</th><th>状态</th><th>模式</th><th>路径</th><th>目录大小</th><th>访问主体</th><th>来源</th><th>操作</th></tr></thead><tbody>'+rows+'</tbody></table></div>';loadShareSizes(x.shares)}
async function loadShareSizes(shares){
try{let x=await req("/api/share-sizes");if(S.page!=="shares"||S.data.shares!==shares)return;
shares.forEach((s,i)=>{let el=$("shareSize"+i),d=(x.dirs||{})[s.path];if(!el)return;el.textContent=d?(d.ok?d.label:"无法统计"):(x.running?"计算中…":"无法统计");el.title="磁盘占用；不跨文件系统；数据最多缓存 5 分钟"});
if(x.running)setTimeout(()=>{if(S.page==="shares"&&S.data.shares===shares)loadShareSizes(shares)},5000);
}catch(e){shares.forEach((s,i)=>{let el=$("shareSize"+i);if(el&&S.page==="shares"&&S.data.shares===shares)el.textContent="统计失败"})}}

function createShare(){openForm("新建安全目录与共享",[{name:"path",label:"目录名或共享根目录下绝对路径",required:true},{name:"group",label:"负责用户组",required:true},{name:"share",label:"共享名（留空表示只建目录）"},{name:"confirm",label:"请输入 CREATE-DIR 目录名",required:true}],v=>mutate("/api/share/create",v),"目录模式 2770，设置组 rwx 和默认 ACL；共享写入独立的 smb-managed.conf。")}
function deleteEmptyShare(n){n=decodeURIComponent(n);actionForm("删除空目录："+n,"/api/share/delete-empty",{name:n},"DELETE-EMPTY-DIR "+n,[],"只有这个目录里没有任何文件时才会删除，并同时去掉共享配置。有文件会拒绝，不会删除任何数据。")}
function removeShare(n){n=decodeURIComponent(n);actionForm("移除共享："+n,"/api/share/remove",{name:n},"REMOVE-SHARE "+n,[],"只移除本工具管理的共享配置，目录和数据保留。")}
async function shareAccess(n,grant){
n=decodeURIComponent(n);
try{
let sx=await req("/api/shares");
let ux=await req("/api/users");
let gx=await req("/api/groups");
S.data.shares=sx.shares;
S.data.users=ux.users;
S.data.groups=gx.groups;
let s=(sx.shares||[]).find(function(i){return i.name===n})||{};
let open=grant&&(!s.access||s.access==="公开/访客"||s.access==="未显式限制");
let current=parseAccess(s.access);
let have={};
current.forEach(function(t){have[t.toLowerCase()]=1});
let users=(ux.users||[]).filter(usableUser);
let groups=gx.groups||[];
let uopts,gopts;
if(grant){
let writers={};(s.subjects||[]).forEach(function(it){if(it.write)writers[String(it.name||"").toLowerCase()]=1});
uopts=users.filter(function(u){return !writers[u.username.toLowerCase()]}).map(function(u){return {value:u.username,label:u.username}});
gopts=groups.filter(function(g){return !writers["@"+g.name.toLowerCase()]&&!writers["+"+g.name.toLowerCase()]}).map(function(g){return {value:g.name,label:g.name}});
}else{
uopts=current.filter(function(t){return t.charAt(0)!=="@"&&t.charAt(0)!=="+"}).map(function(t){return {value:t,label:t}});
gopts=current.filter(function(t){return t.charAt(0)==="@"||t.charAt(0)==="+"}).map(function(t){return {value:t.slice(1),label:t}});
}
let phrase=(grant?(open?"RESTRICT-SHARE ":"ALLOW-SHARE "):"REVOKE-SHARE ")+n;
let hint=open?"这个共享现在谁都能连。提交后只有勾选的用户和组能连接。读写会写入 write list，并给目录 ACL。":(grant?"勾选用户或组，选择读写或只读。读写写入 Samba write list，并给这个共享目录 ACL rwx。已经是只读的主体可以再授一次升级为读写。":"勾选的用户和组将不能再连接这个共享。目录 ACL 不变。最后一个主体不能取消。");
let fields=[{name:"users",label:"用户",type:"checks",options:uopts,empty:"没有可选用户"},{name:"groups",label:"用户组",type:"checks",options:gopts,empty:"没有可选用户组"}];
if(grant)fields.push({name:"writable",label:"权限",type:"select",options:[{value:"yes",label:"读写"},{value:"no",label:"只读"}]});
openForm((grant?"允许访问共享：":"取消访问共享：")+n,fields,function(v){
let pickedUsers=asList(v.users),pickedGroups=asList(v.groups);
if(!pickedUsers.length&&!pickedGroups.length)return Promise.reject(new Error("请至少选择一个用户或用户组"));
return mutate("/api/share/access",{name:n,users:pickedUsers,groups:pickedGroups,grant:grant,writable:v.writable!=="no",confirm:phrase});
},hint);
}catch(e){showMsg("globalMsg",e.message,true)}
}
function preferChecked(list){return list.slice().sort(function(a,b){if(!!a.checked!==!!b.checked)return a.checked?-1:1;return a.label<b.label?-1:a.label>b.label?1:0})}
function markAclOptions(options,current){let known={};options.forEach(function(o){known[o.value.toLowerCase()]=o;o.checked=!!current[o.value.toLowerCase()]});Object.keys(current).forEach(function(name){if(!known[name])options.push({value:name,label:name,checked:true})});return preferChecked(options)}
async function aclDir(path,grant){
path=decodeURIComponent(path);
try{
let ux=await req("/api/users");
let gx=await req("/api/groups");
S.data.users=ux.users;
S.data.groups=gx.groups;
let heldUsers={},heldGroups={};
if(grant){let info=await mutate("/api/directory/inspect",{path:path});(info.users||[]).forEach(function(n){heldUsers[String(n).toLowerCase()]=1});(info.groups||[]).forEach(function(n){heldGroups[String(n).toLowerCase()]=1})}
let users=(ux.users||[]).filter(usableUser).map(function(u){return {value:u.username,label:u.username}});
let groups=(gx.groups||[]).map(function(g){return {value:g.name,label:g.name}});
if(grant){users=markAclOptions(users,heldUsers);groups=markAclOptions(groups,heldGroups)}
let base=path.split("/").filter(Boolean).pop()||path;
let phrase=(grant?"GRANT-ACL-BATCH ":"REVOKE-ACL-BATCH ")+base;
openForm((grant?"授权":"撤权")+"目录读写："+path,[{name:"users",label:"用户",type:"checks",options:users,empty:"没有可选用户"},{name:"groups",label:"用户组",type:"checks",options:groups,empty:"没有可选用户组"}],function(v){
let pickedUsers=asList(v.users),pickedGroups=asList(v.groups);
if(!pickedUsers.length&&!pickedGroups.length)return Promise.reject(new Error("请至少选择一个用户或用户组"));
return mutate("/api/acl",{path:path,users:pickedUsers,groups:pickedGroups,grant:grant,confirm:phrase});
},grant?"已经有目录权限的用户和组已勾选。这次提交只增加权限，取消勾选不会撤权。不会改写已经存在的文件，也不会改变谁能连上共享。":"去掉勾选用户和组在这个目录上的读写权限，以及默认权限。不会改写已经存在的文件，也不会改变谁能连上共享。");
}catch(e){showMsg("globalMsg",e.message,true)}
}
async function fetchFileLog(){
let params=new URLSearchParams();
params.set("q",S.filters.fileQuery||"");
params.set("op",S.filters.fileOp||"全部动作");
params.set("include_temp",S.filters.fileShowTemp?"1":"0");
params.set("page",String(S.filters.filePage||1));
let x=await req("/api/file-audit?"+params.toString());
S.data.fileAudit=x.events||[];
S.data.fileMeta=x;
S.filters.filePage=x.page||1;
let meta=$("fileMeta");
if(meta) meta.outerHTML=logMetaHtml(x,"fileMeta");
let count=$("fileCount");
if(count) count.textContent=((S.filters.fileQuery||(S.filters.fileOp&&S.filters.fileOp!=="全部动作"))?"搜索到 ":"共 ")+x.total+" 条";
let rows=(x.events||[]).map(function(ev){return '<tr><td class="file-time">'+esc(ev.time)+'</td><td>'+esc(ev.user)+'</td><td>'+esc(ev.ip)+'</td><td>'+esc(ev.share)+'</td><td>'+esc(ev.action)+'</td><td>'+(ev.ok?'<span class="badge b-ok">成功</span>':'<span class="badge b-off">失败</span>')+'</td><td class="file-path">'+esc(ev.path)+'</td></tr>'}).join("");
$("fileBody").innerHTML=rows||'<tr><td colspan="7" class="empty-row">'+(x.total?"没有符合当前条件的日志":"还没有文件操作记录。")+'</td></tr>';
renderPager("filePager",x.page,x.pages,x.total);
}
function scheduleFileFetch(){clearTimeout(S._fileTimer);S._fileTimer=setTimeout(function(){S.filters.filePage=1;fetchFileLog().catch(function(e){showMsg("globalMsg",e.message,true)})},300)}
async function renderFileLog(c){
try{
let ops=["全部动作","新建文件","新建目录","删除文件","删除目录","重命名","修改文件","截断文件"];
c.innerHTML='<div class="page-head"><h2>文件操作日志</h2><div class="toolbar"><button id="fileReload" class="secondary">刷新</button></div></div><div class="log-meta" id="fileMeta">正在读取日志文件…</div><div class="notice">记录用户在共享里的新建、删除、重命名和写入。浏览目录和打开已有文件不会记成新建。不含文件内容。默认隐藏以 ~$ 开头的临时锁文件；原始日志仍保留，可勾选显示。管理后台的操作仍在「审计日志」。已经打开的 Windows 连接要重新连上共享后才会开始记录。默认每页 100 条最近记录；搜索会查全部日志。</div><div class="filters card"><input id="fileQ" type="search" placeholder="搜索用户、IP、共享、路径或时间"><select id="fileOp">'+ops.map(function(name){return '<option value="'+esc(name)+'">'+esc(name)+'</option>'}).join("")+'</select><label style="display:flex;align-items:center;gap:6px;white-space:nowrap"><input id="fileShowTemp" type="checkbox" style="min-width:0;width:auto;flex:none">显示 Office 临时锁文件</label><span id="fileCount" class="count"></span></div><div class="card table-wrap"><table><thead><tr><th>时间</th><th>用户</th><th>来源 IP</th><th>共享</th><th>动作</th><th>结果</th><th>文件</th></tr></thead><tbody id="fileBody"></tbody></table><div class="pager" id="filePager"></div></div>';
$("fileQ").value=S.filters.fileQuery||"";
$("fileOp").value=S.filters.fileOp||"全部动作";
$("fileShowTemp").checked=!!S.filters.fileShowTemp;
$("fileShowTemp").onchange=function(){S.filters.fileShowTemp=this.checked;S.filters.filePage=1;fetchFileLog().catch(function(e){showMsg("globalMsg",e.message,true)})};
$("fileQ").oninput=function(){S.filters.fileQuery=$("fileQ").value.trim();scheduleFileFetch()};
$("fileOp").onchange=function(){S.filters.fileOp=$("fileOp").value;S.filters.filePage=1;fetchFileLog().catch(function(e){showMsg("globalMsg",e.message,true)})};
$("fileReload").onclick=function(){loadPage()};
$("filePager").onclick=function(ev){let target=pagerTarget(ev,S.filters.filePage||1);if(target===null)return;S.filters.filePage=target;fetchFileLog().catch(function(e){showMsg("globalMsg",e.message,true)})};
await fetchFileLog();
}catch(e){showMsg("globalMsg",e.message,true)}
}
async function fetchAccess(){
let params=new URLSearchParams();
params.set("q",S.filters.accessQuery||"");
params.set("op",S.filters.accessOp||"全部动作");
params.set("page",String(S.filters.accessPage||1));
let x=await req("/api/access?"+params.toString());
S.data.access=x.events||[];
S.data.accessMeta=x;
S.filters.accessPage=x.page||1;
let meta=$("accessMeta");
if(meta) meta.outerHTML=logMetaHtml(x,"accessMeta");
let count=$("accessCount");
if(count) count.textContent=((S.filters.accessQuery||(S.filters.accessOp&&S.filters.accessOp!=="全部动作"))?"搜索到 ":"共 ")+x.total+" 条";
let sess=(x.sessions||[]).map(function(s){return '<tr><td>'+esc(s.user)+'</td><td>'+esc(s.ip||s.machine||"—")+'</td><td>'+esc((s.shares||[]).join("、")||"—")+'</td><td>'+esc(s.protocol||"—")+'</td><td class="file-time">'+esc(s.connected_at||"—")+'</td></tr>'}).join("");
$("accessNow").innerHTML=sess||'<tr><td colspan="5" class="empty-row">当前没有在线会话</td></tr>';
let rows=(x.events||[]).map(function(ev){return '<tr><td class="file-time">'+esc(ev.time)+'</td><td>'+esc(ev.user)+'</td><td>'+esc(ev.ip)+'</td><td>'+esc(ev.share)+'</td><td>'+esc(ev.action)+'</td><td>'+(ev.ok?'<span class="badge b-ok">成功</span>':'<span class="badge b-off">失败</span>')+'</td></tr>'}).join("");
$("accessBody").innerHTML=rows||'<tr><td colspan="6" class="empty-row">'+(x.total?"没有符合当前条件的日志":"还没有连接记录。已经打开的 Windows 会话需要重新连接共享后才会写入访问日志。")+'</td></tr>';
renderPager("accessPager",x.page,x.pages,x.total);
}
function scheduleAccessFetch(){clearTimeout(S._accessTimer);S._accessTimer=setTimeout(function(){S.filters.accessPage=1;fetchAccess().catch(function(e){showMsg("globalMsg",e.message,true)})},300)}
async function renderAccess(c){
try{
let ops=["全部动作","连接共享","断开共享"];
c.innerHTML='<div class="page-head"><h2>登录访问日志</h2><div class="toolbar"><button id="accessReload" class="secondary">刷新</button></div></div><div class="log-meta" id="accessMeta">正在读取日志文件…</div><div class="notice">记录员工用 Windows / macOS 映射 Samba 共享时的连接和断开。管理后台登录仍在「审计日志」。已经打开的会话要重新连上共享后才会开始写入历史记录；当前在线会话会立即显示。</div><h3 class="sub-head">当前在线会话</h3><div class="card table-wrap"><table><thead><tr><th>用户</th><th>来源 IP</th><th>共享</th><th>协议</th><th>连接时间</th></tr></thead><tbody id="accessNow"></tbody></table></div><h3 class="sub-head">历史连接</h3><div class="filters card"><input id="accessQ" type="search" placeholder="搜索用户、IP、共享或时间"><select id="accessOp">'+ops.map(function(name){return '<option value="'+esc(name)+'">'+esc(name)+'</option>'}).join("")+'</select><span id="accessCount" class="count"></span></div><div class="card table-wrap"><table><thead><tr><th>时间</th><th>用户</th><th>来源 IP</th><th>共享</th><th>动作</th><th>结果</th></tr></thead><tbody id="accessBody"></tbody></table><div class="pager" id="accessPager"></div></div>';
$("accessQ").value=S.filters.accessQuery||"";
$("accessOp").value=S.filters.accessOp||"全部动作";
$("accessQ").oninput=function(){S.filters.accessQuery=$("accessQ").value.trim();scheduleAccessFetch()};
$("accessOp").onchange=function(){S.filters.accessOp=$("accessOp").value;S.filters.accessPage=1;fetchAccess().catch(function(e){showMsg("globalMsg",e.message,true)})};
$("accessReload").onclick=function(){loadPage()};
$("accessPager").onclick=function(ev){let target=pagerTarget(ev,S.filters.accessPage||1);if(target===null)return;S.filters.accessPage=target;fetchAccess().catch(function(e){showMsg("globalMsg",e.message,true)})};
await fetchAccess();
}catch(e){showMsg("globalMsg",e.message,true)}
}
function recycleMetaHtml(x){
let ret=(x&&x.retention_days>0)?(x.retention_days+" 天"):"不自动清空";
return '<div class="log-meta" id="recycleMeta">回收站目录 <code>'+esc(x.path||"—")+'</code> · 共 '+(x.file_count||0)+' 个文件 · '+esc(x.size_label||"0 B")+' · 保留 '+esc(ret)+' · 超期 '+(x.expired||0)+' 个（每天 03:40 按保留天数清空）</div>';
}
async function fetchRecycle(){
let params=new URLSearchParams();
params.set("q",S.filters.recycleQuery||"");
params.set("user",S.filters.recycleUser||"全部用户");
params.set("page",String(S.filters.recyclePage||1));
let x=await req("/api/recycle?"+params.toString());
S.data.recycle=x.items||[];
S.data.recycleMeta=x;
S.filters.recyclePage=x.page||1;
let meta=$("recycleMeta");
if(meta) meta.outerHTML=recycleMetaHtml(x);
let count=$("recycleCount");
if(count) count.textContent=((S.filters.recycleQuery||(S.filters.recycleUser&&S.filters.recycleUser!=="全部用户"))?"搜索到 ":"共 ")+x.total+" 条";
let users=$("recycleUser");
if(users){
let cur=S.filters.recycleUser||"全部用户";
let opts=["全部用户"].concat(x.users||[]);
users.innerHTML=opts.map(function(u){return '<option value="'+esc(u)+'">'+esc(u)+'</option>'}).join("");
users.value=opts.indexOf(cur)>=0?cur:"全部用户";
}
let days=$("recycleDays");
if(days&&x.retention_days!=null) days.value=String(x.retention_days);
let rows=(x.items||[]).map(function(it){
let ver=it.version?("副本 #"+it.version+" "):"";
return '<tr><td class="file-time">'+esc(it.deleted_at)+'</td><td>'+esc(it.user)+'</td><td>'+esc(it.orig_rel)+'</td><td>'+esc(ver+it.name)+'</td><td>'+esc(it.size_label)+'</td><td class="ops"><div class="op-line"><button class="small" onclick="recycleRestore(\''+arg(it.rel)+'\')">恢复</button><button class="small danger" onclick="recycleDelete(\''+arg(it.rel)+'\')">彻底删除</button></div></td></tr>';
});
$("recycleBody").innerHTML=rows.join("")||'<tr><td colspan="6" class="empty-row">'+(x.total?"没有符合当前条件的记录":"回收站是空的。")+'</td></tr>';
renderPager("recyclePager",x.page,x.pages,x.total);
}
function scheduleRecycleFetch(){clearTimeout(S._recycleTimer);S._recycleTimer=setTimeout(function(){S.filters.recyclePage=1;fetchRecycle().catch(function(e){showMsg("globalMsg",e.message,true)})},300)}
async function renderRecycle(c){
try{
c.innerHTML='<div class="page-head"><h2>回收站</h2><div class="toolbar"><button id="recycleReload" class="secondary">刷新</button></div></div>'+recycleMetaHtml({})+'<div class="notice">这里列出 Samba 回收站中谁在什么时间删除了哪个文件。恢复会尽量放回原来的共享路径；目标已存在时会改名为「恢复_」前缀。彻底删除不可恢复。默认保留三个月，超期文件由每天 03:40 的定时任务清空；保存保留策略不会立刻删除。网页搜索会查全部记录，列表默认最近 100 条。</div><div class="card" style="padding:14px;margin-bottom:12px"><div class="toolbar" style="gap:8px;flex-wrap:wrap"><span>保留策略</span><select id="recycleDays"><option value="1">按日（1 天）</option><option value="7">按周（7 天）</option><option value="30">按月（30 天）</option><option value="90">三个月（90 天）</option><option value="365">按年（365 天）</option><option value="0">不自动清空</option></select><button id="recycleSaveDays" class="small">保存策略</button><button id="recyclePurgeNow" class="small warning">立即清空超期</button><span>清空此日期之前</span><input id="recycleBefore" type="date"><button id="recyclePurgeBefore" class="small warning">按日期清空</button></div></div><div class="card"><div class="toolbar"><input id="recycleQ" placeholder="搜索用户、文件名、路径、时间"><select id="recycleUser"><option value="全部用户">全部用户</option></select><span id="recycleCount"></span></div><div class="table-wrap"><table><thead><tr><th>删除时间</th><th>删除用户</th><th>原路径</th><th>文件名</th><th>大小</th><th>操作</th></tr></thead><tbody id="recycleBody"></tbody></table></div><div class="pager" id="recyclePager"></div></div>';
$("recycleQ").value=S.filters.recycleQuery||"";
$("recycleQ").oninput=function(){S.filters.recycleQuery=$("recycleQ").value.trim();scheduleRecycleFetch()};
$("recycleUser").onchange=function(){S.filters.recycleUser=$("recycleUser").value;S.filters.recyclePage=1;fetchRecycle().catch(function(e){showMsg("globalMsg",e.message,true)})};
$("recycleReload").onclick=function(){loadPage()};
$("recyclePager").onclick=function(ev){let target=pagerTarget(ev,S.filters.recyclePage||1);if(target===null)return;S.filters.recyclePage=target;fetchRecycle().catch(function(e){showMsg("globalMsg",e.message,true)})};
$("recycleSaveDays").onclick=function(){let days=$("recycleDays").value;actionForm("设置回收站保留天数","/api/recycle/retention",{days:Number(days)},"RETENTION "+days,[],"默认三个月。超过保留天数的文件由每天 03:40 定时任务清空。保存策略不会立刻删除已有文件。0 表示不定时清空。")};
$("recyclePurgeNow").onclick=function(){let n=(S.data.recycleMeta&&S.data.recycleMeta.expired)||0;actionForm("立即清空超期文件（"+n+" 个）","/api/recycle/purge",{mode:"policy"},"PURGE-RECYCLE",[],"按当前保留天数删除回收站中的超期文件。文件较多时在后台执行。此操作不可恢复。")};
$("recyclePurgeBefore").onclick=function(){let d=$("recycleBefore").value;if(!d){showMsg("globalMsg","请先选择日期。",true);return}actionForm("清空 "+d+" 之前的回收站","/api/recycle/purge",{mode:"before",before:d},"PURGE-BEFORE "+d,[],"删除该日期 0 点之前进入回收站的文件。文件较多时在后台执行。此操作不可恢复。")};
await fetchRecycle();
}catch(e){showMsg("globalMsg",e.message,true)}
}
function recycleRestore(rel){let path=decodeURIComponent(rel);actionForm("恢复："+path,"/api/recycle/restore",{rel:path},"RESTORE-RECYCLE",[],"恢复到原来的共享路径。若目标已有同名文件，会改名为「恢复_」前缀。")}
function recycleDelete(rel){let path=decodeURIComponent(rel);actionForm("彻底删除："+path,"/api/recycle/delete",{rel:path},"DELETE-RECYCLE",[],"从回收站永久删除这个文件，不可恢复。")}

async function renderHosts(c){
let x=await req("/api/hosts");
let allow=(x.allow||[]).slice();
let deny=(x.deny||[]).slice();
let saved=JSON.stringify({allow:allow.slice(),deny:deny.slice()});
c.innerHTML='<div class="page-head"><h2>Samba IP 访问</h2><div class="toolbar"><span id="hostDirty" class="hint"></span><button id="hostSave">保存并生效</button><button id="hostReload" class="secondary">重新读取</button></div></div><div class="notice host-note"><div>白名单决定哪些地址可以访问整个 Samba。留空表示不按来源限制。</div><div>黑名单里的地址不能访问。同一个地址两边都有时，以白名单为准。127.0.0.1 默认允许，除非写入黑名单。</div><div>先用「添加」和「移除」整理名单，再点「保存并生效」。管理网页走 HTTPS，不会被这份名单锁住。</div></div><div class="host-grid"><section class="card host-card"><h3>白名单</h3><p class="hint">例如 192.0.2.10、192.0.2. 或 198.51.100.0/24</p><div id="allowList" class="host-list"></div><div class="host-add"><input id="allowAdd" placeholder="输入后点添加，多个用逗号或空格"><button type="button" id="allowBtn" class="secondary">添加</button></div></section><section class="card host-card"><h3>黑名单</h3><p class="hint">这些地址不能访问 Samba</p><div id="denyList" class="host-list"></div><div class="host-add"><input id="denyAdd" placeholder="输入后点添加，多个用逗号或空格"><button type="button" id="denyBtn" class="secondary">添加</button></div></section></div>';
function dirty(){return JSON.stringify({allow:allow,deny:deny})!==saved}
function paint(){
fill("allowList",allow,"还没有白名单。留空表示不按来源限制。");
fill("denyList",deny,"还没有黑名单。");
$("hostDirty").textContent=dirty()?"有未生效的修改":"";
}
function fill(id,items,emptyText){
let box=$(id);
if(!items.length){box.innerHTML='<div class="hint">'+emptyText+'</div>';return}
box.innerHTML=items.map(function(ip,idx){return '<div class="host-row"><code>'+esc(ip)+'</code><button type="button" class="small warning" data-idx="'+idx+'">移除</button></div>'}).join("");
box.querySelectorAll("button").forEach(function(btn){
btn.onclick=function(){items.splice(Number(btn.getAttribute("data-idx")),1);paint()};
});
}
function addTo(items,inputId){
let raw=$(inputId).value.trim();
if(!raw)return;
raw.split(/[,\s]+/).filter(Boolean).forEach(function(item){if(items.indexOf(item)<0)items.push(item)});
$(inputId).value="";
paint();
}
function bindEnter(inputId,fn){$(inputId).addEventListener("keydown",function(ev){if(ev.key==="Enter"){ev.preventDefault();fn()}})}
$("allowBtn").onclick=function(){addTo(allow,"allowAdd")};
$("denyBtn").onclick=function(){addTo(deny,"denyAdd")};
bindEnter("allowAdd",function(){addTo(allow,"allowAdd")});
bindEnter("denyAdd",function(){addTo(deny,"denyAdd")});
$("hostReload").onclick=function(){loadPage()};
$("hostSave").onclick=async function(){
addTo(allow,"allowAdd");
addTo(deny,"denyAdd");
let msg="白名单 "+allow.length+" 条，黑名单 "+deny.length+" 条。将更新整个 Samba 并重新加载。";
if(!allow.length) msg+=" 白名单为空，表示不按来源限制。";
if(!window.confirm(msg)) return;
try{
$("hostSave").disabled=true;
await mutate("/api/hosts/set",{allow:allow.slice(),deny:deny.slice(),confirm:"APPLY-HOSTS"});
showMsg("globalMsg","IP 名单已生效。",false);
await loadPage();
}catch(e){showMsg("globalMsg",e.message,true);$("hostSave").disabled=false}
};
paint();
}
async function renderSmtp(c){
let x=await req("/api/smtp");
let badgeHtml=x.configured?'<span class="badge b-ok">已配置</span>':'<span class="badge b-warn">尚未配置</span>';
let defaultTo=x.admin_email||x.from_email||(x.smtp_user&&x.smtp_user.indexOf("@")>0?x.smtp_user:"");
c.innerHTML='<div class="page-head"><h2>SMTP 邮件服务设置</h2><div class="toolbar"><span id="smtpDirty" class="hint" style="margin:0;align-self:center"></span><button id="smtpReload" class="secondary">刷新</button></div></div>'
+'<div class="notice">此配置由「员工自助门户」（忘记密码验证码）与「管理中心」（管理员绑定邮箱、找回管理员密码）共用。配置文件位于 <code>'+esc(x.file_path||"")+'</code>（权限 600），点击「保存配置」后立即生效，无需重启任何服务。</div>'
+'<div class="host-grid">'
+'<section class="card host-card"><div class="smtp-head"><h3>SMTP 发信参数</h3>'+badgeHtml+'</div>'
+'<form id="smtpForm">'
+'<div class="field"><label>SMTP 服务器地址</label><input id="smtpHost" placeholder="例如 smtp.exmail.qq.com 或 smtp.office365.com" required></div>'
+'<div class="smtp-row"><div class="field"><label>端口</label><input id="smtpPort" type="number" min="1" max="65535" required></div>'
+'<div class="field"><label>加密方式</label><select id="smtpSec"><option value="ssl">SSL/TLS 直连（推荐，常用端口 465）</option><option value="starttls">STARTTLS 升级加密（常用端口 587）</option><option value="none">不加密（仅限受信内网中继，常用端口 25）</option></select></div></div>'
+'<div class="field"><label>SMTP 登录账号</label><input id="smtpUser" autocomplete="off" placeholder="例如 service@example.com（内网免认证中继可留空）"></div>'
+'<div class="field"><label>SMTP 密码 / 客户端授权码</label><input id="smtpPass" type="password" autocomplete="new-password" placeholder="'+(x.has_password?"已保存密码（留空保持不变，输入新内容则更新）":"请输入邮箱密码或客户端专用授权码")+'">'+(x.has_password?'<div class="hint" style="margin:6px 0 0">当前已保存密码；若仅修改其他项，保持此框留空即可。</div>':'')+'</div>'
+'<div class="field"><label>发件邮箱地址（可选）</label><input id="smtpFrom" type="email" placeholder="留空则默认使用上方的 SMTP 登录账号"></div>'
+'<div class="field"><label>发件人显示名称</label><input id="smtpSender" maxlength="64" placeholder="Samba 账号自助服务中心"></div>'
+'<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding-top:4px"><button type="submit" id="smtpSaveBtn">保存配置</button></div>'
+'</form></section>'
+'<section class="card host-card"><div class="smtp-head"><h3>发信服务可用性测试</h3></div>'
+'<p class="hint" style="margin-top:0">无需先点保存，可直接使用左侧当前填写的参数向下方收件箱发送一封测试邮件，检查服务器网络连通性、SSL/STARTTLS 握手及账号授权码是否可用。</p>'
+'<div class="field"><label>测试收件邮箱</label><input id="smtpTestTo" type="email" placeholder="请输入用于接收测试邮件的邮箱地址"></div>'
+'<button type="button" id="smtpTestBtn" class="success">发送测试邮件</button>'
+'<div id="smtpTestMsg" class="msg smtp-result"></div>'
+'</section></div>';
$("smtpHost").value=x.smtp_host||"";
$("smtpPort").value=String(x.smtp_port||465);
$("smtpSec").value=x.security||"ssl";
$("smtpUser").value=x.smtp_user||"";
$("smtpFrom").value=x.from_email||"";
$("smtpSender").value=x.sender_name||"Samba 账号自助服务中心";
$("smtpTestTo").value=defaultTo||"";
function formPayload(){
return {
smtp_host:$("smtpHost").value.trim(),
smtp_port:Number($("smtpPort").value),
security:$("smtpSec").value,
smtp_user:$("smtpUser").value.trim(),
smtp_pass:$("smtpPass").value,
from_email:$("smtpFrom").value.trim(),
sender_name:$("smtpSender").value.trim()
};
}
let initialSnap=JSON.stringify(formPayload());
function checkDirty(){
let dirty=JSON.stringify(formPayload())!==initialSnap;
$("smtpDirty").textContent=dirty?"有未保存的修改":"";
return dirty;
}
["smtpHost","smtpPort","smtpSec","smtpUser","smtpPass","smtpFrom","smtpSender"].forEach(function(id){
$(id).addEventListener("input",checkDirty);
$(id).addEventListener("change",checkDirty);
});
$("smtpSec").addEventListener("change",function(){
let cur=String($("smtpPort").value||"").trim();
let map={ssl:"465",starttls:"587",none:"25"};
if(cur===""||cur==="465"||cur==="587"||cur==="25"){
$("smtpPort").value=map[$("smtpSec").value]||"465";
checkDirty();
}
});
$("smtpReload").onclick=function(){loadPage()};
$("smtpForm").onsubmit=async function(ev){
ev.preventDefault();
let btn=$("smtpSaveBtn");
btn.disabled=true;
showMsg("globalMsg","",false);
try{
let res=await mutate("/api/smtp/save",Object.assign(formPayload(),{confirm:"SAVE-SMTP"}));
showMsg("globalMsg",res.message||"SMTP 邮件配置已保存并立即生效。",false);
await renderSmtp(c);
attachPageHelp(c,"smtp");
}catch(e){
showMsg("globalMsg",e.message,true);
btn.disabled=false;
}
};
$("smtpTestBtn").onclick=async function(){
let to=$("smtpTestTo").value.trim();
if(!to){showMsg("smtpTestMsg","请先输入测试收件邮箱地址。",true);$("smtpTestTo").focus();return}
let btn=$("smtpTestBtn");
btn.disabled=true;
let origText=btn.textContent;
btn.textContent="正在连接并发送测试邮件…";
showMsg("smtpTestMsg","正在连接 SMTP 服务器并发送测试邮件（最长等待 12 秒），请稍候…",false);
try{
let res=await mutate("/api/smtp/test",Object.assign(formPayload(),{to_email:to}));
let tip=res.message||"测试邮件发送成功！";
if(checkDirty()) tip+="\n\n提示：左侧表单有尚未保存的修改，确认无误后请点击「保存配置」使其正式生效。";
showMsg("smtpTestMsg",tip,false);
}catch(e){
showMsg("smtpTestMsg",e.message,true);
}finally{
btn.disabled=false;
btn.textContent=origText;
}
};
}
function quarantineDir(){openForm("隔离未被共享引用的目录",[{name:"path",label:"目录路径",required:true},{name:"confirm",label:"请输入 QUARANTINE 目录名",required:true}],v=>mutate("/api/directory/quarantine",v),"不删除数据；移动到共享根目录的 .quarantine。")}
function permMark(on){return on?'<span class="badge b-ok">有</span>':'<span class="hint">—</span>'}
function showAcl(x){
$("modalTitle").textContent="目录权限";
$("modalHint").textContent="这是目录本身让谁读写。共享名单决定谁能连上，两件事分开。";
let modal=document.querySelector(".modal");
if(modal) modal.style.width="min(720px,100%)";
function section(scope,title){
let rows=(x.entries||[]).filter(function(e){return e.scope===scope});
if(!rows.length) return "";
return '<h4 class="acl-h">'+title+'</h4><table class="acl-table"><thead><tr><th>对象</th><th>读</th><th>写</th><th>进入</th></tr></thead><tbody>'+rows.map(function(e){
let name=(e.who==="用户"||e.who==="用户组")?e.who+" "+e.name:e.name;
return '<tr><td>'+esc(name)+'</td><td>'+permMark(e.read)+'</td><td>'+permMark(e.write)+'</td><td>'+permMark(e.exec)+'</td></tr>';
}).join("")+'</tbody></table>';
}
$("modalFields").className="";
$("modalFields").innerHTML='<div class="acl-meta"><span>路径 '+esc(x.path||"")+'</span><span>所有者 '+esc(x.owner||"—")+'</span><span>所属组 '+esc(x.group||"—")+'</span><span>模式 '+esc(x.mode||"")+'</span></div>'+section("目录","当前目录")+section("新建文件","以后新建的文件");
$("modalCancel").classList.add("hidden");
$("modalSubmit").classList.remove("hidden");
$("modalSubmit").textContent="关闭";
$("modalSubmit").disabled=false;
$("modalBg").classList.remove("hidden");
$("modalForm").onsubmit=function(e){e.preventDefault();closeModal()};
}
async function inspectDir(path){path=decodeURIComponent(path);try{let x=await mutate("/api/directory/inspect",{path:path});showAcl(x)}catch(e){showMsg("globalMsg",e.message,true)}}
function changePassword(){openForm("修改管理后台密码",[{name:"old_password",label:"当前管理员密码",type:"password",required:true},{name:"new_password",label:"新密码（至少 12 位）",type:"password",required:true},{name:"new_password2",label:"再次输入新密码",type:"password",required:true}],async v=>{await mutate("/api/admin/password",v);alert("密码已修改，请使用新密码重新登录。");location.reload()},"新密码至少 12 位。修改后所有管理会话立即失效。")}
async function adminEmail(){try{let p=await req("/api/admin/profile");openForm("绑定管理员邮箱",[{name:"email",label:"管理员邮箱",type:"email",value:p.email||"",required:true},{name:"current_password",label:"当前管理员密码",type:"password",required:true}],v=>mutate("/api/admin/email",v),"保存前会向新邮箱发送一封验证通知；发送失败则不会绑定。该邮箱用于日后重置管理员密码。")}catch(e){showMsg("globalMsg",e.message,true)}}
function showReset(show){$("loginForm").classList.toggle("hidden",show);$("forgotAdmin").classList.toggle("hidden",show);$("resetForm").classList.toggle("hidden",!show);showMsg("loginMsg","",false)}
async function sendAdminResetCode(){let u=$("resetUser").value.trim();if(!u)return showMsg("loginMsg","请先输入管理员账号。",true);try{let x=await req("/api/admin/reset/send",{method:"POST",body:{username:u}});showMsg("loginMsg",x.message||"验证码已发送。",false)}catch(e){showMsg("loginMsg",e.message,true)}}

$("loginForm").onsubmit=async e=>{e.preventDefault();showMsg("loginMsg","",false);try{let x=await req("/api/login",{method:"POST",body:{username:$("loginUser").value.trim(),password:$("loginPass").value}});enterApp(x)}catch(x){showMsg("loginMsg",x.message,true)}}
$("resetForm").onsubmit=async e=>{e.preventDefault();showMsg("loginMsg","",false);try{let x=await req("/api/admin/reset/confirm",{method:"POST",body:{username:$("resetUser").value.trim(),code:$("resetCode").value.trim(),new_password:$("resetPass1").value,new_password2:$("resetPass2").value}});showReset(false);$("loginUser").value=$("resetUser").value.trim();$("loginPass").value="";showMsg("loginMsg",x.message||"密码重置成功，请重新登录。",false)}catch(x){showMsg("loginMsg",x.message,true)}}
$("logout").onclick=async()=>{try{await mutate("/api/logout",{})}finally{location.reload()}};$("changeNow").onclick=changePassword;$("adminEmail").onclick=adminEmail;$("forgotAdmin").onclick=()=>showReset(true);$("backLogin").onclick=()=>showReset(false);$("sendAdminCode").onclick=sendAdminResetCode;$("modalCancel").onclick=requestModalCancel;$("modalBg").onclick=null;document.querySelectorAll("#nav button").forEach(b=>b.onclick=()=>{if(b.dataset.page==="audit")S.filters.auditUser="";setPage(b.dataset.page)});
(async()=>{try{let x=await req("/api/session");if(x.authenticated)enterApp(x);else $("loginView").classList.remove("hidden")}catch(e){$("loginView").classList.remove("hidden")}})();
</script></body></html>"""
HTML_PAGE = HTML_PAGE.replace("__APP_VERSION__", APP_VERSION).replace("__APP_RELEASE_DATE__", APP_RELEASE_DATE)


def b64e(value):
    return base64.b64encode(value).decode("ascii")


def b64d(value):
    return base64.b64decode(value.encode("ascii"))


def load_auth():
    with AUTH_FILE.open("r", encoding="utf-8") as f:
        data = json.load(f)
    required = {"username", "salt", "hash", "n", "r", "p"}
    if not required.issubset(data):
        raise RuntimeError("管理员认证配置不完整")
    return data


def password_hash(password, cfg):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=b64d(cfg["salt"]),
        n=int(cfg["n"]), r=int(cfg["r"]), p=int(cfg["p"]),
        maxmem=67108864, dklen=32,
    )


def verify_password(password, cfg):
    try:
        return hmac.compare_digest(password_hash(password, cfg), b64d(cfg["hash"]))
    except Exception:
        return False


def write_auth(cfg):
    AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".admin-auth.", dir=str(AUTH_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, AUTH_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def save_auth_password(username, password, must_change=False):
    if len(password) < 12 or len(password) > 128 or "\n" in password or "\r" in password:
        raise ValueError("管理员密码必须为 12–128 位，且不能包含换行")
    previous = load_auth() if AUTH_FILE.exists() else {}
    salt = secrets.token_bytes(16)
    cfg = {"username": username, "salt": b64e(salt), "n": 32768, "r": 8, "p": 1,
           "must_change": bool(must_change), "email": str(previous.get("email", "")).strip(),
           "updated_at": int(time.time())}
    cfg["hash"] = b64e(password_hash(password, cfg))
    write_auth(cfg)


def save_auth_email(email):
    cfg = load_auth()
    cfg["email"] = email
    cfg["updated_at"] = int(time.time())
    write_auth(cfg)


def rate_allowed(ip):
    now = time.time()
    with STATE_LOCK:
        values = [x for x in LOGIN_ATTEMPTS.get(ip, []) if now - x < 900]
        if len(values) >= 5:
            LOGIN_ATTEMPTS[ip] = values
            return False
        values.append(now)
        LOGIN_ATTEMPTS[ip] = values
        return True


def clear_rate(ip):
    with STATE_LOCK:
        LOGIN_ATTEMPTS.pop(ip, None)


def bucket_allowed(key, limit, window):
    now = time.time()
    with STATE_LOCK:
        values = [x for x in RATE_BUCKETS.get(key, []) if now - x < window]
        if len(values) >= limit:
            RATE_BUCKETS[key] = values
            return False
        values.append(now)
        RATE_BUCKETS[key] = values
        return True


def valid_email(address):
    return bool(re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,255}", address or ""))


def mask_email(address):
    if "@" not in address:
        return "未绑定"
    local, domain = address.split("@", 1)
    return (local[:2] if len(local) > 2 else local[:1]) + "***@" + domain


def load_smtp_config():
    # 读取并规范化 SMTP 配置，自动识别未修改的示例模板
    raw = {}
    if SMTP_FILE.is_file():
        try:
            with SMTP_FILE.open("r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                raw = loaded
        except Exception:
            raw = {}
    host = str(raw.get("smtp_host", "")).strip()
    username = str(raw.get("smtp_user", "")).strip()
    password = str(raw.get("smtp_pass", ""))
    from_email = str(raw.get("from_email", "")).strip()
    sender_name = str(raw.get("sender_name", "Samba 账号自助服务中心")).strip() or "Samba 账号自助服务中心"
    try:
        port = int(raw.get("smtp_port", 465))
    except (TypeError, ValueError):
        port = 465
    if port < 1 or port > 65535:
        port = 465
    security = str(raw.get("security", "")).strip().lower()
    if security not in ("ssl", "starttls", "none"):
        security = "ssl" if bool(raw.get("use_ssl", True)) else "starttls"
    is_placeholder = (
        not host
        or password == SMTP_PLACEHOLDER_PASS
        or (host == "smtp.example.com" and username == "service@example.com")
    )
    if is_placeholder:
        return {
            "configured": False,
            "smtp_host": "",
            "smtp_port": port,
            "security": security,
            "use_ssl": security == "ssl",
            "smtp_user": "",
            "smtp_pass": "",
            "has_password": False,
            "from_email": "",
            "sender_name": sender_name,
        }
    effective_from = from_email or username
    configured = bool(host and valid_email(effective_from) and (password if username else True))
    return {
        "configured": configured,
        "smtp_host": host,
        "smtp_port": port,
        "security": security,
        "use_ssl": security == "ssl",
        "smtp_user": username,
        "smtp_pass": password,
        "has_password": bool(password),
        "from_email": from_email,
        "sender_name": sender_name,
    }


def normalize_smtp_payload(body, existing=None):
    # 校验前端提交的 SMTP 配置；密码留空时支持沿用已保存密码
    existing = existing if existing is not None else load_smtp_config()
    host = str(body.get("smtp_host", "")).strip()
    if not host or len(host) > 255 or any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise ValueError("请填写合法的 SMTP 服务器地址")
    if host.lower() == "smtp.example.com":
        raise ValueError("请将 SMTP 服务器地址修改为实际可用的邮件服务器")
    try:
        port = int(body.get("smtp_port", 465))
    except (TypeError, ValueError):
        raise ValueError("SMTP 端口必须是 1–65535 之间的整数")
    if port < 1 or port > 65535:
        raise ValueError("SMTP 端口必须是 1–65535 之间的整数")
    security = str(body.get("security", "ssl")).strip().lower()
    if security not in ("ssl", "starttls", "none"):
        raise ValueError("加密方式不合法")
    username = str(body.get("smtp_user", "")).strip()
    if len(username) > 128 or any(ord(ch) < 32 for ch in username):
        raise ValueError("SMTP 登录账号格式不合法")
    raw_pass = str(body.get("smtp_pass", ""))
    if "\r" in raw_pass or "\n" in raw_pass or len(raw_pass) > 256:
        raise ValueError("SMTP 密码格式不合法")
    if raw_pass:
        if raw_pass == SMTP_PLACEHOLDER_PASS:
            raise ValueError("请填写真实的 SMTP 密码或授权码")
        password = raw_pass
    elif not username:
        password = ""
    elif existing.get("has_password"):
        password = existing["smtp_pass"]
    else:
        raise ValueError("请填写 SMTP 密码或客户端专用授权码")
    from_email = str(body.get("from_email", "")).strip()
    if from_email and not valid_email(from_email):
        raise ValueError("发件邮箱地址格式不正确")
    effective_from = from_email or username
    if not valid_email(effective_from):
        raise ValueError("当 SMTP 登录账号不是邮箱地址时，请填写有效的「发件邮箱地址」")
    sender_name = str(body.get("sender_name", "")).strip() or "Samba 账号自助服务中心"
    if len(sender_name) > 64 or any(ord(ch) < 32 for ch in sender_name):
        raise ValueError("发件人显示名称最多 64 字且不能包含控制字符")
    return {
        "smtp_host": host,
        "smtp_port": port,
        "security": security,
        "use_ssl": security == "ssl",
        "smtp_user": username,
        "smtp_pass": password,
        "from_email": from_email,
        "sender_name": sender_name,
    }


def _decode_smtp_err(err):
    if isinstance(err, bytes):
        return err.decode("utf-8", errors="replace").strip()
    return str(err or "").strip()


def deliver_smtp_message(cfg, to_address, subject, body):
    # 执行 SMTP 邮件投递并返回（是否成功, 通用提示, 管理员详细诊断, 耗时毫秒）
    host = str(cfg.get("smtp_host", "")).strip()
    port = int(cfg.get("smtp_port", 465))
    security = str(cfg.get("security", "ssl")).strip().lower()
    username = str(cfg.get("smtp_user", "")).strip()
    password = str(cfg.get("smtp_pass", ""))
    from_email = str(cfg.get("from_email", "")).strip() or username
    sender = str(cfg.get("sender_name", "Samba 管理中心")).strip() or "Samba 管理中心"
    if not host or not valid_email(from_email) or (username and not password):
        msg = "SMTP 发信参数尚未配置完整，请先在「邮件设置」页完成配置。"
        return False, msg, msg, 0
    mime = MIMEText(body, "plain", "utf-8")
    mime["From"] = formataddr((str(Header(sender, "utf-8")), from_email))
    mime["To"] = to_address
    mime["Subject"] = Header(subject, "utf-8")
    started = time.monotonic()
    smtp = None
    try:
        smtp = smtplib.SMTP_SSL(host, port, timeout=12) if security == "ssl" else smtplib.SMTP(host, port, timeout=12)
        smtp.ehlo()
        if security == "starttls":
            if not smtp.has_extn("starttls"):
                raise smtplib.SMTPNotSupportedError("该端口服务器未声明支持 STARTTLS 扩展")
            smtp.starttls()
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        smtp.sendmail(from_email, [to_address], mime.as_string())
        smtp.quit()
        elapsed = int((time.monotonic() - started) * 1000)
        return True, "OK", "测试邮件发送成功（耗时 %d ms），已投递至 %s，请检查收件箱及垃圾邮件箱。" % (elapsed, to_address), elapsed
    except socket.gaierror as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "DNS 解析失败：无法解析服务器地址 %s（%s）。请检查域名拼写或本机 DNS 配置。" % (host, exc)
    except (socket.timeout, TimeoutError):
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "连接超时：连接 %s:%d 超过 12 秒未响应。请确认端口号正确，并检查防火墙或云安全组是否放行该出站端口。" % (host, port)
    except ConnectionRefusedError:
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "连接被拒绝：%s:%d 拒绝连接。请检查 SMTP 服务是否开启及端口号是否正确。" % (host, port)
    except ssl.SSLError as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "SSL/TLS 握手失败（%s）。提示：465 端口通常选择「SSL/TLS 直连」，587 端口通常选择「STARTTLS 升级加密」。" % exc
    except smtplib.SMTPAuthenticationError as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "账号或密码验证失败（SMTP %s: %s）。若使用企业邮箱或公共邮箱，请确认已开启 SMTP 服务并填写客户端专用授权码。" % (exc.smtp_code, _decode_smtp_err(exc.smtp_error))
    except smtplib.SMTPSenderRefused as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "发件人地址 %s 被服务器拒绝（SMTP %s: %s）。请确认发件邮箱与登录账号一致且有发信权限。" % (from_email, exc.smtp_code, _decode_smtp_err(exc.smtp_error))
    except smtplib.SMTPRecipientsRefused as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "收件人地址 %s 被服务器拒绝（%s）。请检查收件邮箱是否正确。" % (to_address, exc.recipients)
    except smtplib.SMTPException as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        diag = "SMTP 协议错误：%s（请检查端口与加密方式是否匹配，如 465 配 SSL/TLS、587 配 STARTTLS）。" % exc
    except Exception as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        traceback.print_exc()
        diag = "邮件发送异常（%s: %s）。" % (type(exc).__name__, exc)
    finally:
        if smtp is not None:
            try:
                smtp.close()
            except Exception:
                pass
    return False, "邮件发送失败，请检查 SMTP 配置或网络。", diag, elapsed


def send_admin_email(to_address, subject, body):
    cfg = load_smtp_config()
    if not cfg.get("configured"):
        return False, "SMTP 发信参数尚未配置完整，请先在管理中心「邮件设置」页完成配置。"
    ok, user_msg, _, _ = deliver_smtp_message(cfg, to_address, subject, body)
    return ok, user_msg


def create_session(username):
    now = time.time()
    token = secrets.token_urlsafe(32)
    data = {"username": username, "csrf": secrets.token_urlsafe(32), "created": now, "seen": now}
    with STATE_LOCK:
        SESSIONS[token] = data
    return token, data


def get_session(token):
    if not token:
        return None
    now = time.time()
    with STATE_LOCK:
        s = SESSIONS.get(token)
        if not s:
            return None
        if now - s["seen"] > SESSION_IDLE or now - s["created"] > SESSION_ABSOLUTE:
            SESSIONS.pop(token, None)
            return None
        s["seen"] = now
        return dict(s)


def invalidate_sessions():
    with STATE_LOCK:
        SESSIONS.clear()


def users_data():
    accounts = core.samba_accounts()
    departed = core.departed_users()
    pmap = core.portal_map().get("users", {})
    pmap = pmap if isinstance(pmap, dict) else {}
    result = []
    for name in sorted(core.business_user_names(accounts, pmap)):
        info = pmap.get(name, {}) if isinstance(pmap.get(name, {}), dict) else {}
        acct = accounts.get(name, {})
        linux_user = core.get_user(name)
        all_groups = core.user_groups(name)
        primary_group = ""
        if linux_user:
            try:
                primary_group = grp.getgrgid(linux_user.pw_gid).gr_name
            except KeyError:
                primary_group = "GID-%s" % linux_user.pw_gid
        result.append({
            "username": name,
            "samba": name in accounts,
            "linux": bool(linux_user),
            "status": core.account_status(name, accounts, departed, pmap),
            "groups": all_groups,
            "primary_group": primary_group,
            "supplementary_groups": [g for g in all_groups if g != primary_group],
            "full_name": info.get("full_name") or acct.get("full_name") or "",
            "email": info.get("email") or "",
            "previous_uid": info.get("linux_uid_before_delete"),
        })
    return result


def ordinary_group_limits():
    limits = {"GID_MIN": 1000, "GID_MAX": 60000}
    for line in Path("/etc/login.defs").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in limits:
            limits[parts[0]] = int(parts[1])
    return limits["GID_MIN"], limits["GID_MAX"]


MANAGED_GID_MIN, MANAGED_GID_MAX = ordinary_group_limits()


def manageable_group(name):
    if not core.valid_group(name):
        return False
    group = core.get_group(name)
    return bool(group and MANAGED_GID_MIN <= group.gr_gid <= MANAGED_GID_MAX)



GROUP_NOTES_FILE = core.PORTAL_USERS.parent / "group_notes.json"

def group_notes_load():
    try:
        data = json.loads(GROUP_NOTES_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in data.items()):
            raise ValueError("用户组备注文件格式错误")
        return data
    except FileNotFoundError:
        return {}


def op_group_note(b):
    name = str(b.get("name", "")).strip()
    note = str(b.get("note", "")).strip()
    if not manageable_group(name):
        raise ValueError("用户组不存在或不可管理")
    if len(note) > 200 or any(ord(c) < 32 for c in note):
        raise ValueError("备注最多 200 字且不能包含控制字符")
    group = core.get_group(name)
    backup = core.snapshot("web-group-note-" + name)
    notes = group_notes_load()
    key = "%s:%s" % (group.gr_gid, name)
    if note:
        notes[key] = note
    else:
        notes.pop(key, None)
    GROUP_NOTES_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".group-notes.", dir=str(GROUP_NOTES_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(notes, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, GROUP_NOTES_FILE)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return "group=%s gid=%s backup=%s" % (name, group.gr_gid, backup)


def groups_data():
    referenced = core.referenced_groups()
    notes = group_notes_load()
    accounts = core.samba_accounts()
    names = core.business_user_names(accounts, core.portal_map().get("users", {}))
    result = []
    all_users = pwd.getpwall()
    for g in sorted(grp.getgrall(), key=lambda x: (x.gr_gid, x.gr_name)):
        if not manageable_group(g.gr_name):
            continue
        primary_members = sorted(u.pw_name for u in all_users if u.pw_gid == g.gr_gid and u.pw_name in names)
        supplementary_members = sorted(name for name in g.gr_mem if name in names and name not in primary_members)
        members = sorted(set(primary_members) | set(supplementary_members))
        other_primary = sorted(u.pw_name for u in all_users if u.pw_gid == g.gr_gid and u.pw_name not in names)
        other_extra = sorted(n for n in g.gr_mem if n not in names)
        # Hide unrelated account-private groups, but retain empty, shared, noted and mixed groups.
        if (not members and g.gr_name not in referenced and not notes.get("%s:%s" % (g.gr_gid, g.gr_name))
                and other_primary == [g.gr_name] and not other_extra):
            continue
        states = []
        if g.gr_name in referenced:
            states.append("共享引用")
        if primary_members:
            states.append("主组")
        if supplementary_members:
            states.append("附加组")
        other_members = sorted(set(other_primary) | set(other_extra))
        if other_members:
            states.append("其他账号使用中：" + "、".join(other_members))
        result.append({"name": g.gr_name, "gid": g.gr_gid,
                       "state": "、".join(states) or "未使用",
                       "note": notes.get("%s:%s" % (g.gr_gid, g.gr_name), ""),
                       "primary_members": primary_members,
                       "supplementary_members": supplementary_members,
                       "members": members})
    return result


def shares_data():
    managed = set(core.managed_parser().sections())
    result = []
    for share in core.parse_testparm_shares():
        path = share.get("path", "")
        path_ok = bool(path) and Path(path).is_dir()
        access = share.get("valid_users", "")
        if not access and share.get("guest_ok") in ("yes", "true", "1"):
            access = "公开/访客"
        elif not access:
            access = "未显式限制"
        result.append({
            "name": share["name"], "path": path, "status": "正常" if path_ok else "路径缺失",
            "mode": "只读" if share.get("read_only") in ("yes", "true", "1") else "读写",
            "access": access, "subjects": core.share_subjects(share), "managed": share["name"] in managed,
        })
    return result



# One background scan shared by all sessions; never block the HTTP response on du.
SIZE_LOCK = threading.Lock()
SIZE_STATE = {"running": False, "finished": 0, "dirs": {}}

def share_sizes_data():
    with SIZE_LOCK:
        if not SIZE_STATE["running"] and time.time() - SIZE_STATE["finished"] >= 300:
            SIZE_STATE.update(running=True, dirs={})
            threading.Thread(target=scan_share_sizes, daemon=True).start()
        return {"running": SIZE_STATE["running"], "dirs": dict(SIZE_STATE["dirs"]), "finished": SIZE_STATE["finished"]}

def scan_share_sizes():
    try:
        paths = list(dict.fromkeys(s.get("path", "") for s in shares_data() if s.get("path")))
        for path in paths:
            try:
                size = core.dir_usage_bytes(path)
                row = {"ok": size is not None, "label": core.format_size(size) if size is not None else "—"}
            except Exception:
                row = {"ok": False, "label": "—"}
            with SIZE_LOCK:
                SIZE_STATE["dirs"][path] = row
    finally:
        with SIZE_LOCK:
            SIZE_STATE.update(running=False, finished=time.time())


def exact(body, expected):
    if str(body.get("confirm", "")).strip() != expected:
        raise ValueError("确认短语不匹配")


def web_audit(action, session, ip, result="OK", detail=""):
    core.audit("web-" + action, result, "actor=%s ip=%s %s" % (session["username"], ip, detail))


AUDIT_LABELS = {
    "web-login": "管理员登录",
    "web-logout": "管理员退出",
    "web-admin-password": "修改管理员密码",
    "web-admin-password-reset": "重置管理员密码",
    "web-admin-email": "绑定管理员邮箱",
    "web-user-create": "新增用户",
    "web-password-reset": "管理员重置用户密码",
    "web-email-update": "修改用户资料",
    "web-user-state": "启用/停用用户",
    "web-user-retire": "用户离职",
    "web-samba-user-delete": "删除 Samba 登录",
    "web-linux-user-delete": "删除 Linux 账号",
    "web-group-create": "新增用户组",
    "web-group-member": "修改用户组成员",
    "web-group-delete": "删除用户组",
    "web-user-primary-group": "调整用户主组",
    "web-group-primary": "调整组主组成员",
    "web-user-groups": "调整用户附加组",
    "primary-group-change": "调整用户主组",
    "user-groups": "调整用户附加组",
    "web-share-create": "新增目录/共享",
    "web-share-remove": "移除共享",
    "web-share-delete-empty": "删除空目录",
    "web-acl-change": "修改 ACL",
    "web-share-access": "修改共享访问名单",
    "web-hosts-set": "修改 Samba IP 名单",
    "hosts-allow-deny": "修改 Samba IP 名单",
    "share-allow": "允许访问共享",
    "share-revoke": "取消访问共享",
    "web-directory-quarantine": "隔离目录",
    "portal-login": "员工身份验证",
    "portal-password-change": "员工自助修改密码",
    "portal-reset-code": "发送密码重置验证码",
    "portal-password-reset": "员工自助重置密码",
    "portal-share-query": "查询可访问共享",
    "portal-bat-download": "下载映射工具",
    "user-create": "新增用户",
    "user-enable": "启用用户",
    "user-disable": "停用用户",
    "user-retire": "用户离职",
    "samba-user-delete": "删除 Samba 登录",
    "linux-user-delete": "删除 Linux 账号",
    "group-create": "新增用户组",
    "group-add": "添加组成员",
    "group-remove": "移除组成员",
    "group-delete": "删除用户组",
    "share-create": "新增共享",
    "share-remove": "移除共享",
    "share-delete-empty": "删除空目录",
    "acl-grant": "授予 ACL",
    "acl-revoke": "撤销 ACL",
    "directory-quarantine": "隔离目录",
    "inventory-repair": "修复管理清单",
    "web-recycle-restore": "恢复回收站文件",
    "web-recycle-delete": "彻底删除回收站文件",
    "web-recycle-purge": "清空回收站",
    "web-recycle-retention": "设置回收站保留期",
    "web-smtp-save": "修改 SMTP 邮件配置",
    "web-smtp-test": "测试 SMTP 邮件发送",
    "recycle-restore": "恢复回收站文件",
    "recycle-delete": "彻底删除回收站文件",
    "recycle-purge": "清空回收站",
    "recycle-retention": "设置回收站保留期",
    "snapshot": "创建操作快照",
}


FILE_AUDIT_LOG = Path("/var/log/samba/audit.log")
FILE_OP_LABELS = {
    "create_file": "新建文件",
    "mkdir": "新建目录",
    "unlink": "删除文件",
    "rmdir": "删除目录",
    "rename": "重命名",
    "pwrite": "修改文件",
    "write": "修改文件",
    "ftruncate": "截断文件",
}


def format_file_audit_time(when, now=None):
    text = (when or "").strip()
    if not text:
        return text
    if now is None:
        now = datetime.datetime.now()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.datetime.strptime(text[:19], fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    months = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
    }
    parts = text.split()
    if len(parts) < 3 or parts[0] not in months:
        return text
    try:
        day = int(parts[1])
        hour, minute, second = [int(piece) for piece in parts[2].split(":")]
        parsed = datetime.datetime(now.year, months[parts[0]], day, hour, minute, second)
    except ValueError:
        return text
    if parsed - now > datetime.timedelta(days=7):
        try:
            parsed = parsed.replace(year=now.year - 1)
        except ValueError:
            pass
    return parsed.strftime("%Y-%m-%d %H:%M:%S")



def format_session_time(when):
    text = (when or "").strip()
    if not text:
        return text
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", text[:19]):
        return text[:19]
    months = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
    }
    eng = re.search(r"([A-Za-z]{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})\s+(\d{4})", text)
    if eng and eng.group(1) in months:
        try:
            parsed = datetime.datetime(
                int(eng.group(6)), months[eng.group(1)], int(eng.group(2)),
                int(eng.group(3)), int(eng.group(4)), int(eng.group(5)),
            )
            return parsed.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    zh = re.search(r"(\d{1,2})\u6708\s+(\d{1,2})\s+(\d{1,2})\u65f6(\d{1,2})\u5206(\d{1,2})\u79d2\s+(\d{4})", text)
    if zh:
        try:
            parsed = datetime.datetime(
                int(zh.group(6)), int(zh.group(1)), int(zh.group(2)),
                int(zh.group(3)), int(zh.group(4)), int(zh.group(5)),
            )
            return parsed.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    return format_file_audit_time(text)


def split_smbd_audit(line):
    marker = "smbd_audit"
    idx = line.find(marker)
    if idx < 0:
        return None
    head = line[:idx].strip()
    rest = line[idx:]
    colon = rest.find(":")
    if colon < 0:
        return None
    parts = rest[colon + 1:].strip().split("|")
    if len(parts) < 5:
        return None
    user, ip, share, op, result = parts[:5]
    extra = parts[5:]
    when = format_file_audit_time(head.rsplit(" ", 1)[0] if " " in head else head)
    ok = result.lower() in ("ok", "success")
    return {
        "time": when,
        "user": user,
        "ip": ip,
        "share": share,
        "op": op,
        "result": "成功" if ok else "失败",
        "ok": ok,
        "extra": extra,
    }


def parse_file_audit_line(line):
    item = split_smbd_audit(line)
    if not item:
        return None
    op = item["op"]
    if op in ("connect", "disconnect"):
        return None
    extra = item.pop("extra")
    filename = "|".join(extra).strip()
    action = FILE_OP_LABELS.get(op, op)
    if op == "create_file":
        kind = ""
        disposition = ""
        if len(extra) >= 4 and extra[0].lower().startswith("0x"):
            kind = (extra[1] or "").lower()
            disposition = (extra[2] or "").lower()
            filename = "|".join(extra[3:]).strip()
        elif len(extra) >= 3 and extra[0] in ("file", "dir"):
            kind = extra[0].lower()
            disposition = extra[1].lower()
            filename = "|".join(extra[2:]).strip()
        if disposition in ("open", "open_if"):
            return None
        if disposition in ("overwrite", "overwrite_if", "supersede"):
            action = "修改文件"
        elif disposition == "create":
            action = "新建目录" if kind in ("dir", "directory") else "新建文件"
        elif disposition:
            return None
    paths = [filename]
    if op == "rename" and len(extra) >= 2:
        paths = extra[:2]
        filename = extra[0] + " \u2192 " + extra[1]
    item["audit_paths"] = paths
    item["action"] = action
    item["path"] = filename
    return item


LOG_PAGE_SIZE = 100
LOG_READ_CAP = 32 * 1024 * 1024


def human_size(n):
    n = int(n or 0)
    units = ("B", "KB", "MB", "GB")
    size = float(n)
    idx = 0
    while size >= 1024 and idx < 3:
        size /= 1024.0
        idx += 1
    if idx == 0:
        return "%d B" % n
    if size >= 100 or abs(size - round(size)) < 0.05:
        return "%d %s" % (int(round(size)), units[idx])
    return "%.1f %s" % (size, units[idx])


def log_file_meta(path):
    p = Path(path)
    if not p.exists():
        return {"path": str(p), "size": 0, "size_label": "0 B", "exists": False, "truncated": False}
    n = p.stat().st_size
    return {"path": str(p), "size": n, "size_label": human_size(n), "exists": True, "truncated": False}


def parse_page_num(raw, default=1):
    try:
        page = int(str(raw).strip() or default)
    except (TypeError, ValueError):
        page = default
    if page < 1:
        page = 1
    return page


def slice_page(items, page, page_size=LOG_PAGE_SIZE):
    total = len(items)
    pages = max(1, (total + page_size - 1) // page_size) if total else 1
    if page > pages:
        page = pages
    start = (page - 1) * page_size
    return {
        "events": items[start:start + page_size],
        "total": total,
        "page": page,
        "pages": pages,
        "page_size": page_size,
    }


def dedupe_log_events(events):
    out = []
    prev = None
    for item in events:
        key = (
            item.get("time"),
            item.get("user"),
            item.get("ip"),
            item.get("share"),
            item.get("action"),
            item.get("path"),
            item.get("ok"),
        )
        if key == prev:
            continue
        prev = key
        out.append(item)
    return out


def read_log_bytes(path):
    meta = log_file_meta(path)
    if not meta["exists"]:
        return b"", meta
    data = Path(path).read_bytes()
    if len(data) > LOG_READ_CAP:
        data = data[-LOG_READ_CAP:]
        meta["truncated"] = True
    return data, meta


def load_file_audit_events():
    data, meta = read_log_bytes(FILE_AUDIT_LOG)
    events = []
    for line in data.decode("utf-8", "replace").splitlines():
        item = parse_file_audit_line(line)
        if item and "samba-audit-selftest" not in (item.get("path") or ""):
            events.append(item)
    events.reverse()
    return dedupe_log_events(events), meta


def file_audit_query(q="", op="", page=1, include_temp=False):
    events, meta = load_file_audit_events()
    if not include_temp:
        def is_office_lock(path):
            return str(path or "").replace(chr(92), "/").rsplit("/", 1)[-1].startswith("~$")
        # Keep renames if either endpoint is a non-temporary file.
        events = [item for item in events if not item.get("audit_paths") or not all(is_office_lock(p) for p in item["audit_paths"])]
    q = str(q or "").strip().lower()
    op = str(op or "").strip()
    if op and op not in ("全部动作", "全部", ""):
        events = [item for item in events if item.get("action") == op]
    if q:
        matched = []
        for item in events:
            hay = " ".join([
                str(item.get("time") or ""),
                str(item.get("user") or ""),
                str(item.get("ip") or ""),
                str(item.get("share") or ""),
                str(item.get("action") or ""),
                str(item.get("path") or ""),
            ]).lower()
            if q in hay:
                matched.append(item)
        events = matched
    out = slice_page(events, parse_page_num(page))
    out.update(meta)
    return out


def load_audit_events():
    data, meta = read_log_bytes(core.AUDIT_LOG)
    events = []
    pattern = re.compile(
        r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) uid=(?P<uid>\d+) action=(?P<action>\S+) result=(?P<result>\S+) detail=(?P<detail>.*)$"
    )
    for line in reversed(data.decode("utf-8", "replace").splitlines()):
        match = pattern.match(line)
        if not match:
            events.append({"time": "", "action": "unknown", "action_label": "未解析日志", "result": "FAIL",
                           "target": "", "actor": "", "ip": "", "detail": line})
            continue
        item = match.groupdict()
        detail = item["detail"]
        fields = dict(re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_-]*)=([^\s]+)", detail))
        action = item["action"]
        actor = fields.get("actor", "root/CLI" if not action.startswith("web-") and not action.startswith("portal-") else "")
        target = fields.get("user") or fields.get("group") or fields.get("share") or fields.get("path") or ""
        if not target and action in {"web-login", "web-logout", "web-admin-password", "web-admin-password-reset", "web-admin-email"}:
            target = actor
        events.append({
            "time": item["time"], "action": action, "action_label": AUDIT_LABELS.get(action, action),
            "result": item["result"], "target": target, "actor": actor, "ip": fields.get("ip", ""),
            "detail": detail,
        })
    return events, meta


def audit_query(q="", user="", result="", action="", page=1):
    events, meta = load_audit_events()
    seen = []
    seen_keys = set()
    for item in events:
        key = item.get("action") or ""
        if key in seen_keys:
            continue
        seen_keys.add(key)
        seen.append({"value": key, "label": item.get("action_label") or key})
    seen.sort(key=lambda row: row["label"])
    q = str(q or "").strip().lower()
    user = str(user or "").strip().lower()
    result = str(result or "").strip()
    action = str(action or "").strip()
    filtered = []
    for item in events:
        if result and result not in ("全部", "") and item.get("result") != result:
            continue
        if action and action not in ("全部", "") and item.get("action") != action:
            continue
        if user:
            blob = " ".join([item.get("target") or "", item.get("actor") or "", item.get("detail") or ""]).lower()
            if user not in blob:
                continue
        if q:
            blob = " ".join([
                item.get("time") or "",
                item.get("action") or "",
                item.get("action_label") or "",
                item.get("target") or "",
                item.get("actor") or "",
                item.get("ip") or "",
                item.get("detail") or "",
            ]).lower()
            if q not in blob:
                continue
        filtered.append(item)
    out = slice_page(filtered, parse_page_num(page))
    out.update(meta)
    out["actions"] = seen
    return out


ACCESS_SKIP_SHARES = {"IPC$", "IPC", "ipc$"}
ACCESS_OP_LABELS = {
    "connect": "连接共享",
    "disconnect": "断开共享",
}


def parse_access_audit_line(line):
    item = split_smbd_audit(line)
    if not item:
        return None
    op = item["op"]
    if op not in ACCESS_OP_LABELS:
        return None
    share = item.get("share") or ""
    if share.upper() in ACCESS_SKIP_SHARES:
        return None
    extra = item.pop("extra")
    item["action"] = ACCESS_OP_LABELS[op]
    item["path"] = "|".join(extra).strip()
    return item


def load_access_events():
    data, meta = read_log_bytes(FILE_AUDIT_LOG)
    events = []
    for line in data.decode("utf-8", "replace").splitlines():
        item = parse_access_audit_line(line)
        if item:
            events.append(item)
    events.reverse()
    return dedupe_log_events(events), meta


def _smbstatus_strip_tail(parts):
    tail = list(parts)
    while tail:
        last = tail[-1]
        if last in ("-", "") or last.startswith("AES") or last.startswith("partial"):
            tail.pop()
            continue
        break
    return " ".join(tail).strip()


def current_smb_sessions():
    try:
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        env["LC_TIME"] = "C"
        proc = core.run(["/usr/bin/smbstatus"], timeout=10, env=env)
        text = proc.stdout or ""
    except Exception:
        return []
    sessions = []
    shares = []
    section = ""
    proc_re = re.compile(
        r"^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\(([^)]+)\)\s+(\S+)"
    )
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or set(line.replace(" ", "")) <= set("-"):
            continue
        if line.startswith("Samba version"):
            continue
        if line.startswith("PID") and "Username" in line:
            section = "proc"
            continue
        if line.startswith("Service") and "pid" in line.lower():
            section = "share"
            continue
        if line.startswith("Locked files") or (line.startswith("Pid") and "DenyMode" in line):
            section = "lock"
            continue
        if section == "proc":
            match = proc_re.match(line)
            if not match:
                continue
            endpoint = match.group(5)
            ip = endpoint.split(":")[1] if endpoint.startswith("ipv4:") and endpoint.count(":") >= 2 else match.group(4)
            if endpoint.startswith("ipv4:"):
                ip = endpoint[5:].rsplit(":", 1)[0]
            sessions.append({
                "pid": match.group(1),
                "user": match.group(2),
                "group": match.group(3),
                "machine": match.group(4),
                "ip": ip,
                "endpoint": endpoint,
                "protocol": match.group(6),
                "shares": [],
                "connected_at": "",
            })
        elif section == "share":
            parts = line.split()
            if len(parts) < 4 or not parts[1].isdigit():
                continue
            share, pid, machine = parts[0], parts[1], parts[2]
            if share.upper() in ACCESS_SKIP_SHARES:
                continue
            shares.append({
                "share": share,
                "pid": pid,
                "machine": machine,
                "connected_at": format_session_time(_smbstatus_strip_tail(parts[3:])),
            })
    uniq = []
    seen = set()
    for item in sessions:
        key = (item["pid"], item["user"], item["machine"])
        if key in seen:
            continue
        seen.add(key)
        related = [row for row in shares if row["pid"] == item["pid"] and row["machine"] == item["machine"]]
        if not related:
            related = [row for row in shares if row["pid"] == item["pid"]]
        item["shares"] = [row["share"] for row in related]
        item["connected_at"] = related[0]["connected_at"] if related else ""
        uniq.append(item)
    uniq.sort(key=lambda item: item.get("connected_at") or "", reverse=True)
    return uniq


def access_query(q="", op="", page=1):
    events, meta = load_access_events()
    q = str(q or "").strip().lower()
    op = str(op or "").strip()
    if op and op not in ("全部动作", "全部", ""):
        events = [item for item in events if item.get("action") == op]
    if q:
        matched = []
        for item in events:
            hay = " ".join([
                str(item.get("time") or ""),
                str(item.get("user") or ""),
                str(item.get("ip") or ""),
                str(item.get("share") or ""),
                str(item.get("action") or ""),
                str(item.get("path") or ""),
            ]).lower()
            if q in hay:
                matched.append(item)
        events = matched
    events.sort(key=lambda item: item.get("time") or "", reverse=True)
    out = slice_page(events, parse_page_num(page))
    out.update(meta)
    out["sessions"] = current_smb_sessions()
    return out


class OperationLock:
    def __enter__(self):
        MUTATION_LOCK.acquire()
        self.fp = open(core.LOCK_FILE, "a+")
        fcntl.flock(self.fp.fileno(), fcntl.LOCK_EX)
        return self
    def __exit__(self, exc_type, exc, tb):
        fcntl.flock(self.fp.fileno(), fcntl.LOCK_UN)
        self.fp.close()
        MUTATION_LOCK.release()


def op_user_create(b):
    username = str(b.get("username", "")).strip()
    full_name = str(b.get("full_name", "")).strip()
    primary_group = str(b.get("primary_group", "")).strip()
    supplementary_groups = [x for x in re.split(r"[\s,]+", str(b.get("supplementary_groups", b.get("group", ""))).strip()) if x]
    email = str(b.get("email", "")).strip()
    password = str(b.get("password", ""))
    if not core.valid_user(username):
        raise ValueError("用户名不合法或属于保护账户")
    exact(b, "CREATE " + username)
    if core.get_user(username) or username in core.samba_users() or core.reserved_user_uid(username):
        raise ValueError("账号已存在，或用户名属于已删除账号的历史记录")
    if not manageable_group(primary_group):
        raise ValueError("必须选择一个已存在且可管理的主组")
    supplementary_groups = list(dict.fromkeys(g for g in supplementary_groups if g != primary_group))
    if len(supplementary_groups) > 32 or any(not manageable_group(g) for g in supplementary_groups):
        raise ValueError("附加组不存在、不可管理或数量过多")
    if email and ("@" not in email or len(email) > 254):
        raise ValueError("邮箱格式不合法")
    if password != str(b.get("password2", "")) or len(password) < 8 or len(password) > 128 or "\n" in password:
        raise ValueError("密码不一致或长度不符合要求")
    backup = core.snapshot("web-user-create-" + username)
    created = False
    try:
        args = ["/usr/sbin/useradd", "-M", "-N", "-s", "/sbin/nologin", "-u", str(core.available_business_uid()), "-g", primary_group]
        if full_name:
            args += ["-c", full_name]
        if supplementary_groups:
            args += ["-G", ",".join(supplementary_groups)]
        args.append(username)
        core.run(args, check=True)
        created = True
        core.run(["/usr/bin/passwd", "-l", username])
        p = core.run(["/usr/bin/smbpasswd", "-s", "-a", username], input_text=password + "\n" + password + "\n")
        if p.returncode:
            raise RuntimeError(p.stdout.strip())
        data = core.portal_map()
        data.setdefault("users", {})[username] = {"full_name": full_name or username, "email": email}
        core.save_portal_map(data)
        return "user=%s primary_group=%s supplementary_groups=%s backup=%s" % (
            username, primary_group, ",".join(supplementary_groups) or "-", backup)
    except Exception:
        if created:
            core.run(["/usr/sbin/userdel", username])
        raise


def op_user_primary_group(b):
    username = str(b.get("username", "")).strip()
    new_primary = str(b.get("new_primary_group", "")).strip()
    delete_old = str(b.get("delete_old_private", "")).lower() in ("1", "true", "yes", "on")
    user = core.get_user(username)
    new_group = core.get_group(new_primary)
    if not core.valid_user(username) or not user:
        raise ValueError("Linux 用户不存在或属于保护账户")
    if not core.valid_group(new_primary) or not new_group:
        raise ValueError("新主组不存在或属于保护组")
    exact(b, "PRIMARY-GROUP " + username + " " + new_primary)
    try:
        old_group = grp.getgrgid(user.pw_gid)
    except KeyError:
        raise ValueError("当前主组 GID 无法解析，请先修复账户数据库")
    if old_group.gr_name == new_primary:
        raise ValueError("新主组与当前主组相同")
    if delete_old:
        if old_group.gr_name != username:
            raise ValueError("只能自动删除与用户名同名的旧私人组")
        if old_group.gr_name in core.referenced_groups():
            raise ValueError("旧私人组仍被 Samba 配置引用，拒绝删除")
        if old_group.gr_mem:
            raise ValueError("旧私人组仍有附加成员，拒绝删除")
        other_primary = [u.pw_name for u in pwd.getpwall() if u.pw_gid == old_group.gr_gid and u.pw_name != username]
        if other_primary:
            raise ValueError("旧私人组仍是其他用户的主组，拒绝删除")
        scan = core.run(["/usr/bin/find", str(core.SHARE_ROOT), "-xdev", "-gid",
                         str(old_group.gr_gid), "-print", "-quit"], timeout=30)
        if scan.returncode:
            raise RuntimeError("检查共享数据的旧 GID 失败，未执行变更")
        if scan.stdout.strip():
            raise ValueError("共享数据仍有文件使用旧组：%s；请先处理归属" % scan.stdout.strip())
    backup = core.snapshot("web-primary-group-%s-%s" % (username, new_primary))
    p = core.run(["/usr/sbin/usermod", "-g", new_primary, username])
    if p.returncode:
        raise RuntimeError(p.stdout.strip())
    refreshed = core.get_group(new_primary)
    if refreshed and username in refreshed.gr_mem:
        core.run(["/usr/bin/gpasswd", "-d", username, new_primary])
    if delete_old:
        p = core.run(["/usr/sbin/groupdel", old_group.gr_name])
        if p.returncode:
            core.run(["/usr/sbin/usermod", "-g", old_group.gr_name, username])
            raise RuntimeError("删除旧私人组失败，主组变更已回滚：" + p.stdout.strip())
    return "user=%s old_primary=%s new_primary=%s old_private_deleted=%s data=untouched backup=%s" % (
        username, old_group.gr_name, new_primary, str(delete_old).lower(), backup)


def op_user_password(b):
    username = str(b.get("username", "")).strip()
    password = str(b.get("password", ""))
    if not core.valid_user(username) or username not in core.samba_users():
        raise ValueError("Samba 用户不存在或属于保护账户")
    exact(b, "RESET " + username)
    if password != str(b.get("password2", "")) or len(password) < 8 or len(password) > 128 or "\n" in password:
        raise ValueError("密码不一致或长度不符合要求")
    backup = core.snapshot("web-password-reset-" + username)
    p = core.run(["/usr/bin/smbpasswd", "-s", username], input_text=password + "\n" + password + "\n")
    if p.returncode:
        raise RuntimeError(p.stdout.strip())
    return "user=%s backup=%s" % (username, backup)


def op_user_email(b):
    username = str(b.get("username", "")).strip()
    if not core.USERNAME_RE.fullmatch(username):
        raise ValueError("用户名不合法")
    data = core.portal_map()
    if username not in data.get("users", {}) and username not in core.samba_users():
        raise ValueError("用户未收录，请先添加用户资料")
    exact(b, "EMAIL " + username)
    email = str(b.get("email", "")).strip()
    full_name = str(b.get("full_name", "")).strip()
    if email and ("@" not in email or len(email) > 254):
        raise ValueError("邮箱格式不合法")
    backup = core.snapshot("web-email-update-" + username)
    data = core.portal_map()
    old = data.setdefault("users", {}).get(username, {})
    old = dict(old) if isinstance(old, dict) else {}
    old.update({"full_name": full_name or old.get("full_name") or username, "email": email})
    data["users"][username] = old
    core.save_portal_map(data)
    return "user=%s email=%s backup=%s" % (username, "set" if email else "cleared", backup)


def op_user_state(b):
    username = str(b.get("username", "")).strip()
    enable = bool(b.get("enable"))
    if not core.valid_user(username) or username not in core.samba_users():
        raise ValueError("用户不存在或属于保护账户")
    verb = "ENABLE" if enable else "DISABLE"
    exact(b, verb + " " + username)
    backup = core.snapshot("web-user-" + verb.lower() + "-" + username)
    p = core.run(["/usr/bin/smbpasswd", "-e" if enable else "-d", username])
    if p.returncode:
        raise RuntimeError(p.stdout.strip())
    if not enable:
        core.run(["/usr/sbin/usermod", "-L", username])
    return "user=%s backup=%s" % (username, backup)


def op_user_retire(b):
    username = str(b.get("username", "")).strip()
    if not core.valid_user(username) or username not in core.samba_users():
        raise ValueError("用户不存在或属于保护账户")
    exact(b, "RETIRE " + username)
    if username in core.referenced_users():
        raise ValueError("该用户仍被共享配置直接引用，请先取消访问")
    backup = core.snapshot("web-user-retire-" + username)
    p = core.run(["/usr/bin/smbpasswd", "-x", username])
    if p.returncode:
        raise RuntimeError(p.stdout.strip())
    core.mark_samba_removed(username)
    if core.get_user(username):
        _, uid, group_deleted = core.delete_linux_user(username)
        return "user=%s uid=%s data=preserved backup=%s" % (username, uid, backup)
    return "user=%s backup=%s" % (username, backup)


def op_user_linux_delete(b):
    username = str(b.get("username", "")).strip()
    exact(b, "DELETE-LINUX " + username)
    backup, uid, group_deleted = core.delete_linux_user(username)
    extra = " group=%s" % group_deleted if group_deleted else ""
    return "user=%s uid=%s backup=%s%s" % (username, uid, backup, extra)


def op_user_samba_delete(b):
    username = str(b.get("username", "")).strip()
    if not core.valid_user(username) or username not in core.samba_users():
        raise ValueError("Samba 用户不存在或属于保护账户")
    exact(b, "DELETE-SAMBA " + username)
    if username in core.referenced_users():
        raise ValueError("该用户仍被共享配置直接引用，请先取消访问")
    account_before = core.samba_accounts().get(username, {})
    linux_user = core.get_user(username)
    uid_text = str(linux_user.pw_uid) if linux_user else "missing"
    backup = core.snapshot("web-samba-user-delete-" + username)
    p = core.run(["/usr/bin/smbpasswd", "-x", username])
    if p.returncode:
        raise RuntimeError(p.stdout.strip())
    if username in core.samba_users():
        raise RuntimeError("删除命令已执行，但验证时 Samba 账号仍存在")
    linux_after = core.get_user(username)
    preserved = (linux_user is None and linux_after is None) or (
        linux_user is not None and linux_after is not None and linux_user.pw_uid == linux_after.pw_uid
    )
    if not preserved:
        raise RuntimeError("安全校验失败：Linux 用户或 UID 状态出现异常，请根据快照检查")
    core.mark_samba_removed(username, account_before)
    if linux_after:
        _, uid, group_deleted = core.delete_linux_user(username)
        return "user=%s linux_uid=%s data=preserved inventory=tombstone backup=%s" % (username, uid, backup)
    return "user=%s linux_uid=%s data=preserved inventory=tombstone backup=%s" % (username, uid_text, backup)


def op_group_create(b):
    name = str(b.get("name", "")).strip()
    if not core.valid_group(name):
        raise ValueError("组名不合法或属于保护组")
    exact(b, "CREATE-GROUP " + name)
    if core.get_group(name):
        if not manageable_group(name):
            raise ValueError("该组已存在，但属于系统组或保护组，不能选作业务用户组")
        return "group=%s reused=true" % name
    backup = core.snapshot("web-group-create-" + name)
    p = core.run(["/usr/sbin/groupadd", name])
    if p.returncode:
        if manageable_group(name):
            return "group=%s reused=true" % name
        raise RuntimeError(p.stdout.strip())
    return "group=%s backup=%s" % (name, backup)


def name_list(body, key):
    raw = body.get(key, None)
    if raw is None or raw == "":
        return []
    if isinstance(raw, str):
        parts = re.split(r"[,，\s]+", raw.strip())
    elif isinstance(raw, list):
        parts = []
        for item in raw:
            if not isinstance(item, str):
                raise ValueError("名单格式无效")
            parts.extend(re.split(r"[,，\s]+", item.strip()))
    else:
        raise ValueError("名单格式无效")
    out = []
    seen = set()
    for part in parts:
        name = part.strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append(name)
    if len(out) > 64:
        raise ValueError("一次最多 64 个")
    return out


def op_group_member(b):
    group = str(b.get("group", "")).strip()
    add = bool(b.get("add"))
    if not core.get_group(group):
        raise ValueError("用户组不存在")
    names = name_list(b, "usernames")
    single = str(b.get("username", "")).strip()
    if single and not names:
        names = [single]
        exact(b, ("ADD " if add else "REMOVE ") + single + " " + group)
    elif names:
        exact(b, ("ADD-MEMBERS " if add else "REMOVE-MEMBERS ") + group)
    else:
        raise ValueError("请至少选择一个用户")
    missing = [name for name in names if not core.get_user(name)]
    if missing:
        raise ValueError("用户不存在：" + "、".join(missing))
    if not add:
        gid = core.get_group(group).gr_gid
        primary = [name for name in names if core.get_user(name).pw_gid == gid]
        if primary:
            raise ValueError("不能从用户的主组中移除：" + "、".join(primary))
    action = "add" if add else "remove"
    backup = core.snapshot("web-group-%s-%s" % (action, group))
    done = []
    for username in names:
        if add:
            proc = core.run(["/usr/sbin/usermod", "-aG", group, username])
        else:
            proc = core.run(["/usr/bin/gpasswd", "-d", username, group])
        if proc.returncode:
            msg = "%s：%s" % (username, proc.stdout.strip())
            if done:
                msg = "已完成 %s；失败于 %s" % ("、".join(done), msg)
            raise RuntimeError(msg)
        done.append(username)
    return "users=%s group=%s backup=%s" % (",".join(done), group, backup)


def op_group_primary(b):
    group = str(b.get("group", "")).strip()
    dest = str(b.get("new_primary_group", "")).strip()
    add = b.get("add")
    if isinstance(add, str):
        add = add.lower() in ("1", "true", "yes", "on")
    else:
        add = bool(add)
    names = name_list(b, "usernames")
    if not core.get_group(group):
        raise ValueError("用户组不存在")
    if not names:
        raise ValueError("请至少选择一个用户")
    if add:
        dest = group
        exact(b, "ADD-PRIMARY " + group)
        gid = core.get_group(group).gr_gid
        already = [name for name in names if core.get_user(name) and core.get_user(name).pw_gid == gid]
        if already:
            raise ValueError("已经是该组的主组成员：" + "、".join(already))
    else:
        if not dest:
            raise ValueError("请选择新主组")
        if dest == group:
            raise ValueError("新主组不能与当前组相同")
        if not core.valid_group(dest) or not core.get_group(dest):
            raise ValueError("新主组不存在或属于保护组")
        exact(b, "MOVE-PRIMARY " + group)
        gid = core.get_group(group).gr_gid
        not_here = [name for name in names if not core.get_user(name) or core.get_user(name).pw_gid != gid]
        if not_here:
            raise ValueError("不是该组的主组成员：" + "、".join(not_here))
    missing = [name for name in names if not core.get_user(name)]
    if missing:
        raise ValueError("用户不存在：" + "、".join(missing))
    backup = core.snapshot("web-group-primary-%s-%s" % ("add" if add else "move", group))
    done = []
    for username in names:
        try:
            core.apply_primary_group(username, dest, False)
        except Exception as exc:
            msg = "%s：%s" % (username, exc)
            if done:
                msg = "已完成 %s；失败于 %s" % ("、".join(done), msg)
            raise RuntimeError(msg)
        done.append(username)
    return "users=%s group=%s new_primary=%s backup=%s" % (",".join(done), group, dest, backup)


def op_user_supplementary(b):
    username = str(b.get("username", "")).strip()
    groups = name_list(b, "groups")
    if not core.valid_user(username) or not core.get_user(username):
        raise ValueError("Linux 用户不存在或属于保护账户")
    exact(b, "SET-GROUPS " + username)
    backup = core.snapshot("web-user-groups-" + username)
    done = core.apply_supplementary_groups(username, groups)
    return "user=%s changes=%s backup=%s" % (username, ",".join(done) or "none", backup)


def op_group_delete(b):
    name = str(b.get("name", "")).strip()
    if not core.valid_group(name) or not core.get_group(name):
        raise ValueError("用户组不存在或属于保护组")
    exact(b, "DELETE-GROUP " + name)
    g = core.get_group(name)
    primary = [u.pw_name for u in pwd.getpwall() if u.pw_gid == g.gr_gid]
    if g.gr_mem or primary:
        raise ValueError("该组仍有成员或被用作主组")
    if name in core.referenced_groups():
        raise ValueError("该组仍被 Samba 配置引用")
    backup = core.snapshot("web-group-delete-" + name)
    p = core.run(["/usr/sbin/groupdel", name])
    if p.returncode:
        raise RuntimeError(p.stdout.strip())
    return "group=%s backup=%s" % (name, backup)


def op_share_create(b):
    raw = str(b.get("path", "")).strip()
    group = str(b.get("group", "")).strip()
    share = str(b.get("share", "")).strip()
    path = core.safe_share_path(raw)
    if not core.valid_group(group) or not core.get_group(group):
        raise ValueError("用户组不存在或属于保护组")
    if share and (not core.SHARE_RE.fullmatch(share) or share.lower() in core.RESERVED_SHARES):
        raise ValueError("共享名不合法")
    exact(b, "CREATE-DIR " + path.name)
    if path.exists():
        raise ValueError("目录已经存在")
    if share and any(x["name"].lower() == share.lower() for x in core.parse_testparm_shares()):
        raise ValueError("共享名已存在")
    backup = core.snapshot("web-directory-create-" + path.name)
    created = False
    try:
        path.mkdir(mode=0o2770)
        created = True
        os.chown(str(path), 0, core.get_group(group).gr_gid)
        os.chmod(str(path), 0o2770)
        core.run(["/usr/bin/setfacl", "-m", "g:%s:rwx,m:rwx" % group, str(path)], check=True)
        core.run(["/usr/bin/setfacl", "-d", "-m", "g:%s:rwx,m:rwx" % group, str(path)], check=True)
        if share:
            core.ensure_managed_include()
            cp = core.managed_parser()
            cp.add_section(share)
            settings = {
                "path": str(path), "browseable": "yes", "read only": "no",
                "valid users": "@" + group, "write list": "@" + group,
                "force group": group, "create mask": "0660",
                "force create mode": "0660", "directory mask": "2770",
                "force directory mode": "2770", "inherit permissions": "yes",
            }
            for key, value in settings.items():
                cp.set(share, key, value)
            core.save_managed(cp)
        return "path=%s group=%s share=%s backup=%s" % (path, group, share or "-", backup)
    except Exception:
        if created:
            try:
                path.rmdir()
            except OSError:
                pass
        raise


def op_share_remove(b):
    name = str(b.get("name", "")).strip()
    exact(b, "REMOVE-SHARE " + name)
    cp = core.managed_parser()
    if not cp.has_section(name):
        raise ValueError("该共享不属于本工具管理，拒绝修改原有 smb.conf")
    path = cp.get(name, "path", fallback="")
    backup = core.snapshot("web-share-remove-" + name)
    cp.remove_section(name)
    core.save_managed(cp)
    return "share=%s path=%s backup=%s" % (name, path or "-", backup)


def op_share_delete_empty(b):
    name = str(b.get("name", "")).strip()
    exact(b, "DELETE-EMPTY-DIR " + name)
    return core.delete_empty_share_directory(name)


def op_acl(b):
    path = core.safe_share_path(str(b.get("path", "")).strip())
    if not path.exists() or not path.is_dir():
        raise ValueError("目录不存在")
    grant = bool(b.get("grant"))
    users = name_list(b, "users")
    groups = name_list(b, "groups")
    if users or groups:
        exact(b, ("GRANT-ACL-BATCH " if grant else "REVOKE-ACL-BATCH ") + path.name)
        for user in users:
            if not core.get_user(user):
                raise ValueError("用户不存在：" + user)
        for group in groups:
            if not core.get_group(group):
                raise ValueError("用户组不存在：" + group)
        tokens = ["u:" + user for user in users] + ["g:" + group for group in groups]
        return core.acl_change_many(path, tokens, grant)
    kind = str(b.get("kind", "group")).strip()
    name = str(b.get("name", "")).strip()
    if kind not in ("user", "group"):
        raise ValueError("主体类型无效")
    if kind == "user" and not core.get_user(name):
        raise ValueError("用户不存在")
    if kind == "group" and not core.get_group(name):
        raise ValueError("用户组不存在")
    exact(b, ("GRANT-ACL " if grant else "REVOKE-ACL ") + name)
    token = ("u" if kind == "user" else "g") + ":" + name
    return core.acl_change_many(path, [token], grant)


def parse_writable_flag(b, default=True):
    if "writable" not in b:
        return default
    raw = b.get("writable")
    if raw is True:
        return True
    if raw is False or raw is None:
        return False
    text = str(raw).strip().lower()
    if text in ("1", "true", "yes", "write", "rw", "读写"):
        return True
    if text in ("0", "false", "no", "read", "readonly", "只读"):
        return False
    return default


def op_share_access(b):
    name = str(b.get("name", "")).strip()
    grant = bool(b.get("grant"))
    shares = [item for item in core.parse_testparm_shares() if item["name"] == name]
    if len(shares) != 1:
        raise ValueError("共享不存在")
    unrestricted = not shares[0].get("valid_users")
    users = name_list(b, "users")
    groups = name_list(b, "groups")
    if users or groups:
        if grant and unrestricted:
            exact(b, "RESTRICT-SHARE " + name)
        elif grant:
            exact(b, "ALLOW-SHARE " + name)
        else:
            exact(b, "REVOKE-SHARE " + name)
        tokens = [core.access_token("user", user, require_exists=grant, allow_protected=True) for user in users]
        tokens.extend(core.access_token("group", group, require_exists=grant, allow_protected=True) for group in groups)
        return core.change_share_access_many(name, tokens, grant, allow_restrict=bool(grant and unrestricted), writable=parse_writable_flag(b, True) if grant else False)
    kind = str(b.get("kind", "group")).strip()
    subject = str(b.get("subject", "")).strip()
    if grant and unrestricted:
        exact(b, "RESTRICT-SHARE " + name)
    elif grant:
        exact(b, "ALLOW-SHARE " + name)
    else:
        exact(b, "REVOKE-SHARE " + name)
    return core.change_share_access(name, kind, subject, grant, allow_restrict=bool(grant and unrestricted), writable=parse_writable_flag(b, True) if grant else False)


def op_hosts_set(b):
    exact(b, "APPLY-HOSTS")
    allow = core.normalize_host_list(b.get("allow", []))
    deny = core.normalize_host_list(b.get("deny", []))
    return core.set_global_hosts(allow, deny)


def op_quarantine(b):
    path = core.safe_share_path(str(b.get("path", "")).strip())
    if not path.exists() or not path.is_dir() or path.is_symlink():
        raise ValueError("目录不存在、不是普通目录或是符号链接")
    exact(b, "QUARANTINE " + path.name)
    if str(path.resolve()) in core.referenced_paths():
        raise ValueError("目录仍被 Samba 共享引用，请先移除共享配置")
    backup = core.snapshot("web-directory-quarantine-" + path.name)
    qroot = core.SHARE_ROOT / ".quarantine"
    qroot.mkdir(mode=0o700, exist_ok=True)
    os.chmod(str(qroot), 0o700)
    target = qroot / ("%s-%s" % (core.stamp(), path.name))
    os.rename(str(path), str(target))
    return "source=%s target=%s backup=%s" % (path, target, backup)


def op_recycle_restore(b):
    rel = str(b.get("rel", "")).strip()
    exact(b, "RESTORE-RECYCLE")
    return core.restore_recycle_item(rel)


def op_recycle_delete(b):
    rel = str(b.get("rel", "")).strip()
    exact(b, "DELETE-RECYCLE")
    return core.delete_recycle_item(rel)


def op_recycle_retention(b):
    days = b.get("days")
    try:
        n = int(days)
    except (TypeError, ValueError):
        raise ValueError("保留天数不合法")
    exact(b, "RETENTION %s" % n)
    core.set_recycle_retention_days(n)
    return "days=%s" % n


def op_recycle_purge(b):
    mode = str(b.get("mode") or "policy").strip()
    if mode == "before":
        before = str(b.get("before") or "").strip()
        exact(b, "PURGE-BEFORE " + before)
        cutoff = core.parse_purge_before(before)
        count = core.recycle_expired_count(before_ts=cutoff.timestamp())
        if count > 2000:
            core.start_recycle_purge_job(before=before)
            return "started=background before=%s count=%s" % (before, count)
        result = core.purge_recycle(before_ts=cutoff.timestamp())
        return "deleted=%s errors=%s remaining=%s" % (result["deleted"], result["errors"], result["remaining_expired"])
    exact(b, "PURGE-RECYCLE")
    count = core.recycle_expired_count()
    if count > 2000:
        core.start_recycle_purge_job()
        return "started=background count=%s" % count
    result = core.purge_recycle()
    return "deleted=%s errors=%s remaining=%s" % (result["deleted"], result["errors"], result["remaining_expired"])


def op_smtp_save(b):
    # 原子保存 SMTP 发信配置（权限 600），不在日志中记录密码明文
    exact(b, "SAVE-SMTP")
    cfg = normalize_smtp_payload(b)
    SMTP_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".smtp-config.", dir=str(SMTP_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, SMTP_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return "host=%s port=%s security=%s user=%s" % (
        cfg["smtp_host"], cfg["smtp_port"], cfg["security"], cfg["smtp_user"] or "-",
    )


OPS = {
    "/api/user/create": ("user-create", op_user_create),
    "/api/user/password": ("password-reset", op_user_password),
    "/api/user/email": ("email-update", op_user_email),
    "/api/user/state": ("user-state", op_user_state),
    "/api/user/retire": ("user-retire", op_user_retire),
    "/api/user/samba-delete": ("samba-user-delete", op_user_samba_delete),
    "/api/user/linux-delete": ("linux-user-delete", op_user_linux_delete),
    "/api/user/primary-group": ("user-primary-group", op_user_primary_group),
    "/api/group/create": ("group-create", op_group_create),
    "/api/group/note": ("group-note", op_group_note),
    "/api/group/member": ("group-member", op_group_member),
    "/api/group/primary": ("group-primary", op_group_primary),
    "/api/user/groups": ("user-groups", op_user_supplementary),
    "/api/group/delete": ("group-delete", op_group_delete),
    "/api/share/create": ("share-create", op_share_create),
    "/api/share/remove": ("share-remove", op_share_remove),
    "/api/share/delete-empty": ("share-delete-empty", op_share_delete_empty),
    "/api/acl": ("acl-change", op_acl),
    "/api/share/access": ("share-access", op_share_access),
    "/api/directory/quarantine": ("directory-quarantine", op_quarantine),
    "/api/hosts/set": ("hosts-set", op_hosts_set),
    "/api/recycle/restore": ("recycle-restore", op_recycle_restore),
    "/api/recycle/delete": ("recycle-delete", op_recycle_delete),
    "/api/recycle/retention": ("recycle-retention", op_recycle_retention),
    "/api/recycle/purge": ("recycle-purge", op_recycle_purge),
    "/api/smtp/save": ("smtp-save", op_smtp_save),
}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SambaAdmin/1.0"

    def log_message(self, fmt, *args):
        print("%s %s" % (self.client_ip(), fmt % args), flush=True)

    def client_ip(self):
        peer = self.client_address[0]
        if peer == TRUSTED_PROXY:
            return self.headers.get("X-Forwarded-For", peer).split(",")[0].strip()
        return peer

    def security_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")

    def send_bytes(self, raw, ctype, status=200, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.security_headers()
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_json(self, data, status=200, cookie=None):
        self.send_bytes(json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status, cookie)

    def cookie_token(self):
        try:
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            return c.get(COOKIE_NAME).value if c.get(COOKIE_NAME) else ""
        except Exception:
            return ""

    def session(self):
        return get_session(self.cookie_token())

    def require_session(self, csrf=False, allow_must_change=False):
        s = self.session()
        if not s:
            self.send_json({"success": False, "message": "登录已失效，请重新登录。"}, 401)
            return None
        if csrf:
            origin = self.headers.get("Origin", "")
            if origin and origin != PUBLIC_ORIGIN:
                self.send_json({"success": False, "message": "请求来源校验失败。"}, 403)
                return None
            if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
                self.send_json({"success": False, "message": "CSRF 校验失败，请刷新页面。"}, 403)
                return None
        if not allow_must_change and load_auth().get("must_change", False):
            self.send_json({"success": False, "message": "首次登录必须先修改管理员密码。"}, 403)
            return None
        return s

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            raise ValueError("请求内容大小无效")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        try:
            parsed_url = urllib.parse.urlparse(self.path)
            path = parsed_url.path.rstrip("/") or "/"
            if path == "/":
                return self.send_bytes(HTML_PAGE.encode("utf-8"), "text/html; charset=utf-8")
            if path == "/healthz":
                return self.send_json({"ok": True, "service": "samba-admin-web"})
            if path == "/favicon.ico":
                return self.send_bytes(b"", "image/x-icon", 204)
            if path == "/api/session":
                s = self.session()
                if not s:
                    return self.send_json({"authenticated": False})
                return self.send_json({"authenticated": True, "username": s["username"], "csrf": s["csrf"], "must_change": bool(load_auth().get("must_change"))})
            s = self.require_session()
            if not s:
                return
            if path == "/api/admin/profile":
                cfg = load_auth()
                email = str(cfg.get("email", "")).strip()
                return self.send_json({"email": email, "masked_email": mask_email(email)})
            if path == "/api/smtp":
                scfg = load_smtp_config()
                acfg = load_auth()
                return self.send_json({
                    "configured": scfg["configured"],
                    "smtp_host": scfg["smtp_host"],
                    "smtp_port": scfg["smtp_port"],
                    "security": scfg["security"],
                    "smtp_user": scfg["smtp_user"],
                    "has_password": scfg["has_password"],
                    "from_email": scfg["from_email"],
                    "sender_name": scfg["sender_name"],
                    "admin_email": str(acfg.get("email", "")).strip(),
                    "file_path": str(SMTP_FILE),
                })
            if path == "/api/overview":
                _, _, smb_state = core.smb_service_status()
                return self.send_json({"users": len(users_data()), "groups": len(groups_data()), "shares": len(shares_data()),
                                       "smb": smb_state,
                                       "storage": core.storage_overview(),
                                       "note": "管理后台仅监听 127.0.0.1:8889。所有写操作均在执行前创建快照，并写入 /var/log/samba-admin-manager.log。"})
            if path == "/api/users":
                return self.send_json({"users": users_data()})
            if path == "/api/groups":
                return self.send_json({"groups": groups_data()})
            if path == "/api/share-sizes":
                return self.send_json(share_sizes_data())
            if path == "/api/shares":
                return self.send_json({"shares": shares_data()})
            if path == "/api/file-audit":
                qs = urllib.parse.parse_qs(parsed_url.query)
                return self.send_json(file_audit_query(
                    q=(qs.get("q") or [""])[0],
                    op=(qs.get("op") or [""])[0],
                    page=(qs.get("page") or ["1"])[0],
                    include_temp=(qs.get("include_temp") or ["0"])[0] == "1",
                ))
            if path == "/api/access":
                qs = urllib.parse.parse_qs(parsed_url.query)
                return self.send_json(access_query(
                    q=(qs.get("q") or [""])[0],
                    op=(qs.get("op") or [""])[0],
                    page=(qs.get("page") or ["1"])[0],
                ))
            if path == "/api/hosts":
                allow, deny = core.read_global_hosts()
                return self.send_json({"allow": allow, "deny": deny})
            if path == "/api/audit":
                qs = urllib.parse.parse_qs(parsed_url.query)
                return self.send_json(audit_query(
                    q=(qs.get("q") or [""])[0],
                    user=(qs.get("user") or [""])[0],
                    result=(qs.get("result") or [""])[0],
                    action=(qs.get("action") or [""])[0],
                    page=(qs.get("page") or ["1"])[0],
                ))
            if path == "/api/recycle":
                qs = urllib.parse.parse_qs(parsed_url.query)
                return self.send_json(core.recycle_query(
                    q=(qs.get("q") or [""])[0],
                    user=(qs.get("user") or [""])[0],
                    page=(qs.get("page") or ["1"])[0],
                ))
            if path == "/api/system":
                checks = []
                def add(name, ok, detail=""):
                    checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})
                add("root 权限", os.geteuid() == 0, os.geteuid())
                add("Samba 配置", core.SMB_CONF.exists(), core.SMB_CONF)
                add("共享根目录", core.SHARE_ROOT.is_dir(), core.SHARE_ROOT)
                ok_sr, sr_msg = core.validate_non_root_dir(str(core.SHARE_ROOT), "共享根目录")
                add("共享根目录规范", ok_sr, sr_msg)
                tp = core.run(["/usr/bin/testparm", "-s", "--suppress-prompt"])
                add("testparm", tp.returncode == 0, "配置正常" if tp.returncode == 0 else tp.stdout[-500:])
                smb_ok, smb_detail, _ = core.smb_service_status()
                add("Samba 服务", smb_ok, smb_detail)
                add("管理认证文件", AUTH_FILE.exists() and stat.S_IMODE(AUTH_FILE.stat().st_mode) == 0o600, AUTH_FILE)
                scfg = load_smtp_config()
                smtp_detail = ("%s:%s (%s)" % (scfg["smtp_host"], scfg["smtp_port"], scfg["security"])) if scfg["configured"] else "尚未配置（可在左侧「邮件设置」配置并测试）"
                add("SMTP 邮件配置", scfg["configured"], smtp_detail)
                return self.send_json({"checks": checks})
            return self.send_json({"success": False, "message": "接口不存在。"}, 404)
        except Exception:
            traceback.print_exc()
            return self.send_json({"success": False, "message": "服务器内部错误。"}, 500)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path.rstrip("/")
        try:
            body = self.read_json()
            if path == "/api/login":
                ip = self.client_ip()
                username = str(body.get("username", "")).strip()
                if not rate_allowed(ip):
                    core.audit("web-login", "FAIL", "actor=%s ip=%s reason=rate-limited" % (username or "-", ip))
                    return self.send_json({"success": False, "message": "登录失败次数过多，请 15 分钟后再试。"}, 429)
                cfg = load_auth()
                password = str(body.get("password", ""))
                if not hmac.compare_digest(username, str(cfg["username"])) or not verify_password(password, cfg):
                    core.audit("web-login", "FAIL", "actor=%s ip=%s reason=invalid-credentials" % (username or "-", ip))
                    time.sleep(0.35)
                    return self.send_json({"success": False, "message": "管理员账号或密码错误。"}, 401)
                clear_rate(ip)
                token, s = create_session(username)
                cookie = "%s=%s; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=%d" % (COOKIE_NAME, token, SESSION_ABSOLUTE)
                web_audit("login", s, ip, detail="success")
                return self.send_json({"success": True, "username": username, "csrf": s["csrf"], "must_change": bool(cfg.get("must_change"))}, cookie=cookie)
            if path == "/api/admin/reset/send":
                ip = self.client_ip()
                username = str(body.get("username", "")).strip()
                cfg = load_auth()
                email = str(cfg.get("email", "")).strip()
                if not bucket_allowed(("admin-reset-ip", ip), 6, 3600) or not bucket_allowed(("admin-reset-user", username), 3, 3600):
                    return self.send_json({"success": False, "message": "验证码发送过于频繁，请稍后再试。"}, 429)
                if not hmac.compare_digest(username, str(cfg["username"])) or not valid_email(email):
                    time.sleep(0.35)
                    return self.send_json({"success": True, "message": "若账号已绑定有效邮箱，验证码将发送到该邮箱。"})
                code = "%06d" % secrets.randbelow(1000000)
                ok, detail = send_admin_email(
                    email,
                    "【Samba 管理中心】管理员密码重置验证码",
                    "您正在重置 Samba 管理后台账号（%s）的密码。\n\n验证码：【 %s 】\n\n验证码 5 分钟内有效，最多尝试 5 次。如非本人操作，请忽略本邮件。" % (username, code),
                )
                if not ok:
                    return self.send_json({"success": False, "message": detail}, 502)
                with STATE_LOCK:
                    ADMIN_RESET_CODES[username] = {"code": code, "expires": time.time() + 300, "attempts": 0}
                return self.send_json({"success": True, "message": "验证码已发送至 %s，5 分钟内有效。" % mask_email(email)})
            if path == "/api/admin/reset/confirm":
                ip = self.client_ip()
                cfg = load_auth()
                username = str(body.get("username", "")).strip()
                code = str(body.get("code", "")).strip()
                new = str(body.get("new_password", ""))
                if not hmac.compare_digest(username, str(cfg["username"])):
                    return self.send_json({"success": False, "message": "账号或验证码不正确。"}, 400)
                if new != str(body.get("new_password2", "")):
                    return self.send_json({"success": False, "message": "两次输入的新密码不一致。"}, 400)
                with STATE_LOCK:
                    record = ADMIN_RESET_CODES.get(username)
                    if not record or time.time() > record["expires"] or record["attempts"] >= 5:
                        ADMIN_RESET_CODES.pop(username, None)
                        record = None
                    elif not hmac.compare_digest(str(record["code"]), code):
                        record["attempts"] += 1
                        return self.send_json({"success": False, "message": "验证码不正确。"}, 400)
                if not record:
                    return self.send_json({"success": False, "message": "验证码不存在、已过期或尝试次数过多。"}, 400)
                save_auth_password(username, new, must_change=False)
                with STATE_LOCK:
                    ADMIN_RESET_CODES.pop(username, None)
                invalidate_sessions()
                core.audit("web-admin-password-reset", "OK", "actor=%s ip=%s" % (username, ip))
                return self.send_json({"success": True, "message": "管理员密码已重置，请使用新密码登录。"})
            s = self.require_session(csrf=True, allow_must_change=path in ("/api/admin/password", "/api/logout"))
            if not s:
                return
            if path == "/api/logout":
                with STATE_LOCK:
                    SESSIONS.pop(self.cookie_token(), None)
                cookie = "%s=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0" % COOKIE_NAME
                web_audit("logout", s, self.client_ip())
                return self.send_json({"success": True}, cookie=cookie)
            if path == "/api/admin/password":
                cfg = load_auth()
                old = str(body.get("old_password", ""))
                new = str(body.get("new_password", ""))
                if not verify_password(old, cfg):
                    return self.send_json({"success": False, "message": "当前管理员密码错误。"}, 400)
                if new != str(body.get("new_password2", "")):
                    return self.send_json({"success": False, "message": "两次输入的新密码不一致。"}, 400)
                save_auth_password(cfg["username"], new, must_change=False)
                web_audit("admin-password", s, self.client_ip(), detail="changed")
                invalidate_sessions()
                cookie = "%s=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0" % COOKIE_NAME
                return self.send_json({"success": True}, cookie=cookie)
            if path == "/api/admin/email":
                cfg = load_auth()
                email = str(body.get("email", "")).strip().lower()
                current = str(body.get("current_password", ""))
                if not verify_password(current, cfg):
                    return self.send_json({"success": False, "message": "当前管理员密码错误。"}, 400)
                if not valid_email(email):
                    return self.send_json({"success": False, "message": "邮箱格式不正确。"}, 400)
                if not bucket_allowed(("admin-bind-email", s["username"]), 5, 3600):
                    return self.send_json({"success": False, "message": "邮箱绑定尝试过于频繁，请稍后再试。"}, 429)
                ok, detail = send_admin_email(
                    email,
                    "【Samba 管理中心】管理员邮箱绑定通知",
                    "Samba 管理后台账号（%s）已申请绑定此邮箱。\n\n如果是您本人操作，无需回复；此邮箱将用于管理员密码重置。\n如非本人操作，请立即联系服务器管理员。" % s["username"],
                )
                if not ok:
                    return self.send_json({"success": False, "message": detail}, 502)
                save_auth_email(email)
                web_audit("admin-email", s, self.client_ip(), detail="email=%s" % mask_email(email))
                return self.send_json({"success": True, "message": "管理员邮箱已绑定，并已发送验证通知。"})
            if path == "/api/smtp/test":
                if not bucket_allowed(("smtp-test", s["username"]), 12, 600):
                    return self.send_json({"success": False, "message": "测试发信操作过于频繁，请稍后再试。"}, 429)
                to_email = str(body.get("to_email", "")).strip()
                if not valid_email(to_email):
                    return self.send_json({"success": False, "message": "请填写合法的测试收件邮箱地址。"}, 400)
                test_cfg = normalize_smtp_payload(body)
                sec_label = {"ssl": "SSL/TLS", "starttls": "STARTTLS", "none": "不加密"}.get(test_cfg["security"], test_cfg["security"])
                mail_body = (
                    "这是一封来自 Samba 服务管理中心的 SMTP 连通性测试邮件。\n\n"
                    "发送时间：%s\n"
                    "发信服务器：%s:%s（%s）\n"
                    "操作管理员：%s\n\n"
                    "收到此邮件说明当前 SMTP 配置可用，员工自助密码找回与管理中心通知功能均可正常发信。"
                    % (core.now(), test_cfg["smtp_host"], test_cfg["smtp_port"], sec_label, s["username"])
                )
                ok, _, diag, elapsed_ms = deliver_smtp_message(
                    test_cfg,
                    to_email,
                    "【Samba 管理中心】SMTP 邮件服务测试",
                    mail_body,
                )
                web_audit(
                    "smtp-test",
                    s,
                    self.client_ip(),
                    "OK" if ok else "FAIL",
                    detail="host=%s:%s security=%s to=%s elapsed_ms=%s"
                    % (test_cfg["smtp_host"], test_cfg["smtp_port"], test_cfg["security"], mask_email(to_email), elapsed_ms),
                )
                if not ok:
                    return self.send_json({"success": False, "message": diag, "elapsed_ms": elapsed_ms}, 502)
                return self.send_json({"success": True, "message": diag, "elapsed_ms": elapsed_ms})
            if path == "/api/directory/inspect":
                target = core.safe_share_path(str(body.get("path", "")).strip())
                if not target.exists():
                    raise ValueError("路径不存在")
                st = target.stat()
                acl_text = core.run(["/usr/bin/getfacl", "-p", str(target)]).stdout
                output = "path=%s\nmode=%04o owner=%s:%s\n%s" % (
                    target, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, acl_text,
                )
                acl_users, acl_groups = core.acl_named_subjects(acl_text)
                described = core.acl_rows(acl_text)
                return self.send_json({
                    "success": True, "output": output, "users": acl_users, "groups": acl_groups,
                    "path": str(target), "mode": "%04o" % stat.S_IMODE(st.st_mode),
                    "owner": described["owner"], "group": described["group"], "entries": described["entries"],
                })
            if path not in OPS:
                return self.send_json({"success": False, "message": "接口不存在。"}, 404)
            action, fn = OPS[path]
            try:
                with OperationLock():
                    detail = fn(body)
                web_audit(action, s, self.client_ip(), detail=detail)
                return self.send_json({"success": True, "message": ("该用户组已存在，可直接选择使用。" if action == "group-create" and "reused=true" in str(detail) else "操作成功。")})
            except Exception as e:
                web_audit(action, s, self.client_ip(), "FAIL", str(e))
                raise
        except (ValueError, json.JSONDecodeError) as e:
            return self.send_json({"success": False, "message": str(e)}, 400)
        except Exception as e:
            traceback.print_exc()
            message = str(e).strip() or "操作失败"
            return self.send_json({"success": False, "message": message[:500]}, 500)


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("samba_admin_web.py must run as root")
    load_auth()
    print("Samba admin web listening on %s:%s" % (LISTEN_HOST, LISTEN_PORT), flush=True)
    ThreadingServer((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()
