#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Samba standalone self-service portal (tdbsam backend)."""

import html
import io
import zipfile
import base64
import http.server
import json
import os
import re
import secrets
import shlex
import smtplib
import socketserver
import subprocess
import threading
import time
import traceback
import urllib.parse
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr

BASE_DIR = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
USERS_PATH = os.path.join(BASE_DIR, "config", "users.json")
SMTP_PATH = os.path.join(BASE_DIR, "config", "smtp_config.json")
LISTEN_HOST = os.environ.get("PORTAL_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("PORTAL_LISTEN_PORT", "8888"))
SMB_HOST = os.environ.get("PORTAL_SMB_HOST", "127.0.0.1")
TRUSTED_PROXY = os.environ.get("PORTAL_TRUSTED_PROXY", "127.0.0.1")

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
FORBIDDEN_USERS = {"root", "admin", "nobody", "daemon", "bin", "sys", "ftp", "sshd"}
RESET_CODES = {}
RATE_BUCKETS = {}
STATE_LOCK = threading.Lock()
AUDIT_LOCK = threading.Lock()
AUDIT_LOG = "/var/log/samba-admin-manager.log"

HTML_PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Samba 账号自助服务中心</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Microsoft YaHei",sans-serif;background:#f0f4f8;color:#334155;display:flex;justify-content:center;align-items:center;min-height:100vh}.card{background:#fff;width:100%;max-width:480px;border-radius:12px;box-shadow:0 10px 25px rgba(0,0,0,.08);overflow:hidden;margin:16px}.header{background:#0f172a;color:#fff;padding:22px 24px;text-align:center}.header h2{font-size:19px}.header p{font-size:12px;color:#94a3b8;margin-top:6px}.tabs{display:flex;border-bottom:1px solid #e2e8f0;background:#f8fafc}.tab{flex:1;text-align:center;padding:14px 4px;cursor:pointer;font-size:13px;color:#64748b;border-bottom:2px solid transparent}.tab.active{color:#0284c7;border-bottom-color:#0284c7;background:#fff;font-weight:600}.content{padding:24px}.panel{display:none}.panel.active{display:block}.form-group{margin-bottom:16px}.form-group label{display:block;font-size:13px;font-weight:500;margin-bottom:6px;color:#475569}.input-row{display:flex;gap:8px}input{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:6px;font-size:14px;outline:none}input:focus{border-color:#0284c7;box-shadow:0 0 0 3px rgba(2,132,199,.12)}button{width:100%;padding:11px 16px;background:#0284c7;color:#fff;border:0;border-radius:6px;font-size:14px;font-weight:600;cursor:pointer}button:hover{background:#0369a1}button:disabled{background:#94a3b8;cursor:not-allowed}.btn-code{width:auto;white-space:nowrap;padding:10px 14px;background:#334155}.btn-green{background:#16a34a;margin-top:8px}.msg{margin-bottom:16px;padding:10px 12px;border-radius:6px;font-size:13px;display:none;line-height:1.5;word-break:break-all}.msg.error{display:block;background:#fef2f2;color:#dc2626;border:1px solid #fecaca}.msg.success{display:block;background:#f0fdf4;color:#16a34a;border:1px solid #bbf7d0}.share-list{margin:12px 0;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;display:none}.share-item{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:10px 14px;border-bottom:1px solid #f1f5f9;font-size:13px;background:#f8fafc}.share-item:last-child{border-bottom:0}.badge{background:#e0f2fe;color:#0369a1;padding:2px 8px;border-radius:4px;font-weight:600;font-size:12px;white-space:nowrap}.tips{font-size:12px;color:#64748b;margin-top:16px;line-height:1.6;background:#f8fafc;padding:10px 12px;border-radius:6px}
.guest-help{margin-top:16px;font-size:12px;line-height:1.7;color:#475569}.guest-help summary{cursor:pointer;font-weight:600;color:#0369a1}.guest-help p{margin-top:8px}.guest-help a{color:#0369a1}.portal-footer{text-align:right;color:#7b8796;font-size:10px;padding:0 20px 14px;line-height:1.5}
</style>
</head>
<body><div class="card">
<div class="header"><h2>共享文件服务器 · 账号自助中心</h2><p>密码自助修改 · 邮箱验证码找回 · 共享网盘一键映射</p></div>
<div class="tabs"><div class="tab active" data-tab="change">🔑 修改密码</div><div class="tab" data-tab="reset">📧 忘记密码</div><div class="tab" data-tab="map">💻 映射共享盘</div></div>
<div class="content"><div id="msg" class="msg"></div>
<div id="panel-change" class="panel active">
<div class="form-group"><label>用户名</label><input id="c_user" autocomplete="username" placeholder="例如: zhangsan"></div>
<div class="form-group"><label>当前密码</label><input type="password" id="c_old" autocomplete="current-password"></div>
<div class="form-group"><label>设置新密码（至少 8 位）</label><input type="password" id="c_new1" autocomplete="new-password"></div>
<div class="form-group"><label>确认新密码</label><input type="password" id="c_new2" autocomplete="new-password"></div>
<button id="btnChange">立即修改密码</button></div>
<div id="panel-reset" class="panel">
<div class="form-group"><label>用户名</label><div class="input-row"><input id="r_user" autocomplete="username"><button id="btnSend" class="btn-code">获取验证码</button></div></div>
<div class="form-group"><label>验证码</label><input id="r_code" maxlength="6" inputmode="numeric"></div>
<div class="form-group"><label>设置新密码（至少 8 位）</label><input type="password" id="r_new1" autocomplete="new-password"></div>
<div class="form-group"><label>确认新密码</label><input type="password" id="r_new2" autocomplete="new-password"></div>
<button id="btnReset">验证并重置密码</button></div>
<div id="panel-map" class="panel">
<div class="form-group"><label>输入用户名，查询可访问的共享盘</label><div class="input-row"><input id="m_user"><button id="btnQuery" class="btn-code">查询</button></div></div>
<div id="shares" class="share-list"></div><button id="btnDownload" class="btn-green">📥 下载一键映射工具 (.bat)</button>
<div class="tips"><b>重要：</b>请直接双击下载的批处理文件，<b>不要右键选择“以管理员身份运行”</b>；如果窗口标题含“管理员:”，请关闭后重新直接双击。随后在 Windows 原生密码提示中输入共享盘密码。工具不会断开任何现有磁盘或网盘；首选盘符被占用时会自动选择空闲盘符。窗口会保留执行结果，日志位于 <code>%TEMP%</code>。</div></div>
<div class="tips" id="commonTips">💡 密码修改后立即生效。若 Windows 仍保存旧凭据，请到“映射共享盘”下载工具重新运行。</div>
<details class="guest-help"><summary>访客访问帮助</summary>
<p>访客共享如果已启用访客访问，可不使用 Samba 账号连接；其他共享可能要求账号。请以实际服务器配置和 Windows 策略为准。</p>
<p>在资源管理器输入 \\服务器地址\共享名称；如果没有 Samba 账号且电脑拒绝访客登录，请联系 IT 管理员。普通账号映射无需开启访客登录。</p>
<p>允许不安全访客登录会影响本电脑访问所有 SMB 服务器；访客连接无法使用 SMB 签名或加密，存在伪装和数据泄露风险。若公司要求签名或加密，不应关闭这些保护。</p>
<p><a href="/api/download_guest_tool">下载访客访问检查与恢复工具（仅管理员）</a></p>
<p>Windows 10/11：解压后右键“管理员运行.cmd”，选择以管理员身份运行。工具先检查设置，提供启用或恢复；修改前需确认，并保存原状态。它不会更改签名或加密设置。Windows 7 不支持本工具；若 PowerShell 脚本被策略阻止，请联系 IT，不要绕过公司策略。</p>
</details>
</div><footer class="portal-footer">版本 v1.0.3 · 作者：张仲儒同学</footer></div>
<script>
const $=id=>document.getElementById(id);
function msg(t,e){let b=$("msg");b.className="msg "+(e?"error":"success");b.textContent=t}
function clearMsg(){let b=$("msg");b.className="msg";b.textContent=""}
document.querySelectorAll(".tab").forEach(el=>el.onclick=()=>{clearMsg();document.querySelectorAll(".tab").forEach(x=>x.classList.toggle("active",x===el));document.querySelectorAll(".panel").forEach(x=>x.classList.remove("active"));$("panel-"+el.dataset.tab).classList.add("active");$("commonTips").style.display=el.dataset.tab==="map"?"none":"block"});
async function post(url,data){let r=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});let t=await r.text();try{return JSON.parse(t)}catch(e){throw Error("后端返回异常（HTTP "+r.status+"）")}}
function values(prefix){return {username:$(prefix+"_user").value.trim(),new_password:$(prefix+"_new1")?$(prefix+"_new1").value:""}}
$("btnChange").onclick=async()=>{clearMsg();let u=$("c_user").value.trim(),o=$("c_old").value,n=$("c_new1").value,n2=$("c_new2").value;if(!u||!o||!n)return msg("请填写完整所有字段！",true);if(n.length<8)return msg("新密码长度不能少于 8 位！",true);if(n!==n2)return msg("两次输入的新密码不一致！",true);let b=$("btnChange");b.disabled=true;try{let r=await post("/api/change_password",{username:u,old_password:o,new_password:n});msg(r.message,!r.success);if(r.success){$("c_old").value="";$("c_new1").value="";$("c_new2").value=""}}catch(e){msg("请求失败："+e.message,true)}finally{b.disabled=false}};
$("btnSend").onclick=async()=>{clearMsg();let u=$("r_user").value.trim();if(!u)return msg("请先输入用户名！",true);let b=$("btnSend");b.disabled=true;try{let r=await post("/api/send_code",{username:u});msg(r.message,!r.success);if(r.success){let s=60,b=$("btnSend");b.textContent=s+"s 后重发";let i=setInterval(()=>{s--;b.textContent=s+"s 后重发";if(s<=0){clearInterval(i);b.disabled=false;b.textContent="获取验证码"}},1000);return}}catch(e){msg("发送失败："+e.message,true)}b.disabled=false};
$("btnReset").onclick=async()=>{clearMsg();let u=$("r_user").value.trim(),c=$("r_code").value.trim(),n=$("r_new1").value,n2=$("r_new2").value;if(!u||!c||!n)return msg("请填写完整用户名、验证码和新密码！",true);if(n.length<8)return msg("新密码长度不能少于 8 位！",true);if(n!==n2)return msg("两次输入的新密码不一致！",true);let b=$("btnReset");b.disabled=true;try{let r=await post("/api/reset_password",{username:u,code:c,new_password:n});msg(r.message,!r.success);if(r.success){$("r_code").value="";$("r_new1").value="";$("r_new2").value=""}}catch(e){msg("请求失败："+e.message,true)}finally{b.disabled=false}};
async function query(){clearMsg();let u=$("m_user").value.trim();if(!u){msg("请先输入用户名！",true);return false}let r=await post("/api/user_shares",{username:u});if(!r.success){msg(r.message,true);return false}let box=$("shares");box.textContent="";r.shares.forEach(s=>{let row=document.createElement("div");row.className="share-item";let a=document.createElement("span");a.textContent="📁 \\\\"+r.server_ip+"\\"+s.name+"（"+s.desc+"）";let b=document.createElement("span");b.className="badge";b.textContent="首选 "+s.drive+":";row.append(a,b);box.append(row)});box.style.display="block";msg("已找到 "+r.shares.length+" 个可挂载共享盘。",false);return true}
$("btnQuery").onclick=()=>query().catch(e=>msg("查询失败："+e.message,true));
$("m_user").onkeydown=e=>{if(e.key==="Enter")$("btnQuery").click()};
$("btnDownload").onclick=async()=>{try{if(await query())location.href="/api/download_bat?username="+encodeURIComponent($("m_user").value.trim())}catch(e){msg("下载失败："+e.message,true)}};
</script></body></html>"""


GUEST_TOOL_SCRIPT = base64.b64decode("IyBXaW5kb3dzIFNNQiDorr/lrqLorr/pl67nrqHnkIblkZjlt6XlhbfjgILlj6rkv67mlLkgRW5hYmxlSW5zZWN1cmVHdWVzdExvZ29uc+OAggokRXJyb3JBY3Rpb25QcmVmZXJlbmNlID0gJ1N0b3AnCnRyeSB7CiAgJHByaW5jaXBhbCA9IE5ldy1PYmplY3QgU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NQcmluY2lwYWwoW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzSWRlbnRpdHldOjpHZXRDdXJyZW50KCkpCiAgaWYgKC1ub3QgJHByaW5jaXBhbC5Jc0luUm9sZShbU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NCdWlsdEluUm9sZV06OkFkbWluaXN0cmF0b3IpKSB7IHRocm93ICfor7flj7PplK7nrqHnkIblkZjlt6XlhbfvvIzpgInmi6nku6XnrqHnkIblkZjouqvku73ov5DooYzjgIInIH0KICBpZiAoLW5vdCAoR2V0LUNvbW1hbmQgR2V0LVNtYkNsaWVudENvbmZpZ3VyYXRpb24gLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUpIC1vciAtbm90IChHZXQtQ29tbWFuZCBTZXQtU21iQ2xpZW50Q29uZmlndXJhdGlvbiAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSkpIHsgdGhyb3cgJ+atpCBXaW5kb3dzIOS4jeaUr+aMgeaJgOmcgOeahCBTTUIgUG93ZXJTaGVsbCDlkb3ku6TvvIzor7fogZTns7vnrqHnkIblkZjvvJvmnKrmm7TmlLnku7vkvZXorr7nva7jgIInIH0KICAkY29uZmlnID0gR2V0LVNtYkNsaWVudENvbmZpZ3VyYXRpb24KICBpZiAoJG51bGwgLWVxICRjb25maWcuRW5hYmxlSW5zZWN1cmVHdWVzdExvZ29ucyAtb3IgJG51bGwgLWVxICRjb25maWcuUmVxdWlyZVNlY3VyaXR5U2lnbmF0dXJlKSB7IHRocm93ICfml6Dms5Xor7vlj5borr/lrqLnmbvlvZXlkoznrb7lkI3orr7nva7vvJvmnKrmm7TmlLnku7vkvZXorr7nva7jgIInIH0KICAkcmVnUGF0aCA9ICdIS0xNOlxTT0ZUV0FSRVxQb2xpY2llc1xNaWNyb3NvZnRcV2luZG93c1xMYW5tYW5Xb3Jrc3RhdGlvbicKICAkcG9saWN5ID0gR2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAkcmVnUGF0aCAtTmFtZSBBbGxvd0luc2VjdXJlR3Vlc3RBdXRoIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlCiAgJHN0YXRlUGF0aCA9IEpvaW4tUGF0aCAkZW52OlByb2dyYW1EYXRhICdTYW1iYS1HdWVzdC1BY2Nlc3MtT3JpZ2luYWwuanNvbicKICBXcml0ZS1Ib3N0ICcnCiAgV3JpdGUtSG9zdCAnU2FtYmEg6K6/5a6i6K6/6Zeu566h55CG5ZGY5bel5YW377yI5LuFIFdpbmRvd3MgMTAvMTHvvIknCiAgV3JpdGUtSG9zdCAoJ+WFgeiuuOS4jeWuieWFqOiuv+WuoueZu+W9le+8micgKyAkY29uZmlnLkVuYWJsZUluc2VjdXJlR3Vlc3RMb2dvbnMpCiAgV3JpdGUtSG9zdCAoJ+imgeaxgiBTTUIg562+5ZCN77yaJyArICRjb25maWcuUmVxdWlyZVNlY3VyaXR5U2lnbmF0dXJlKQogIGlmICgkbnVsbCAtbmUgJHBvbGljeSAtYW5kICRudWxsIC1uZSAkcG9saWN5LkFsbG93SW5zZWN1cmVHdWVzdEF1dGgpIHsKICAgIFdyaXRlLUhvc3QgKCfmo4DmtYvliLDnu4TnrZbnlaUgQWxsb3dJbnNlY3VyZUd1ZXN0QXV0aD0nICsgJHBvbGljeS5BbGxvd0luc2VjdXJlR3Vlc3RBdXRoICsgJ+OAguivt+eUsSBJVCDmo4Dmn6XnrZbnlaXvvJvmnKzlt6XlhbfkuI3kv67mlLnjgIInKQogICAgdGhyb3cgJ+WtmOWcqOe7hOetlueVpe+8jOacquabtOaUueS7u+S9leiuvue9ruOAgicKICB9CiAgV3JpdGUtSG9zdCAn6K+05piO77ya5q2k6K6+572u5b2x5ZON5pys55S16ISR5a+55omA5pyJIFNNQiDmnI3liqHlmajnmoTorr/lrqLnmbvlvZXvvIzkuI3lsYDpmZDkuo4g5p+Q5Liq5YWx5Lqr44CCJwogIFdyaXRlLUhvc3QgJ+iuv+Wuouiuv+mXrue8uuWwkei6q+S7vemqjOivge+8jOS4jeiDveS9v+eUqCBTTUIg562+5ZCN5oiW5Yqg5a+G77yM5a2Y5Zyo5Lyq6KOF5pyN5Yqh5Zmo5ZKM5pWw5o2u5rOE6Zyy6aOO6Zmp44CCJwogIGlmICgkY29uZmlnLlJlcXVpcmVTZWN1cml0eVNpZ25hdHVyZSkgeyBXcml0ZS1Ib3N0ICflvZPliY3opoHmsYIgU01CIOetvuWQje+8muWNs+S9v+WFgeiuuOiuv+WuouS5n+WPr+iDveaXoOazleS9v+eUqOOAguacrOW3peWFt+S4jeS8muWFs+mXreetvuWQjeOAgicgfQogIGlmICgkY29uZmlnLlBTT2JqZWN0LlByb3BlcnRpZXMuTmFtZSAtY29udGFpbnMgJ1JlcXVpcmVFbmNyeXB0aW9uJyAtYW5kICRjb25maWcuUmVxdWlyZUVuY3J5cHRpb24pIHsgV3JpdGUtSG9zdCAn5b2T5YmN6KaB5rGCIFNNQiDliqDlr4bvvJrorr/lrqLnmbvlvZXlj6/og73kuI3lj6/nlKjjgILmnKzlt6XlhbfkuI3kvJrlhbPpl63liqDlr4bjgIInIH0KICBXcml0ZS1Ib3N0ICcxLiDlhYHorrjkuI3lronlhajorr/lrqLnmbvlvZXvvIjorrDlvZXljp/orr7nva7vvIknCiAgV3JpdGUtSG9zdCAnMi4g5oGi5aSN5pys5bel5YW36K6w5b2V55qE5Y6f6K6+572uJwogIFdyaXRlLUhvc3QgJzMuIOmAgOWHuicKICAkY2hvaWNlID0gUmVhZC1Ib3N0ICfor7fpgInmi6kgMeOAgTIg5oiWIDMnCiAgaWYgKCRjaG9pY2UgLWVxICcxJykgewogICAgaWYgKCRjb25maWcuRW5hYmxlSW5zZWN1cmVHdWVzdExvZ29ucykgeyBXcml0ZS1Ib3N0ICflvZPliY3lt7Lnu4/lhYHorrjorr/lrqLnmbvlvZXvvJvmnKrkv67mlLnvvIzkuZ/mnKropobnm5bljoblj7LorrDlvZXjgIInOyByZXR1cm4gfQogICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHN0YXRlUGF0aCkgeyB0aHJvdyAn5a2Y5Zyo5bCa5pyq5oGi5aSN55qE5Y6f6K6+572u6K6w5b2V77yb6K+35YWI5omn6KGM5oGi5aSN5oiW55SxIElUIOajgOafpeOAgicgfQogICAgV3JpdGUtSG9zdCAn5bCG5oqK5pys55S16ISR55qE5YWB6K645LiN5a6J5YWo6K6/5a6i55m75b2V5LuOIEZhbHNlIOaUueS4uiBUcnVl77yb5LiN5Lya5L+u5pS5562+5ZCN5oiW5Yqg5a+G44CCJwogICAgaWYgKChSZWFkLUhvc3QgJ+i+k+WFpSBZRVMg56Gu6K6k5L+u5pS5JykgLWNuZSAnWUVTJykgeyBXcml0ZS1Ib3N0ICflt7Llj5bmtojvvIzmnKrmm7TmlLnjgIInOyByZXR1cm4gfQogICAgJHN0YXRlID0gQHsgVmVyc2lvbiA9IDE7IE9yaWdpbmFsID0gW2Jvb2xdJGNvbmZpZy5FbmFibGVJbnNlY3VyZUd1ZXN0TG9nb25zOyBDb21wdXRlciA9ICRlbnY6Q09NUFVURVJOQU1FIH0KICAgICRzdHJlYW0gPSBbU3lzdGVtLklPLkZpbGVdOjpPcGVuKCRzdGF0ZVBhdGgsIFtTeXN0ZW0uSU8uRmlsZU1vZGVdOjpDcmVhdGVOZXcsIFtTeXN0ZW0uSU8uRmlsZUFjY2Vzc106OldyaXRlLCBbU3lzdGVtLklPLkZpbGVTaGFyZV06Ok5vbmUpCiAgICAkd3JpdGVyID0gTmV3LU9iamVjdCBTeXN0ZW0uSU8uU3RyZWFtV3JpdGVyKCRzdHJlYW0sIFtTeXN0ZW0uVGV4dC5FbmNvZGluZ106OlVURjgpCiAgICB0cnkgeyAkd3JpdGVyLldyaXRlKCgkc3RhdGUgfCBDb252ZXJ0VG8tSnNvbikpOyAkd3JpdGVyLkZsdXNoKCkgfSBmaW5hbGx5IHsgJHdyaXRlci5EaXNwb3NlKCkgfQogICAgU2V0LVNtYkNsaWVudENvbmZpZ3VyYXRpb24gLUVuYWJsZUluc2VjdXJlR3Vlc3RMb2dvbnMgJHRydWUgLUNvbmZpcm06JGZhbHNlCiAgICAkYWZ0ZXIgPSBHZXQtU21iQ2xpZW50Q29uZmlndXJhdGlvbgogICAgaWYgKC1ub3QgJGFmdGVyLkVuYWJsZUluc2VjdXJlR3Vlc3RMb2dvbnMpIHsgdGhyb3cgJ+WRveS7pOaJp+ihjOWQjuiuvue9ruS7jeacqueUn+aViO+8m+ivt+ajgOafpee7hOe7h+etlueVpeOAguWOn+iuvue9ruiusOW9leW3suS/neeVme+8jOWPr+mAieaBouWkjeOAgicgfQogICAgV3JpdGUtSG9zdCAoJ+W3suWQr+eUqOOAguWOn+iuvue9ruiusOW9le+8micgKyAkc3RhdGVQYXRoKQogICAgV3JpdGUtSG9zdCAn5aaC6ZyA5oGi5aSN77yM6K+35YaN5qyh5Lul566h55CG5ZGY6Lqr5Lu96L+Q6KGM5pys5bel5YW35bm26YCJ5oupIDLjgIInCiAgfSBlbHNlaWYgKCRjaG9pY2UgLWVxICcyJykgewogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHN0YXRlUGF0aCkpIHsgdGhyb3cgJ+acquaJvuWIsOacrOW3peWFt+S/neWtmOeahOWOn+iuvue9ruiusOW9le+8m+S4uumBv+WFjeeMnOa1i++8jOS4jeWBmuS/ruaUueOAgicgfQogICAgJHN0YXRlID0gR2V0LUNvbnRlbnQgLUxpdGVyYWxQYXRoICRzdGF0ZVBhdGggLVJhdyB8IENvbnZlcnRGcm9tLUpzb24KICAgIGlmICgkc3RhdGUuVmVyc2lvbiAtbmUgMSAtb3IgJHN0YXRlLkNvbXB1dGVyIC1uZSAkZW52OkNPTVBVVEVSTkFNRSAtb3IgJHN0YXRlLk9yaWdpbmFsIC1pc25vdCBbYm9vbF0pIHsgdGhyb3cgJ+WOn+iuvue9ruiusOW9leaXoOaViOaIluS4jeWxnuS6juacrOacuu+8jOacquS/ruaUue+8m+ivt+iBlOezu+euoeeQhuWRmOOAgicgfQogICAgV3JpdGUtSG9zdCAoJ+WwhuaBouWkjeS4uuacrOW3peWFt+iusOW9leeahOWOn+WAvO+8micgKyAkc3RhdGUuT3JpZ2luYWwgKyAn77yb5b2T5YmN5YC877yaJyArICRjb25maWcuRW5hYmxlSW5zZWN1cmVHdWVzdExvZ29ucykKICAgIGlmICgoUmVhZC1Ib3N0ICfovpPlhaUgWUVTIOehruiupOaBouWkjScpIC1jbmUgJ1lFUycpIHsgV3JpdGUtSG9zdCAn5bey5Y+W5raI77yM5pyq5pu05pS544CCJzsgcmV0dXJuIH0KICAgIFNldC1TbWJDbGllbnRDb25maWd1cmF0aW9uIC1FbmFibGVJbnNlY3VyZUd1ZXN0TG9nb25zICRzdGF0ZS5PcmlnaW5hbCAtQ29uZmlybTokZmFsc2UKICAgICRhZnRlciA9IEdldC1TbWJDbGllbnRDb25maWd1cmF0aW9uCiAgICBpZiAoJGFmdGVyLkVuYWJsZUluc2VjdXJlR3Vlc3RMb2dvbnMgLW5lICRzdGF0ZS5PcmlnaW5hbCkgeyB0aHJvdyAn5oGi5aSN5ZCO6K6+572u5pyq55Sf5pWI77yb6K6w5b2V5LuN5L+d55WZ77yM6K+35qOA5p+l57uE57uH562W55Wl44CCJyB9CiAgICBSZW1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJHN0YXRlUGF0aAogICAgV3JpdGUtSG9zdCAn5bey5oGi5aSN5Y6f6K6+572u44CCJwogIH0gZWxzZWlmICgkY2hvaWNlIC1lcSAnMycpIHsgV3JpdGUtSG9zdCAn5bey6YCA5Ye677yM5pyq5pu05pS544CCJyB9CiAgZWxzZSB7IFdyaXRlLUhvc3QgJ+mAieaLqeaXoOaViO+8jOacquabtOaUueOAgicgfQp9IGNhdGNoIHsKICBXcml0ZS1Ib3N0ICgn5pyq5a6M5oiQ77yaJyArICRfLkV4Y2VwdGlvbi5NZXNzYWdlKSAtRm9yZWdyb3VuZENvbG9yIFJlZAp9IGZpbmFsbHkgewogIFdyaXRlLUhvc3QgJycKICBSZWFkLUhvc3QgJ+aMieWbnui9pumAgOWHuicKfQo=")
GUEST_TOOL_README = """访客访问管理员工具（Windows 10/11）

解压后，右键“管理员运行.cmd”，选择“以管理员身份运行”。
工具先显示访客与签名设置，询问选择和确认；仅修改允许不安全访客登录。
状态文件位于本机 ProgramData；再次运行选择 2，按原记录恢复。
该设置影响本电脑对所有 SMB 服务器的访客访问。访客访问无法使用 SMB 签名或加密。
不会关闭签名或加密；如果公司策略阻止执行或覆盖设置，请联系 IT，不要绕过策略。
Windows 7 不支持该工具。
"""

def make_guest_tool_zip():
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as z:
        cmd = '@echo off\r\nchcp 65001 >nul\r\npowershell.exe -NoProfile -File "%~dp0guest-access.ps1"\r\nif errorlevel 1 pause\r\n'
        z.writestr("管理员运行.cmd", cmd.encode("ascii"))
        z.writestr("guest-access.ps1", b"\xef\xbb\xbf" + GUEST_TOOL_SCRIPT)
        z.writestr("使用说明.txt", GUEST_TOOL_README.encode("utf-8-sig"))
    return output.getvalue()


def run_cmd(args, input_text=None, timeout=15):
    return subprocess.run(
        args,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            value = json.load(f)
            return value if isinstance(value, dict) else default
    except Exception:
        return default


def audit_event(action, result, username, ip, detail=""):
    """Append a redacted self-service event to the central administrator audit log."""
    safe_user = re.sub(r"[^A-Za-z0-9._-]", "_", str(username or "-"))[:64]
    safe_ip = str(ip or "-").replace("\n", " ").replace("\r", " ")[:80]
    safe_detail = str(detail or "").replace("\n", " ").replace("\r", " ")[:300]
    line = "%s uid=%s action=%s result=%s detail=actor=selfservice ip=%s user=%s %s\n" % (
        time.strftime("%Y-%m-%d %H:%M:%S"), os.geteuid(), action, result, safe_ip, safe_user, safe_detail
    )
    try:
        with AUDIT_LOCK:
            with open(AUDIT_LOG, "a", encoding="utf-8") as f:
                f.write(line)
            os.chmod(AUDIT_LOG, 0o600)
    except OSError as exc:
        print("audit error:", type(exc).__name__, flush=True)


def valid_username(username):
    return bool(USERNAME_RE.fullmatch(username or ""))


def samba_users():
    p = run_cmd(["/usr/bin/pdbedit", "-L"])
    users = {}
    for line in p.stdout.splitlines():
        parts = line.split(":", 2)
        if parts and valid_username(parts[0]):
            users[parts[0].lower()] = {
                "username": parts[0],
                "full_name": parts[2].strip() if len(parts) > 2 else parts[0],
            }
    return users


def user_info(username):
    record = samba_users().get(username.lower())
    if not record:
        return None
    cfg = load_json(USERS_PATH, {}).get("users", {})
    extra = cfg.get(record["username"], {}) if isinstance(cfg, dict) else {}
    if isinstance(extra, dict):
        record["email"] = str(extra.get("email", "")).strip()
        if extra.get("full_name"):
            record["full_name"] = str(extra["full_name"]).strip()
    else:
        record["email"] = ""
    return record


def unix_groups(username):
    p = run_cmd(["/usr/bin/id", "-nG", username])
    return set(p.stdout.strip().split()) if p.returncode == 0 else set()


def token_allows(token, username, groups):
    token = token.strip().strip('"').strip("'")
    if not token:
        return False
    if token.startswith("@") or token.startswith("+"):
        return token[1:] in groups
    if "\\" in token:
        token = token.rsplit("\\", 1)[-1]
    return token.lower() == username.lower()


def parse_shares(username):
    p = run_cmd(["/usr/bin/testparm", "-s"])
    if p.returncode != 0:
        raise RuntimeError("无法读取 Samba 配置")
    sections = {}
    current = None
    for raw in p.stdout.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections[current] = {}
        elif current and "=" in line:
            key, value = line.split("=", 1)
            sections[current][key.strip().lower()] = value.strip()
    groups = unix_groups(username)
    result = []
    public = []
    excluded = {"global", "printers", "print$"}
    for name, cfg in sections.items():
        if name.lower() in excluded:
            continue
        guest = cfg.get("guest ok", "No").lower() in {"yes", "true", "1"}
        valid = cfg.get("valid users", "").strip()
        allowed = guest or not valid
        if valid:
            try:
                tokens = shlex.split(valid)
            except ValueError:
                tokens = valid.split()
            allowed = any(token_allows(t, username, groups) for t in tokens)
        if not allowed:
            continue
        item = {
            "name": name,
            "desc": "公共共享盘" if guest else (name + " 共享盘"),
            "public": guest,
        }
        (public if guest else result).append(item)
    drive_pool = iter(["Z", "Y", "X", "W", "V", "U", "T", "S", "R", "Q", "N", "M"])
    for item in result:
        item["drive"] = next(drive_pool, "L")
    public_drives = iter(["P", "O", "L", "K"])
    for item in public:
        item["drive"] = next(public_drives, "J")
    return result + public


def password_ok(value):
    return isinstance(value, str) and len(value) >= 8 and len(value) <= 128 and "\n" not in value and "\r" not in value and "\x00" not in value


def change_password(username, old_password, new_password):
    payload = old_password + "\n" + new_password + "\n" + new_password + "\n"
    p = run_cmd(["/usr/bin/smbpasswd", "-r", "127.0.0.1", "-U", username], payload, 20)
    output = p.stdout.lower()
    return p.returncode == 0 and ("password changed" in output or "success" in output)


def reset_password(username, new_password):
    payload = new_password + "\n" + new_password + "\n"
    p = run_cmd(["/usr/bin/smbpasswd", "-s", username], payload, 20)
    return p.returncode == 0


def mask_email(address):
    if "@" not in address:
        return "***"
    local, domain = address.split("@", 1)
    shown = local[:2] if len(local) > 2 else local[:1]
    return shown + "***@" + domain


def send_email(to_address, subject, body):
    cfg = load_json(SMTP_PATH, {})
    host = str(cfg.get("smtp_host", "")).strip()
    port = int(cfg.get("smtp_port", 465))
    username = str(cfg.get("smtp_user", "")).strip()
    password = str(cfg.get("smtp_pass", ""))
    from_email = str(cfg.get("from_email", "")).strip() or username
    sender = str(cfg.get("sender_name", "共享存储账号中心")).strip() or "共享存储账号中心"
    security = str(cfg.get("security", "")).strip().lower()
    if security not in ("ssl", "starttls", "none"):
        security = "ssl" if bool(cfg.get("use_ssl", True)) else "starttls"
    # 检测未修改的示例占位配置
    if (
        not host
        or not from_email
        or (host == "smtp.example.com" and password == "REPLACE_WITH_APP_PASSWORD")
        or password == "REPLACE_WITH_APP_PASSWORD"
        or (username and not password)
    ):
        return False, "管理员尚未配置 SMTP 发信参数。"
    message = MIMEText(body, "plain", "utf-8")
    message["From"] = formataddr((str(Header(sender, "utf-8")), from_email))
    message["To"] = to_address
    message["Subject"] = Header(subject, "utf-8")
    smtp = None
    try:
        smtp = smtplib.SMTP_SSL(host, port, timeout=12) if security == "ssl" else smtplib.SMTP(host, port, timeout=12)
        smtp.ehlo()
        if security == "starttls":
            smtp.starttls()
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        smtp.sendmail(from_email, [to_address], message.as_string())
        smtp.quit()
        return True, "OK"
    except Exception as exc:
        if smtp is not None:
            try:
                smtp.close()
            except Exception:
                pass
        print("SMTP error:", type(exc).__name__, flush=True)
        return False, "邮件发送失败，请联系管理员检查发信服务。"


def rate_allowed(key, limit, window):
    now = time.time()
    with STATE_LOCK:
        times = [x for x in RATE_BUCKETS.get(key, []) if now - x < window]
        if len(times) >= limit:
            RATE_BUCKETS[key] = times
            return False
        times.append(now)
        RATE_BUCKETS[key] = times
        return True


def batch_escape(value):
    """Escape percent expansion and strip line breaks for a generated CMD file."""
    return str(value).replace("%", "%%").replace("\r", "").replace("\n", "")


def make_bat(username, full_name, shares):
    """Build a non-destructive Windows 7/10/11 mapper using native NET USE.

    No existing drive or SMB connection is deleted. Authentication uses NET
    USE's interactive '*' password prompt, and every share is assigned to the
    first free drive letter from a safe high-letter candidate list.
    """
    server = batch_escape(SMB_HOST)
    safe_user = batch_escape(username)
    log_name = "samba-map-" + safe_user + ".log"
    fallback = ["W", "V", "U", "S", "R", "Q", "N", "M", "L", "K", "J", "I", "H", "G"]
    lines = [
        "@echo off",
        "setlocal EnableExtensions DisableDelayedExpansion",
        "chcp 936 >nul",
        "title Samba共享盘无损映射工具",
        "echo [重要提示] 请直接双击运行本文件，不要使用“以管理员身份运行”。",
        "echo 如果窗口标题含“管理员:”，请关闭窗口后重新直接双击。",
        "echo.",
        'set "SERVER=' + server + '"',
        'set "USER_NAME=' + safe_user + '"',
        'set "LOG=%TEMP%\\' + log_name + '"',
        'set "FAILURES=0"',
        'set "FINAL_RC=0"',
        '>"%LOG%" echo Samba non-destructive mapping log',
        '>>"%LOG%" echo User: %USER_NAME%',
        '>>"%LOG%" echo Server: %SERVER%',
        "echo ==========================================================",
        "echo Samba共享盘无损映射工具",
        "echo 用户：%USER_NAME%",
        "echo ==========================================================",
        "echo 本工具不会删除或断开任何现有本地磁盘、网盘或服务器连接。",
        "echo 如果首选盘符已占用，将自动选择其他空闲高位盘符。",
        "echo.",
        "echo 请输入账号 %USER_NAME% 的共享盘密码。",
        "echo 密码输入时不会显示字符，这是正常现象。",
        "echo.",
        'net use "\\\\%SERVER%\\IPC$" * /user:%USER_NAME% /persistent:no',
        'set "AUTH_RC=%ERRORLEVEL%"',
        'if not "%AUTH_RC%"=="0" goto AUTH_FAILED',
        '>>"%LOG%" echo [OK] authentication',
        "echo.",
    ]

    preferred_extras = {
        "P": ["O"],
    }
    for index, item in enumerate(shares, 1):
        preferred = batch_escape(item["drive"])
        share = batch_escape(item["name"])
        candidates = [preferred] + preferred_extras.get(preferred, []) + fallback
        unique = []
        for drive in candidates:
            if drive not in unique:
                unique.append(drive)
        fail_label = "MAP_FAILED_" + str(index)
        no_drive_label = "NO_FREE_DRIVE_" + str(index)
        done_label = "MAP_DONE_" + str(index)
        rc_name = "MAP_RC_" + str(index)
        lines.extend([
            "call :PICK_DRIVE " + " ".join(unique),
            "if errorlevel 1 goto " + no_drive_label,
            "echo 正在将 " + share + " 映射到 %PICKED_DRIVE%:",
            'net use %PICKED_DRIVE%: "\\\\%SERVER%\\' + share + '" /persistent:yes',
            'set "' + rc_name + '=%ERRORLEVEL%"',
            'if not "%' + rc_name + '%"=="0" goto ' + fail_label,
            "echo [成功] " + share + " -^> %PICKED_DRIVE%:",
            '>>"%LOG%" echo [OK] ' + share + " -^> %PICKED_DRIVE%:",
            "goto " + done_label,
            ":" + no_drive_label,
            "set /a FAILURES+=1 >nul",
            "echo [失败] " + share + "：没有可用的候选盘符。",
            '>>"%LOG%" echo [FAIL] ' + share + ": no free drive letter",
            "goto " + done_label,
            ":" + fail_label,
            "set /a FAILURES+=1 >nul",
            "echo [失败] " + share + " 无法映射到 %PICKED_DRIVE%:",
            '>>"%LOG%" echo [FAIL] ' + share + ' -^> %PICKED_DRIVE%: error=%' + rc_name + "%",
            ":" + done_label,
            "echo.",
        ])

    lines.extend([
        'if not "%FAILURES%"=="0" goto PARTIAL_FAILED',
        "echo 全部共享盘映射成功。",
        "echo 原有本地磁盘和网络驱动器均未断开。",
        '>>"%LOG%" echo RESULT: SUCCESS',
        'start "" explorer.exe shell:MyComputerFolder',
        "goto FINISH",
        ":AUTH_FAILED",
        'set "FINAL_RC=2"',
        '>>"%LOG%" echo RESULT: AUTHENTICATION_OR_CONNECTION_FAILED error=%AUTH_RC%',
        "echo.",
        "echo [失败] 密码验证或服务器连接失败。",
        "echo 当前已有的磁盘和网盘没有被修改。",
        "echo 若显示系统错误 1219，说明 Windows 已使用其他账号连接该服务器。",
        "goto FINISH",
        ":PARTIAL_FAILED",
        'set "FINAL_RC=3"',
        '>>"%LOG%" echo RESULT: PARTIAL_FAILURE count=%FAILURES%',
        "echo [失败] 部分共享盘未能映射，请查看上方 Windows 错误码。",
        "echo 当前已有的磁盘和网盘没有被断开。",
        ":FINISH",
        "echo.",
        "echo 故障日志：%LOG%",
        "echo 如仅用于测试，可在“此电脑”中右键断开本次新增加的盘符。",
        "echo 按任意键关闭此窗口。",
        "pause >nul",
        "exit /b %FINAL_RC%",
        "",
        ":PICK_DRIVE",
        'set "PICKED_DRIVE="',
        ":PICK_DRIVE_LOOP",
        'if "%~1"=="" exit /b 1',
        "net use %~1: >nul 2>&1",
        "if not errorlevel 1 (",
        "    shift",
        "    goto PICK_DRIVE_LOOP",
        ")",
        "if exist %~1:\\ (",
        "    shift",
        "    goto PICK_DRIVE_LOOP",
        ")",
        'set "PICKED_DRIVE=%~1"',
        "exit /b 0",
    ])
    return "\r\n".join(lines) + "\r\n"


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SambaSelfService/1.0"

    def log_message(self, fmt, *args):
        print("%s %s" % (self.client_ip(), fmt % args), flush=True)

    def client_ip(self):
        peer = self.client_address[0]
        if peer == TRUSTED_PROXY:
            return self.headers.get("X-Forwarded-For", peer).split(",")[0].strip()
        return peer

    def headers_common(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")

    def send_bytes(self, raw, content_type, status=200, disposition=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.headers_common()
        if disposition:
            self.send_header("Content-Disposition", disposition)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_json(self, value, status=200):
        self.send_bytes(json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status)

    def do_GET(self):
        try:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in {"/", "/index.html"}:
                return self.send_bytes(HTML_PAGE.encode("utf-8"), "text/html; charset=utf-8")
            if parsed.path == "/healthz":
                return self.send_json({"ok": True, "service": "samba-selfservice"})
            if parsed.path == "/api/download_guest_tool":
                return self.send_bytes(make_guest_tool_zip(), "application/zip", disposition='attachment; filename="guest-access-admin.zip"')
            if parsed.path == "/api/download_bat":
                username = urllib.parse.parse_qs(parsed.query).get("username", [""])[0].strip().lower()
                if not valid_username(username):
                    return self.send_json({"success": False, "message": "用户名格式不正确。"}, 400)
                info = user_info(username)
                if not info:
                    return self.send_json({"success": False, "message": "找不到该用户。"}, 404)
                shares = parse_shares(username)
                if not shares:
                    return self.send_json({"success": False, "message": "该账号当前没有可挂载共享目录。"}, 404)
                raw = make_bat(username, info.get("full_name") or username, shares).encode("gb18030")
                audit_event("portal-bat-download", "OK", username, self.client_ip(), "shares=%d" % len(shares))
                quoted = urllib.parse.quote("一键映射共享盘_" + username + "_无损兼容版.bat")
                disp = "attachment; filename=map_" + username + "_safe_native.bat; filename*=UTF-8''" + quoted
                return self.send_bytes(raw, "application/octet-stream", disposition=disp)
            return self.send_json({"success": False, "message": "接口不存在。"}, 404)
        except Exception:
            traceback.print_exc()
            return self.send_json({"success": False, "message": "服务器内部错误。"}, 500)

    def do_POST(self):
        try:
            if not rate_allowed(("all", self.client_ip()), 60, 60):
                return self.send_json({"success": False, "message": "请求过于频繁，请稍后再试。"}, 429)
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 16384:
                return self.send_json({"success": False, "message": "请求内容无效。"}, 400)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            path = urllib.parse.urlparse(self.path).path.rstrip("/")
            username = str(body.get("username", "")).strip().lower()
            if not valid_username(username):
                return self.send_json({"success": False, "message": "用户名格式不正确。"}, 400)
            info = user_info(username)
            if not info:
                return self.send_json({"success": False, "message": "找不到该用户，请核对登录账号。"})
            if path == "/api/user_shares":
                shares = parse_shares(username)
                if not shares:
                    audit_event("portal-share-query", "FAIL", username, self.client_ip(), "reason=no-accessible-shares")
                    return self.send_json({"success": False, "message": "该账号当前没有可挂载共享目录。"})
                audit_event("portal-share-query", "OK", username, self.client_ip(), "shares=%d" % len(shares))
                return self.send_json({"success": True, "server_ip": SMB_HOST, "full_name": info.get("full_name") or username, "shares": shares})
            if username in FORBIDDEN_USERS:
                return self.send_json({"success": False, "message": "系统或管理员账户禁止自助改密。"})
            if path == "/api/change_password":
                if not rate_allowed(("change", self.client_ip(), username), 8, 600):
                    audit_event("portal-login", "FAIL", username, self.client_ip(), "reason=rate-limited")
                    return self.send_json({"success": False, "message": "尝试次数过多，请 10 分钟后再试。"}, 429)
                old_password = str(body.get("old_password", ""))
                new_password = str(body.get("new_password", ""))
                if not password_ok(new_password):
                    audit_event("portal-password-change", "FAIL", username, self.client_ip(), "reason=password-policy")
                    return self.send_json({"success": False, "message": "新密码须为 8–128 位，且不能包含换行。"})
                if not change_password(username, old_password, new_password):
                    audit_event("portal-login", "FAIL", username, self.client_ip(), "reason=invalid-old-password-or-policy")
                    return self.send_json({"success": False, "message": "旧密码错误，或新密码不符合 Samba 策略。"})
                audit_event("portal-login", "OK", username, self.client_ip(), "method=old-password")
                audit_event("portal-password-change", "OK", username, self.client_ip(), "method=old-password")
                return self.send_json({"success": True, "message": "✅ 密码修改成功，新密码已立即生效。"})
            if path == "/api/send_code":
                if not info.get("email") or "@" not in info["email"]:
                    audit_event("portal-reset-code", "FAIL", username, self.client_ip(), "reason=email-not-bound")
                    return self.send_json({"success": False, "message": "该账号尚未绑定邮箱，请联系管理员。"})
                if not rate_allowed(("mail-user", username), 3, 3600) or not rate_allowed(("mail-ip", self.client_ip()), 10, 3600):
                    audit_event("portal-reset-code", "FAIL", username, self.client_ip(), "reason=rate-limited")
                    return self.send_json({"success": False, "message": "验证码发送过于频繁，请稍后再试。"}, 429)
                code = "%06d" % secrets.randbelow(1000000)
                body_text = "您好，%s：\n\n您正在重置 Samba 共享账号（%s）的密码。\n验证码：【 %s 】\n\n验证码 5 分钟内有效。如非本人操作，请忽略本邮件。" % (info.get("full_name") or username, username, code)
                ok, detail = send_email(info["email"], "【共享存储】账号密码重置验证码", body_text)
                if not ok:
                    audit_event("portal-reset-code", "FAIL", username, self.client_ip(), "reason=mail-send-failed")
                    return self.send_json({"success": False, "message": detail})
                with STATE_LOCK:
                    RESET_CODES[username] = {"code": code, "expires": time.time() + 300, "attempts": 0}
                audit_event("portal-reset-code", "OK", username, self.client_ip(), "destination=%s" % mask_email(info["email"]))
                return self.send_json({"success": True, "message": "📧 验证码已发送至 " + mask_email(info["email"]) + "，5 分钟内有效。"})
            if path == "/api/reset_password":
                code = str(body.get("code", "")).strip()
                new_password = str(body.get("new_password", ""))
                if not password_ok(new_password):
                    audit_event("portal-password-reset", "FAIL", username, self.client_ip(), "reason=password-policy")
                    return self.send_json({"success": False, "message": "新密码须为 8–128 位，且不能包含换行。"})
                with STATE_LOCK:
                    record = RESET_CODES.get(username)
                    if not record or time.time() > record["expires"]:
                        RESET_CODES.pop(username, None)
                        record = None
                    elif record["attempts"] >= 5:
                        RESET_CODES.pop(username, None)
                        record = None
                    elif not secrets.compare_digest(record["code"], code):
                        record["attempts"] += 1
                        audit_event("portal-password-reset", "FAIL", username, self.client_ip(), "reason=invalid-code")
                        return self.send_json({"success": False, "message": "验证码不正确。"})
                if not record:
                    audit_event("portal-password-reset", "FAIL", username, self.client_ip(), "reason=missing-expired-or-locked-code")
                    return self.send_json({"success": False, "message": "验证码不存在、已过期或尝试次数过多。"})
                if not reset_password(username, new_password):
                    audit_event("portal-password-reset", "FAIL", username, self.client_ip(), "reason=smbpasswd-failed")
                    return self.send_json({"success": False, "message": "密码重置失败，请联系管理员。"})
                with STATE_LOCK:
                    RESET_CODES.pop(username, None)
                audit_event("portal-password-reset", "OK", username, self.client_ip(), "method=email-code")
                return self.send_json({"success": True, "message": "✅ 密码重置成功，现在可以使用新密码访问共享目录。"})
            return self.send_json({"success": False, "message": "接口不存在。"}, 404)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return self.send_json({"success": False, "message": "请求格式错误。"}, 400)
        except subprocess.TimeoutExpired:
            return self.send_json({"success": False, "message": "Samba 操作超时，请稍后再试。"}, 504)
        except Exception:
            traceback.print_exc()
            return self.send_json({"success": False, "message": "服务器内部错误。"}, 500)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    print("Samba self-service portal listening on %s:%s" % (LISTEN_HOST, LISTEN_PORT), flush=True)
    Server((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()
