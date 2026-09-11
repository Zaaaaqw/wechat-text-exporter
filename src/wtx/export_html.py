"""Single-file offline HTML archive export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Mapping, TextIO

from .export_common import EXPORT_FIELDS, publish_text_export, record_mapping
from .pipeline import NormalizedIndex, PipelineCancelled


HTML_FIELDS = EXPORT_FIELDS
PAGE_SIZE = 500

_HEAD = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>微信文字聊天记录</title>
<style>
:root{color-scheme:light dark;font:16px/1.5 system-ui,sans-serif}
*{box-sizing:border-box}body{margin:0;background:#f5f6f7;color:#202124}
header,footer{padding:1rem 1.5rem;background:#176b4d;color:#fff}h1{margin:0;font-size:1.4rem}
main{display:grid;grid-template-columns:minmax(14rem,22rem) 1fr;gap:1rem;max-width:90rem;margin:auto;padding:1rem}
.panel,article{background:#fff;border:1px solid #d7dcda;border-radius:.5rem;padding:1rem}
.controls{display:grid;grid-template-columns:2fr 1fr 1fr;gap:.75rem;margin-bottom:1rem}
label{display:block;font-weight:650;margin-bottom:.25rem}input,select,button{font:inherit;width:100%;padding:.55rem;border:1px solid #78817d;border-radius:.3rem;background:#fff;color:#202124}
button{width:auto;min-width:7rem;cursor:pointer}button:disabled{cursor:not-allowed;opacity:.55}
#message-list{list-style:none;padding:0;margin:0}#message-list li{border-top:1px solid #e2e5e4;padding:.8rem 0;white-space:pre-wrap;overflow-wrap:anywhere}
.message-header{display:flex;gap:.6rem;flex-wrap:wrap;color:#515a56;font-size:.9rem}.sender{font-weight:700;color:#176b4d}.content{margin:.35rem 0}.identifiers{color:#69716d;font-size:.78rem}
.pagination{display:flex;align-items:center;justify-content:center;gap:.75rem;margin-top:1rem}.pagination output{min-width:9rem;text-align:center}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
noscript section{max-width:60rem;margin:1rem auto;padding:1rem;background:#fff;border:1px solid #d7dcda}
@media(max-width:760px){main{grid-template-columns:1fr}.controls{grid-template-columns:1fr}}
@media(prefers-color-scheme:dark){body{background:#161a18;color:#e8ecea}.panel,article,noscript section{background:#202622;border-color:#46504b}input,select,button{background:#202622;color:#e8ecea}.sender{color:#6bd0a8}}
</style>
</head>
<body>
<header><h1>微信文字聊天记录</h1></header>
<main>
<nav class="panel" aria-label="会话筛选">
<label for="conversation-filter">会话</label>
<select id="conversation-filter"><option value="">全部会话</option></select>
</nav>
<section aria-labelledby="archive-heading">
<h2 id="archive-heading" class="sr-only">聊天记录筛选与结果</h2>
<div class="panel controls" role="search">
<div><label for="keyword-filter">关键词</label><input id="keyword-filter" type="search" autocomplete="off" placeholder="搜索正文、会话或发送者"></div>
<div><label for="date-from">开始日期</label><input id="date-from" type="date"></div>
<div><label for="date-to">结束日期</label><input id="date-to" type="date"></div>
</div>
<article id="message-view" aria-labelledby="messages-heading">
<h2 id="messages-heading">消息</h2>
<p id="result-status" role="status" aria-live="polite"></p>
<ol id="message-list" tabindex="0" aria-label="消息列表"></ol>
<nav class="pagination" aria-label="消息分页">
<button id="previous-page" type="button" aria-label="上一页">上一页</button>
<output id="page-status" aria-live="polite"></output>
<button id="next-page" type="button" aria-label="下一页">下一页</button>
</nav>
</article>
</section>
</main>
<script id="archive-data" type="application/json">"""

_SCRIPT = f"""</script>
<script>
"use strict";
const PAGE_SIZE={PAGE_SIZE};
const archive=JSON.parse(document.getElementById("archive-data").textContent);
const records=archive.messages;
const conversation=document.getElementById("conversation-filter");
const keyword=document.getElementById("keyword-filter");
const dateFrom=document.getElementById("date-from");
const dateTo=document.getElementById("date-to");
const messageList=document.getElementById("message-list");
const resultStatus=document.getElementById("result-status");
const pageStatus=document.getElementById("page-status");
const previousPage=document.getElementById("previous-page");
const nextPage=document.getElementById("next-page");
let filtered=records;
let page=0;

function appendText(parent,tag,className,value){{
  const node=document.createElement(tag);
  if(className) node.className=className;
  node.textContent=value;
  parent.appendChild(node);
  return node;
}}

function caseFold(value){{
  return String(value).normalize("NFKC").toLowerCase()
    .replace(/[ßẞ]/g,"ss").replace(/ς/g,"σ");
}}

function fillConversations(){{
  const seen=new Map();
  for(const item of records){{
    const key=JSON.stringify([item.conversation_type,item.conversation_id]);
    if(!seen.has(key)) seen.set(key,item.conversation_name || item.conversation_id || "未命名会话");
  }}
  for(const [key,name] of [...seen].sort((a,b)=>a[1].localeCompare(b[1],"zh-CN"))){{
    const option=document.createElement("option");
    option.value=key;
    option.textContent=name;
    conversation.appendChild(option);
  }}
}}

function matches(item){{
  const wanted=caseFold(keyword.value.trim());
  const day=item.sent_at.slice(0,10);
  const searchable=caseFold(item.content+"\\n"+item.conversation_name+"\\n"+item.sender_name);
  const conversationKey=JSON.stringify([item.conversation_type,item.conversation_id]);
  return (!conversation.value || conversationKey===conversation.value)
    && (!wanted || searchable.includes(wanted))
    && (!dateFrom.value || day>=dateFrom.value)
    && (!dateTo.value || day<=dateTo.value);
}}

function render(){{
  const pages=Math.max(1,Math.ceil(filtered.length/PAGE_SIZE));
  page=Math.min(page,pages-1);
  const start=page*PAGE_SIZE;
  messageList.replaceChildren();
  for(const item of filtered.slice(start,start+PAGE_SIZE)){{
    const row=document.createElement("li");
    const heading=document.createElement("div");
    heading.className="message-header";
    appendText(heading,"span","sender",item.sender_name || item.sender_id || "未知发送者");
    appendText(heading,"time","sent-at",item.sent_at).dateTime=item.sent_at;
    appendText(heading,"span","conversation-name",item.conversation_name || item.conversation_id || "未命名会话");
    row.appendChild(heading);
    appendText(row,"p","content",item.content);
    appendText(row,"div","identifiers","会话ID："+item.conversation_id+" · 类型："+item.conversation_type+" · 发送者ID："+item.sender_id+" · 消息ID："+item.message_id);
    messageList.appendChild(row);
  }}
  resultStatus.textContent="共 "+filtered.length+" 条消息，当前显示 "+(filtered.length?start+1:0)+"–"+Math.min(start+PAGE_SIZE,filtered.length)+" 条";
  pageStatus.textContent="第 "+(page+1)+" / "+pages+" 页";
  previousPage.disabled=page===0;
  nextPage.disabled=page>=pages-1;
}}

function applyFilters(){{filtered=records.filter(matches);page=0;render();}}
for(const control of [conversation,keyword,dateFrom,dateTo]){{
  control.addEventListener(control===keyword?"input":"change",applyFilters);
}}
previousPage.addEventListener("click",()=>{{if(page>0){{page-=1;render();messageList.focus();}}}});
nextPage.addEventListener("click",()=>{{if((page+1)*PAGE_SIZE<filtered.length){{page+=1;render();messageList.focus();}}}});
messageList.addEventListener("keydown",event=>{{
  if(event.key==="ArrowLeft" && page>0){{event.preventDefault();previousPage.click();}}
  if(event.key==="ArrowRight" && (page+1)*PAGE_SIZE<filtered.length){{event.preventDefault();nextPage.click();}}
}});
fillConversations();
render();
</script>
"""

_TAIL = """
<footer>此归档为单文件离线副本。</footer>
</body>
</html>
"""

_JSON_ESCAPE = str.maketrans(
    {
        "<": r"\u003c",
        ">": r"\u003e",
        "&": r"\u0026",
        "\u2028": r"\u2028",
        "\u2029": r"\u2029",
    }
)


def _write_json_value(target: TextIO, value: object) -> None:
    encoder = json.JSONEncoder(
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )
    for chunk in encoder.iterencode(value):
        target.write(chunk.translate(_JSON_ESCAPE))


def export_html(
    index: NormalizedIndex,
    output_root: Path | str,
    metadata: Mapping[str, object] | None = None,
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> Path:
    """Stream the normalized index into a searchable offline archive."""

    archive_metadata = {} if metadata is None else metadata

    def write(target, records, cancelled) -> None:
        target.write(_HEAD)
        target.write('{"metadata":')
        _write_json_value(target, archive_metadata)
        target.write(',"messages":[')
        first = True
        count = 0
        for item in records:
            if cancelled():
                raise PipelineCancelled("HTML export cancelled")
            if not first:
                target.write(",")
            _write_json_value(target, record_mapping(item))
            first = False
            count += 1
        target.write("]}")
        target.write(_SCRIPT)
        target.write(
            "<noscript><section><h2>归档摘要</h2><p>"
            f"此归档包含 {count} 条文字消息。启用 JavaScript 后可使用筛选和分页。"
            "</p></section></noscript>"
        )
        target.write(_TAIL)

    return publish_text_export(
        index,
        output_root,
        "html",
        "utf-8",
        "\n",
        write,
        cancel_requested=cancel_requested,
    )
