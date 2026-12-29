//! Dioxus 0.7 同构知识门户模块（v0.10）：
//! 1. 使用 Dioxus 0.7 `#[component]`、`rsx!`、`use_signal` / `use_memo` 与 `dioxus_ssr::pre_render` 输出带水合锚点的首屏 HTML；
//! 2. 首屏状态序列化对 `<` / `>` / `&` / U+2028 / U+2029 执行单字节级 Unicode 转义，彻底免疫 `</script>` 注入闭合逃逸；
//! 3. 下发无 `'unsafe-eval'` 严格 CSP（仅允许 `'wasm-unsafe-eval'`），并将 Markdown 原始 HTML 事件清洗后再挂载。

use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use dioxus::prelude::*;
use pulldown_cmark::{Event, Options, Parser, html};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::search::SearchHit;
use crate::store::Article;

/// 严格无 `'unsafe-eval'` 的同构门户 CSP：仅授权 WebAssembly 编译执行（`'wasm-unsafe-eval'`），封死任意 JS `eval()`。
pub const PORTAL_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

/// 首屏确定性初始快照（SSR 与客户端首帧水合共享完全一致的只读输入，严禁在渲染函数内读时钟或随机数！）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortalInitialProps {
  pub active_query: String,
  pub articles: Vec<Article>,
  pub search_hits: Vec<SearchHit>,
  pub selected_article: Option<Article>,
  pub rendered_body_html: Option<String>,
  pub trace_id: String,
}

#[component]
pub fn PortalApp(props: PortalInitialProps) -> Element {
  let mut draft_query = use_signal(|| props.active_query.clone());
  let article_count = props.articles.len();
  let hit_count = props.search_hits.len();
  let summary_badge = use_memo(move || {
    if draft_query().trim().is_empty() {
      format!("收录 {article_count} 篇精选技术文章")
    } else {
      format!("检索词「{}」命中 {hit_count} 条结果", draft_query())
    }
  });

  rsx! {
    div {
      class: "kh-shell",
      "data-trace-id": "{props.trace_id}",
      header {
        class: "kh-topbar",
        a { class: "kh-brand", href: "/portal", "KnowHub · Rust 知识社区" }
        span { class: "kh-badge", "{summary_badge}" }
      }
      main {
        class: "kh-main",
        section {
          class: "kh-search-panel",
          // 渐进增强表单：WASM 水合前可直接走原生 GET 导航，水合后由响应式状态无缝接管！
          form {
            method: "get",
            action: "/portal",
            input {
              r#type: "search",
              name: "q",
              placeholder: "搜索 Axum / Tokio / Tantivy / Pingora 实战笔记...",
              value: "{draft_query}",
              oninput: move |evt| {
                *draft_query.write() = evt.value();
              },
            }
            button { r#type: "submit", "即时检索" }
          }
        }

        if !props.active_query.is_empty() {
          section {
            class: "kh-hits",
            h2 { "BM25 全文检索结果" }
            if props.search_hits.is_empty() {
              p { class: "kh-empty", "未找到匹配文档，试试更换关键词。" }
            } else {
              ul {
                // 列表循环强制绑定稳定唯一业务主键 key，杜绝索引复用的虚拟 DOM 状态错位！
                for hit in &props.search_hits {
                  li {
                    key: "{hit.slug}",
                    class: "kh-hit-item",
                    a { href: "/portal/articles/{hit.slug}", "{hit.title}" }
                    p {
                      class: "kh-snippet",
                      dangerous_inner_html: "{sanitize_highlight_snippet(&hit.snippet_html)}",
                    }
                  }
                }
              }
            }
          }
        }

        if let Some(article) = &props.selected_article {
          ArticleReader {
            article: article.clone(),
            sanitized_html: props.rendered_body_html.clone().unwrap_or_default(),
          }
        } else {
          ArticleFeed { articles: props.articles.clone() }
        }
      }
    }
  }
}

#[component]
fn ArticleFeed(articles: Vec<Article>) -> Element {
  rsx! {
    section {
      class: "kh-feed",
      h1 { "最新技术专栏" }
      div {
        class: "kh-grid",
        for item in &articles {
          article {
            key: "{item.slug}",
            class: "kh-card",
            h3 {
              a { href: "/portal/articles/{item.slug}", "{item.title}" }
            }
            p { "{item.summary}" }
            footer {
              span { class: "kh-author", "UID #{item.author_id}" }
              span { class: "kh-ver", "v{item.version}" }
            }
          }
        }
      }
    }
  }
}

#[component]
fn ArticleReader(article: Article, sanitized_html: String) -> Element {
  let mut ask_prompt = use_signal(|| "请用三句话总结本文的工程避坑要点".to_string());
  let sse_endpoint = format!("/api/v1/articles/{}/ask-stream", article.slug);

  rsx! {
    article {
      class: "kh-reader",
      header {
        a { class: "kh-back", href: "/portal", "← 返回知识广场" }
        h1 { "{article.title}" }
        p { class: "kh-meta", "作者 UID #{article.author_id} · 乐观锁版本 v{article.version}" }
      }
      div {
        class: "kh-prose",
        dangerous_inner_html: "{sanitized_html}",
      }
      aside {
        class: "kh-ai-panel",
        "data-sse-endpoint": "{sse_endpoint}",
        h3 { "AI 流式伴读问答（SSE 断点续传）" }
        form {
          method: "get",
          action: "{sse_endpoint}",
          input {
            r#type: "text",
            name: "q",
            value: "{ask_prompt}",
            oninput: move |evt| {
              *ask_prompt.write() = evt.value();
            },
          }
          button { r#type: "submit", "发起流式提问" }
        }
      }
    }
  }
}

/// 白名单清洗搜索高亮片段：仅放行 Tantivy 生成的 `<b>` 与 `</b>` 高亮标签，其余文本一律做 HTML 实体转义！
pub fn sanitize_highlight_snippet(raw: &str) -> String {
  const OPEN_PLACEHOLDER: &str = "\x00KH_B_OPEN\x00";
  const CLOSE_PLACEHOLDER: &str = "\x00KH_B_CLOSE\x00";
  let marked = raw.replace("<b>", OPEN_PLACEHOLDER).replace("</b>", CLOSE_PLACEHOLDER);
  escape_html_text(&marked).replace(OPEN_PLACEHOLDER, "<b>").replace(CLOSE_PLACEHOLDER, "</b>")
}

/// 将 Markdown 安全编译为 HTML：剥离内联原始 HTML 块（防止 `<script>` / `onload=` XSS 注入），仅保留受控语法树标签。
pub fn render_markdown_safe(markdown: &str) -> String {
  let mut opts = Options::empty();
  opts.insert(Options::ENABLE_TABLES);
  opts.insert(Options::ENABLE_STRIKETHROUGH);
  let parser = Parser::new_ext(markdown, opts).map(|event| match event {
    Event::Html(raw) | Event::InlineHtml(raw) => Event::Text(raw),
    other => other,
  });
  let mut html_buf = String::with_capacity(markdown.len().saturating_add(128));
  html::push_html(&mut html_buf, parser);
  html_buf
}

/// 序列化首屏水合 JSON 并执行 HTML `<script>` 上下文安全转义：
/// 若正文中包含字面量 `</script><script>evil()</script>` 或 `<!--`，直接拼进 `<script>` 会提前闭合标签酿成存储型 XSS！
pub fn serialize_hydration_json<T: Serialize>(value: &T) -> Result<String, AppError> {
  let raw = serde_json::to_string(value)
    .map_err(|e| AppError::Internal(format!("序列化门户水合状态失败: {e}")))?;
  let mut escaped = String::with_capacity(raw.len().saturating_add(16));
  for ch in raw.chars() {
    match ch {
      '<' => escaped.push_str("\\u003c"),
      '>' => escaped.push_str("\\u003e"),
      '&' => escaped.push_str("\\u0026"),
      '\u{2028}' => escaped.push_str("\\u2028"),
      '\u{2029}' => escaped.push_str("\\u2029"),
      other => escaped.push(other),
    }
  }
  Ok(escaped)
}

/// 执行 Dioxus 0.7 `VirtualDom` 服务端预渲染（带 `data-node-hydration` 标记）并拼装完整 HTML5 同构文档外壳。
pub fn render_portal_document(
  page_title: &str,
  props: PortalInitialProps,
) -> Result<String, AppError> {
  let hydration_json = serialize_hydration_json(&props)?;
  let mut vdom = VirtualDom::new_with_props(PortalApp, props);
  vdom.rebuild_in_place();
  let app_html = dioxus_ssr::pre_render(&vdom);
  let safe_title = escape_html_text(page_title);

  Ok(format!(
    "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n  <meta charset=\"utf-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n  <title>{safe_title}</title>\n</head>\n<body>\n  <div id=\"main\">{app_html}</div>\n  <script id=\"knowhub-hydration-data\" type=\"application/json\">{hydration_json}</script>\n</body>\n</html>"
  ))
}

pub fn into_portal_html_response(status: StatusCode, html_doc: String) -> Response {
  let mut resp = (status, html_doc).into_response();
  let headers = resp.headers_mut();
  headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
  headers.insert(
    HeaderName::from_static("content-security-policy"),
    HeaderValue::from_static(PORTAL_CSP),
  );
  headers
    .insert(HeaderName::from_static("x-content-type-options"), HeaderValue::from_static("nosniff"));
  headers.insert(HeaderName::from_static("x-frame-options"), HeaderValue::from_static("DENY"));
  headers.insert(
    HeaderName::from_static("referrer-policy"),
    HeaderValue::from_static("strict-origin-when-cross-origin"),
  );
  resp
}

fn escape_html_text(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  for ch in input.chars() {
    match ch {
      '&' => out.push_str("&amp;"),
      '<' => out.push_str("&lt;"),
      '>' => out.push_str("&gt;"),
      '"' => out.push_str("&quot;"),
      '\'' => out.push_str("&#x27;"),
      other => out.push(other),
    }
  }
  out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
  use super::*;

  #[test]
  fn hydration_json_serializer_escapes_script_breakout_and_html_comments() {
    let payload = serde_json::json!({
      "title": "警惕 </script><script>alert('xss')</script> 逃逸",
      "comment": "<!-- html comment -->"
    });
    let encoded = serialize_hydration_json(&payload).expect("encode");
    assert!(!encoded.contains("</script>"));
    assert!(!encoded.contains("<!--"));
    assert!(encoded.contains("\\u003c/script\\u003e"));

    let decoded: serde_json::Value = serde_json::from_str(&encoded).expect("valid json");
    assert_eq!(decoded, payload);
  }

  #[test]
  fn sanitize_highlight_snippet_preserves_bold_and_escapes_injected_html() {
    let raw = "命中 <b>Pingora</b> 与 <img src=x onerror=alert(1)>";
    let clean = sanitize_highlight_snippet(raw);
    assert!(clean.contains("<b>Pingora</b>"));
    assert!(!clean.contains("<img"));
    assert!(clean.contains("&lt;img"));
  }
}
