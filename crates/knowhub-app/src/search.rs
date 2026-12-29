//! Tantivy + Tantivy-Jieba + Pulldown-Cmark 近实时（NRT）嵌入式全文检索引擎：
//! 1. 用 `pulldown-cmark` 事件流剥离 Markdown 标记，同时完整保留代码块与行内代码标识符；
//! 2. 注册 `jieba + LowerCaser` 混合分词器，支持中文词语与 Rust 代码符号（如 `FromRequestParts`）联合召回；
//! 3. 独占单 `IndexWriter` 专用后台工作线程 + 有界队列 Group-Commit 微批提交 + `IndexReader::reload()`。

use std::path::Path;
use std::sync::mpsc as std_mpsc;
use std::thread::JoinHandle;

use pulldown_cmark::{Event, Options, Parser};
use serde::{Deserialize, Serialize};
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::query::QueryParser;
use tantivy::schema::{
  FAST, Field, IndexRecordOption, STORED, STRING, Schema, TextFieldIndexing, TextOptions, Value,
};
use tantivy::snippet::SnippetGenerator;
use tantivy::tokenizer::{LowerCaser, TextAnalyzer};
use tantivy::{Index, IndexReader, IndexWriter, ReloadPolicy, TantivyDocument, Term, doc};
use tokio::sync::{mpsc, oneshot};

use crate::error::AppError;
use crate::store::Article;

pub const TOKENIZER_NAME: &str = "knowhub_jieba_code";
const MAX_BATCH_MUTATIONS: usize = 64;
const MAX_QUERY_CHARS: usize = 160;

#[derive(Clone, Copy)]
struct SearchFields {
  slug: Field,
  title: Field,
  summary: Field,
  body_plain: Field,
  tags_text: Field,
  status: Field,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SearchHit {
  pub slug: String,
  pub title: String,
  pub snippet_html: String,
  pub tags: Vec<String>,
  pub score: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchQuery {
  pub q: String,
  pub tag: Option<String>,
  #[serde(default = "default_search_limit")]
  pub limit: usize,
}

fn default_search_limit() -> usize {
  10
}

enum IndexCommand {
  Mutate { op: MutationOp, ack: oneshot::Sender<Result<(), String>> },
  Shutdown { ack: oneshot::Sender<()> },
}

enum MutationOp {
  Upsert(Article),
  Delete { slug: String },
}

/// 利用 `pulldown-cmark` 拉取式解析器提取纯文本与代码标识符，剥离标题 `#`、链接 URL 噪声与 HTML 标签。
pub fn markdown_to_indexable_text(markdown: &str) -> String {
  let mut out = String::with_capacity(markdown.len());
  let parser = Parser::new_ext(markdown, Options::all());
  for event in parser {
    match event {
      Event::Text(text) | Event::Code(text) => {
        if !out.is_empty() && !out.ends_with(char::is_whitespace) {
          out.push(' ');
        }
        out.push_str(&text);
      }
      Event::SoftBreak | Event::HardBreak | Event::Rule => {
        out.push('\n');
      }
      _ => {}
    }
  }
  out
}

fn build_schema() -> (Schema, SearchFields) {
  let mut builder = Schema::builder();
  let cjk_indexing = TextFieldIndexing::default()
    .set_tokenizer(TOKENIZER_NAME)
    .set_index_option(IndexRecordOption::WithFreqsAndPositions);
  let text_stored = TextOptions::default().set_indexing_options(cjk_indexing.clone()).set_stored();
  let text_only = TextOptions::default().set_indexing_options(cjk_indexing);

  // slug 必须使用 STRING（整词不分词），否则连字符 slug 在 delete_term 时无法精确匹配删除！
  let slug = builder.add_text_field("slug", STRING | STORED);
  let title = builder.add_text_field("title", text_stored.clone());
  let summary = builder.add_text_field("summary", text_stored.clone());
  let body_plain = builder.add_text_field("body_plain", text_stored);
  let tags_text = builder.add_text_field("tags_text", text_only | STORED);
  let status = builder.add_text_field("status", STRING | FAST | STORED);

  let schema = builder.build();
  (schema, SearchFields { slug, title, summary, body_plain, tags_text, status })
}

fn register_tokenizer(index: &Index) {
  let analyzer =
    TextAnalyzer::builder(tantivy_jieba::JiebaTokenizer::default()).filter(LowerCaser).build();
  index.tokenizers().register(TOKENIZER_NAME, analyzer);
}

fn write_article_doc(
  writer: &mut IndexWriter,
  fields: SearchFields,
  article: &Article,
) -> Result<(), String> {
  writer.delete_term(Term::from_field_text(fields.slug, &article.slug));
  if article.status != "published" {
    return Ok(());
  }
  let plain_body =
    format!("{}\n{}", article.summary.trim(), markdown_to_indexable_text(&article.body_md));
  let tags_joined = article.tags.join(" ");
  writer
    .add_document(doc!(
      fields.slug => article.slug.clone(),
      fields.title => article.title.clone(),
      fields.summary => article.summary.clone(),
      fields.body_plain => plain_body,
      fields.tags_text => tags_joined,
      fields.status => article.status.clone(),
    ))
    .map(|_| ())
    .map_err(|e| format!("tantivy add_document failed: {e}"))
}

pub struct SearchService {
  index: Index,
  reader: IndexReader,
  fields: SearchFields,
  cmd_tx: mpsc::Sender<IndexCommand>,
  worker_join: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl SearchService {
  pub fn open(
    index_dir: Option<&Path>,
    writer_heap_mb: usize,
    queue_capacity: usize,
    initial_articles: &[Article],
  ) -> Result<Self, AppError> {
    let (schema, fields) = build_schema();
    let index = match index_dir {
      Some(dir) => {
        std::fs::create_dir_all(dir)
          .map_err(|e| AppError::Internal(format!("创建索引目录失败: {e}")))?;
        let mmap = MmapDirectory::open(dir)
          .map_err(|e| AppError::Internal(format!("打开 MmapDirectory 失败: {e}")))?;
        Index::open_or_create(mmap, schema)
          .map_err(|e| AppError::Internal(format!("初始化磁盘索引失败: {e}")))?
      }
      None => Index::create_in_ram(schema),
    };

    register_tokenizer(&index);

    let reader = index
      .reader_builder()
      .reload_policy(ReloadPolicy::Manual)
      .try_into()
      .map_err(|e| AppError::Internal(format!("创建 IndexReader 失败: {e}")))?;

    let heap_bytes = writer_heap_mb.max(15).saturating_mul(1024 * 1024);
    let mut writer: IndexWriter = index
      .writer(heap_bytes)
      .map_err(|e| AppError::Internal(format!("创建独占 IndexWriter 失败: {e}")))?;

    // 冷启动索引为空时从 SQLite 主库自愈回填
    if reader.searcher().num_docs() == 0 && !initial_articles.is_empty() {
      for article in initial_articles {
        write_article_doc(&mut writer, fields, article).map_err(AppError::Internal)?;
      }
      writer.commit().map_err(|e| AppError::Internal(format!("初始索引提交失败: {e}")))?;
      reader.reload().map_err(|e| AppError::Internal(format!("初始 Reader 刷新失败: {e}")))?;
    }

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<IndexCommand>(queue_capacity.max(8));
    let reader_for_worker = reader.clone();
    let (ready_tx, ready_rx) = std_mpsc::channel::<()>();

    // 独立 OS 线程持有唯一 IndexWriter：避免 commit() 期间的磁盘 fsync 阻塞 Tokio 异步工作线程！
    let join = std::thread::Builder::new()
      .name("knowhub-tantivy-writer".to_string())
      .spawn(move || {
        let _ = ready_tx.send(());
        while let Some(first_cmd) = cmd_rx.blocking_recv() {
          let mut batch_acks: Vec<oneshot::Sender<Result<(), String>>> = Vec::new();
          let mut shutdown_ack: Option<oneshot::Sender<()>> = None;

          fn apply_one(
            cmd: IndexCommand,
            writer: &mut IndexWriter,
            fields: SearchFields,
            batch_acks: &mut Vec<oneshot::Sender<Result<(), String>>>,
            shutdown_ack: &mut Option<oneshot::Sender<()>>,
          ) {
            match cmd {
              IndexCommand::Mutate { op, ack } => {
                let res = match op {
                  MutationOp::Upsert(article) => write_article_doc(writer, fields, &article),
                  MutationOp::Delete { slug } => {
                    writer.delete_term(Term::from_field_text(fields.slug, &slug));
                    Ok(())
                  }
                };
                if let Err(err_msg) = res {
                  let _ = ack.send(Err(err_msg));
                } else {
                  batch_acks.push(ack);
                }
              }
              IndexCommand::Shutdown { ack } => {
                *shutdown_ack = Some(ack);
              }
            }
          }

          apply_one(first_cmd, &mut writer, fields, &mut batch_acks, &mut shutdown_ack);

          // Group-Commit 微批聚拢：无阻塞吸干当前队列中积压的最多 64 条变更，合并为单次 fsync commit！
          while batch_acks.len() < MAX_BATCH_MUTATIONS && shutdown_ack.is_none() {
            match cmd_rx.try_recv() {
              Ok(next_cmd) => {
                apply_one(next_cmd, &mut writer, fields, &mut batch_acks, &mut shutdown_ack);
              }
              Err(_) => break,
            }
          }

          if !batch_acks.is_empty() {
            let commit_res =
              writer.commit().map_err(|e| format!("tantivy commit failed: {e}")).and_then(|_| {
                reader_for_worker.reload().map_err(|e| format!("tantivy reader reload failed: {e}"))
              });

            for ack in batch_acks {
              let _ = ack.send(commit_res.clone());
            }
          }

          if let Some(done_ack) = shutdown_ack {
            let _ = writer.wait_merging_threads();
            let _ = done_ack.send(());
            return;
          }
        }
      })
      .map_err(|e| AppError::Internal(format!("启动 Tantivy 后台索引线程失败: {e}")))?;

    let _ = ready_rx.recv();

    Ok(Self { index, reader, fields, cmd_tx, worker_join: std::sync::Mutex::new(Some(join)) })
  }

  pub async fn upsert_article(&self, article: Article) -> Result<(), AppError> {
    let (ack_tx, ack_rx) = oneshot::channel();
    self
      .cmd_tx
      .try_send(IndexCommand::Mutate { op: MutationOp::Upsert(article), ack: ack_tx })
      .map_err(|_| {
        AppError::ServiceUnavailable("全文索引异步写入队列已满，触发背压保护".to_string())
      })?;

    ack_rx
      .await
      .map_err(|_| AppError::Internal("索引工作线程已意外退出".to_string()))?
      .map_err(AppError::Internal)
  }

  pub async fn delete_article(&self, slug: String) -> Result<(), AppError> {
    let (ack_tx, ack_rx) = oneshot::channel();
    self
      .cmd_tx
      .try_send(IndexCommand::Mutate { op: MutationOp::Delete { slug }, ack: ack_tx })
      .map_err(|_| {
        AppError::ServiceUnavailable("全文索引异步写入队列已满，触发背压保护".to_string())
      })?;

    ack_rx
      .await
      .map_err(|_| AppError::Internal("索引工作线程已意外退出".to_string()))?
      .map_err(AppError::Internal)
  }

  pub fn search(&self, req: &SearchQuery) -> Result<Vec<SearchHit>, AppError> {
    let raw_q: String = req.q.trim().chars().take(MAX_QUERY_CHARS).collect();
    if raw_q.is_empty() {
      return Err(AppError::BadRequest("搜索词 q 不能为空".to_string()));
    }
    let sanitized = sanitize_query(&raw_q);
    if sanitized.trim().is_empty() {
      return Ok(vec![]);
    }

    let limit = req.limit.clamp(1, 50);
    let searcher = self.reader.searcher();
    let mut parser = QueryParser::for_index(
      &self.index,
      vec![self.fields.title, self.fields.tags_text, self.fields.body_plain],
    );
    parser.set_field_boost(self.fields.title, 3.5);
    parser.set_field_boost(self.fields.tags_text, 2.5);
    parser.set_field_boost(self.fields.body_plain, 1.0);

    let parsed_query = parser
      .parse_query(&sanitized)
      .map_err(|e| AppError::BadRequest(format!("无法解析搜索表达式: {e}")))?;

    // 多取候选以便在应用层做精确 tag 二次过滤
    let fetch_k = if req.tag.is_some() { limit * 4 } else { limit };
    let top_docs = searcher
      .search(&parsed_query, &TopDocs::with_limit(fetch_k).order_by_score())
      .map_err(|e| AppError::Internal(format!("Tantivy 检索失败: {e}")))?;

    let mut snippet_gen =
      SnippetGenerator::create(&searcher, &*parsed_query, self.fields.body_plain)
        .map_err(|e| AppError::Internal(format!("构造摘要高亮器失败: {e}")))?;
    // 注意：max_num_chars 实际按 UTF-8 字节数统计（中文每字 3 字节），设为 240 可容纳约 80 个汉字！
    snippet_gen.set_max_num_chars(240);

    let want_tag = req.tag.as_deref().map(|t| t.trim().to_lowercase()).filter(|t| !t.is_empty());

    let mut hits = Vec::with_capacity(top_docs.len().min(limit));
    for (score, doc_addr) in top_docs {
      let retrieved: TantivyDocument = searcher
        .doc(doc_addr)
        .map_err(|e| AppError::Internal(format!("读取倒排命中文档失败: {e}")))?;

      let tags_raw = first_str(&retrieved, self.fields.tags_text);
      let tags: Vec<String> =
        tags_raw.split_whitespace().filter(|s| !s.is_empty()).map(str::to_string).collect();

      if let Some(ref target_tag) = want_tag
        && !tags.iter().any(|t| t == target_tag)
      {
        continue;
      }

      let snippet = snippet_gen.snippet_from_doc(&retrieved);
      let snippet_html = if snippet.is_empty() {
        first_str(&retrieved, self.fields.summary)
      } else {
        snippet.to_html()
      };

      hits.push(SearchHit {
        slug: first_str(&retrieved, self.fields.slug),
        title: first_str(&retrieved, self.fields.title),
        snippet_html,
        tags,
        score,
      });

      if hits.len() >= limit {
        break;
      }
    }

    Ok(hits)
  }

  /// 优雅停机：排空未提交批次并等待后台段合并线程（Segment Merge Threads）完整落盘退出。
  pub async fn shutdown(&self) {
    let (ack_tx, ack_rx) = oneshot::channel();
    if self.cmd_tx.send(IndexCommand::Shutdown { ack: ack_tx }).await.is_ok() {
      let _ = ack_rx.await;
    }
    let join_handle = self.worker_join.lock().ok().and_then(|mut guard| guard.take());
    if let Some(handle) = join_handle {
      let _ = tokio::task::spawn_blocking(move || {
        let _ = handle.join();
      })
      .await;
    }
  }
}

fn sanitize_query(q: &str) -> String {
  q.chars()
    .map(|c| match c {
      '+' | '-' | '!' | '(' | ')' | '{' | '}' | '[' | ']' | '^' | '~' | '*' | '?' | ':' | '\\'
      | '/' | '"' => ' ',
      other if other.is_whitespace() => ' ',
      other => other,
    })
    .collect()
}

fn first_str(doc: &TantivyDocument, field: Field) -> String {
  doc.get_first(field).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
  use super::*;

  #[test]
  fn markdown_to_indexable_text_strips_markup_and_preserves_code_identifiers() {
    let plain = markdown_to_indexable_text(
      "# 标题\n\n使用 `FromRequestParts` 提取请求头：\n```rust\nlet pool = SqlitePoolOptions::new();\n```",
    );
    assert!(plain.contains("FromRequestParts"));
    assert!(plain.contains("SqlitePoolOptions"));
    assert!(!plain.contains("```"));
  }
}
