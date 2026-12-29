//! 实时流式网关核心（v0.7）：
//! 1. SSE AI 问答打字机流：有界 `mpsc` 背压 + `Last-Event-ID` 环形重放续传 + 客户端断连即时终止生成；
//! 2. WebSocket 文章实时讨论室：`split()` 读写分离 + `broadcast::RecvError::Lagged` 滞后自恢复 + 空房间零内存泄漏回收。

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_stream::stream;
use axum::extract::ws::{Message, WebSocket};
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::Stream;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

use crate::store::Article;

const MAX_REPLAY_SESSIONS: usize = 128;
const MAX_FRAMES_PER_SESSION: usize = 64;

#[derive(Debug, Clone, Deserialize)]
pub struct AskStreamQuery {
  pub q: String,
  #[serde(default)]
  pub session_id: Option<String>,
  #[serde(default)]
  pub delay_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WsRoomQuery {
  #[serde(default = "default_guest_sender")]
  pub user: String,
}

fn default_guest_sender() -> String {
  "guest".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SseChunkPayload {
  pub seq: u64,
  pub session_id: String,
  pub slug: String,
  pub delta: String,
  pub done: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WsRoomEvent {
  Welcome { slug: String, online: usize },
  Chat { seq: u64, sender: String, body: String },
  Lagged { skipped: u64, action: String },
}

#[derive(Debug, Clone, Deserialize)]
struct InboundChatCommand {
  body: String,
}

struct ReplayBuffer {
  frames: VecDeque<SseChunkPayload>,
  completed: bool,
}

struct GenerationGuard {
  active: Arc<AtomicUsize>,
  aborted: Arc<AtomicU64>,
  completed_cleanly: bool,
}

impl GenerationGuard {
  fn enter(active: Arc<AtomicUsize>, aborted: Arc<AtomicU64>) -> Self {
    active.fetch_add(1, Ordering::AcqRel);
    Self { active, aborted, completed_cleanly: false }
  }

  fn mark_completed(&mut self) {
    self.completed_cleanly = true;
  }
}

impl Drop for GenerationGuard {
  fn drop(&mut self) {
    self.active.fetch_sub(1, Ordering::AcqRel);
    if !self.completed_cleanly {
      self.aborted.fetch_add(1, Ordering::Relaxed);
    }
  }
}

pub struct StreamHub {
  channel_capacity: usize,
  room_broadcast_capacity: usize,
  ws_send_timeout: Duration,
  session_seq: AtomicU64,
  chat_seq: AtomicU64,
  active_generations: Arc<AtomicUsize>,
  aborted_generations: Arc<AtomicU64>,
  replays: Mutex<(VecDeque<String>, HashMap<String, ReplayBuffer>)>,
  rooms: Mutex<HashMap<String, broadcast::Sender<WsRoomEvent>>>,
}

impl StreamHub {
  pub fn new(
    channel_capacity: usize,
    room_broadcast_capacity: usize,
    ws_send_timeout: Duration,
  ) -> Self {
    Self {
      channel_capacity: channel_capacity.max(2),
      room_broadcast_capacity: room_broadcast_capacity.max(4),
      ws_send_timeout,
      session_seq: AtomicU64::new(1),
      chat_seq: AtomicU64::new(1),
      active_generations: Arc::new(AtomicUsize::new(0)),
      aborted_generations: Arc::new(AtomicU64::new(0)),
      replays: Mutex::new((VecDeque::new(), HashMap::new())),
      rooms: Mutex::new(HashMap::new()),
    }
  }

  pub fn active_generations(&self) -> usize {
    self.active_generations.load(Ordering::Acquire)
  }

  pub fn aborted_generations(&self) -> u64 {
    self.aborted_generations.load(Ordering::Acquire)
  }

  pub fn active_room_count(&self) -> usize {
    self.rooms.lock().map(|map| map.len()).unwrap_or(0)
  }

  /// 服务端主动向指定文章讨论室推送实时通知（如评论落库广播、系统公告）：
  /// 返回当前在线订阅者数量；若房间无人在线则零开销跳过。
  pub fn broadcast_room_message(&self, slug: &str, sender: &str, body: &str) -> usize {
    let trimmed = body.trim();
    if trimmed.is_empty() {
      return 0;
    }
    let Ok(rooms) = self.rooms.lock() else {
      return 0;
    };
    let Some(tx) = rooms.get(slug) else {
      return 0;
    };
    let seq = self.chat_seq.fetch_add(1, Ordering::Relaxed);
    let event =
      WsRoomEvent::Chat { seq, sender: sanitize_sender(sender), body: trimmed.to_string() };
    tx.send(event).unwrap_or(0)
  }

  /// 启动或断点续传 SSE AI 回答流：
  /// - 若携带 `session_id` + `Last-Event-ID`，优先从环形重放缓冲补发 `seq > last_id` 的缺失帧；
  /// - 生产端通过有界 `mpsc::channel(channel_capacity)` 向消费流投递分块，慢客户端会自动对生产端施加背压；
  /// - 一旦客户端提前关闭连接，`rx` 被 Drop，`tx.send().await` 立即返回 `Err`，生产任务零浪费中止。
  pub fn build_ai_sse_stream(
    self: &Arc<Self>,
    article: Article,
    question: String,
    requested_session: Option<String>,
    last_event_id: Option<u64>,
    step_delay_ms: u64,
  ) -> Sse<impl Stream<Item = Result<Event, Infallible>> + Send + 'static> {
    let session_id = requested_session
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty() && s.len() <= 64)
      .unwrap_or_else(|| {
        let n = self.session_seq.fetch_add(1, Ordering::Relaxed);
        format!("sess-{n:08x}")
      });

    let mut cached_replay: Vec<SseChunkPayload> = Vec::new();
    let mut already_completed = false;
    let mut resume_from_seq = 0_u64;

    if let Ok(guard) = self.replays.lock()
      && let Some(buf) = guard.1.get(&session_id)
    {
      let min_after = last_event_id.unwrap_or(0);
      for frame in &buf.frames {
        if frame.seq > min_after {
          cached_replay.push(frame.clone());
        }
        resume_from_seq = resume_from_seq.max(frame.seq);
      }
      already_completed = buf.completed;
    }

    let (tx, mut rx) = mpsc::channel::<SseChunkPayload>(self.channel_capacity);

    if !already_completed {
      let hub = Arc::clone(self);
      let sid = session_id.clone();
      let tokens = synthesize_answer_chunks(&article, &question);
      let per_step_delay = Duration::from_millis(step_delay_ms.min(2_000));

      tokio::spawn(async move {
        let mut gen_guard = GenerationGuard::enter(
          Arc::clone(&hub.active_generations),
          Arc::clone(&hub.aborted_generations),
        );

        let total = tokens.len() as u64;
        for (idx, piece) in tokens.into_iter().enumerate() {
          let seq = (idx as u64) + 1;
          if seq <= resume_from_seq {
            continue;
          }
          if !per_step_delay.is_zero() {
            tokio::time::sleep(per_step_delay).await;
          }
          let is_last = seq == total;
          let payload = SseChunkPayload {
            seq,
            session_id: sid.clone(),
            slug: article.slug.clone(),
            delta: piece,
            done: is_last,
          };

          hub.record_replay_frame(&sid, payload.clone(), is_last);

          if tx.send(payload).await.is_err() {
            // 下游 HTTP 连接已断开，立即终止后续 Token 生成！
            return;
          }
        }

        gen_guard.mark_completed();
      });
    }

    let out_stream = stream! {
      for frame in cached_replay {
        if let Some(ev) = encode_sse_event(&frame) {
          yield Ok(ev);
        }
      }
      if !already_completed {
        while let Some(frame) = rx.recv().await {
          if let Some(ev) = encode_sse_event(&frame) {
            yield Ok(ev);
          }
        }
      }
    };

    Sse::new(out_stream)
      .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("keep-alive"))
  }

  fn record_replay_frame(&self, session_id: &str, frame: SseChunkPayload, completed: bool) {
    let Ok(mut guard) = self.replays.lock() else {
      return;
    };
    let (order, map) = &mut *guard;
    if !map.contains_key(session_id) {
      if order.len() >= MAX_REPLAY_SESSIONS
        && let Some(evicted) = order.pop_front()
      {
        map.remove(&evicted);
      }
      order.push_back(session_id.to_string());
      map.insert(
        session_id.to_string(),
        ReplayBuffer { frames: VecDeque::with_capacity(MAX_FRAMES_PER_SESSION), completed: false },
      );
    }
    if let Some(buf) = map.get_mut(session_id) {
      if buf.frames.len() >= MAX_FRAMES_PER_SESSION {
        buf.frames.pop_front();
      }
      buf.frames.push_back(frame);
      if completed {
        buf.completed = true;
      }
    }
  }

  fn subscribe_room(
    &self,
    slug: &str,
  ) -> (broadcast::Sender<WsRoomEvent>, broadcast::Receiver<WsRoomEvent>, usize) {
    let mut rooms = self.rooms.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let tx = rooms
      .entry(slug.to_string())
      .or_insert_with(|| broadcast::channel(self.room_broadcast_capacity).0)
      .clone();
    let rx = tx.subscribe();
    let online = tx.receiver_count();
    (tx, rx, online)
  }

  fn cleanup_room_if_empty(&self, slug: &str) {
    if let Ok(mut rooms) = self.rooms.lock()
      && rooms.get(slug).is_some_and(|tx| tx.receiver_count() == 0)
    {
      rooms.remove(slug);
    }
  }

  /// 处理单条 WebSocket 实时协作讨论连接：
  /// - `socket.split()` 拆分为独立读写流，在 `tokio::select!` 双分支中无锁协作；
  /// - 下行写入包裹 `ws_send_timeout`，杜绝死连接塞满内核发送缓冲区导致服务端协程永久泄漏；
  /// - 捕获 `broadcast::error::RecvError::Lagged(skipped)`，向慢客户端下发结构化重同步提示帧而不崩溃断流。
  pub async fn handle_ws_session(
    self: Arc<Self>,
    slug: String,
    sender_name: String,
    socket: WebSocket,
  ) {
    let clean_sender = sanitize_sender(&sender_name);
    let (room_tx, mut room_rx, online) = self.subscribe_room(&slug);
    let (mut ws_sink, mut ws_stream) = socket.split();

    let welcome = WsRoomEvent::Welcome { slug: slug.clone(), online };
    if send_ws_json(&mut ws_sink, &welcome, self.ws_send_timeout).await.is_err() {
      drop(room_rx);
      self.cleanup_room_if_empty(&slug);
      return;
    }

    loop {
      tokio::select! {
        inbound = ws_stream.next() => {
          match inbound {
            Some(Ok(Message::Text(utf8_bytes))) => {
              let raw = utf8_bytes.as_str();
              let chat_text = if let Ok(cmd) = serde_json::from_str::<InboundChatCommand>(raw) {
                cmd.body
              } else {
                raw.to_string()
              };
              let trimmed = chat_text.trim();
              if !trimmed.is_empty() && trimmed.chars().count() <= 512 {
                let seq = self.chat_seq.fetch_add(1, Ordering::Relaxed);
                let _ = room_tx.send(WsRoomEvent::Chat {
                  seq,
                  sender: clean_sender.clone(),
                  body: trimmed.to_string(),
                });
              }
            }
            Some(Ok(Message::Ping(payload))) => {
              if tokio::time::timeout(self.ws_send_timeout, ws_sink.send(Message::Pong(payload)))
                .await
                .is_err()
              {
                break;
              }
            }
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
              break;
            }
            Some(Ok(_)) => {}
          }
        }
        bcast = room_rx.recv() => {
          match bcast {
            Ok(event) => {
              if send_ws_json(&mut ws_sink, &event, self.ws_send_timeout).await.is_err() {
                break;
              }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
              let warn_event = WsRoomEvent::Lagged {
                skipped,
                action: "resync_latest".to_string(),
              };
              if send_ws_json(&mut ws_sink, &warn_event, self.ws_send_timeout).await.is_err() {
                break;
              }
            }
            Err(broadcast::error::RecvError::Closed) => break,
          }
        }
      }
    }

    drop(room_rx);
    self.cleanup_room_if_empty(&slug);
  }
}

fn encode_sse_event(frame: &SseChunkPayload) -> Option<Event> {
  let json = serde_json::to_string(frame).ok()?;
  let ev_name = if frame.done { "done" } else { "token" };
  Some(Event::default().id(frame.seq.to_string()).event(ev_name).data(json))
}

async fn send_ws_json<S>(
  sink: &mut S,
  event: &WsRoomEvent,
  timeout_budget: Duration,
) -> Result<(), ()>
where
  S: futures_util::Sink<Message> + Unpin,
{
  let payload = serde_json::to_string(event).map_err(|_| ())?;
  match tokio::time::timeout(timeout_budget, sink.send(Message::Text(payload.into()))).await {
    Ok(Ok(())) => Ok(()),
    _ => Err(()),
  }
}

fn sanitize_sender(raw: &str) -> String {
  let filtered: String = raw
    .trim()
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
    .take(24)
    .collect();
  if filtered.is_empty() { "guest".to_string() } else { filtered }
}

fn synthesize_answer_chunks(article: &Article, question: &str) -> Vec<String> {
  let tags_label =
    if article.tags.is_empty() { "general".to_string() } else { article.tags.join(",") };
  vec![
    format!("正在检索《{}》上下文；", article.title),
    format!("命中核心摘要：{}；", article.summary),
    format!("关联技术标签：[{}]；", tags_label),
    format!("针对问题「{}」建议优先核查背压与超时边界。", question.trim()),
  ]
}
